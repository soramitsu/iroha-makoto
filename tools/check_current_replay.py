#!/usr/bin/env python3
"""Compare observer replay of every current-world C10 chain with Rust.

    ulimit -s hard
    python3 -B tools/check_current_replay.py --peer PEER --rust-verifier VERIFIER

Uses the recorded genesis and opening result as the checkpoint input for
each chain. This checks finality and receipt delivery, including exactly
where replay stops on a bad tip. The individual execution checks in check.sh
also verify independent genesis pins and reconstruct the World at each step.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import check_current_certified as certified
import check_current_outputs as outputs
from bench_replay import native_receipts
from check_native_finality import run, rust_rows


def initial_cases():
    """The first three chains store proposals, outputs and certificates separately."""
    saved = certified.unpack(certified.BUNDLE.read_bytes())
    originals = outputs.unpack(outputs.BUNDLE.read_bytes())
    for name, cases in outputs.recorded_cases().items():
        rows = []
        for h in outputs.HEIGHTS[name]:
            manifest, data = cases[h]
            header = originals[f"{name}/{h}/core-header.nrt"]
            rows.append((manifest, data, header))
        anchor = "denied" if name == "denied" else "unit"
        yield name, saved[f"{anchor}/genesis.wire"], rows, saved[f"{name}/{len(rows) + 1}.wire"]


def standalone(path):
    """Earlier archives put the header under the guest and height."""
    with ZipFile(path) as archive:
        names = set(archive.namelist())
        if len(names) != len(archive.namelist()):
            raise ValueError(f"duplicate archive member in {path}")
        heights = sorted(int(Path(item).parent.name.removeprefix("fresh-height-"))
                         for item in names if item.endswith("/manifest.json"))
        if heights != list(range(3, len(heights) + 3)):
            raise ValueError(f"non-contiguous heights in {path}")
        rows = []
        for h in (2, *heights):
            prefix = "" if h == 2 else f"fresh-height-{h}/"
            manifest = json.loads(archive.read(prefix + "manifest.json"))
            data = {key: archive.read(prefix + key)
                    for key in ("opening.json", "block.nrt", "parent.wire")}
            header = prefix + "core-header.nrt"
            if header not in names:
                header, = [item for item in names if item.endswith(f"/{h}/core-header.nrt")]
            rows.append((manifest, data, archive.read(header)))
        tip, = [item for item in names if Path(item).name == f"{len(rows) + 1}.wire"]
        return path.stem, archive.read("genesis.wire"), rows, archive.read(tip)


def histories():
    yield from initial_cases()
    # Multi-file inputs used by initial_cases and the standalone ledger World.
    parts = {"certified", "outputs", "result", "world", "bool", "contract", "denied", "deployment"}
    for path in sorted(certified.BUNDLE.parent.glob("*.zip")):
        if path.stem not in parts:
            yield standalone(path)


def compare(peer, verifier, root, name, genesis, rows, tip):
    network = rows[0][0]["network_id"]
    initial = json.loads(rows[0][1]["opening.json"])["parent_result"]
    expected = [(1, network, initial)]
    for h, (manifest, data, header) in enumerate(rows, 2):
        opening = json.loads(data["opening.json"])
        parent = opening["parent_height"], opening["parent_hash"], opening["parent_result"]
        if (parent != expected[-1] or manifest["network_id"] != network or manifest["height"] != h):
            raise AssertionError(f"{name} H{h} has an inconsistent parent or network")
        (root / f"{h - 1}.wire").write_bytes(data["parent.wire"])
        expected.append((h, outputs.core_hash(header, data["block.nrt"], opening, h), manifest["result"]))
    last = len(expected)
    path = root / f"{last}.wire"
    signed = root / "genesis.wire"
    signed.write_bytes(genesis)
    run([peer, "genesis-anchor-current", signed, sha256(genesis).hexdigest(), initial,
         root, certified.CHAIN, certified.ISSUER])
    checkpoint = root / "checkpoint.json"
    anchor = json.loads(checkpoint.read_bytes())
    if (anchor["height"], anchor["block_hash"], anchor["execution_result"]) != expected[0]:
        raise AssertionError(f"{name} genesis receipt mismatch")
    rust = [verifier, root, certified.CHAIN, network, str(last), "--include-genesis"]
    makoto = [peer, "replay-wire", checkpoint, root, str(last)]
    issued = [peer, "replay-genesis-current", signed, root, sha256(genesis).hexdigest(),
              initial, certified.CHAIN, certified.ISSUER, str(last)]
    path.write_bytes(tip)
    if native_receipts(run(issued)) != expected:
        raise AssertionError(f"{name} issued genesis replay differs")
    if name == "unit":
        for index, value, code in ((4, "00" * 32, 3), (7, "00" * 32, 3), (8, "0", 64)):
            bad = issued.copy()
            bad[index] = value
            if run(bad, code):
                raise AssertionError("invalid genesis arguments published a receipt")
        if run([*issued, "extra"], 64):
            raise AssertionError("surplus arguments published a receipt")
        if native_receipts(run([*issued[:-1], "1"])) != expected[:1]:
            raise AssertionError("genesis-only replay published the wrong prefix")
    if rust_rows(rust) != expected or native_receipts(run(makoto)) != expected[1:]:
        raise AssertionError(f"{name} certified receipts differ")
    for fault, altered in certified.damaged_signatures(tip):
        path.write_bytes(altered)
        if (rust_rows(rust, 1) != expected[:-1]
                or native_receipts(run(makoto, 19)) != expected[1:-1]
                or native_receipts(run(issued, 19)) != expected[:-1]):
            raise AssertionError(f"{name} wrong replay prefix after damaged {fault}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--rust-verifier", type=Path, required=True)
    args = parser.parse_args()
    peer, verifier = args.peer.resolve(strict=True), args.rust_verifier.resolve(strict=True)
    blocks = chains = 0
    for name, genesis, rows, tip in histories():
        with TemporaryDirectory(prefix="current-replay-") as tmp:
            compare(peer, verifier, Path(tmp), name, genesis, rows, tip)
        chains += 1
        blocks += len(rows)
        print(f"Matched {name} through H{len(rows) + 1} and rejected both changed tips", flush=True)
    print(f"Matched {blocks} certified blocks in {chains} histories and rejected {2 * chains} changed tips")


if __name__ == "__main__":
    main()
