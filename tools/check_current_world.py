#!/usr/bin/env python3
"""Compare current signed instruction batches and complete World snapshots with Rust.

Replay the saved corpus with --recorded. To rebuild it, pass --regenerate
with --oracle PATH (the Rust makoto_world_execution executable) or --fixtures
DIR (its unmodified output). Only a fully passing comparison can replace it.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from check_instruction_world import INPUTS, REQUIRED_CASES, ROOT, changed_hash, run, verify_output
from tamper_replay import compact, fields, reframe

MODE = "execute-instructions-current"
BUNDLE = ROOT / "fixtures/current-world/world.zip"
FILES = (*INPUTS, "closing.nrt", "manifest.json")
ORIGIN = {
    "example": "makoto_world_execution",
    "example_revision": "431517d7432cce8ce86b9539fd0f92e5c831c5df",
    "core_revision": "a1fce15b3107a013076970f0cba0b91b6e4fe681",
}


def load_rust(root):
    return {name: {f: (root / name / f).read_bytes() for f in FILES}
            for name in sorted(REQUIRED_CASES)}


def pack(cases):
    """Store identical openings, definitions and snapshots only once."""
    blobs, index = {}, {}
    for name, files in sorted(cases.items()):
        index[name] = {}
        for f, data in sorted(files.items()):
            digest = hashlib.sha256(data).hexdigest()
            blobs[digest] = data
            index[name][f] = digest
    sizes = {digest: len(data) for digest, data in blobs.items()}
    manifest = json.dumps({**ORIGIN, "cases": index, "sizes": sizes}, indent=2, sort_keys=True) + "\n"
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        # ZipInfo defaults to the same epoch for every source file.
        archive.writestr(zipfile.ZipInfo("manifest.json"), manifest, zipfile.ZIP_DEFLATED)
        # Compress the ordered originals together so unchanged World rows
        # are shared even between snapshots with different final roots.
        stream = b"".join(blobs[digest] for digest in sorted(blobs))
        archive.writestr(zipfile.ZipInfo("originals"), stream, zipfile.ZIP_LZMA)
    return output.getvalue()


def unpack(data):
    """Read only the fixed corpus, never extract archive paths to disk."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if (archive.namelist() != ["manifest.json", "originals"]
                or sum(i.file_size for i in archive.infolist()) > 4 << 20):
            raise ValueError("unexpected or oversized World archive")
        manifest = json.loads(archive.read("manifest.json"))
        index = manifest.pop("cases")
        sizes = manifest.pop("sizes")
        if manifest != ORIGIN or set(index) != REQUIRED_CASES:
            raise ValueError("unexpected World source or case list")
        if any(set(row) != set(FILES) for row in index.values()) or set(sizes) != {
                digest for row in index.values() for digest in row.values()}:
            raise ValueError("unexpected World file list")
        stream = io.BytesIO(archive.read("originals"))
        blobs = {}
        for digest, length in sorted(sizes.items()):
            if type(length) is not int or not 0 < length <= 4 << 20:
                raise ValueError("invalid World blob length")
            blob = stream.read(length)
            if len(blob) != length or hashlib.sha256(blob).hexdigest() != digest:
                raise ValueError("World blob differs from its digest")
            blobs[digest] = blob
        if stream.read(1):
            raise ValueError("trailing World blob data")
        return {name: {f: blobs[index[name][f]] for f in FILES} for name in sorted(REQUIRED_CASES)}


def damaged_transactions(wire):
    """Change one inner field without breaking the block frame or length prefixes."""
    block = fields(wire, 41, len(wire), 4)
    payload = fields(block[1], 0, len(block[1]), 8)
    entries = payload[1]
    count = int.from_bytes(entries[:8], "little")
    rows = fields(entries, 8, len(entries), count)

    def changed_block(altered):
        proposal = compact(payload[0], len(altered).to_bytes(8, "little") + compact(*altered), *payload[2:])
        return wire[:1] + reframe(wire[1:], compact(block[0], proposal, *block[2:]))

    for i, entry in enumerate(rows):
        envelope, = fields(entry, 4, len(entry), 1)
        tx = fields(envelope, 0, len(envelope), 4)
        body = fields(tx[1], 0, len(tx[1]), 9)
        targets = [("signature", 0, None), ("authority", 1, 1), ("witness", 3, None)]
        if count > 1:
            targets.append(("gas limit", 1, 6))
        for name, outer, inner in targets:
            target = tx[outer] if inner is None else body[inner]
            changed = target[:-1] + bytes([target[-1] ^ 1])
            updated = list(tx)
            if inner is not None:
                changed = compact(*body[:inner], changed, *body[inner + 1:])
            updated[outer] = changed
            altered = list(rows)
            altered[i] = entry[:4] + compact(compact(*updated))
            yield f"{name} {i}", changed_block(altered)
    if count > 1:
        # Each retained envelope still has its original signature.
        yield "reordered transactions", changed_block([*rows[:-2], rows[-1], rows[-2]])
        yield "duplicate intent", changed_block([*rows[:-1], rows[0]])
        yield "missing last transaction", changed_block(rows[:-1])


def verify_case(name, files):
    case = json.loads(files["manifest.json"])
    # The exporter exercises a direct burn with base 2, per-byte 0 and
    # one unit per instruction and gas unit. Even a rollback pays this fee.
    decision = {"rollback": 130, "rollback_fee_depletion": 130, "zero_mint": 145}.get(name, 1)
    count = 2 if name == "rollback" else 1
    # Every case burns a positive fee (supply change and debit). Only applied
    # instructions add business events. A new destination emits Created first.
    effects = {"burn": 2, "mint": 2, "transfer": 3, "distinct_burn_all": 2,
               "distinct_mint": 3, "distinct_transfer_all": 4}
    expected_events = 2 + effects.get(name, 0)
    if (case["case"] != name or case["height"] != 2 or case["decisions"] != [decision]
            or case["event_scope"] != "instruction_and_fee_handlers"
            or case["event_count"] != expected_events or len(bytes.fromhex(case["event_root"])) != 32
            or case["fee"] != str(2 + count + case["gas"])):
        raise AssertionError(f"{name}: inconsistent Rust decision, events or charge")
    return case


def check(peer, cases, work):
    for name, files in cases.items():
        case = verify_case(name, files)
        inputs, store = work / name, work / (name + "-output")
        inputs.mkdir()
        store.mkdir()
        # The execution process gets the original inputs only.
        for f in INPUTS:
            (inputs / f).write_bytes(files[f])
        verify_output(run(peer, inputs, case, mode=MODE), case, events=True)
        verify_output(run(peer, inputs, case, store, mode=MODE), case, events=True)
        if (store / "instruction-world.nrt").read_bytes() != files["closing.nrt"]:
            raise AssertionError(f"{name}: complete World differs from Rust")

    name = "burn"
    files = cases[name]
    case = verify_case(name, files)
    inputs, store = work / name, work / (name + "-output")
    published = store / "instruction-world.nrt"
    before = published.stat()
    again = run(peer, inputs, case, store, mode=MODE)
    after = published.stat()
    if (again.returncode != 12 or again.stdout or before.st_ino != after.st_ino
            or before.st_mtime_ns != after.st_mtime_ns or published.read_bytes() != files["closing.nrt"]):
        raise AssertionError("repeat publication changed the store or reported success")

    fresh = work / "refused"
    fresh.mkdir()
    refusals = 0

    def refuse(label, changes=None, *, source=name, mode=MODE, expected=(19,), **args):
        nonlocal refusals
        inputs = work / source
        files = cases[source]
        case = verify_case(source, files)
        changes = changes or {}
        try:
            for f, data in changes.items():
                if data is None:
                    (inputs / f).unlink()
                else:
                    (inputs / f).write_bytes(data)
            result = run(peer, inputs, case, fresh, mode=mode, **args)
            if result.returncode not in expected or result.stdout or list(fresh.iterdir()):
                raise AssertionError(f"{label}: exit {result.returncode}, files {list(fresh.iterdir())}, "
                                     f"output {result.stdout!r} {result.stderr!r}")
            refusals += 1
        finally:
            for f in changes:
                (inputs / f).write_bytes(files[f])

    refuse("historical profile", mode="execute-instructions", expected=(18, 19))
    for field in ("opening_root", "parent_iroha_hash", "network_id"):
        refuse(field, **{field: changed_hash(case[field])})
    refuse("wrong height", height=case["height"] + 1)
    refuse("missing block", {"block.nrt": None}, expected=(12,))
    for f in INPUTS:
        refuse(f"truncated {f}", {f: files[f][:-1]})
    for label, damaged in damaged_transactions(files["block.nrt"]):
        refuse(label, {"block.nrt": damaged})
    opening = json.loads(files["opening.json"])
    opening["accounts"][0]["balance"] = "7"
    refuse("false holding", {"opening.json": json.dumps(opening).encode()})
    definition = files["definition.bare"]
    parts = fields(definition, 0, len(definition), 13)
    parts[10] = parts[10][:-1] + bytes([parts[10][-1] ^ 1])
    foreign = compact(*parts)
    refuse("foreign owner", {"definition.bare": foreign, "fee-definition.bare": foreign})
    policy = files["parameters.bare"]
    if policy.count(b'"per_byte_fee":"0"') != 1:
        raise AssertionError("missing Rust byte rate")
    refuse("foreign fee rate", {"parameters.bare": policy.replace(b'"per_byte_fee":"0"', b'"per_byte_fee":"1"')})
    refuse("foreign fee holding", {"fee-holdings.json": cases["fee_depletion"]["fee-holdings.json"]})
    separate = "distinct_transfer_all"
    # Exercise the separate fee row proofs independently of the shared-asset equality check.
    balances = json.loads(cases[separate]["fee-holdings.json"])
    balances[0] = str(int(balances[0]) - 1)
    refuse("separate fee holding", {"fee-holdings.json": json.dumps(balances).encode()}, source=separate)
    if cases[separate]["fee-definition.bare"] != definition:
        raise AssertionError("separate case has a different fee definition")
    refuse("separate fee owner", {"fee-definition.bare": foreign}, source=separate)
    print(f"Matched {len(cases)} signed Rust World snapshots, decisions and event commitments. "
          f"Refused {refusals} altered inputs and repeat publication.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer",
                        help="compiled Makoto peer")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--recorded", action="store_true", help="replay fixtures/current-world/world.zip")
    source.add_argument("--oracle", type=Path, help="Rust makoto_world_execution executable")
    source.add_argument("--fixtures", type=Path, help="Rust exporter output directory")
    parser.add_argument("--regenerate", action="store_true", help="save the validated corpus after comparison")
    args = parser.parse_args()
    if args.regenerate and args.recorded:
        parser.error("--regenerate requires --oracle or --fixtures")
    with tempfile.TemporaryDirectory(prefix="makoto-current-world-") as tmp:
        work = Path(tmp)
        if args.recorded:
            cases = unpack(BUNDLE.read_bytes())
        else:
            fixtures = args.fixtures
            if args.oracle:
                fixtures = work / "rust"
                fixtures.mkdir()
                subprocess.run([args.oracle.resolve(strict=True), fixtures], check=True, timeout=1200)
            cases = load_rust(fixtures)
        check(args.peer.resolve(strict=True), cases, work)
        if args.regenerate:
            data = pack(cases)
            if unpack(data) != cases:
                raise AssertionError("World archive did not round-trip")
            BUNDLE.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and BUNDLE.exists() and unpack(BUNDLE.read_bytes()) != cases:
            raise AssertionError("saved World corpus differs from Rust")


if __name__ == "__main__":
    main()
