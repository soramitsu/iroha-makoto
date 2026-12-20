#!/usr/bin/env python3
"""Compare offline peer replay with the Rust finality verifier on the pinned three-block history.

Pass --rust-model-lib pointing to libiroha_data_model-*.rlib in a Rust Cargo target's
deps directory built with BLS support. Use the rustc that produced the library.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from bench_replay import native_receipts

TOOLS = Path(__file__).resolve().parent
IROHA = TOOLS.parents[1] / "iroha"


def build_verifier(model_lib, output, rust_workspace, source=TOOLS / "first_release_receipts.rs", *,
                   decisions=False):
    # rustup selects the workspace's rust-toolchain.toml when invoking rustc.
    deps = model_lib.parent
    flags = ["-L", f"dependency={deps}"]
    if decisions:
        flags += ["--cfg", "makoto_network_decisions"]
    for directory in sorted((deps.parent / "build").glob("*/out")):
        flags += ["-L", f"native={directory}"]
    subprocess.run(
        ["rustc", "--edition=2024", "--extern", f"iroha_data_model={model_lib}", *flags,
         source, "-o", output],
        cwd=rust_workspace, check=True,
    )


def read_checkpoint(manifest, explicit):
    """Use the capture's own checkpoint, or an explicit one for an old archive."""
    if "observer_checkpoint" in manifest:
        anchor = manifest["observer_checkpoint"]
        if explicit is not None and anchor != json.loads(explicit.read_bytes()):
            raise ValueError("explicit checkpoint differs from the history manifest")
    elif explicit is not None:
        anchor = json.loads(explicit.read_bytes())
    else:
        raise ValueError("history has no observer checkpoint. Recapture with current Rust "
                         "or supply --checkpoint for a matching historical archive.")
    genesis = manifest["blocks"][0]["block_hash"].lower()
    if type(anchor["height"]) is not int or anchor["height"] != 1 or anchor["block_hash"].lower() != genesis:
        raise ValueError("checkpoint and first-release history have different genesis pins")
    if "observer_checkpoint" in manifest or "wire_profile" in anchor:
        if (type(anchor.get("wire_profile")) is not int or anchor["wire_profile"] != 2
                or anchor.get("genesis_hash") != genesis
                or anchor.get("chain_id_hex") != manifest["chain_id"].encode().hex()):
            raise ValueError("checkpoint profile, chain or genesis differs from the capture")
    return anchor


def compare(args, work):
    fixture = args.fixture.resolve(strict=True)
    manifest = json.loads((fixture / "manifest.json").read_bytes())
    entries = manifest["blocks"]
    if [row["height"] for row in entries] != [1, 2, 3]:
        raise ValueError("expected the three-block first-release history")
    anchor = read_checkpoint(manifest, args.checkpoint)
    trusted = work / "observer.json"
    trusted.write_text(json.dumps(anchor))
    genesis_receipt = (1, anchor["block_hash"].lower(), anchor["execution_result"].lower())
    originals = {}
    for entry in entries:
        wire = (fixture / entry["file"]).read_bytes()
        if len(wire) != entry["bytes"] or hashlib.sha256(wire).hexdigest() != entry["sha256"]:
            raise ValueError(f"fixture differs from its pin at height {entry['height']}")
        height = entry["height"]
        originals[height] = wire
        (work / f"{height}.wire").write_bytes(wire)

    verifier = work / "rust-verify"
    build_verifier(args.rust_model_lib.resolve(strict=True), verifier, fixture)
    oracle = [verifier, work, manifest["chain_id"], entries[0]["block_hash"], "3", "--include-genesis"]
    binary = args.peer.resolve(strict=True)
    peer = [binary, "replay-wire", trusted, work, "3"]
    environment = {**os.environ, "PATH": ""}

    def run(case, reject_at=None):
        rust = subprocess.run(oracle, capture_output=True, text=True, env=environment, timeout=300)
        makoto = subprocess.run(peer, capture_output=True, text=True, env=environment, timeout=300)
        codes = (rust.returncode, makoto.returncode)
        expected_codes = (0, 0) if reject_at is None else (1, 19)
        if codes != expected_codes:
            raise AssertionError(f"{case}: Rust and Makoto exit codes {codes}\n{rust.stderr}{makoto.stderr}")
        rows = [(int(h), block, execution) for h, block, execution in
                (line.split() for line in rust.stdout.splitlines())]
        if not rows or rows[0] != genesis_receipt:
            raise AssertionError(f"{case}: observer genesis differs from the Rust receipt")
        rows = rows[1:]
        heights = [h for h, _, _ in rows]
        if native_receipts(makoto.stdout) != rows or heights != list(range(2, reject_at or 4)):
            raise AssertionError(f"{case}: receipt prefixes differ\n{rust.stdout}{makoto.stdout}")
        return rows

    control = run("complete history")
    tip = manifest["execution_tip"]
    if control[-1] != (tip["height"], tip["core_hash"].lower(), tip["result"].lower()):
        raise AssertionError("verified tip differs from the Rust manifest")
    print("Complete history matched Rust at heights 2 and 3.")

    export = work / "export"
    export.mkdir()
    checkpoint = export / "checkpoint.json"
    cut = [binary, "checkpoint-wire", trusted, work, "2", export, manifest["chain_id"]]
    created = subprocess.run(cut, capture_output=True, text=True, env=environment, check=True, timeout=300)
    anchor = json.loads(checkpoint.read_bytes())
    if (anchor["height"], anchor["block_hash"], anchor["execution_result"]) != control[0]:
        raise AssertionError("exported checkpoint differs from the Rust finality receipt")
    if anchor["iroha_block_hash"] != entries[1]["block_hash"]:
        raise AssertionError("exported checkpoint differs from the Rust block header hash")
    resumed = subprocess.run([binary, "replay-wire", checkpoint, work, "3"], capture_output=True,
                             text=True, env=environment, check=True, timeout=300)
    if native_receipts(created.stdout) != control[:1] or native_receipts(resumed.stdout) != control[1:]:
        raise AssertionError("resumed replay differs from the Rust receipt sequence")
    print("The height-2 checkpoint matched both Rust hashes and replayed height 3.")

    for case, height, replacement in [
        ("truncated height 2", 2, originals[2][:-1]),
        ("truncated height 3", 3, originals[3][:-1]),
        ("height 3 in position 2", 2, originals[3]),
    ]:
        path = work / f"{height}.wire"
        path.write_bytes(replacement)
        if run(case, height) != control[:height - 2]:
            raise AssertionError(f"{case}: receipts differ from the valid prefix")
        path.write_bytes(originals[height])
        print(f"Both rejected {case} at height {height} with the expected receipt prefix.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-model-lib", required=True, type=Path)
    parser.add_argument("--peer", type=Path, default=TOOLS.parent / "target/check/bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixture", type=Path, default=IROHA / "fixtures/core/first_release_history")
    parser.add_argument("--checkpoint", type=Path, help="standalone checkpoint for a historical archive")
    with tempfile.TemporaryDirectory(prefix="makoto-first-release-") as tmp:
        compare(parser.parse_args(), Path(tmp))
