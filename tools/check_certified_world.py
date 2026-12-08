#!/usr/bin/env python3
"""Execute consecutive proposals against a certified Rust chain and compare the materialized World."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_instruction_world import INPUTS, ROOT, require_refusal, run, verify_output


def check(peer, fixtures, work):
    snapshot = None
    root = None
    for height, directory in ((2, fixtures), (3, fixtures / "height-3")):
        case = json.loads((directory / "manifest.json").read_bytes())
        if case["height"] != height or case["closing_root"] != case["applied_root"]:
            raise AssertionError("unexpected certified cut or post-publication change")
        if root is not None and case["opening_root"] != root:
            raise AssertionError("discontinuous certified World roots")
        inputs = work / f"inputs-{height}"
        inputs.mkdir()
        for filename in (*INPUTS, "consensus-schedule.bare"):
            source = snapshot if filename == "opening.nrt" and snapshot else directory / filename
            shutil.copyfile(source, inputs / filename)
        store = work / f"output-{height}"
        store.mkdir()
        result = run(peer, inputs, case, store, mode="execute-scheduled")
        verify_output(result, case, stage="scheduled-world")
        snapshot = store / "scheduled-world.nrt"
        world = snapshot.read_bytes()
        if world != (directory / "closing.nrt").read_bytes() or world != (directory / "applied.nrt").read_bytes():
            raise AssertionError(f"height {height}: certified or independently reconstructed Rust World differs")
        root = case["closing_root"]
        print(f"height {height}: {root}, decisions {case['decisions']}", flush=True)

        # Both the computed rollover and its predecessor singleton must agree with the trusted cut.
        schedule = inputs / "consensus-schedule.bare"
        original = schedule.read_bytes()
        schedule.write_bytes((directory / "closing-consensus-schedule.bare").read_bytes())
        require_refusal(run(peer, inputs, case, mode="execute-scheduled"), "successor schedule supplied as parent")
        tampered = bytearray(original)
        tampered[-1] ^= 1
        schedule.write_bytes(tampered)
        require_refusal(run(peer, inputs, case, mode="execute-scheduled"), "altered original schedule")
    print("Both independent roots and full snapshots match certified execution and published State.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--oracle", type=Path, help="compiled Rust example makoto_certified_world_execution")
    source.add_argument("--fixtures", type=Path, help="directory produced by that example")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="certified-world-") as tmp:
        work = Path(tmp).resolve()
        fixtures = args.fixtures
        if args.oracle:
            fixtures = work / "rust"
            subprocess.run([args.oracle.resolve(strict=True), fixtures], check=True, timeout=300)
        check(args.peer.resolve(strict=True), fixtures.resolve(strict=True), work)
