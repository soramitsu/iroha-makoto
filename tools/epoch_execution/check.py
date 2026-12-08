#!/usr/bin/env python3
"""Finalize the original NPoS proposals from makoto_epoch_execution --signed-genesis
or --free-transfer. Execute every successor from the preceding local publication. Every .wire
and World must be byte-identical to the corresponding stock publication.
"""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from tamper_replay import Block, fields


def state_name(directory):
    return (directory / "result.bin").read_bytes().hex() + ".state"


def round_files(capture, current, path, height):
    path.mkdir()
    for name in ("block.nrt", "proposal-message.nrt"):
        shutil.copyfile(current / name, path / name)
    if height in (9, 19):
        before = capture / f"height-{height}-opening"
        names = ()
        if height == 19:
            shutil.copyfile(before / "beacon-latest.bare", path / "opening-beacon-latest.bare")
    elif height in (10, 20):
        before = capture / f"height-{height - 1}"
        names = ("xor-definition.bare",
                 "election-keys.bare", "election-pulses.bare")
    else:
        return
    for name in names:
        shutil.copyfile(before / name, path / name)


def run(args, work):
    capture = args.capture.resolve()
    inputs = work / "genesis"
    archive = work / "committed"
    archive.mkdir()
    initial = capture / "height-1"
    first = capture / "height-2"
    round_files(capture, first, inputs, 2)
    for original, name in ((initial / "world.nrt", "opening.nrt"),
                           (initial / "parameters.bare", "parameters.bare"),
                           (initial / "consensus-schedule.bare", "consensus-schedule.bare"),
                           (capture / "genesis.wire", "parent.wire"),
                           (capture / "genesis-amx.bare", "genesis-amx.bare")):
        shutil.copyfile(original, inputs / name)
    network = (first / "network.bin").read_bytes().hex()
    root = (first / "before.root").read_bytes().hex()
    block = Block((first / "2.wire").read_bytes())
    checkpoint = work / "checkpoint.json"
    checkpoint.write_text(json.dumps(dict(
        height=1, genesis_hash=network, block_hash=network,
        execution_result=block.header_fields[5][1:].hex(),
        instance=(first / "instance.bin").read_bytes().hex(), epochs=[],
        chain_id_hex=b"sumeragi-certified-test-chain".hex(),
    )))
    anchor = [inputs, checkpoint, root]
    outcomes = []
    for height in range(2, 22):
        current = capture / f"height-{height}"
        path = work / f"round-{height}"
        if height == 2:
            command = [args.peer, "finalize-round", *anchor]
        else:
            round_files(capture, current, path, height)
            command = [args.peer, "finalize-next-round", *anchor, archive, path]
        qc = current / "commit-qc.nrt"
        wire = archive / f"{height}.wire"
        bank_path = archive / state_name(current)
        if height in (3, 8, 9, 10, 11, 19, 20, 21):
            stale = capture / f"height-{height - 1}/commit-qc.nrt"
            bad = subprocess.run([*command, stale, archive], capture_output=True, timeout=180)
            assert bad.returncode == 19 and not wire.exists() and not bank_path.exists(), (height, bad)
        if height == 9:
            # Local history supplies the active session. An explicitly supplied pair
            # still has to open the same authenticated pointer and original record.
            wrong = path / "active-session.bin"
            original = path / "beacon-session.bare"
            wrong.write_bytes(bytes.fromhex(network))
            shutil.copyfile(capture / "height-8/beacon-session.bare", original)
            bad = subprocess.run([*command, qc, archive], capture_output=True, timeout=180)
            assert bad.returncode == 19 and not wire.exists() and not bank_path.exists(), bad
            wrong.unlink()
            original.unlink()
        report = subprocess.check_output([*command, qc, archive], text=True, timeout=180)
        outcomes.extend(line for line in report.splitlines() if line.startswith("outcome "))
        assert wire.read_bytes() == (current / wire.name).read_bytes(), height
        bank = bank_path.read_bytes()
        state = fields(bank, 40, len(bank), 17)
        for slot, name in ((2, "after.root"), (6, "parameters.bare"), (8, "consensus-schedule.bare"),
                           (9, "world.nrt"), (16, "result-preimage.bin")):
            assert state[slot] == (current / name).read_bytes(), (height, name)
    if args.free_transfer:
        assert outcomes[:2] == ["outcome 0 1", "outcome 0 0"], outcomes[:2]
    print("Matched 20 complete Rust publications, World snapshots, schedules and result preimages."
          " Eight stale commit certificates and a mismatched session were refused before publication.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--free-transfer", action="store_true", help="require applied H2 and refused H3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="epoch-execution-") as temp:
        run(args, Path(temp))


if __name__ == "__main__":
    main()
