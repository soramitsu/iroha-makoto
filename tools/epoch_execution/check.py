#!/usr/bin/env python3
"""Finalize the original NPoS proposals from makoto_epoch_execution --signed-genesis
or --free-transfer. Import the certified H8 DKG cut explicitly. Every other .wire
and World must be byte-identical to the corresponding stock publication.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from tamper_replay import Block, compact, fields, reframe


def word(n):
    return struct.pack("<Q", n)


def state_name(directory):
    return (directory / "result.bin").read_bytes().hex() + ".state"


def membership(program, capture, end):
    packet = bytearray(word(end))
    for height in range(1, end + 1):
        path = capture / f"height-{height}"
        identity = path / "iroha-hash.bin" if height > 1 else capture / "height-2/network.bin"
        wire = path / f"{height}.wire" if height > 1 else capture / "genesis.wire"
        data = wire.read_bytes()
        packet += identity.read_bytes() + word(len(data)) + data
    answer = subprocess.check_output([program], input=packet, timeout=90)
    raw = bytes(map(int, answer.splitlines()))
    return raw[:32], raw[32:120], raw[120:]


def install_certified_dkg(program, capture, archive):
    """H8 changes only the schedule and initial public beacon rows in this corpus."""
    meta = json.loads((capture / "epoch-execution.json").read_bytes())
    step = meta["transitions"][6]
    assert step["height"] == 8
    assert {item["field"] for item in step["changes"]} == {
        "world.consensus_schedule", "world.global_beacon_active_session", "world.global_beacon_key_sessions"
    }
    parent = capture / "height-7"
    current = capture / "height-8"
    bank = (archive / state_name(parent)).read_bytes()
    parts = fields(bank, 40, len(bank), 17)
    _, cursor, nodes = membership(program, capture, 7)
    assert parts[10:12] == [cursor, nodes]
    root, cursor, nodes = membership(program, capture, 8)
    assert nodes.startswith(parts[11])
    block = Block((current / "8.wire").read_bytes())
    executed = b"\x01" + reframe(block.frame, compact(block.signatures, block.proposal, block.result, b"\0"))
    parts[1] = word(8)
    parts[2] = (current / "after.root").read_bytes()
    parts[6] = (current / "parameters.bare").read_bytes()
    parts[8] = (current / "consensus-schedule.bare").read_bytes()
    parts[9] = (current / "world.nrt").read_bytes()
    parts[10:13] = [cursor, nodes, executed]
    parts[16] = block.preimage
    (archive / state_name(current)).write_bytes(reframe(bank, compact(*parts)))
    shutil.copyfile(current / "8.wire", archive / "8.wire")
    print(f"Imported certified H8 DKG cut with reconstructed membership {root.hex()}")


def round_files(capture, current, path, height):
    path.mkdir()
    for name in ("block.nrt", "proposal-message.nrt"):
        shutil.copyfile(current / name, path / name)
    if height in (9, 19):
        before = capture / f"height-{height}-opening"
        names = ("active-session.bin", "beacon-session.bare")
        if height == 19:
            shutil.copyfile(before / "beacon-latest.bare", path / "opening-beacon-latest.bare")
    elif height in (10, 20):
        before = capture / f"height-{height - 1}"
        names = ("active-session.bin", "beacon-session.bare", "xor-definition.bare",
                 "election-keys.bare", "election-pulses.bare")
    else:
        return
    for name in names:
        shutil.copyfile(before / name, path / name)


def run(args, work):
    package = work / "membership"
    (package / "src").mkdir(parents=True)
    shutil.copyfile(HERE / "membership.mkt", package / "src/main.mkt")
    (package / "Kamotsu.toml").write_text(
        '[package]\nname = "check_epoch_membership"\nversion = "0.1.0"\nedition = "2027"\n'
        '[toolchain]\nmakoto = "0.1.0"\n[dependencies]\n'
        f'iroha_data_model = {{ path = {json.dumps(os.path.relpath(args.model.resolve(), package.resolve()))} }}\n[capabilities]\nio = true\n'
    )
    subprocess.run([args.kamotsu, "--package", package, "build"], check=True)
    program = package / "target/debug/check_epoch_membership"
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
        if height == 8:
            install_certified_dkg(program, capture, archive)
            continue
        if height in (3, 9, 10, 11, 19, 20, 21):
            stale = capture / f"height-{height - 1}/commit-qc.nrt"
            bad = subprocess.run([*command, stale, archive], capture_output=True, timeout=180)
            assert bad.returncode == 19 and not wire.exists() and not bank_path.exists(), (height, bad)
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
    print("Matched 19 complete Rust publications, World snapshots, schedules and result preimages."
          " Seven stale commit certificates were refused before publication.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--model", type=Path, default=HERE.parents[1] / "libraries/iroha_data_model")
    parser.add_argument("--free-transfer", action="store_true", help="require applied H2 and refused H3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="epoch-execution-") as temp:
        run(args, Path(temp))


if __name__ == "__main__":
    main()
