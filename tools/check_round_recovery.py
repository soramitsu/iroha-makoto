#!/usr/bin/env python3
"""Compare on-disk Commit recovery after fresh proposal re-execution with Rust's own votes."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_initial_round import bootstrap
from check_instruction_world import ROOT, require_refusal


def check(peer, fixtures, custody, work):
    inputs = work / "inputs"
    checkpoint = work / "checkpoint.json"
    case, _ = bootstrap(fixtures, inputs, checkpoint)
    outputs = work / "votes"
    outputs.mkdir()
    install = custody / "seat-1"
    records = work / "records"
    shutil.copytree(install / "records", records)
    (record,) = records.glob("*/*.record")
    store_id = work / "id"
    shutil.copyfile(install / "id", store_id)
    def run(seat=1):
        return subprocess.run([peer, "resume-round", inputs, checkpoint, case["opening_root"], records,
                               store_id, str(seat), outputs], cwd=work, env={**os.environ, "PATH": ""},
                              capture_output=True, text=True, timeout=300)

    vote = outputs / "commit.nrt"
    def reject(label, seat=1):
        require_refusal(run(seat), label)
        if vote.exists():
            raise AssertionError(f"{label} published a vote")

    for state in ("initial", "reserved", "signed"):
        shutil.copyfile(install / f"{state}.record", record)
        reject(f"{state} record without PrepareQC")
    locked = (install / "locked.record").read_bytes()
    record.write_bytes(locked)
    for _ in range(2):
        result = run()
        if result.returncode or result.stdout or vote.read_bytes() != (install / "commit.nrt").read_bytes():
            raise AssertionError(f"recovered Commit differs from Rust: {result.returncode} {result.stdout} {result.stderr}")
        if record.read_bytes() != locked:
            raise AssertionError("Commit recovery changed its durable lock")
        vote.unlink()
    reject("wrong seat", 3)
    other_id = (custody / "seat-3/id").read_bytes()
    store_id.write_bytes(other_id)
    reject("wrong installation")
    shutil.copyfile(install / "id", store_id)
    body = records / "proposal.body"
    original = body.read_bytes()
    body.write_bytes(original[:-1])
    reject("changed held body")
    body.write_bytes(original)
    shutil.copyfile(fixtures / "fresh-proposal/wrong-leader.nrt", inputs / "proposal-message.nrt")
    reject("unapproved proposal author")
    print("Two real restart Commit votes matched Rust byte for byte. Seven refusal controls produced no vote.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", type=Path, required=True, help="makoto_certified_world_execution output")
    parser.add_argument("--custody", type=Path, required=True, help="original H2 stock signer fixture directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="round-recovery-") as temp:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), args.custody.resolve(strict=True),
              Path(temp).resolve())
