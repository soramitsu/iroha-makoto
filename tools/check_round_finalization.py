#!/usr/bin/env python3
"""Compare atomic publication of Makoto's locally executed state and the stock certified Kura wire."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import bank_fields
from check_initial_round import bootstrap
from check_instruction_world import ROOT, require_refusal
from tamper_replay import Block


def check(peer, fixtures, custody, work):
    inputs = work / "inputs"
    checkpoint = work / "checkpoint.json"
    case, _ = bootstrap(fixtures, inputs, checkpoint)
    formed = work / "formed"
    formed.mkdir()
    qc = formed / "commit-qc.nrt"
    result = case["result"]
    expected_wire = (fixtures / "fresh-proposal/certified.wire").read_bytes()
    reference = Block(expected_wire)
    env = {**os.environ, "PATH": ""}
    votes = [custody / f"seat-{seat}/commit.nrt" for seat in (3, 1, 2)]
    subprocess.run([peer, "form-round", inputs, checkpoint, case["opening_root"], "commit", formed, *votes],
                   env=env, cwd=work, check=True, timeout=300)
    if qc.read_bytes() != reference.qc:
        raise AssertionError("local vote pool formed another certificate")

    def finalize(path, cert=qc):
        return subprocess.run([peer, "finalize-round", inputs, checkpoint, case["opening_root"], cert, path],
                              env=env, cwd=work, capture_output=True, text=True, timeout=300)

    store = work / "committed"
    store.mkdir()
    marker = store / "2.wire"
    state = store / f"{result}.state"
    for cert in (custody / "prepare-qc.nrt", work / "other-proposal-qc.nrt"):
        if not cert.exists():
            cert.write_bytes(Block((fixtures / "2.wire").read_bytes()).qc)
        require_refusal(finalize(store, cert), cert.name)
        if marker.exists() or state.exists():
            raise AssertionError("a refused certificate published ledger state")

    original = finalize(store)
    if original.returncode or marker.read_bytes() != expected_wire or reference.preimage != bank_fields(state)[16]:
        raise AssertionError(f"finalized Kura block differs from Rust: {original.returncode} {original.stderr}")
    fields = bank_fields(state)
    if fields[12] != (fixtures / "executed.wire").read_bytes() or fields[9] != (fixtures / "applied.nrt").read_bytes():
        raise AssertionError("finalized local archive differs from stock execution")
    files = (state, marker)
    inodes = [path.stat().st_ino for path in files]
    retry = finalize(store)
    if retry.returncode or retry.stdout != original.stdout or inodes != [path.stat().st_ino for path in files]:
        raise AssertionError("repeat finalization replaced a committed file")

    partial = work / "partial"
    partial.mkdir()
    staged = partial / state.name
    shutil.copyfile(state, staged)
    inode = staged.stat().st_ino
    if finalize(partial).returncode or (partial / marker.name).read_bytes() != expected_wire or inode != staged.stat().st_ino:
        raise AssertionError("interrupted publication did not recover its original durable State")

    for damaged in files:
        dest = work / damaged.suffix[1:]
        shutil.copytree(store, dest)
        path = dest / damaged.name
        altered = bytearray(path.read_bytes())
        altered[-1] ^= 1
        path.write_bytes(altered)
        fail = finalize(dest)
        if fail.returncode != 12 or fail.stdout or path.read_bytes() != altered:
            raise AssertionError(f"publication replaced or certified an existing conflicting {path.name}")
    print(f"Certified H2 Kura block matched all {len(expected_wire)} Rust bytes. State matched, interrupted publication resumed, and conflicts were preserved.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--custody", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="round-publication-") as temp:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), args.custody.resolve(strict=True),
              Path(temp).resolve())
