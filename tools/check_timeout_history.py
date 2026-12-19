#!/usr/bin/env python3
"""Cross-check retained timeout evidence and delayed demotion against a stock Rust chain."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import MEMBERSHIP, bank_fields
from check_initial_round import bootstrap
from check_instruction_world import run as execute
from tamper_replay import Block


def check(peer, stock, work):
    genesis_input = work / "genesis-input"
    checkpoint = work / "checkpoint.json"
    genesis, _ = bootstrap(stock, genesis_input, checkpoint)
    committed = work / "committed"
    committed.mkdir()
    parent = None
    sidecar = committed / "2.proposal.nrt"
    envelope = stock / "fresh-proposal"
    assert json.loads((envelope / "manifest.json").read_bytes())["skipped"] == [2]
    for height in range(2, 7):
        source = stock if height == 2 else stock / f"fresh-height-{height}"
        case = json.loads((source / "manifest.json").read_bytes())
        incoming = work / f"round-{height}"
        incoming.mkdir()
        shutil.copyfile(source / "block.nrt", incoming / "block.nrt")
        shutil.copyfile(source / "fresh-proposal/message.nrt", incoming / "proposal-message.nrt")
        command = [peer, "open-next-round", genesis_input, checkpoint, genesis["opening_root"], committed,
                   incoming, str(height)]

        def present(expected):
            opened = subprocess.run(command, env={**os.environ, "PATH": ""}, capture_output=True,
                                    text=True, timeout=180)
            if expected:
                assert opened.returncode == 0, (height, opened.returncode, opened.stdout, opened.stderr)
                leader = json.loads((source / "fresh-proposal/manifest.json").read_bytes())["leader"]
                line, subject = opened.stdout.splitlines()
                assert line.split()[:6] == ["height", str(height), "view", "0", "leader", str(leader)], line
                canonical = (source / "fresh-proposal/signing-preimage.bin").read_bytes()
                assert bytes(map(int, subject.split()[1:])) == canonical[101:133], (line, subject)
                print(line, flush=True)
            else:
                assert opened.returncode == 19 and not opened.stdout, (height, opened.returncode, opened.stdout)
        if height > 2:
            present(True)
            if height == 4:
                sidecar.unlink()
                present(False)
                for filename in ("missing-timeout.nrt", "wrong-timeout.nrt", "bad-signature.nrt", "locked-timeout.nrt"):
                    shutil.copyfile(envelope / filename, sidecar)
                    present(False)
                shutil.copyfile(envelope / "message.nrt", sidecar)
                present(True)
        if height < 6:
            state_dir = work / f"state-{height}"
            state_dir.mkdir()
            proc = execute(peer, source, case, state_dir, mode="execute-block", parent_state=parent,
                           membership=MEMBERSHIP.get(height - 1))
            assert proc.returncode == 0, (height, proc.returncode, proc.stdout, proc.stderr)
            bank = state_dir / "ordinary-state.nrt"
            fields = bank_fields(bank)
            certified = source / f"{height}.wire"
            assert fields[9] == (source / "closing.nrt").read_bytes()
            assert fields[12] == (source / "executed.wire").read_bytes()
            assert fields[16] == Block(certified.read_bytes()).preimage
            parent = committed / f"{case['result']}.state"
            shutil.copyfile(bank, parent)
            shutil.copyfile(certified, committed / f"{height}.wire")
            if height == 2:
                shutil.copyfile(envelope / "message.nrt", sidecar)
    print("Matched four successive Rust proposals and five historical timeout refusals.")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--peer", required=True, type=Path)
    p.add_argument("--fixtures", required=True, type=Path)
    p.add_argument("--work", type=Path)
    a = p.parse_args()
    if a.work:
        a.work.mkdir(exist_ok=False)
        check(a.peer.resolve(), a.fixtures.resolve(), a.work.resolve())
    else:
        with tempfile.TemporaryDirectory() as tmp:
            check(a.peer.resolve(), a.fixtures.resolve(), Path(tmp))
