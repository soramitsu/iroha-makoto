#!/usr/bin/env python3
"""Compare independently authored unsigned headers with stock PayloadAuthoring across fresh rounds."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_initial_round import bootstrap
from check_instruction_world import ROOT, require_refusal
from tamper_replay import Block


def check(peer, fixture, work):
    genesis = work / "genesis"
    checkpoint = work / "genesis.json"
    first, _ = bootstrap(fixture, genesis, checkpoint)
    store = work / "archive"
    store.mkdir()
    anchor = [genesis, checkpoint, first["opening_root"]]

    def run(command, *args):
        return subprocess.run([peer, command, *anchor, *args], capture_output=True, cwd=work,
                              env={**os.environ, "PATH": ""}, text=True, timeout=240)

    count = 0
    for height in range(2, 7):
        source = fixture if height == 2 else fixture / f"fresh-height-{height}"
        original = source / "fresh-proposal"
        input_dir = work / f"input-{height}"
        input_dir.mkdir()
        application = input_dir / "block.nrt"
        shutil.copyfile(original / "payload.nrt", application)
        output = work / f"draft-{height}"
        output.mkdir()
        def draft():
            return run("draft-round", store, input_dir, output)
        # The proposer has only the confirmed parent and resultless Iroha payload.
        expected = (original / "core-header.nrt").read_bytes()
        if height == 2:
            # Do not allow the proposal worker to borrow the signed leader message or
            # application from the genesis fixture. Both belong to the follower below.
            (genesis / "proposal-message.nrt").unlink()
            (genesis / "block.nrt").unlink()
        draft().check_returncode()
        draft().check_returncode()  # retry after the immutable marker has been installed
        assert (output / "core-header.nrt").read_bytes() == expected
        expected_result = bytes.fromhex(json.loads((source / "manifest.json").read_bytes())["result"])
        assert (output / "result.bin").read_bytes() == expected_result
        if height == 2:
            shutil.copyfile(original / "message.nrt", genesis / "proposal-message.nrt")
            shutil.copyfile(original / "payload.nrt", genesis / "block.nrt")
        if height == 3:
            original_bytes = application.read_bytes()
            for replacement in ((fixture / "block.nrt").read_bytes(), (source / "executed.wire").read_bytes(),
                                original_bytes[:-1]):
                application.write_bytes(replacement)
                require_refusal(draft(), "stale, executed or truncated application")
            for name in ("missing-parent-service", "wrong-parent-block", "wrong-parent-result", "small-parent-quorum"):
                assert "Invalid" in (source / f"{name}.txt").read_text()
                application.write_bytes((source / f"{name}.nrt").read_bytes())
                require_refusal(draft(), name)
            application.write_bytes(original_bytes)
        qc = work / f"commit-{height}.nrt"
        archive = original / "certified.wire" if height == 2 else source / f"{height}.wire"
        qc.write_bytes(Block(archive.read_bytes()).qc)
        if height == 2:
            finalized = run("finalize-round", qc, store)
        else:
            shutil.copyfile(original / "message.nrt", input_dir / "proposal-message.nrt")
            finalized = run("finalize-next-round", store, input_dir, qc, store)
        finalized.check_returncode()
        assert (store / f"{height}.wire").read_bytes() == archive.read_bytes()
        count += 1
    print(f"{count} unsigned Core headers matched stock PayloadAuthoring, including RS16 commitments and every independently executed result.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="draft-proposal-") as temp:
        check(args.peer.resolve(), args.fixtures.resolve(), Path(temp).resolve())
