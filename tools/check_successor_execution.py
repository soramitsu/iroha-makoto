#!/usr/bin/env python3
"""Run a fresh ordinary H3 on a Makoto-published H2, then compare its certified State to Rust."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import MEMBERSHIP, bank_fields, transfer_map
from check_initial_round import bootstrap
from check_instruction_world import ROOT, require_refusal, verify_output
from tamper_replay import Block, compact, reframe


def check(peer, fixtures, custody, work):
    genesis = work / "genesis"
    checkpoint = work / "checkpoint.json"
    opening, _ = bootstrap(fixtures, genesis, checkpoint)
    store = work / "committed"
    store.mkdir()
    anchor = [genesis, checkpoint, opening["opening_root"]]

    def run(mode, *args):
        return subprocess.run([peer, mode, *anchor, *args], cwd=work, env={**os.environ, "PATH": ""},
                              capture_output=True, text=True, timeout=300)

    first_wire = (fixtures / "fresh-proposal/certified.wire").read_bytes()
    first_qc = work / "h2.commit"
    first_qc.write_bytes(Block(first_wire).qc)
    run("finalize-round", first_qc, store).check_returncode()
    assert (store / "2.wire").read_bytes() == first_wire
    following = fixtures / "fresh-height-3"
    case = json.loads((following / "manifest.json").read_bytes())
    rust_wire = (following / "3.wire").read_bytes()
    rust = Block(rust_wire)
    app = work / "proposal"
    app.mkdir()
    for src, dst in (("block.nrt", "block.nrt"), ("fresh-proposal/message.nrt", "proposal-message.nrt")):
        shutil.copyfile(following / src, app / dst)
    signing = (following / "fresh-proposal/signing-preimage.bin").read_bytes()
    leader = json.loads((following / "fresh-proposal/manifest.json").read_bytes())["leader"]
    last = " ".join(["round-proposal", str(case["height"]), str(leader), *map(str, signing[101:133])])

    def verify(response):
        lines = response.stdout.splitlines()
        if response.returncode or not lines or lines[-1] != last:
            raise AssertionError(f"successor failed: {response.returncode} {response.stdout!r} {response.stderr!r}")
        response.stdout = "\n".join(lines[:-1]) + "\n"
        verify_output(response, case, stage="scheduled-world", events=True, membership=MEMBERSHIP[3],
                      execution=json.loads((following / "execution.json").read_bytes()),
                      transcripts=transfer_map(following), preimage_size=len(rust.preimage))

    verify(run("execute-next-round", store, app))
    # These two local fields are not part of the World commitment. Re-seal the
    # complete local frame and require authentication against the certified tx history.
    parent_state = store / f"{opening['result']}.state"
    retained = parent_state.read_bytes()
    for field in (10, 11):
        fields = bank_fields(parent_state)
        altered = bytearray(fields[field])
        altered[-1] ^= 2
        fields[field] = bytes(altered)
        parent_state.write_bytes(reframe(retained, compact(*fields)))
        require_refusal(run("execute-next-round", store, app), f"changed H2 membership field {field}")
        parent_state.write_bytes(retained)

    for phase in ("prepare", "commit"):
        dest = work / phase
        dest.mkdir()
        votes = [custody / f"seat-{seat}/{phase}.nrt" for seat in (3, 0, 1)]
        other = "prepare" if phase == "commit" else "commit"
        def form(*frames):
            return run("form-next-round", store, app, phase, dest, *frames)
        for name, frames in (("short quorum", votes[:2]), ("repeated seat", [*votes[:2], votes[0]]),
                             ("mixed phase", [*votes[:2], custody / f"seat-1/{other}.nrt"])):
            require_refusal(form(*frames), f"{phase} {name}")
        target = dest / f"{phase}-qc.nrt"
        assert not target.exists()
        form(*votes).check_returncode()
        assert target.read_bytes() == (custody / target.name).read_bytes()

    require_refusal(run("finalize-next-round", store, app, first_qc, store), "predecessor QC")
    assert not (store / "3.wire").exists() and not (store / f"{case['result']}.state").exists()
    qc = work / "commit/commit-qc.nrt"
    # A stock archive made with another valid quorum has different certificate bytes.
    # The scheduled signers in the fresh worker fixture are the durable voting seats.
    if qc.read_bytes() != rust.qc:
        other = work / "other-quorum"
        other.mkdir()
        verify(run("finalize-next-round", store, app, qc, other))
        formed = Block((other / "3.wire").read_bytes())
        assert formed.qc == qc.read_bytes()
        formed.qc = rust.qc
        assert formed.wire() == rust_wire
        qc = work / "archived.commit"
        qc.write_bytes(rust.qc)
    verify(run("finalize-next-round", store, app, qc, store))
    marker = store / "3.wire"
    state = store / f"{case['result']}.state"
    fields = bank_fields(state)
    assert marker.read_bytes() == rust_wire
    assert fields[9] == (following / "closing.nrt").read_bytes()
    assert fields[12] == (following / "executed.wire").read_bytes()
    assert fields[16] == rust.preimage
    inodes = [file.stat().st_ino for file in (state, marker)]
    verify(run("finalize-next-round", store, app, qc, store))
    assert inodes == [file.stat().st_ino for file in (state, marker)]
    print(f"Fresh H3 matched stock World, R, membership and all {len(rust_wire)} certified block bytes. "
          "Refused changed membership and the predecessor QC. Restart preserved both files.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--custody", required=True, type=Path, help="stock successor consensus votes and QCs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="fresh-successor-") as folder:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), args.custody.resolve(strict=True), Path(folder).resolve())
