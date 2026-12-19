#!/usr/bin/env python3
"""Execute fresh proposals on successively published Makoto State and compare each certified cut to Rust."""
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


def check(peer, fixtures, votes_by_height, work):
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
    height = 3
    previous = opening
    previous_qc = first_qc
    while (fixtures / f"fresh-height-{height}/manifest.json").exists():
        following = fixtures / f"fresh-height-{height}"
        case_work = work / f"height-{height}"
        case_work.mkdir()
        previous, previous_qc = exercise(run, following, height, previous, previous_qc, store,
                                         votes_by_height.get(height), case_work)
        height += 1
    if height < 5:
        raise AssertionError("stock fixtures must contain consecutive fresh H3 and H4")


def exercise(run, following, height, previous, previous_qc, store, custody, work):
    case = json.loads((following / "manifest.json").read_bytes())
    rust_wire = (following / f"{height}.wire").read_bytes()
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
        verify_output(response, case, stage="scheduled-world", events=True, membership=MEMBERSHIP[height],
                      execution=json.loads((following / "execution.json").read_bytes()),
                      transcripts=transfer_map(following), preimage_size=len(rust.preimage))

    verify(run("execute-next-round", store, app))
    # These two local fields are not part of the World commitment. Re-seal the
    # complete local frame and require authentication against the certified tx history.
    parent_state = store / f"{previous['result']}.state"
    retained = parent_state.read_bytes()
    for field in (10, 11):
        fields = bank_fields(parent_state)
        altered = bytearray(fields[field])
        altered[-1] ^= 2
        fields[field] = bytes(altered)
        parent_state.write_bytes(reframe(retained, compact(*fields)))
        require_refusal(run("execute-next-round", store, app), f"changed prior membership field {field}")
        parent_state.write_bytes(retained)

    if height > 3:
        earliest = store / "2.wire"
        original = earliest.read_bytes()
        earliest.unlink()
        rejected = run("execute-next-round", store, app)
        earliest.write_bytes(original)
        require_refusal(rejected, "missing certified intermediate block")
    if custody is not None:
        for phase in ("prepare", "commit"):
            dest = work / phase
            dest.mkdir()
            votes = sorted(custody.glob(f"seat-*/{phase}.nrt"), reverse=True)
            if len(votes) != 3:
                raise AssertionError(f"expected three stock {phase} votes, found {votes}")
            other = "prepare" if phase == "commit" else "commit"
            def form(*frames):
                return run("form-next-round", store, app, phase, dest, *frames)
            for name, frames in (("short quorum", votes[:2]), ("repeated seat", [*votes[:2], votes[0]]),
                                 ("mixed phase", [*votes[:2], votes[2].with_name(f"{other}.nrt")])):
                require_refusal(form(*frames), f"{phase} {name}")
            target = dest / f"{phase}-qc.nrt"
            assert not target.exists()
            form(*votes).check_returncode()
            assert target.read_bytes() == (custody / target.name).read_bytes()

    require_refusal(run("finalize-next-round", store, app, previous_qc, store), "predecessor QC")
    assert not (store / f"{height}.wire").exists() and not (store / f"{case['result']}.state").exists()
    qc = work / "archived.commit"
    qc.write_bytes(rust.qc)
    if custody is not None:
        qc = work / "commit/commit-qc.nrt"
        if qc.read_bytes() != rust.qc:
            raise AssertionError(f"H{height}: formed quorum differs from the scheduled stock quorum")
    verify(run("finalize-next-round", store, app, qc, store))
    marker = store / f"{height}.wire"
    state = store / f"{case['result']}.state"
    fields = bank_fields(state)
    assert marker.read_bytes() == rust_wire
    assert fields[9] == (following / "closing.nrt").read_bytes()
    assert fields[12] == (following / "executed.wire").read_bytes()
    assert fields[16] == rust.preimage
    inodes = [file.stat().st_ino for file in (state, marker)]
    verify(run("finalize-next-round", store, app, qc, store))
    assert inodes == [file.stat().st_ino for file in (state, marker)]
    print(f"Fresh H{height} matched stock World, R, membership and all {len(rust_wire)} certified block bytes. "
          "Refused changed membership and the predecessor QC. Restart preserved both files.")
    return case, qc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--custody", required=True, type=Path, help="stock H3 consensus votes and QCs")
    parser.add_argument("--height-four-custody", type=Path, help="stock H4 votes and QCs")
    args = parser.parse_args()
    votes = {3: args.custody.resolve(strict=True)}
    if args.height_four_custody:
        votes[4] = args.height_four_custody.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="fresh-successor-") as folder:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), votes, Path(folder).resolve())
