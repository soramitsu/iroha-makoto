"""Advance local voting custody across a sealed H2, then compare all H3 votes and locks."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified import check as first_round
from check_lock_crashes import build
from crash_cuts import POINTS, kill_at


def check(peer, fixtures, custody, work, kamotsu=None):
    first = work / "first"
    first.mkdir()
    first_round(peer, fixtures, custody, first)
    genesis = first / "inputs"
    checkpoint = first / "genesis.json"
    root = json.loads((fixtures / "manifest.json").read_bytes())["opening_root"]
    anchor = [genesis, checkpoint, root]
    archive = work / "committed"
    archive.mkdir()
    subprocess.run([peer, "finalize-round", *anchor, first / "form-commit/commit-qc.nrt", archive],
                   capture_output=True, check=True, timeout=300)
    assert (archive / "2.wire").read_bytes() == (fixtures / "fresh-proposal/certified.wire").read_bytes()
    h3 = fixtures / "fresh-height-3"
    inputs = work / "next"
    shutil.copytree(h3, inputs)
    shutil.copyfile(h3 / "fresh-proposal/message.nrt", inputs / "proposal-message.nrt")
    source = [*anchor, archive, inputs]
    stock = custody / "successor"
    leader = json.loads((h3 / "fresh-proposal/manifest.json").read_bytes())["leader"]
    decisions = 0

    def run(base, mode, ok, state, phase, qc=None):
        nonlocal decisions
        out = work / f"decision-{decisions}"
        out.mkdir()
        seat = base.name.split("-")[-1]
        originals = stock / base.name
        args = [peer, mode, *source, base / "records", base / "id", seat, out]
        if qc is not None:
            args.append(qc)
        result = subprocess.run(args, capture_output=True, timeout=120)
        assert result.returncode == (0 if ok else 19), (seat, mode, state, result.returncode, result.stderr[:400])
        current = next((base / "records").glob("*/*.record"))
        assert current.read_bytes() == state, (seat, mode, "record differs")
        vote = out / f"{phase}.nrt"
        if ok:
            assert vote.read_bytes() == (originals / f"{phase}.nrt").read_bytes()
        else:
            assert not list(out.glob("*.nrt"))
        decisions += 1
        return vote

    def form(phase, votes):
        out = work / f"form-{phase}"
        out.mkdir()
        command = [peer, "form-next-round", *source, phase, out]
        refused = subprocess.run([*command, *votes[:2], votes[0]], capture_output=True, timeout=120)
        assert refused.returncode == 19 and not list(out.iterdir())
        subprocess.run([*command, *votes], capture_output=True, check=True, timeout=120)
        qc = out / f"{phase}-qc.nrt"
        assert qc.read_bytes() == (stock / qc.name).read_bytes()
        return qc

    active = []
    prepares = []
    commits = []
    for i in range(4):
        base = first / f"seat-{i}"
        originals = stock / base.name
        file = next((base / "records").glob("*/*.record"))
        prior = (originals / "prior.record").read_bytes()
        if not (custody / base.name / "prepare.nrt").exists():
            # This inactive H2 voter can still have its original operator-installed
            # H1 record. Both it and the explicitly advanced empty H2 start are tested.
            virgin = (custody / f"genesis-seat-{i}/initial.record").read_bytes()
            assert prior == virgin
            h2_fresh = file.read_bytes()
            file.write_bytes(virgin)
        else:
            assert file.read_bytes() == prior
            h2_fresh = None
        shutil.copyfile(h3 / "block.nrt", base / "records/proposal.body")
        initial = (originals / "initial.record").read_bytes()
        if i == leader:
            run(base, "prepare-next-round", False, prior, "prepare")
            file.write_bytes(initial)
        if not (originals / "prepare.nrt").exists():
            run(base, "prepare-next-round", False, initial, "prepare")
            continue
        run(base, "commit-next-round", False, initial, "commit", stock / "prepare-qc.nrt")
        if h2_fresh is not None:
            file.write_bytes(h2_fresh)
            signed = (originals / "signed.record").read_bytes()
            run(base, "prepare-next-round", True, signed, "prepare")
            file.write_bytes(virgin)
        elif i != leader:
            # The actual parent CC contains this seat. An older unlocked record
            # cannot back its already published H2 Commit.
            unlocked = (originals / "r3-past.record").read_bytes()
            assert unlocked == (custody / base.name / "signed.record").read_bytes()
            file.write_bytes(unlocked)
            run(base, "prepare-next-round", False, unlocked, "prepare")
            file.write_bytes(initial)
        signed = (originals / "signed.record").read_bytes()
        key = base / "records/validator.key"
        key.rename(base / "offline-key")
        run(base, "prepare-next-round", False, (originals / "reserved.record").read_bytes(), "prepare")
        (base / "offline-key").rename(key)
        prepares.append(run(base, "prepare-next-round", True, signed, "prepare"))
        run(base, "prepare-next-round", True, signed, "prepare")
        active.append(base)
    assert len(prepares) == 3
    pqc = form("prepare", prepares)
    for base in active:
        originals = stock / base.name
        signed = (originals / "signed.record").read_bytes()
        locked = (originals / "locked.record").read_bytes()
        run(base, "commit-next-round", False, signed, "commit", custody / "prepare-qc.nrt")
        commits.append(run(base, "commit-next-round", True, locked, "commit", pqc))
        run(base, "commit-next-round", True, locked, "commit", pqc)
        run(base, "prepare-next-round", False, locked, "prepare")
        # Reoffer the old worker, including its original body, to the same active
        # key. The H3 generation must survive a rolled-back H2 input intact.
        shutil.copyfile(fixtures / "block.nrt", base / "records/proposal.body")
        out = work / f"rolled-back-{base.name}"
        out.mkdir()
        command = [peer, "prepare-round", *anchor, base / "records", base / "id",
                   base.name.split("-")[-1], out]
        result = subprocess.run(command, capture_output=True, timeout=120)
        assert result.returncode == 19 and not list(out.iterdir())
        assert next((base / "records").glob("*/*.record")).read_bytes() == locked
        shutil.copyfile(h3 / "block.nrt", base / "records/proposal.body")
    form("commit", commits)
    print(f"{decisions} H3 custody decisions, three refused height regressions and both stock QCs matched.")

    if kamotsu:
        instrumented = build(kamotsu, work, prepare=True, next_round=True)
        base = next(b for b in active if (b / "signed.record").exists() and b.name != f"seat-{leader}")
        seat = base.name.split("-")[-1]
        originals = stock / base.name
        path = next((base / "records").glob("*/*.record"))
        prior = (originals / "prior.record").read_bytes()
        reserved = (originals / "reserved.record").read_bytes()
        signed = (originals / "signed.record").read_bytes()
        for point in POINTS:
            path.write_bytes(prior)
            (path.parent / ".makoto-prepare-stage").unlink(missing_ok=True)
            out = work / f"cut-{point}"
            out.mkdir()
            args = ["prepare-next-round", *source, base / "records", base / "id", seat, out]
            kill_at([instrumented, *args, point], work / f"reached-{point}", 120)
            expected = prior if point < "8" else reserved
            if point == "E":
                expected = signed
            assert path.read_bytes() == expected, point
            assert not list(out.iterdir())
            subprocess.run([peer, *args], check=True, timeout=120)
            assert path.read_bytes() == signed
            assert (out / "prepare.nrt").read_bytes() == (originals / "prepare.nrt").read_bytes()
        print(f"{len(POINTS)} interrupted H2 to H3 transitions retained an entire stock generation and recovered the original Prepare.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("peer", "fixtures", "custody"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, help="also run first-reservation process-death checks")
    parser.add_argument("--output", type=Path, help="retain local stores, phase votes and certificates")
    args = parser.parse_args()
    paths = [args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve()]
    compiler = args.kamotsu.resolve() if args.kamotsu else None
    if args.output:
        work = args.output.resolve()
        work.mkdir(parents=True, exist_ok=True)
        if any(work.iterdir()):
            raise ValueError("select an empty output directory")
        check(*paths, work, compiler)
    else:
        with tempfile.TemporaryDirectory(prefix="custody-successor-") as temp:
            check(*paths, Path(temp).resolve(), compiler)
