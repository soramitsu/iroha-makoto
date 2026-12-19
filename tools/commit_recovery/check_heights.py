"""Vote through consecutive certified rounds with the same installed physical key stores."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_lock_crashes import build
from check_successor import check as first_successor
from crash_cuts import POINTS, kill_at


def advance(peer, fixtures, custody, work, height, compiler=None):
    first = work / "first"
    root = json.loads((fixtures / "manifest.json").read_bytes())["opening_root"]
    anchor = [first / "inputs", first / "genesis.json", root]
    committed = work / "committed"
    capture = fixtures / f"fresh-height-{height}"
    stock = custody / f"height-{height}"
    parent = custody / ("successor" if height == 4 else f"height-{height - 1}")
    prefix = f"height-{height}"

    def seal(inputs, qc, expected):
        subprocess.run([peer, "finalize-next-round", *anchor, committed, inputs, qc, committed],
                       check=True, capture_output=True, timeout=300)
        assert (committed / expected.name).read_bytes() == expected.read_bytes()

    if height == 4:
        seal(work / "next", work / "form-commit/commit-qc.nrt", fixtures / "fresh-height-3/3.wire")
    inputs = work / f"{prefix}-input"
    shutil.copytree(capture, inputs)
    shutil.copyfile(capture / "fresh-proposal/message.nrt", inputs / "proposal-message.nrt")
    source = [*anchor, committed, inputs]
    decisions = 0

    def run(base, mode, ok, expected, qc=None):
        nonlocal decisions
        seat = base.name.split("-")[-1]
        out = work / f"{prefix}-decision-{decisions}"
        out.mkdir()
        command = [peer, mode + "-next-round", *source, base / "records", base / "id", seat, out]
        if qc is not None:
            command.append(qc)
        result = subprocess.run(command, capture_output=True, timeout=300)
        assert result.returncode == (0 if ok else 19), (seat, mode, result.returncode, result.stderr[:400])
        assert next((base / "records").glob("*/*.record")).read_bytes() == expected
        vote = out / f"{mode}.nrt"
        if ok:
            assert vote.read_bytes() == (stock / base.name / vote.name).read_bytes()
        else:
            assert not list(out.iterdir())
        decisions += 1
        return vote

    def form(phase, votes):
        assert len(votes) == 3
        out = work / f"{prefix}-{phase}"
        out.mkdir()
        subprocess.run([peer, "form-next-round", *source, phase, out, *votes],
                       check=True, capture_output=True, timeout=300)
        qc = out / f"{phase}-qc.nrt"
        assert qc.read_bytes() == (stock / qc.name).read_bytes()
        return qc

    info = json.loads((capture / "fresh-proposal/manifest.json").read_text())
    prepares = []
    commits = []
    active = []
    lagging = []
    for seat in range(4):
        base = first / f"seat-{seat}"
        ref = stock / base.name
        slot = next((base / "records").glob("*/*.record"))
        prior = (ref / "prior.record").read_bytes()
        assert slot.read_bytes() == prior
        shutil.copyfile(capture / "block.nrt", base / "records/proposal.body")
        if not (ref / "prepare.nrt").is_file():
            run(base, "prepare", False, prior)
            continue
        if seat == info["leader"]:
            run(base, "prepare", False, prior)
            slot.write_bytes((ref / "initial.record").read_bytes())
        else:
            # The signed archive identifies every later quorum or author position
            # for this same public key. Restore an earlier genuine slot as a control.
            stale = (custody / f"genesis-seat-{seat}/initial.record").read_bytes()
            slot.write_bytes(stale)
            run(base, "prepare", False, stale)
            slot.write_bytes(prior)
            if not (parent / base.name / "prepare.nrt").is_file():
                lagging.append(base)
        initial = (ref / "initial.record").read_bytes()
        assert slot.read_bytes() == initial
        run(base, "commit", False, initial, stock / "prepare-qc.nrt")
        key = base / "records/validator.key"
        key.rename(base / "offline-fourth-key")
        run(base, "prepare", False, (ref / "reserved.record").read_bytes())
        (base / "offline-fourth-key").rename(key)
        signed = (ref / "signed.record").read_bytes()
        prepares.append(run(base, "prepare", True, signed))
        run(base, "prepare", True, signed)
        active.append(base)
    pqc = form("prepare", prepares)
    for base in active:
        ref = stock / base.name
        signed = (ref / "signed.record").read_bytes()
        locked = (ref / "locked.record").read_bytes()
        run(base, "commit", False, signed, parent / "prepare-qc.nrt")
        commits.append(run(base, "commit", True, locked, pqc))
        run(base, "commit", True, locked, pqc)
        run(base, "prepare", False, locked)
    cqc = form("commit", commits)
    seal(inputs, cqc, capture / f"{height}.wire")
    assert len(lagging) == 1
    print(f"{decisions} H{height} custody decisions matched the expected histories and phase outputs. "
          "Three local votes of each phase produced both stock QCs and the exact published Kura block.")

    if compiler:
        base = lagging[0]
        ref = stock / base.name
        seat = base.name.split("-")[-1]
        instrumented = build(compiler, work, prepare=True, next_round=True)
        file = next((base / "records").glob("*/*.record"))
        prior = (ref / "initial.record").read_bytes()
        reserved = (ref / "reserved.record").read_bytes()
        signed = (ref / "signed.record").read_bytes()
        for point in POINTS:
            out = work / f"{prefix}-cut-{point}"
            out.mkdir()
            file.write_bytes(prior)
            (file.parent / ".makoto-prepare-stage").unlink(missing_ok=True)
            args = ["prepare-next-round", *source, base / "records", base / "id", seat, out]
            kill_at([instrumented, *args, point], work / f"{prefix}-reached-{point}", 150)
            current = prior if point < "8" else reserved
            if point == "E":
                current = signed
            assert file.read_bytes() == current, point
            assert not list(out.iterdir())
            subprocess.run([peer, *args], check=True, timeout=150)
            assert file.read_bytes() == signed
            assert (out / "prepare.nrt").read_bytes() == (ref / "prepare.nrt").read_bytes()
        print(f"{len(POINTS)} interrupted skipped-height transitions into H{height} recovered the exact stock vote.")


def check(peer, fixtures, custody, work, through, compiler):
    if through < 4:
        raise ValueError("select a final height of at least four")
    first_successor(peer, fixtures, custody, work)
    for height in range(4, through + 1):
        advance(peer, fixtures, custody, work, height, compiler if height == through else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("peer", "fixtures", "custody"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--through", type=int, default=4, help="last consecutive height to execute and vote")
    parser.add_argument("--kamotsu", type=Path, help="check process death during the final skipped-height key advancement")
    parser.add_argument("--output", type=Path, help="retain canonical local votes, QCs and archive")
    args = parser.parse_args()
    paths = [args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve()]
    compiler = args.kamotsu.resolve() if args.kamotsu else None
    if args.output:
        work = args.output.resolve()
        work.mkdir(parents=True, exist_ok=True)
        if any(work.iterdir()):
            raise ValueError("select an empty output directory")
        check(*paths, work, args.through, compiler)
    else:
        with tempfile.TemporaryDirectory(prefix="custody-fourth-") as temp:
            check(*paths, Path(temp).resolve(), args.through, compiler)
