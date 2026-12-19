"""Run the first round from three actual local stores and compare every vote, QC and lock."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap
from check_instruction_world import require_refusal


def check(peer, fixture, custody, work):
    inputs = work / "inputs"
    checkpoint = work / "genesis.json"
    case, _ = bootstrap(fixture, inputs, checkpoint)
    source = [inputs, checkpoint, case["opening_root"]]
    checks = 0

    def run(base, mode, succeeds, state, phase, qc=None):
        nonlocal checks
        out = work / f"out-{checks}"
        out.mkdir()
        original = custody / base.name
        seat = base.name.split("-")[1]
        command = [peer, mode, *source, base / "records", base / "id", seat, out]
        if qc:
            command.append(qc)
        result = subprocess.run(command, cwd=inputs, capture_output=True, timeout=90)
        if (result.returncode == 0) != succeeds:
            raise AssertionError((seat, mode, state, result.returncode, result.stderr[:400], result.stdout[:400]))
        current = next((base / "records").glob("*/*.record"))
        assert current.read_bytes() == (original / f"{state}.record").read_bytes(), (seat, mode, state)
        file = out / f"{phase}.nrt"
        if succeeds:
            assert file.read_bytes() == (original / f"{phase}.nrt").read_bytes()
        else:
            assert not list(out.glob("*.nrt"))
        checks += 1
        return file

    def form(phase, shares):
        target = work / f"form-{phase}"
        target.mkdir()

        def invoke(files):
            return subprocess.run(
                [peer, "form-round", *source, phase, target, *files], cwd=inputs,
                capture_output=True, timeout=90,
            )

        opposite = "prepare" if phase == "commit" else "commit"
        wrong = next(custody.glob(f"seat-*/{opposite}.nrt"))
        require_refusal(invoke([*shares[:2], shares[0]]), "duplicate signer")
        require_refusal(invoke([*shares[:2], wrong]), "wrong frame or phase")
        assert not list(target.glob("*.nrt"))
        result = invoke(shares)
        if result.returncode:
            raise AssertionError((phase, result.returncode, result.stdout[:400], result.stderr[:400]))
        path = target / f"{phase}-qc.nrt"
        assert path.read_bytes() == (custody / path.name).read_bytes()
        return path

    active = []
    prepares = []
    commits = []
    originals = sorted(custody.glob("seat-*"))
    assert len(originals) == 4
    for original in originals:
        base = work / original.name
        shutil.copytree(original, base)
        run(base, "commit-round", False, "initial", "commit", custody / "prepare-qc.nrt")
        if not (original / "prepare.nrt").exists():
            run(base, "prepare-round", False, "initial", "prepare")
            continue
        if (original / "no-proposal.record").exists():
            live = next((base / "records").glob("*/*.record"))
            live.write_bytes((original / "no-proposal.record").read_bytes())
            run(base, "prepare-round", False, "no-proposal", "prepare")
            live.write_bytes((original / "initial.record").read_bytes())
        prepares.append(run(base, "prepare-round", True, "signed", "prepare"))
        run(base, "prepare-round", True, "signed", "prepare")
        active.append(base)
    assert len(prepares) == 3
    pqc = form("prepare", prepares)
    for base in active:
        run(base, "commit-round", False, "signed", "commit", custody / "commit-qc.nrt")
        commits.append(run(base, "commit-round", True, "locked", "commit", pqc))
        run(base, "commit-round", True, "locked", "commit", pqc)
        run(base, "prepare-round", False, "locked", "prepare")
    form("commit", commits)
    print(f"{checks} certified H2 signing decisions and durable records matched. "
          "Three native Prepares formed the stock PrepareQC, then three native Commits formed the stock CommitQC.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--custody", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="retain votes, both formed certificates and copies of the fixture stores")
    args = parser.parse_args()
    inputs = args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), args.custody.resolve(strict=True)
    if args.output:
        work = args.output.resolve()
        work.mkdir(parents=True, exist_ok=True)
        if any(work.iterdir()):
            raise ValueError("use an empty output directory")
        check(*inputs, work)
    else:
        with tempfile.TemporaryDirectory(prefix="certified-round-custody-") as temp:
            check(*inputs, Path(temp).resolve())
