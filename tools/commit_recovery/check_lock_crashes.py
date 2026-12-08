"""Interrupt the real H2 commit operation and resume from the physical stock record."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap
from crash_cuts import POINTS, instrument, kill_at


def build(kamotsu, work, prepare=False, next_round=False):
    package = work / "bins/iroha3_peer"
    shutil.copytree(ROOT / "bins/iroha3_peer", package, ignore=shutil.ignore_patterns("target"))
    (work / "libraries").symlink_to(ROOT / "libraries", target_is_directory=True)
    instrument(package / "src/commit_custody.mkt", point_arg=(9 if prepare else 10) + (2 if next_round else 0))
    command = package / "src/proposal_vote.mkt"
    source = command.read_text()
    before = "let end: usize = if prepare { destination + 1 } else { destination + 2 };"
    assert source.count(before) == 1
    command.write_text(source.replace(before, "let end: usize = if prepare { destination + 3 } else { destination + 4 };"))
    subprocess.run([kamotsu, "--package", package, "build"], check=True)
    return package / "target/debug/iroha3_peer"


def check(kamotsu, peer, fixture, custody, work):
    instrumented = build(kamotsu, work)
    inputs = work / "inputs"
    checkpoint = work / "genesis.json"
    case, _ = bootstrap(fixture, inputs, checkpoint)
    # Use the leader. Its existing signed proposal and Prepare must both survive.
    leader = json.loads((fixture / "fresh-proposal/manifest.json").read_bytes())["leader"]
    original = custody / f"seat-{leader}"
    data = work / f"seat-{leader}"
    shutil.copytree(original, data)
    current = next((data / "records").glob("*/*.record"))
    unsigned_lock = (original / "signed.record").read_bytes()
    locked = (original / "locked.record").read_bytes()
    expected_vote = (original / "commit.nrt").read_bytes()
    count = 0
    for cut in POINTS:
        if cut == "D":
            continue  # This checkpoint is exclusive to a first Prepare.
        out = work / f"out-{cut}"
        out.mkdir()
        marker = work / f"reached-{cut}"
        current.write_bytes(unsigned_lock)
        (current.parent / ".makoto-prepare-stage").unlink(missing_ok=True)
        args = [
            "commit-round", inputs, checkpoint, case["opening_root"], data / "records",
            data / "id", str(leader), out, custody / "prepare-qc.nrt",
        ]
        kill_at([instrumented, *args, cut], marker, 90)
        assert not (out / "commit.nrt").exists()
        assert current.read_bytes() == (unsigned_lock if cut < "8" else locked), cut
        subprocess.run([peer, *args], check=True, timeout=90)
        assert current.read_bytes() == locked
        assert (out / "commit.nrt").read_bytes() == expected_vote
        count += 1
    print(f"{count} process deaths and identical Commit recoveries at the genuine H2 leader.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("kamotsu", "peer", "fixtures", "custody"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="first-lock-crash-") as temp:
        check(args.kamotsu.resolve(), args.peer.resolve(), args.fixtures.resolve(),
              args.custody.resolve(), Path(temp).resolve())
