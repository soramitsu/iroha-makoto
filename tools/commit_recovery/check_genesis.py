"""Advance stock H1 follower records through first Prepare and interruption recovery."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_lock_crashes import bootstrap, build
from crash_cuts import POINTS, kill_at


def check(kamotsu, peer, fixture, custody, work):
    inputs = work / "inputs"
    checkpoint = work / "genesis.json"
    case, _ = bootstrap(fixture, inputs, checkpoint)
    source = [inputs, checkpoint, case["opening_root"]]
    leader = json.loads((fixture / "fresh-proposal/manifest.json").read_bytes())["leader"]
    count = 0

    def run(base, phase, success, expected, stock):
        nonlocal count
        out = work / f"decision-{count}"
        out.mkdir()
        seat = base.name.rsplit("-", 1)[1]
        args = [peer, phase + "-round", *source, base / "records", base / "id", seat, out]
        if phase == "commit":
            args.append(custody / "prepare-qc.nrt")
        result = subprocess.run(args, capture_output=True, timeout=90)
        assert (result.returncode == 0) == success, (seat, phase, expected, result.returncode)
        paths = list((base / "records").glob("*/*.record"))
        if expected is None:
            assert not paths
        else:
            assert len(paths) == 1
            assert paths[0].read_bytes() == (stock / f"{expected}.record").read_bytes()
        if success:
            assert (out / f"{phase}.nrt").read_bytes() == (stock / f"{phase}.nrt").read_bytes()
        else:
            assert not list(out.glob("*.nrt"))
        count += 1

    followers = []
    originals = sorted(custody.glob("genesis-seat-*"))
    assert len(originals) == 4
    for original in originals:
        base = work / original.name
        shutil.copytree(original, base)
        seat = int(base.name.rsplit("-", 1)[1])
        current = next((base / "records").glob("*/*.record"))
        run(base, "commit", False, "initial", original)
        current.unlink()
        run(base, "prepare", False, None, original)
        current.write_bytes((original / "occupied.record").read_bytes())
        run(base, "prepare", False, "occupied", original)
        current.write_bytes((original / "initial.record").read_bytes())
        if not (original / "prepare.nrt").is_file():
            # The standby has no first-stage vote. The actual leader's published
            # proposal requires the leader to retain its own authoring record.
            run(base, "prepare", False, "initial", original)
            continue
        assert seat != leader
        key = base / "records/validator.key"
        key.rename(base / "temporarily-unavailable")
        run(base, "prepare", False, "reserved", original)
        (base / "temporarily-unavailable").rename(key)
        run(base, "prepare", True, "signed", original)
        run(base, "commit", True, "locked", original)
        advanced = custody / f"seat-{seat}"
        for phase in ("prepare", "commit"):
            assert (original / f"{phase}.nrt").read_bytes() == (advanced / f"{phase}.nrt").read_bytes()
        followers.append(original)

    assert len(followers) == 2
    follower = followers[0]
    injected = build(kamotsu, work, prepare=True)
    live = work / "interrupt-follower"
    shutil.copytree(follower, live)
    seat = follower.name.rsplit("-", 1)[1]
    path = next((live / "records").glob("*/*.record"))
    initial = (follower / "initial.record").read_bytes()
    reserved = (follower / "reserved.record").read_bytes()
    signed = (follower / "signed.record").read_bytes()
    for point in POINTS:
        out = work / f"crash-{point}"
        out.mkdir()
        path.write_bytes(initial)
        (path.parent / ".makoto-prepare-stage").unlink(missing_ok=True)
        args = ["prepare-round", *source, live / "records", live / "id", seat, out]
        kill_at([injected, *args, point], work / f"reached-{point}", 90)
        assert not (out / "prepare.nrt").exists()
        expected = initial if point < "8" else reserved
        if point == "E":
            expected = signed
        assert path.read_bytes() == expected, point
        subprocess.run([peer, *args], check=True, timeout=90)
        assert path.read_bytes() == signed
        assert (out / "prepare.nrt").read_bytes() == (follower / "prepare.nrt").read_bytes()
    print(f"{count} authentic H1 startup/refusal decisions and {len(POINTS)} interrupted first reservations matched.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("kamotsu", "peer", "fixtures", "custody"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="h1-installed-custody-") as temp:
        check(args.kamotsu.resolve(), args.peer.resolve(), args.fixtures.resolve(),
              args.custody.resolve(), Path(temp).resolve())
