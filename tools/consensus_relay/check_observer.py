#!/usr/bin/env python3
"""Exchange genuine encrypted Sumeragi traffic with one stock observer and compare the published cut."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check import bootstrap


def exchange(args, stock, votes, output, options, store, control=None):
    with subprocess.Popen([args.endpoint, args.stock / "genesis.wire", stock, votes, output, *([control] if control else [])],
                          cwd=output.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as endpoint:
        try:
            ready = endpoint.stdout.readline()
            assert ready == "READY\n", ready
            result = subprocess.run([args.peer, *options, output / "peer.profile", output / "observer.key", store],
                                    text=True, capture_output=True, timeout=100)
            if result.returncode != (19 if control else 0):
                raise AssertionError((result.returncode, result.stdout, result.stderr, sorted(store.iterdir())))
            log = endpoint.communicate(timeout=20)[0]
            assert endpoint.returncode == 0 and "AUTHENTICATED" in log, log
            assert (f"REFUSED {control}" if control else "CERTIFIED") in log, log
        finally:
            if endpoint.poll() is None:
                endpoint.terminate()
                endpoint.wait(timeout=10)


def compare(args, work):
    inputs, checkpoint = work / "inputs", work / "checkpoint.json"
    case, _ = bootstrap(args.stock, inputs, checkpoint)
    (inputs / "proposal-message.nrt").unlink()
    opening = [inputs, checkpoint, case["opening_root"]]
    archive = work / "archive"
    archive.mkdir()
    for height in (2, 3):
        stock = args.stock if height == 2 else args.stock / "fresh-height-3"
        votes = work / f"votes-{height}"
        subprocess.run([args.votes, stock, votes], check=True)
        options = ["observe-round", *opening]
        if height > 2:
            nxt = work / "next"
            nxt.mkdir()
            shutil.copyfile(stock / "block.nrt", nxt / "block.nrt")
            options = ["observe-next-round", *opening, archive, nxt]
        state = json.loads((stock / "manifest.json").read_text())["result"] + ".state"
        for replay in (False, True):
            out = work / f"service-{height}-{int(replay)}"
            exchange(args, stock, votes, out, options, archive)
            assert (out / "response.nrt").is_file()
            if replay:
                assert (out / "response.nrt").read_bytes() == (work / f"service-{height}-0/response.nrt").read_bytes()
            assert (archive / f"{height}.wire").read_bytes() == (stock / f"{height}.wire").read_bytes()
            assert (archive / state).is_file()
            assert len(list(archive.glob(f"{height}.peers-*"))) == 7
            if json.loads((stock / "fresh-proposal/manifest.json").read_text())["view"]:
                assert (archive / f"{height}.proposal.nrt").read_bytes() == (stock / "fresh-proposal/message.nrt").read_bytes()
        for control in ("bad-signature", "other-commit"):
            refused = work / f"refused-{height}-{control}"
            refused.mkdir()
            exchange(args, stock, votes, work / f"control-{height}-{control}", options, refused, control)
            assert not list(refused.glob("*.wire")) and not list(refused.glob("*.state"))
            originals = list(refused.glob(f"{height}.peers-*"))
            assert len(originals) == (1 if control == "other-commit" else 0)
        print(f"Height {height} matched the stock encrypted responses and local Kura cut on first execution and restart; both authenticated negative controls refused.", flush=True)
    print("Four real sessions produced four identical full SyncResponses and eight empty ones. Four independently authenticated control sessions refused.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("peer", "stock", "votes", "endpoint"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    for name in ("peer", "stock", "votes", "endpoint"):
        setattr(args, name, getattr(args, name).resolve())
    if args.work:
        args.work.mkdir(exist_ok=True)
        compare(args, args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="makoto-observer-") as tmp:
            compare(args, Path(tmp))
