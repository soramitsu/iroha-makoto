#!/usr/bin/env python3
"""Run the genesis-started Makoto service against one real Rust observer over its credited connection."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from check import bootstrap


def run_session(args, inputs, checkpoint, archive, source, votes, out, mode, through, expected):
    with subprocess.Popen(
        [args.endpoint, args.stock / "genesis.wire", source, votes, out, mode],
        cwd=out.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    ) as remote:
        try:
            assert remote.stdout.readline() == "READY\n"
            result = subprocess.run([args.peer, "serve", inputs, checkpoint, "genesis", archive,
                                     out / "peer.profile", out / "observer.key", str(through)],
                                    capture_output=True, text=True, timeout=180)
            assert result.returncode == expected, (mode, result.returncode, result.stdout, result.stderr, list(archive.iterdir()))
            reply = remote.communicate(timeout=30)[0]
            assert remote.returncode == 0 and "AUTHENTICATED" in reply, (mode, reply)
            assert ("CERTIFIED" if expected == 0 else "REFUSED") in reply, (mode, reply)
        finally:
            if remote.poll() is None:
                remote.terminate()
                remote.wait(timeout=10)


def compare(args, work):
    # The harness also exports an exploratory H2 under the top-level name in some
    # corpora. The freshly elected H2 has its own published stock certificate.
    fresh = args.stock / "fresh-proposal/certified.wire"
    if fresh.is_file():
        certified = work / "certified"
        certified.mkdir()
        for original in args.stock.iterdir():
            target = fresh if original.name == "2.wire" else original
            (certified / original.name).symlink_to(target, target_is_directory=target.is_dir())
        args.stock = certified
    inputs, cp = work / "genesis", work / "checkpoint.json"
    bootstrap(args.stock, inputs, cp)
    for path in inputs.iterdir():
        if path.name not in ("parent.wire", "genesis-amx.bare"):
            path.unlink()
    original = args.stock / "fresh-height-3"
    votes = work / "votes"
    for source, out in ((args.stock, votes), (original, votes / "successor")):
        subprocess.run([args.votes, source, out], check=True)
    for mode in ("chain", "chain-unsolicited", "restart"):
        archive = work / mode
        archive.mkdir()
        if mode == "restart":
            run_session(args, inputs, cp, archive, args.stock, votes, work / "connection-first", "rows", 2, 0)
            run_session(args, inputs, cp, archive, original, votes / "successor", work / "connection-restart", "rows", 3, 0)
        else:
            run_session(args, inputs, cp, archive, args.stock, votes, work / f"connection-{mode}", mode, 3, 0)
        assert (archive / "genesis.world.nrt").read_bytes() == (args.stock / "opening.nrt").read_bytes()
        for h, source in ((2, args.stock), (3, original)):
            assert (archive / f"{h}.wire").read_bytes() == (source / f"{h}.wire").read_bytes()
            result = json.loads((source / "manifest.json").read_text())["result"]
            assert (archive / f"{result}.state").is_file()
        assert {p.read_bytes() for p in archive.glob("*.body")} == {(d / "block.nrt").read_bytes() for d in (args.stock, original)}
        assert len(list(archive.glob("*.peers-*"))) == 14
        print(f"{mode} matched both Rust certified wires and both acquired proposal bodies", flush=True)
    for mode in ("bad-row", "bad-signature"):
        archive = work / mode
        archive.mkdir()
        run_session(args, inputs, cp, archive, args.stock, votes, work / f"connection-{mode}", mode, 2, 19)
        assert not list(archive.glob("*.wire")) and not list(archive.glob("*.state")) and not list(archive.glob("*.body"))
    archive = work / "restart"
    profile = work / "connection-restart"
    def restart(checkpoint):
        return subprocess.run([args.peer, "serve", inputs, checkpoint, "genesis", archive,
                               profile / "peer.profile", profile / "observer.key", "3"],
                              capture_output=True, timeout=60).returncode
    assert restart(cp) == 0
    anchor = json.loads(cp.read_text())
    anchor["execution_result"] = "33" * 32
    forged = work / "substituted.json"
    forged.write_text(json.dumps(anchor))
    assert restart(forged) == 19
    state = archive / (json.loads((original / "manifest.json").read_text())["result"] + ".state")
    before = state.read_bytes()
    state.write_bytes(bytes(len(before)))
    assert restart(cp) == 19
    state.write_bytes(before)
    marker = archive / "genesis.anchor"
    marker.write_bytes(bytes(128))
    assert restart(cp) == 19
    print("Both authenticated remote refusals and three local startup refusals preserved the archive.", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("peer", "stock", "votes", "endpoint"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--work", type=Path)
    args = cli.parse_args()
    for name in ("peer", "stock", "votes", "endpoint"):
        setattr(args, name, getattr(args, name).resolve())
    if args.work:
        args.work.mkdir(exist_ok=True)
        compare(args, args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="makoto-service-") as temporary:
            compare(args, Path(temporary))
