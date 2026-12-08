#!/usr/bin/env python3
"""Compare durable single-source round sessions and recovered QC announcements with stock Rust."""
import argparse
import fcntl
import json
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from check import bootstrap, record


def field(data):
    return struct.pack("<I", len(data)) + data


def session(args, work):
    inputs, checkpoint = work / "inputs", work / "genesis.json"
    initial, _ = bootstrap(args.stock, inputs, checkpoint)
    opening = [inputs, checkpoint, initial["opening_root"]]
    journal = work / "journal"
    journal.mkdir()
    archive = journal

    for height in (2, 3):
        stock = args.stock if height == 2 else args.stock / "fresh-height-3"
        round_info = json.loads((stock / "fresh-proposal/manifest.json").read_text())
        origin = round_info["leader"]
        state = json.loads((stock / "manifest.json").read_text())["result"] + ".state"
        votes, captured = work / f"votes-{height}", work / f"records-{height}"
        subprocess.run([args.votes, stock, votes], check=True)

        def export(target):
            subprocess.run([args.endpoint, "export", stock, votes, captured, str(origin), str(target)], check=True)

        export((origin + 1) % 4)
        proxy = int((captured / "proxy-tail").read_text())
        assert proxy != origin
        export(proxy)
        call = [args.peer, "run-round-session", *opening]
        if height == 3:
            nxt = work / "next"
            nxt.mkdir()
            shutil.copyfile(stock / "block.nrt", nxt / "block.nrt")
            shutil.copyfile(stock / "fresh-proposal/message.nrt", nxt / "proposal-message.nrt")
            call = [args.peer, "run-next-session", *opening, archive, nxt]

        def capture(name):
            return record(captured / name, 2 if "proposal" in name else 0)

        proposal = capture("proposal.nrt")
        prep = [capture(x.name) for x in sorted(votes.glob("prepare-[0-9]*.nrt"))]
        comm = [capture(x.name) for x in sorted(votes.glob("commit-[0-9]*.nrt"))]
        assert len(prep) == len(comm) == 3
        pqc, cc = [(votes / (p + "-packet.nrt")).read_bytes() for p in ("prepare", "commit")]
        script = work / "turns"

        def play(steps, store=journal, target=proxy, returns=0):
            script.write_bytes(b"".join(field(data) + field(answer) for data, answer in steps))
            with subprocess.Popen([args.endpoint, "turns", script], stdout=subprocess.PIPE, text=True) as rust:
                port = int(rust.stdout.readline())
                proc = subprocess.run([*call, str(origin), str(target), str(port), store], capture_output=True, timeout=70)
                assert proc.returncode == returns, (height, proc.returncode, proc.stderr, list(store.iterdir()))
                if returns == 0:
                    assert rust.wait(timeout=10) == 0
                else:
                    rust.wait(timeout=10)
            return sorted(store.glob(f"{height}.relay-*"))

        def group(*records):
            return b"".join(records)

        # Restart before the prepare threshold, then deliver both kinds of genuine votes on one stream.
        rows = play([(group(proposal, prep[0], prep[0]), b"")])
        assert len(rows) == 2
        assert rows[0].read_bytes() == (captured / "proposal.nrt").read_bytes()
        rows = play([(prep[1], b""), (prep[2], pqc), (capture("prepare-packet.nrt"), b""),
                     (comm[0], b"")])
        assert len(rows) == 5
        rows = play([(comm[1], b""), (comm[2], cc), (capture("commit-packet.nrt"), b"")])
        assert len(rows) == 7
        assert play([(proposal, cc)]) == rows
        assert (journal / f"{height}.wire").read_bytes() == (stock / f"{height}.wire").read_bytes()
        assert (journal / state).is_file()
        if round_info["view"] != 0:
            assert (journal / f"{height}.proposal.nrt").read_bytes() == (stock / "fresh-proposal/message.nrt").read_bytes()
        # A conflicting existing Kura wire blocks release. Recovery reads the retained CC, reconstructs
        # the complete cut, and repairs a partial publication even without another inbound record.
        repaired = work / f"repair-{height}"
        repaired.mkdir()
        marker = repaired / f"{height}.wire"
        marker.write_bytes(b"conflicting local cut")
        play([(group(proposal, *comm), b"")], repaired, returns=12)
        assert len(list(repaired.glob(f"{height}.relay-*"))) == 4
        assert marker.read_bytes() == b"conflicting local cut"
        marker.unlink()
        play([], repaired)
        assert marker.read_bytes() == (stock / f"{height}.wire").read_bytes()
        assert len(list(repaired.glob("*.state"))) == 1
        assert (journal / state).read_bytes() == (repaired / state).read_bytes()
        play([(proposal, cc)], repaired)

        # One active reader owns this height. While blocked awaiting its next packet it releases
        # the archive writer lock so other heights and the ordinary Kura sync can publish.
        concurrent = work / f"active-{height}"
        concurrent.mkdir()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(20)
            port = str(listener.getsockname()[1])
            with subprocess.Popen([*call, str(origin), str(proxy), port, concurrent],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
                active, _ = listener.accept()
                with active:
                    active.sendall(proposal)
                    cutoff = time.monotonic() + 10
                    while not (concurrent / f"{height}.relay-00").is_file():
                        assert first.poll() is None and time.monotonic() < cutoff
                        time.sleep(0.01)
                    with (concurrent / ".evidence.lock").open("rb") as guard:
                        while True:
                            try:
                                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                break
                            except BlockingIOError:
                                assert time.monotonic() < cutoff
                                time.sleep(0.01)
                        assert len(play([], concurrent, returns=12)) == 1
                    active.shutdown(socket.SHUT_WR)
                    assert active.recv(1) == b""
                assert first.wait(timeout=10) == 0

        # A received certified Commit closes the round independently, without a prior PrepareQC.
        # It authorizes no announcement of a locally formed QC after a restart.
        heard = work / f"certified-{height}"
        heard.mkdir()
        assert len(play([(group(proposal, capture("commit-packet.nrt")), b"")], heard)) == 2
        assert len(play([(group(proposal, *comm, *prep), b"")], heard)) == 2

        # Read-only recovery refuses altered or missing in-prefix records and the wrong destination.
        for index, damage in enumerate(("bytes", "gap")):
            broken = work / f"broken-{height}-{index}"
            shutil.copytree(journal, broken)
            victim = broken / rows[1].name
            if damage == "bytes":
                data = bytearray(victim.read_bytes())
                data[-1] ^= 1
                victim.write_bytes(data)
            else:
                victim.unlink()
            play([], broken, returns=19)
        refused = work / f"refused-{height}"
        refused.mkdir()
        for wrong in [prep[0], capture("bad-proposal.nrt"), capture("broadcast-proposal.nrt")]:
            assert len(play([(wrong, b"")], refused, returns=19)) == 0
        assert len(play([(proposal, b"")], refused)) == 1
        for wrong in [capture("unsigned-prepare-packet.nrt"), capture("other-commit-packet.nrt"),
                      capture("other-" + sorted(votes.glob("prepare-[0-9]*.nrt"))[0].name)]:
            assert len(play([(wrong, b"")], refused, returns=19)) == 1
        quiet = work / f"other-seat-{height}"
        quiet.mkdir()
        other = next(seat for seat in range(4) if seat not in (proxy, origin))
        export(other)
        assert len(play([(group(capture("proposal.nrt"),
                               *(capture(x.name) for x in sorted(votes.glob("prepare-[0-9]*.nrt"))),
                               *(capture(x.name) for x in sorted(votes.glob("commit-[0-9]*.nrt")))), b"")],
                        quiet, target=other)) == 7
        play([], journal, target=other, returns=19)

        print(f"Height {height} verified stock proxy seat {proxy}, both quorum replies before EOF, "
              f"restart custody, independently received commit, non-proxy silence, automatic Kura publication, repair, concurrent ownership and eleven refusals.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("peer", "stock", "votes", "endpoint"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    for key, value in vars(args).items():
        setattr(args, key, value.resolve())
    with tempfile.TemporaryDirectory() as directory:
        session(args, Path(directory))
