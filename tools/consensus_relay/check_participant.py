#!/usr/bin/env python3
"""Relay current signed Sumeragi messages between one stock voting Core and three independent Makoto seats."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile

from check import bootstrap
from tamper_replay import varint


def packet(link, data):
    link.sendall(struct.pack("<I", len(data)) + data)


def exact(link, size):
    data = bytearray()
    while len(data) < size:
        piece = link.recv(size - len(data))
        if not piece:
            raise EOFError(f"closed during {size} byte frame")
        data.extend(piece)
    return bytes(data)


def receive(link, limit=512):
    size, = struct.unpack("<I", exact(link, 4))
    assert size <= limit
    return exact(link, size)


def world(bank):
    # The tenth compact field carries the complete canonical World.
    i = 40
    for _ in range(10):
        size, start = varint(bank, i)
        i = start + size
    return bank[start:i]


def one_height(args, height, work, stores, links, anchor, actors, run):
    source = args.stock if height == 2 else args.stock / f"fresh-height-{height}"
    proposal = json.loads((source / "fresh-proposal/manifest.json").read_text())
    leader, elected = proposal["leader"], set(proposal["set_a"])
    assert leader in elected
    draft, output = work / f"application-{height}", work / f"authored-{height}"
    draft.mkdir()
    output.mkdir()
    shutil.copyfile(source / "block.nrt", draft / "block.nrt")
    if leader == 3:
        body = (draft / "block.nrt").read_bytes()
        packet(links[3], body)
        message = receive(links[3], 16 << 20)
        (output / "proposal-message.nrt").write_bytes(message)
        (output / "block.nrt").write_bytes(body)
    else:
        base = stores[leader]
        subprocess.run([args.peer, "author-round", *anchor, base / "archive", draft,
                        base / "records", base / "id", str(leader), output], check=True, timeout=180)
        message = (output / "proposal-message.nrt").read_bytes()
        body = (output / "block.nrt").read_bytes()
    assert message == (source / "fresh-proposal/message.nrt").read_bytes()
    for i, link in links.items():
        if i == leader == 3:
            continue
        packet(link, message)
        packet(link, body)
    prepares = {i: receive(link) for i, link in links.items()}
    assert {i for i, vote in prepares.items() if vote} == elected
    print("Prepared", height, sorted(elected), flush=True)

    def restart(seat, phase):
        child, link = actors[seat]
        child.kill()
        child.wait(timeout=15)
        link.close()
        actors[seat] = follower(run, args, work, stores[seat], seat, anchor, height, phase)
        links[seat] = actors[seat][1]
        return links[seat]

    if not args.continuous:
        # Reopen a signed Prepare across an abrupt interruption. The current
        # elected leader must also preserve its durable authorship.
        restarted = leader if leader != 3 else min(elected - {3})
        link = restart(restarted, "prepared")
        packet(link, message)
        packet(link, body)
        assert receive(link) == prepares[restarted]
    for seat in elected - {3}:
        for i in sorted(elected):
            packet(links[seat], prepares[i])
    authorizations = [receive(links[i]) for i in elected - {3}]
    assert len(set(authorizations)) == 1
    (work / f"prepare-{height}.nrt").write_bytes(authorizations[0])
    if 3 in elected:
        packet(links[3], authorizations[0])
        for voter in sorted(elected - {3}):
            packet(links[3], prepares[voter])
    commits = {i: receive(links[i]) for i in elected}
    print("Locked", height, sorted(commits), flush=True)
    if not args.continuous:
        # A locked signer resumes only Commit on the independently validated
        # subject. Its old Prepare is never reissued after the lock.
        seat = min(elected - {restarted, 3})
        link = restart(seat, "locked")
        for data in (authorizations[0], message, body):
            packet(link, data)
        assert receive(link) == authorizations[0]
        assert receive(link) == commits[seat]
    for i in stores:
        for voter in sorted(elected):
            packet(links[i], commits[voter])
    certified = {i: receive(links[i]) for i in stores}
    assert len(set(certified.values())) == 1
    (work / f"commit-{height}.nrt").write_bytes(certified[0])
    packet(links[3], certified[0])
    for voter in sorted(elected - {3}):
        packet(links[3], commits[voter])
    assert receive(links[3]) == certified[0]
    rust = work / "rust"
    wire = (rust / f"{height}.wire").read_bytes()
    state = (rust / f"{height}.world.nrt").read_bytes()
    assert state == (source / "closing.nrt").read_bytes()
    expected_wire = source / ("fresh-proposal/certified.wire" if height == 2 else f"{height}.wire")
    assert wire == expected_wire.read_bytes()
    digest = json.loads((source / "manifest.json").read_text())["result"]
    for base in stores.values():
        archive = base / "archive"
        assert (archive / f"{height}.wire").read_bytes() == wire
        assert world((archive / f"{digest}.state").read_bytes()) == state
    print(f"Height {height} matched both phase quorums, all four Kura blocks and all {len(state)} World bytes.", flush=True)


def launch(stack, work, name, command):
    log = stack.enter_context((work / (name + ".log")).open("w+"))
    child = subprocess.Popen(command, cwd=work, stdout=subprocess.PIPE, stderr=log, text=True)

    def close():
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=15)
        child.stdout.close()

    stack.callback(close)
    return child


def follower(stack, args, work, base, seat, anchor, through, phase="fresh"):
    listener = stack.enter_context(socket.socket())
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(60)
    child = launch(stack, work, f"seat-{seat}-{through}-{phase}", [
        args.peer, "participate", *anchor, base / "archive", base / "records", base / "id", str(seat),
        str(listener.getsockname()[1]), str(through)])
    link = stack.enter_context(listener.accept()[0])
    link.settimeout(180)
    return child, link


def install(args, base, seat):
    template = args.custody / f"genesis-seat-{seat}"
    shutil.copytree(template / "records", base / "records")
    shutil.copyfile(template / "id", base / "id")
    (base / "records/proposal.body").unlink(missing_ok=True)
    assert next((base / "records").glob("*/*.record")).read_bytes() == (template / "initial.record").read_bytes()
    (base / "archive").mkdir()
    return base


def rust_actor(stack, args, work, through):
    stock = launch(stack, work, "rust", [args.participant, work / "rust", "--participant", str(through)])
    line = stock.stdout.readline()
    assert line.startswith("READY "), (line, (work / "rust.log").read_text()[-800:])
    link = stack.enter_context(socket.create_connection(("127.0.0.1", int(line.split()[1])), timeout=180))
    return stock, link


def refused(link):
    try:
        assert link.recv(1) == b""
    except ConnectionResetError:
        pass


def controls(args, work, anchor):
    fresh = args.stock / "fresh-proposal"
    original = (work / "authored-2/proposal-message.nrt").read_bytes()
    body = (work / "authored-2/block.nrt").read_bytes()
    for case, message, payload, diagnostic in (
        ("signature", (fresh / "bad-signature.nrt").read_bytes(), None, "invalid elected proposal"),
        ("leader", (fresh / "wrong-leader.nrt").read_bytes(), None, "invalid elected proposal"),
        ("availability", original, body[:-1] + bytes([body[-1] ^ 1]), "invalid availability"),
        ("wrong-phase", original, body, "QC for a different cut"),
        ("duplicate", original, body, "invalid voting quorum"),
    ):
        root = work / case
        base = install(args, root / "seat", 1)
        with ExitStack() as stack:
            stock, rust = rust_actor(stack, args, root, 2)
            native, link = follower(stack, args, root, base, 1, anchor, 2)
            for target in (rust, link):
                packet(target, message)
                if payload is not None:
                    packet(target, payload)
            if case == "duplicate":
                assert receive(rust)
                vote = receive(link)
                assert vote
                before = next((base / "records").glob("*/*.record")).read_bytes()
                packet(rust, (work / "prepare-2.nrt").read_bytes())
                for target in (rust, link):
                    packet(target, vote)
                    packet(target, vote)
            elif case == "wrong-phase":
                # Both implementations accept the proposal and release their Prepare.
                # A real CommitQC on that subject cannot authorize the next signature.
                assert receive(rust) and receive(link)
                wrong = (work / "commit-2.nrt").read_bytes()
                packet(rust, wrong)
                native.kill()
                native.wait(timeout=15)
                link.close()
                before = next((base / "records").glob("*/*.record")).read_bytes()
                native, link = follower(stack, args, root, base, 1, anchor, 2, "wrong-phase")
                for value in (wrong, original, body):
                    packet(link, value)
            else:
                before = (args.custody / "genesis-seat-1/initial.record").read_bytes()
            refused(rust)
            refused(link)
            assert stock.wait(timeout=40) != 0
            assert diagnostic in (root / "rust.log").read_text(), (root / "rust.log").read_text()[-800:]
            assert native.wait(timeout=40) == 19
            assert next((base / "records").glob("*/*.record")).read_bytes() == before
            assert not (base / "archive/2.wire").exists()
            assert not (root / "rust/2.wire").exists()
            print(f"Both implementations refused {case} before the next release or publication.", flush=True)


def compare(args, work):
    inputs, cp = work / "genesis", work / "checkpoint.json"
    bootstrap(args.stock, inputs, cp)
    for path in inputs.iterdir():
        if path.name not in ("parent.wire", "genesis-amx.bare"):
            path.unlink()
    anchor = [inputs, cp, "genesis"]
    stores = {i: install(args, work / f"seat-{i}", i) for i in range(3)}
    with ExitStack() as stack:
        stock, rust = rust_actor(stack, args, work, args.through)
        for first, through in ([(2, args.through)] if args.continuous else [(h, h) for h in range(2, args.through + 1)]):
            with ExitStack() as run:
                actors = {i: follower(run, args, work, base, i, anchor, through) for i, base in stores.items()}
                links = {i: actor[1] for i, actor in actors.items()} | {3: rust}
                for height in range(first, through + 1):
                    one_height(args, height, work, stores, links, anchor, actors, run)
                for child, _ in actors.values():
                    assert child.wait(timeout=40) == 0
        assert stock.wait(timeout=40) == 0
    if not args.continuous:
        controls(args, work, anchor)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("peer", "stock", "participant", "custody"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--through", type=int, choices=range(2, 7), default=6)
    parser.add_argument("--continuous", action="store_true")
    args = parser.parse_args()
    if args.work:
        args.work.mkdir()
        compare(args, args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="mixed-voters-") as tmp:
            compare(args, Path(tmp))
