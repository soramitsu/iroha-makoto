#!/usr/bin/env python3
"""Compare authenticated relay replay with one stock Rust loopback capture endpoint."""
import argparse
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap
from tamper_replay import crc64, varint


def record(path, traffic):
    payload = path.read_bytes()
    return struct.pack("<BI", traffic, len(payload)) + payload


def stream(captures, names, proposal="proposal.nrt", qc="commit-packet.nrt", traffic=2):
    return (record(captures / proposal, traffic)
            + bytes([len(names)])
            + b"".join(record(captures / name, 0) for name in names)
            + record(captures / qc, 0))


def cases(args, work):
    source = args.stock
    inputs = work / "inputs"
    checkpoint = work / "genesis.json"
    initial, _ = bootstrap(source, inputs, checkpoint)
    genesis = [inputs, checkpoint, initial["opening_root"]]
    archive = work / "committed"
    archive.mkdir()
    for height in (2, 3):
        original = source if height == 2 else source / "fresh-height-3"
        case = json.loads((original / "fresh-proposal/manifest.json").read_text())
        sender = case["leader"]
        recipient = (sender + 1) % 4
        votes = work / f"votes-{height}"
        captures = work / f"records-{height}"
        subprocess.run([args.votes, original, votes], check=True)
        subprocess.run([args.endpoint, "export", original, votes, captures,
                        str(sender), str(recipient)], check=True)
        signed = bytearray((captures / "proposal.nrt").read_bytes())
        pos = 40
        for _ in range(3):
            width, start = varint(signed, pos)
            pos = start + width
        width, start = varint(signed, pos)
        assert width == 104 and int.from_bytes(signed[start:start + 8], "little") == 96
        assert int.from_bytes(signed[31:39], "little") == crc64(signed[40:])
        signed[start + 8] ^= 1
        signed[31:39] = crc64(signed[40:]).to_bytes(8, "little")
        (captures / "bad-origin.nrt").write_bytes(signed)
        if height == 2:
            opening = genesis
            command = "replay-round-relays"
        else:
            next_inputs = work / "next"
            next_inputs.mkdir()
            shutil.copyfile(original / "block.nrt", next_inputs / "block.nrt")
            shutil.copyfile(original / "fresh-proposal/message.nrt", next_inputs / "proposal-message.nrt")
            opening = [*genesis, archive, next_inputs]
            command = "replay-next-relays"
        prefix = [args.peer, command, *opening]
        cli = [*prefix, str(sender), str(recipient)]

        def refuse(data, cmd=cli):
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(0.2)
                stop = threading.Event()
                answer = bytearray()

                def serve():
                    while not stop.is_set():
                        try:
                            connection, _ = listener.accept()
                        except TimeoutError:
                            continue
                        with connection:
                            connection.settimeout(5)
                            try:
                                connection.sendall(data)
                                connection.shutdown(socket.SHUT_WR)
                                while chunk := connection.recv(512):
                                    answer.extend(chunk)
                            except (ConnectionResetError, BrokenPipeError):
                                pass
                        return

                thread = threading.Thread(target=serve)
                thread.start()
                try:
                    result = subprocess.run([*cmd, str(listener.getsockname()[1])],
                                            capture_output=True, timeout=60)
                finally:
                    stop.set()
                    thread.join()
                assert result.returncode != 0 and not result.stdout and not answer, (cmd, result.returncode)

        for phase in ("prepare", "commit"):
            selected = sorted(p.name for p in votes.glob(f"{phase}-[0-9]*.nrt"))
            assert len(selected) == 3
            target = f"{phase}-packet.nrt"
            data = stream(captures, selected, qc=target)
            transmitted = work / f"{height}-{phase}.bin"
            transmitted.write_bytes(data)
            with subprocess.Popen([args.endpoint, "serve", transmitted, votes / target],
                                  stdout=subprocess.PIPE, text=True) as rust:
                port = int(rust.stdout.readline())
                native = subprocess.run([*cli, str(port)], capture_output=True, timeout=60)
                assert native.returncode == 0, (height, phase, native.returncode, native.stderr)
                assert rust.wait(timeout=60) == 0
            refuse(stream(captures, selected[:2], qc=target))
            refuse(stream(captures, [selected[0], selected[0], selected[1]], qc=target))
            refuse(stream(captures, [*selected[:-1], "other-" + selected[-1]], qc=target))
            refuse(stream(captures, selected, qc="other-" + target))
            refuse(stream(captures, selected, proposal="unsigned-proposal.nrt", qc=target))
            refuse(stream(captures, selected, proposal="bad-origin.nrt", qc=target))
            refuse(stream(captures, selected, proposal="broadcast-proposal.nrt", qc=target))
            refuse(stream(captures, selected, proposal="bad-proposal.nrt", qc=target))
            refuse(stream(captures, selected, traffic=0, qc=target))
            refuse(data, [*prefix, str(recipient), str(sender)])
            refuse(data, [*prefix, str(sender), "30"])
            refuse(data + b"\x00")
            refuse(data[:-1])
        result = subprocess.run([args.peer, "finalize-round" if height == 2 else "finalize-next-round",
                                 *opening, votes / "commit-packet.nrt", archive], capture_output=True)
        assert result.returncode == 0, (result.returncode, result.stderr)
        assert (archive / f"{height}.wire").read_bytes() == (original / f"{height}.wire").read_bytes()
        print(f"Height {height} matched 2 stock loopback QC responses and 26 refused captures.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--stock", type=Path, required=True)
    parser.add_argument("--votes", type=Path, required=True, help="tools/timeout_round/reference.rs executable")
    parser.add_argument("--endpoint", type=Path, required=True, help="stock makoto_signed_relay_capture example")
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    with tempfile.TemporaryDirectory() as tmp:
        cases(args, Path(tmp))
