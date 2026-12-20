"""Run a nonvoting Makoto observer with a pinned checkpoint and an authenticated transport."""

import argparse
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
FRAME_LIMIT = 65535
# The checked observer holds at most 65,535 codeword bytes. A record also
# carries its original metadata, row frame headers and reconstructed payload.
RECORD_LIMIT = 512 * 1024
LAYOUT = ("chunk_size", "data_shards", "parity_shards", "max_payload", "max_chunks")


@dataclass(frozen=True)
class Tip:
    height: int
    block_hash: bytes
    execution_result: bytes


def fixed(text, size):
    if not isinstance(text, str) or len(text) != 2 * size:
        raise ValueError(f"expected {size}-byte hex value in checkpoint")
    value = bytes.fromhex(text)
    if len(value) != size:
        raise ValueError(f"expected {size}-byte hex value in checkpoint")
    return value


def uint(value, width):
    if type(value) is not int or not 0 <= value < 1 << width:
        raise ValueError(f"invalid unsigned {width}-bit checkpoint value")
    return value


class Checkpoint:
    """Historical authority is local input. Each interval ends at an explicit height."""

    def __init__(self, data):
        self.tip = Tip(uint(data["height"], 64), fixed(data["block_hash"], 32),
                       fixed(data["execution_result"], 32))
        self.instance = fixed(data["instance"], 32)
        # No valid historical committee is empty. Escape its one-byte count
        # with zero and an explicit profile only for versioned checkpoints.
        profile = b""
        if "wire_profile" in data:
            version = uint(data["wire_profile"], 8)
            if version != 2:
                raise ValueError(f"unsupported checkpoint wire profile {version}")
            profile = bytes((0, version))
        self.periods = []
        previous = self.tip.height
        for period in data["epochs"]:
            first, last = (uint(period[k], 64) for k in ("first", "last"))
            if first != previous + 1 or last < first:
                raise ValueError("checkpoint authority intervals must be consecutive")
            previous = last
            layout = tuple(uint(period["layout"][k], 32) for k in LAYOUT)
            roster = [(fixed(row["key"], 48), fixed(row["pop"], 96)) for row in period["roster"]]
            ordered = [k for k, _ in roster]
            if (len(roster) not in range(4, 32, 3) or ordered != sorted(set(ordered))):
                raise ValueError("expected an ordered global committee of distinct BLS keys")
            context = struct.pack("<Q", uint(period["epoch"], 64)) + fixed(period["context"], 32)
            suffix = (struct.pack("<5I", *layout) + profile + bytes([len(roster)])
                      + b"".join(k + p for k, p in roster))
            self.periods.append((first, last, context, suffix))
        if not self.periods:
            raise ValueError("checkpoint must supply a historical authority interval")

    def bootstrap(self, tip):
        height = tip.height + 1
        for first, last, context, suffix in self.periods:
            if first <= height <= last:
                return (self.instance + context + struct.pack("<Q", height)
                        + tip.block_hash + tip.execution_result + suffix)
        raise ValueError(f"need authenticated committee and layout at height {height}")


def read_exact(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise EOFError("incomplete transport or history record")
    return data


def read_frame(stream):
    count, = struct.unpack("<I", read_exact(stream, 4))
    if not 40 <= count <= FRAME_LIMIT:
        raise ValueError("peer frame exceeds the checked observer's receive bounds")
    return read_exact(stream, count)


def pack(data):
    return struct.pack("<I", len(data)) + data


def reply(worker):
    line = worker.stdout.readline(FRAME_LIMIT * 4 + 64)
    if not line.endswith(b"\n"):
        rc = worker.poll()
        if not line:
            rc = worker.wait()
        raise ValueError(f"Makoto refused the exchange (exit {rc})")
    return line.rstrip(b"\n").split()


def byte_line(parts, label, limit):
    if not parts or parts[0] != label or not 0 < len(parts) - 1 <= limit:
        raise ValueError("invalid message from Makoto")
    return bytes(map(int, parts[1:]))


@contextmanager
def child(command):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            yield p
        finally:
            with suppress(BrokenPipeError):
                p.stdin.close()
            # Makoto and the transport both accept EOF at their input boundary.
            if p.poll() is None:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.terminate()


class Peer:
    def __init__(self, proc):
        self.proc = proc

    def send(self, request):
        self.proc.stdin.write(pack(request))
        self.proc.stdin.flush()

    def receive(self):
        return read_frame(self.proc.stdout)


def transfer(binary, checkpoint, tip, source):
    """The worker checks the metadata and each requested row before producing a tip."""
    transcript = bytearray()
    with child([binary]) as worker:
        worker.stdin.write(checkpoint.bootstrap(tip))
        worker.stdin.flush()

        def send_request():
            request = byte_line(reply(worker), b"request", 128)
            source.send(request)

        def receive():
            record = pack(source.receive())
            if len(transcript) + len(record) > RECORD_LIMIT:
                raise ValueError("exchange exceeds retained record budget")
            transcript.extend(record)
            worker.stdin.write(record)
            worker.stdin.flush()

        send_request()
        receive()
        message = reply(worker)
        if message == [b"empty"]:
            if worker.wait() != 0:
                raise ValueError("failed empty response verification")
            return None
        if len(message) != 2 or message[0] != b"rows" or not 2 <= int(message[1]) <= 1024:
            raise ValueError("invalid authenticated row count")
        send_request()
        for _ in range(int(message[1])):
            receive()
        body = byte_line(reply(worker), b"body", FRAME_LIMIT)
        receipt = reply(worker)
        if len(receipt) != 66 or receipt[0] != b"certified" or int(receipt[1]) != tip.height + 1:
            raise ValueError("invalid Makoto receipt")
        if worker.wait() != 0:
            raise ValueError("Makoto failed before completing the block")
        end = Tip(tip.height + 1, bytes(map(int, receipt[2:34])), bytes(map(int, receipt[34:])))
        return end, bytes(transcript), body


class Saved:
    def __init__(self, stream):
        self.stream = stream

    def send(self, request):
        # Requests were derived anew from the trusted checkpoint and verified manifest.
        pass

    def receive(self):
        return read_frame(self.stream)


def recover(store, binary, checkpoint):
    """Reverify the original certificates and rows for every locally published block."""
    tip = checkpoint.tip
    for path in sorted(store.glob("*.sync")):
        if path.name != f"{tip.height + 1:020}.sync" or path.is_symlink():
            raise ValueError("gap or unexpected file in local history")
        if path.stat().st_size > RECORD_LIMIT:
            raise ValueError("oversized local record")
        with path.open("rb") as stream:
            verified = transfer(binary, checkpoint, tip, Saved(stream))
            if verified is None:
                raise ValueError("empty local height")
            end, _, body = verified
            if read_exact(stream, len(body)) != body or stream.read(1):
                raise ValueError("stored payload differs from its verified rows")
            tip = end
    return tip


def publish(store, tip, transcript, body):
    """A height becomes visible only after its complete evidence and payload are durable."""
    if len(transcript) + len(body) > RECORD_LIMIT:
        raise ValueError("record exceeds local limit")
    with tempfile.NamedTemporaryFile(dir=store, prefix=".pending-", delete=False) as f:
        pending = Path(f.name)
        try:
            f.write(transcript)
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
            os.link(pending, store / f"{tip.height:020}.sync")
            fd = os.open(store, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            pending.unlink(missing_ok=True)


def run(args):
    checkpoint = Checkpoint(json.loads(args.checkpoint.read_text()))
    store = args.store.resolve()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    through = args.through
    if through is None:
        if not args.follow:
            raise ValueError("supply --through HEIGHT or --follow")
        through = checkpoint.periods[-1][1]
    if not checkpoint.tip.height < through <= checkpoint.periods[-1][1]:
        raise ValueError("requested height outside checkpoint coverage")
    bootstrap = args.transport
    if not bootstrap or bootstrap[0] != "--" or len(bootstrap) < 2:
        raise ValueError("supply -- followed by the transport executable and its arguments")
    with (store / ".writer.lock").open("ab") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        tip = recover(store, args.binary, checkpoint)
        if tip.height > through:
            raise ValueError("local history already extends past the requested height")
        while tip.height < through:
            try:
                with child(bootstrap[1:]) as adapter:
                    peer = Peer(adapter)
                    while tip.height < through:
                        result = transfer(args.binary, checkpoint, tip, peer)
                        if result is None:
                            if not args.follow:
                                raise ValueError(f"peer has no entry at height {tip.height + 1}")
                            time.sleep(1)
                            continue
                        end, transcript, body = result
                        publish(store, end, transcript, body)
                        tip = end
                        print(f"certified height={tip.height} core_hash={tip.block_hash.hex()} "
                              f"result={tip.execution_result.hex()} payload_bytes={len(body)}", flush=True)
            except (BrokenPipeError, EOFError) as exc:
                if not args.follow:
                    raise
                print(f"reconnecting at height {tip.height + 1} ({exc})", file=sys.stderr, flush=True)
                time.sleep(1)
        return tip


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=HERE / "target/debug/iroha3_peer")
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--through", type=int, help="stop at this certified height")
    parser.add_argument("--follow", action="store_true", help="wait and reconnect through the requested height or checkpoint coverage")
    parser.add_argument("transport", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        run(args)
    except (ValueError, KeyError, OSError, EOFError, TypeError) as exc:
        parser.exit(1, f"observer stopped: {exc}\n")


if __name__ == "__main__":
    main()
