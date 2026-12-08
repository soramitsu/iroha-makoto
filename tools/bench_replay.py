#!/usr/bin/env python3
"""Compare certified block replay from one checkpoint between the Rust and Makoto nodes.

This follows `../iroha/tests/interop/makoto/bench_wire_replay.py` and the method in
AGENTS.md: the same capture on the same host, a warm-up run of each, then alternating fresh
processes (the order flips every round), with each run's receipts checked against the Rust
Kura receipts. It also records the host load average before every sample and, through
`/usr/bin/time -l`, the retired instructions and cycles of each process.

The Rust side is the `makoto_peer_checkpoint` example of `iroha_core` reading the capture's
canonical Kura store (`--receipts N`). The Makoto side is `iroha3_peer replay-wire` reading the
same executed block wires, extracted from that store into a temporary directory. Both start
from the signed genesis checkpoint, verify every commit certificate and committee handoff, and
print one receipt (height, block hash, execution result) per height.

`--candidate NAME=PATH` adds further Makoto builds, for example one linked against an integration
candidate of a library; every round then runs each implementation once, in a rotating order.

`--verify-capture` compares one offline Makoto replay with the saved Rust receipts. This mode
needs only the Makoto peer and the capture files.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import statistics
import struct
import subprocess
import tempfile
import time


def stored_block(store, height):
    with (store / "blocks.index").open("rb") as index:
        index.seek((height - 1) * 16)
        offset, length = struct.unpack("<QQ", index.read(16))
    if not 41 < length <= 64 * 1024 * 1024:
        raise AssertionError(f"invalid canonical block size {length}")
    with (store / "blocks.data").open("rb") as blocks:
        blocks.seek(offset)
        block = blocks.read(length)
    if len(block) != length:
        raise AssertionError(f"short block at height {height}")
    return block


def native_receipts(output):
    rows = []
    for line in output.splitlines():
        values = line.split()
        if len(values) != 66 or values[0] != "certified":
            raise AssertionError(f"unexpected Makoto output {line!r}")
        rows.append((int(values[1]), bytes(map(int, values[2:34])).hex(), bytes(map(int, values[34:])).hex()))
    return rows


def rust_receipts(output):
    return [(r["height"], r["core_hash"], r["result"]) for r in json.loads(output)]


COUNTERS = {"instructions retired": "instructions", "cycles elapsed": "cycles",
            "maximum resident set size": "max_rss_bytes"}


def sample(command, parse, expected):
    """Run one fresh process; `/usr/bin/time -l` adds retired instructions and cycles, which
    vary much less with host load than CPU time does."""
    load = os.getloadavg()
    start = resource.getrusage(resource.RUSAGE_CHILDREN)
    begin = time.monotonic()
    run = subprocess.run(["/usr/bin/time", "-l", *[str(c) for c in command]], capture_output=True,
                         text=True, timeout=900, env={**os.environ, "PATH": ""}, check=True)
    wall = time.monotonic() - begin
    finish = resource.getrusage(resource.RUSAGE_CHILDREN)
    if parse(run.stdout) != expected:
        raise AssertionError("receipts differ from the Rust Kura receipts")
    counters = {}
    for line in run.stderr.splitlines():
        fields = line.strip().split(None, 1)
        if len(fields) == 2 and fields[0].isdigit() and fields[1] in COUNTERS:
            counters[COUNTERS[fields[1]]] = int(fields[0])
    return dict(wall_seconds=wall,
                cpu_seconds=finish.ru_utime - start.ru_utime + finish.ru_stime - start.ru_stime,
                user_seconds=finish.ru_utime - start.ru_utime,
                load_1m_before=load[0], load_5m_before=load[1], **counters)


def file_sha256(path):
    with Path(path).open("rb") as original:
        return hashlib.file_digest(original, "sha256").hexdigest()


def summary(runs, key):
    values = sorted(run[key] for run in runs)
    quartiles = statistics.quantiles(values, n=4) if len(values) > 1 else [values[0]] * 3
    return dict(median=statistics.median(values), q1=quartiles[0], q3=quartiles[2],
                min=values[0], max=values[-1])


MEASURES = ("cpu_seconds", "wall_seconds", "instructions", "cycles")


def capture_receipts(capture, through):
    anchor = capture / "checkpoint.json"
    if json.loads(anchor.read_text())["height"] != 1:
        raise AssertionError("the capture checkpoint must be the signed genesis")
    evidence = json.loads((capture / "rust-kura-receipts.json").read_text())
    records = next(iter(evidence.values())) if isinstance(evidence, dict) else evidence
    expected = [(r["height"], r["core_hash"], r["result"]) for r in records if 1 < r["height"] <= through]
    if [height for height, _, _ in expected] != list(range(2, through + 1)):
        raise AssertionError("the Rust receipts must cover the requested heights in order")
    return expected


def extract_wire_archive(store, archive, through):
    size = 0
    for height in range(2, through + 1):
        wire = stored_block(store, height)
        (archive / f"{height}.wire").write_bytes(wire)
        size += len(wire)
    return size


def verify_capture(args):
    expected = capture_receipts(args.capture, args.through)
    with tempfile.TemporaryDirectory(prefix="replay-verify-") as directory:
        archive = Path(directory)
        extract_wire_archive(args.capture / "canonical", archive, args.through)
        command = [args.peer.resolve(), "replay-wire", args.capture / "checkpoint.json", archive, str(args.through)]
        run = subprocess.run(command, capture_output=True, text=True, timeout=900,
                             env={**os.environ, "PATH": ""})
        if run.returncode:
            detail = run.stderr.strip() or run.stdout.strip().split("\n")[-1] or "no diagnostic"
            raise SystemExit(f"Makoto replay failed (exit {run.returncode}): {detail}")
        if native_receipts(run.stdout) != expected:
            raise AssertionError("receipts differ from the Rust Kura receipts")
    print(f"Verified {len(expected)} certified receipts for heights 2 through {args.through}.")


def compare(args):
    anchor = args.capture / "checkpoint.json"
    expected = capture_receipts(args.capture, args.through)
    candidates = dict(args.candidate)
    names = ["rust", "makoto", *candidates]
    results = {name: [] for name in names}
    with tempfile.TemporaryDirectory(prefix="replay-bench-") as directory:
        archive = Path(directory)
        size = extract_wire_archive(args.capture / "canonical", archive, args.through)
        commands = {
            "rust": ([args.rust, "--genesis", args.capture / "genesis.signed.nrt", "--genesis-hash",
                      args.genesis_hash, "--chain-id", args.chain, "--store", args.capture / "canonical",
                      "--receipts", args.through], rust_receipts),
            "makoto": ([args.peer, "replay-wire", anchor, archive, args.through], native_receipts),
        }
        for name, path in candidates.items():
            commands[name] = ([path, "replay-wire", anchor, archive, args.through], native_receipts)
        for name in names:
            sample(*commands[name], expected)
        for round_no in range(args.samples):
            # Rotate so that each implementation takes each position equally often.
            shift = round_no % len(names)
            for name in names[shift:] + names[:shift]:
                results[name].append(sample(*commands[name], expected))
            if args.progress:
                print(f"round {round_no + 1}/{args.samples} load {os.getloadavg()[0]:.0f}", flush=True)
    loads = [run["load_1m_before"] for runs in results.values() for run in runs]
    return dict(
        platform=platform.platform(), machine=platform.machine(), cpu_count=os.cpu_count(),
        started_load=loads[0], load_1m=dict(median=statistics.median(loads), min=min(loads), max=max(loads)),
        blocks=len(expected), through=args.through, executed_wire_bytes=size,
        capture=str(args.capture), pinned_genesis_hash=args.genesis_hash,
        checkpoint_sha256=file_sha256(anchor),
        rust=dict(path=str(args.rust), sha256=file_sha256(args.rust),
                  **{key: summary(results["rust"], key) for key in MEASURES}),
        makoto=dict(path=str(args.peer), sha256=file_sha256(args.peer),
                    **{key: summary(results["makoto"], key) for key in MEASURES}),
        candidates={name: dict(path=str(path), sha256=file_sha256(path),
                               **{key: summary(results[name], key) for key in MEASURES})
                    for name, path in candidates.items()},
        samples=args.samples, runs=results)


def candidate(text):
    name, _, path = text.partition("=")
    if not name or not path or name in ("rust", "makoto"):
        raise argparse.ArgumentTypeError("expected NAME=PATH with a name other than rust or makoto")
    return name, Path(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--through", type=int, required=True)
    parser.add_argument("--verify-capture", action="store_true", help="verify against the saved receipts without timing")
    parser.add_argument("--rust", type=Path, help="Rust checkpoint exporter, required for benchmarking")
    parser.add_argument("--chain", help="chain ID, required for benchmarking")
    parser.add_argument("--genesis-hash", help="signed genesis hash, required for benchmarking")
    parser.add_argument("--candidate", action="append", default=[], type=candidate, metavar="NAME=PATH",
                        help="another Makoto peer build to measure in the same rounds")
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--out", type=Path, help="also write the JSON result here")
    parser.add_argument("--progress", action="store_true")
    args = parser.parse_args()
    if args.verify_capture:
        if args.through < 2:
            parser.error("--verify-capture requires --through to be at least 2")
        verify_capture(args)
        return
    if args.rust is None or args.chain is None or args.genesis_hash is None:
        parser.error("benchmarking requires --rust, --chain, and --genesis-hash")
    if args.samples < 1:
        parser.error("at least one sample is required")
    result = compare(args)
    text = json.dumps(result, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
    measured = {"rust": result["rust"], "makoto": result["makoto"], **result["candidates"]}
    print(json.dumps(dict(blocks=result["blocks"], samples=result["samples"], load_1m=result["load_1m"],
                          medians={name: {key: value[key]["median"] for key in MEASURES}
                                   for name, value in measured.items()}), indent=2))


if __name__ == "__main__":
    main()
