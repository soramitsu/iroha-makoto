#!/usr/bin/env python3
r"""Compare finality replay on pinned, signed C10 histories in fresh processes.

Use a clean Iroha worktree at 6ef3b4ea431dc3a96ddf963e3d4613103e1d15b4.
For d98718889689e05e51724d78e6779f44114c66f3, pass that full hash with
--rust-revision and use a separate target directory and report file.
Set PEER to the native peer built as in docs/CONFORMANCE.md.

    ulimit -s hard
    python3 -B tools/benchmark_current_replay.py --rust /path/to/iroha \
        --target-dir target/benchmark-rust --peer "$PEER" --out target/replay.json

Build the Rust model with the workspace release profile. Before sampling,
both peers must produce all expected receipts and stop before a damaged tip.
The same numbered carrier files are supplied to both peers. The signed C10
transactions have already executed. This measures observer replay.

Successor time includes the entire Makoto replay-wire process and checkpoint
load. The Rust verifier has no matching command for opening a Makoto H1
checkpoint. Its adapter starts the successor timer after H1 verification and
stops after flushing the receipts. This gives Rust the startup advantage.

By default the end-to-end times include both Makoto commands (initialize a
checkpoint with genesis-anchor-current, then replay-wire) and one complete
Rust process. Pass --issued-replay to measure one replay-genesis-current
process from H1 instead, while retaining the checkpoint-based successor
measurement. Both bind H1 to independent pins. Makoto verifies the issuer
and takes a trusted genesis result, while Rust opens the result-only carrier.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
from statistics import median
import subprocess
import tempfile
import time

from bench_replay import file_sha256, native_receipts, summary
import check_current_certified as certified
import check_current_owner_balance as balance
from check_current_outputs import core_hash
from check_current_targets import directory

RUST_REVISIONS = (
    "6ef3b4ea431dc3a96ddf963e3d4613103e1d15b4",
    "d98718889689e05e51724d78e6779f44114c66f3",
)
ADAPTER = Path(__file__).resolve().with_name("first_release_receipts.rs")
CASES = {
    "role-switch": "39450e1f9abfa0a42cc25d359fdb28bf47b7e5b1084c58425aaf5b040adb12b6",
    "sponsor-reopen": "b27b055674ebf4f01fc327897eb1c9063dfac72c799f109712589164c36a3df3",
}


def build_rust(rust, target, jobs, revision):
    """Keep the test-only adapter and release model in a private Cargo target."""
    if not (rust / "Cargo.toml").exists():
        raise ValueError("missing Rust workspace")
    # The linked worktree can contain additional example-only changes.
    check = ["git", "diff", "--exit-code", "--quiet", revision, "--", ".", ":(exclude)crates/iroha_core/examples"]
    subprocess.run(check, cwd=rust, check=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("CARGO_PROFILE_RELEASE_")}
    env.update(CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0", RUSTC_WRAPPER="")
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS"):
        env.pop(key, None)
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline", "-p", "iroha_data_model",
                    "-j", str(jobs)], cwd=rust, env=env, check=True)
    release = target / "release"
    model = release / "libiroha_data_model.rlib"
    binary = target / "replay-verifier"
    flags = ["--cfg", "makoto_replay_timing", "-C", "opt-level=3", "--extern", f"iroha_data_model={model}",
             "-L", f"dependency={release / 'deps'}"]
    for path in sorted((release / "build").glob("*/out")):
        flags.extend(["-L", f"native={path}"])
    subprocess.run(["rustc", "--edition=2024", *flags, ADAPTER, "-o", binary], cwd=rust, check=True)
    rustc = subprocess.check_output(["rustc", "-Vv"], cwd=rust, text=True)
    subprocess.run(check, cwd=rust, check=True)
    return binary, dict(revision=revision, rustc=rustc, profile="release",
                        model_sha256=file_sha256(model), adapter_sha256=file_sha256(ADAPTER),
                        binary_sha256=file_sha256(binary), lock_sha256=file_sha256(rust / "Cargo.lock"))


def carriers(case, root):
    archive = case.bundle.read_bytes()
    if hashlib.sha256(archive).hexdigest() != CASES[case.guest.removeprefix(balance.BASE + "-")]:
        raise AssertionError("unexpected fixture revision")
    files = case.unpack(archive)
    cases, _, _ = balance.validate(files, case)
    digest, network, initial = case.genesis_pins
    if hashlib.sha256(files["genesis.wire"]).hexdigest() != digest:
        raise AssertionError("unrecognized signed genesis")
    expected = []
    for h in case.heights:
        manifest, data = cases[h]
        (root / f"{h - 1}.wire").write_bytes(data["parent.wire"])
        opening = json.loads(data["opening.json"])
        core = core_hash(data["core-header.nrt"], data["block.nrt"], opening, h)
        if h == 2 and (manifest["network_id"], opening["parent_result"]) != (network, initial):
            raise AssertionError("wrong genesis checkpoint")
        expected.append((h, core, manifest["result"]))
    tip = case.heights[-1]
    (root / f"{tip}.wire").write_bytes(files[directory(tip) + f"{tip}.wire"])
    return expected


def timed(command, code=0):
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic_ns()
    result = subprocess.run(command, capture_output=True, text=True, env={**os.environ, "PATH": ""}, timeout=600)
    elapsed = (time.monotonic_ns() - start) / 1e9
    end = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (end.ru_utime - usage.ru_utime) + (end.ru_stime - usage.ru_stime)
    if result.returncode != code:
        raise AssertionError(f"{command} returned {result.returncode}, expected {code}\n{result.stderr}")
    return result, cpu, elapsed


def compare(case, root, rust, peer, samples, issued_replay=False):
    expected = carriers(case, root)
    last = case.heights[-1]
    _, network, initial = case.genesis_pins
    h1 = root / "1.wire"
    hashes = [file_sha256(root / f"{h}.wire") for h in range(1, last + 1)]
    genesis = (1, network, initial)
    rust_command = [rust, root, certified.CHAIN, network, str(last), "--include-genesis"]
    issued = [peer, "replay-genesis-current", h1, root, hashes[0], initial,
              certified.CHAIN, certified.ISSUER, str(last)]

    def trial(name, reject=False):
        load = os.getloadavg()
        if name == "makoto":
            with tempfile.TemporaryDirectory(dir=root) as temp:
                anchor = Path(temp) / "checkpoint.json"
                _, setup_cpu, setup_wall = timed([peer, "genesis-anchor-current", h1, hashes[0], initial, temp,
                                                  certified.CHAIN, certified.ISSUER])
                record = json.loads(anchor.read_bytes())
                if (record["height"], record["block_hash"], record["execution_result"]) != genesis or (
                        record["wire_profile"], record["genesis_hash"]) != (2, network):
                    raise AssertionError("wrong derived H1 anchor")
                process, cpu, wall = timed([peer, "replay-wire", anchor, root, str(last)], 19 if reject else 0)
            rows = native_receipts(process.stdout)
            if issued_replay:
                full, outer_cpu, outer_wall = timed(issued, 19 if reject else 0)
                if native_receipts(full.stdout) != [genesis, *rows]:
                    raise AssertionError(f"genesis replay differs from checkpoint replay at {case.guest}")
            else:
                outer_cpu, outer_wall = cpu + setup_cpu, wall + setup_wall
        else:
            process, outer_cpu, outer_wall = timed(rust_command, 1 if reject else 0)
            rows = [(int(h), block, result) for h, block, result in
                    (line.split() for line in process.stdout.splitlines())]
            if rows.pop(0) != genesis:
                raise AssertionError("wrong Rust H1 receipt")
            if not reject:
                tag, ns, micros = process.stderr.strip().split()
                if tag != "successors":
                    raise AssertionError("missing Rust successor timing")
                cpu, wall = int(micros) / 1e6, int(ns) / 1e9
                if not (0 < cpu <= outer_cpu + 1e-4 and 0 < wall <= outer_wall):
                    raise AssertionError("inconsistent Rust process clocks")
        if rows != (expected[:-1] if reject else expected):
            raise AssertionError(f"{name} finality receipts differ at {case.guest}")
        if not reject:
            return dict(cpu_seconds=cpu, wall_seconds=wall, full_cpu_seconds=outer_cpu,
                        full_wall_seconds=outer_wall, load=load)

    order = ("rust", "makoto")
    for name in order:
        trial(name)
    path = root / f"{last}.wire"
    original = path.read_bytes()
    faults = []
    try:
        for fault, damaged in certified.damaged(original):
            if fault in ("commit signature", "availability signature"):
                path.write_bytes(damaged)
                for name in order:
                    trial(name, reject=True)
                faults.append(fault)
    finally:
        path.write_bytes(original)
    if len(faults) != 2:
        raise AssertionError("missing certificate corruption checks")
    runs = {name: [] for name in order}
    for i in range(samples):
        for name in (order if i % 2 == 0 else order[::-1]):
            runs[name].append(trial(name))
        print(f"{case.guest} round {i + 1}/{samples} at load {os.getloadavg()[0]:.1f}", flush=True)
    if hashes != [file_sha256(root / f"{h}.wire") for h in range(1, last + 1)]:
        raise AssertionError("signed carriers changed during measurement")
    report = dict(case=case.guest, exporter_revision=case.revision, archive_sha256=file_sha256(case.bundle),
                  wire_sha256=hashes, genesis=genesis, receipts=expected, damaged_tips=faults, runs=runs)
    if samples:
        loads = [r["load"][0] for observations in runs.values() for r in observations]
        report["load_1m"] = dict(min=min(loads), median=median(loads), max=max(loads))
        report["summary"] = {name: {metric: summary(observations, metric)
                                     for metric in observations[0] if metric != "load"}
                             for name, observations in runs.items()}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=Path, help="Iroha Git checkout at the pinned revision")
    parser.add_argument("--rust-revision", choices=RUST_REVISIONS, default=RUST_REVISIONS[0])
    parser.add_argument("--target-dir", required=True, type=Path, help="private Cargo output directory")
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--peer-kind", choices=("checked", "release"), default="checked")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--case", choices=CASES, action="append")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--issued-replay", action="store_true",
                        help="time the full Makoto replay in one replay-genesis-current process")
    args = parser.parse_args()
    if args.samples < 30 or args.jobs < 1:
        parser.error("use at least 30 samples and one build job")
    peer = args.peer.resolve(strict=True)
    target = args.target_dir.resolve()
    binary, rust = build_rust(args.rust.resolve(), target, args.jobs, args.rust_revision)
    samples = 0 if args.preflight_only else args.samples
    full = ["replay-genesis-current"] if args.issued_replay else ["genesis-anchor-current", "replay-wire"]
    report = dict(platform=platform.platform(), machine=platform.machine(), cpu_count=os.cpu_count(),
                  samples=samples, rust=rust, peer=dict(kind=args.peer_kind, sha256=file_sha256(peer)),
                  makoto_full_commands=full,
                  order="alternate Rust-first and Makoto-first rounds", cases=[])
    for suffix in args.case or CASES:
        case = balance.SCENARIOS[balance.BASE + "-" + suffix]
        with tempfile.TemporaryDirectory(prefix="replay-", dir=target) as tmp:
            row = compare(case, Path(tmp), binary, peer, samples, args.issued_replay)
        if file_sha256(peer) != report["peer"]["sha256"] or file_sha256(binary) != rust["binary_sha256"]:
            raise AssertionError("executable changed during measurement")
        report["cases"].append(row)
        args.out.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({k: v for k, v in row.items() if k in ("case", "summary", "load_1m")}), flush=True)


if __name__ == "__main__":
    main()
