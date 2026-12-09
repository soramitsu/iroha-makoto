"""Reassemble paid applications from separate Rust SignedTransactions and compare bytes and State results."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap
from check_instruction_world import require_refusal
from tamper_replay import Block

sys.path.insert(0, str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission"))
from compare import compile_reference


def peer_at_fixture_clock(package, kamotsu, peer=ROOT / "bins/iroha3_peer", libraries=ROOT / "libraries"):
    shutil.copytree(peer / "src", package / "src")
    relative = os.path.relpath(libraries, package)
    (package / "Kamotsu.toml").write_text((peer / "Kamotsu.toml").read_text().replace("../../libraries/", relative + "/"))
    source = package / "src/draft_proposal.mkt"
    text = source.read_text()
    original = "let clock = os_unix_time_ms();"
    assert text.count(original) == 1
    # Replace only the wallclock device for deterministic replay of signed inputs with TTLs.
    injected = """let tick = b"clock.bin";
        let mut millis = [0u8; 8];
        let got = evidence_io::read_named(2, 0, &tick, &mut millis);
        if got != Some(8) { return None; }
        let clock: i64 = match payload::read_word(&millis, 0, 8, 8) {
            Some(v) => v.value as i64, None => { return None; }
        };"""
    source.write_text(text.replace(original, injected))
    subprocess.run([kamotsu, "--package", package, "build"], check=True)
    return package / "target/debug/iroha3_peer"


def check(peer, reference, fixtures, work):
    genesis = work / "genesis"
    checkpoint = work / "genesis.json"
    first, _ = bootstrap(fixtures, genesis, checkpoint)
    archive = work / "committed"
    archive.mkdir()
    clock = genesis / "clock.bin"
    anchor = [genesis, checkpoint, first["opening_root"]]
    def run(command, *argv):
        return subprocess.run([peer, command, *anchor, *argv], capture_output=True, text=True, timeout=300,
                              env={**os.environ, "PATH": ""}, cwd=work)

    for height in range(2, 7):
        source = fixtures if height == 2 else fixtures / f"fresh-height-{height}"
        original = source / "fresh-proposal"
        queue = work / f"transactions-{height}"
        queue.mkdir()
        timestamp = int(subprocess.check_output([reference, original / "payload.nrt", queue]))
        txs = sorted(queue.glob("*.nrt"))
        assert 1 <= len(txs) <= 2
        out = work / f"built-{height}"
        out.mkdir()
        (genesis / "block.nrt").unlink(missing_ok=True)
        (genesis / "proposal-message.nrt").unlink(missing_ok=True)
        def build(*items):
            return run("build-round", archive, str(height), out, *items)
        if height == 2:
            clock.write_bytes(struct.pack("<Q", timestamp-1))
            require_refusal(build(*txs), "worker clock below the signed-input floor")
            clock.write_bytes(struct.pack("<Q", timestamp+60_001))
            require_refusal(build(*txs), "expired paid input")
            clock.write_bytes(struct.pack("<Q", timestamp))
            require_refusal(build(txs[0], txs[0]), "already-selected signed intent")
            assert not list(out.iterdir())
        clock.write_bytes(struct.pack("<Q", timestamp))
        result = build(*txs)
        if result.returncode:
            raise AssertionError(f"H{height} build failed with {result.returncode}: {result.stderr}")
        body = (out / "block.nrt").read_bytes()
        expected = (original / "payload.nrt").read_bytes()
        assert body == expected, (height, len(body), len(expected), next((i for i,(a,b) in enumerate(zip(body, expected)) if a != b), None))
        assert (out / "result.bin").read_bytes().hex() == json.loads((source / "manifest.json").read_bytes())["result"]
        if height == 3:
            clock.write_bytes(struct.pack("<Q", timestamp + 1))
            (out / "result.bin").unlink()
            build(*txs).check_returncode()
            assert (out / "block.nrt").read_bytes() == body
            require_refusal(build(*reversed(txs)), "retained builder input order changed")
            clock.write_bytes(struct.pack("<Q", timestamp + 60_001))
            require_refusal(build(*txs), "retained signed inputs expired")
            clock.write_bytes(struct.pack("<Q", timestamp - 1))
            require_refusal(build(*txs), "clock rewound below the original application")
        # Keep the genuine signed proposal as the follower's independent reference.
        carrier = original / "certified.wire" if height == 2 else source / f"{height}.wire"
        qc = work / f"qc-{height}.nrt"
        qc.write_bytes(Block(carrier.read_bytes()).qc)
        if height == 2:
            (genesis / "block.nrt").write_bytes(body)
            shutil.copyfile(original / "message.nrt", genesis / "proposal-message.nrt")
            committed = run("finalize-round", qc, archive)
        else:
            shutil.copyfile(original / "message.nrt", out / "proposal-message.nrt")
            committed = run("finalize-next-round", archive, out, qc, archive)
        committed.check_returncode()
        assert (archive / f"{height}.wire").read_bytes() == carrier.read_bytes()
        print(f"H{height}: {len(txs)} original signed inputs, {len(body)} application bytes and full R match Rust.", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("fixtures", "core", "iroha"):
        p.add_argument("--" + arg, required=True, type=Path)
    p.add_argument("--kamotsu", type=Path, default=ROOT / ".toolchain/target-observer/release/kamotsu")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="queue-round-", dir=ROOT / ".toolchain") as tmp:
        work = Path(tmp)
        reference = work / "native-txs"
        compile_reference(args.core.resolve(), args.iroha.resolve(), reference, HERE / "reference.rs")
        peer = peer_at_fixture_clock(work / "peer", args.kamotsu.resolve())
        check(peer, reference, args.fixtures.resolve(), work)
