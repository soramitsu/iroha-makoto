"""Compare a wall-clock Makoto build and its published State against the original Rust worker."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_certified_world import bank_fields
from check_initial_round import bootstrap
from tamper_replay import Block


def check(peer, oracle, fixtures, custody, work, count, refusal):
    opening, checkpoint = work / "genesis", work / "genesis.json"
    case, _ = bootstrap(fixtures, opening, checkpoint)
    anchor = [opening, checkpoint, case["opening_root"]]
    archive = work / "committed"
    archive.mkdir()
    exchange = work / "live"
    exchange.mkdir()
    # No application or proposal from the historical fixture is available for building.
    (opening / "block.nrt").unlink()
    (opening / "proposal-message.nrt").unlink()
    def run(*command):
        subprocess.run([peer, *command], env={**os.environ, "PATH": ""}, check=True,
                       capture_output=True, cwd=work, timeout=300)
    subprocess.run([oracle, exchange, "--issue-queue-input", str(count)], check=True, timeout=180)
    if refusal:
        inputs = [exchange / f"input-{i}.nrt" for i in range(count)]
        rejected = subprocess.run([peer, "build-round", *anchor, archive, "2", exchange, *inputs],
                                  env={**os.environ, "PATH": ""}, capture_output=True, cwd=work, timeout=300)
        assert rejected.returncode == 19, (rejected.returncode, rejected.stderr)
        assert not (exchange / "block.nrt").exists() and not (exchange / "result.bin").exists()
        subprocess.run([oracle, exchange, "--check-queue-application", str(count), "--expect-capacity-refusal"],
                       check=True, timeout=180)
        print(f"Both implementations rejected {count} signed inputs above the frozen source capacity.")
        return
    def build():
        run("build-round", *anchor, archive, "2", exchange, *(exchange / f"input-{i}.nrt" for i in range(count)))
    build()
    body = (exchange / "block.nrt").read_bytes()
    result = (exchange / "result.bin").read_bytes()
    # An interruption between immutable application and result publication leaves the exact body.
    (exchange / "result.bin").unlink()
    build()
    assert (exchange / "block.nrt").read_bytes() == body and (exchange / "result.bin").read_bytes() == result
    subprocess.run([oracle, exchange, "--check-queue-application", str(count)], check=True, timeout=180)
    leader = json.loads((exchange / "proposal/manifest.json").read_bytes())["leader"]
    installation = work / "leader"
    shutil.copytree(custody / f"genesis-seat-{leader}", installation)
    records = installation / "records"
    (records / "proposal.body").unlink(missing_ok=True)
    signed = work / "signed"
    signed.mkdir()
    run("author-round", *anchor, archive, exchange, records, installation / "id", str(leader), signed)
    assert (signed / "proposal-message.nrt").read_bytes() == (exchange / "proposal/message.nrt").read_bytes()
    for name in ("block.nrt", "proposal-message.nrt"):
        shutil.copyfile(signed / name, opening / name)
    committed = (exchange / "certified.wire").read_bytes()
    qc = work / "commit.nrt"
    qc.write_bytes(Block(committed).qc)
    run("finalize-round", *anchor, qc, archive)
    assert (archive / "2.wire").read_bytes() == committed
    assert bank_fields(archive / f"{result.hex()}.state")[9] == (exchange / "world.nrt").read_bytes()
    print(f"Current-clock H2: {count} signed inputs, {len(body)} Makoto application bytes, elected proposal, R {result.hex()}, "
          f"complete World and {len(committed)} certified bytes match Rust.")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("peer", "oracle", "fixtures", "custody"):
        p.add_argument("--" + arg, type=Path, required=True)
    p.add_argument("--inputs", type=int, default=1, choices=range(1, 129))
    p.add_argument("--expect-capacity-refusal", action="store_true")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="live-queue-") as tmp:
        check(args.peer.resolve(), args.oracle.resolve(), args.fixtures.resolve(), args.custody.resolve(), Path(tmp), args.inputs, args.expect_capacity_refusal)
