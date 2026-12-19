#!/usr/bin/env python3
"""Compare Makoto instruction-phase World roots with the Rust ledger on the same signed proposals."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
INPUTS = (
    "opening.nrt", "block.nrt", "opening.json", "parameters.bare", "definition.bare",
    "fee-definition.bare", "fee-holdings.json", "contract-keys.bare",
)
REQUIRED_CASES = {
    "log_only", "mint", "burn", "transfer", "rollback", "zero_mint",
    "distinct_transfer_all", "distinct_mint", "distinct_burn_all", "fee_depletion", "rollback_fee_depletion",
}


def changed_hash(value):
    raw = bytearray.fromhex(value)
    if len(raw) != 32:
        raise ValueError("expected a 32-byte hash")
    raw[0] ^= 1
    return raw.hex()


def run(peer, inputs, case, output=None, mode="execute-instructions", parent_state=None, membership=None, **overrides):
    args = {**case, **overrides}
    command = [peer, mode, inputs, args["network_id"], args["opening_root"],
               args["parent_iroha_hash"], str(args["height"])]
    if output is not None:
        command.append(output)
    if parent_state is not None:
        command.extend([parent_state, membership])
    return subprocess.run(
        command,
        cwd=inputs, env={**os.environ, "PATH": ""}, capture_output=True, text=True, timeout=300,
    )


def verify_output(result, case, stage="instruction-world", events=False, membership=None, execution=None,
                  transcripts=None, preimage_size=None):
    if result.returncode:
        raise AssertionError(f"{case['case']}: Makoto exited {result.returncode}\n{result.stdout}{result.stderr}")
    root = bytes.fromhex(case["closing_root"])
    expected = [f"outcome {i} {code}" for i, code in enumerate(case["decisions"])]
    expected.append(" ".join([stage, str(case["height"]), *map(str, root)]))
    if events:
        event_root = bytes.fromhex(case["event_root"])
        expected.append(" ".join(["event-root", str(case["height"]), str(case["event_count"]),
                                  *map(str, event_root)]))
    if membership is not None:
        digest = bytes.fromhex(membership)
        expected.append(" ".join(["transaction-membership", str(case["height"]), *map(str, digest)]))
    if execution is not None:
        for direction in ("input", "output"):
            digest = bytes.fromhex(execution[f"{direction}_root"])
            count = len(execution[f"{direction}_hashes"])
            expected.append(" ".join([f"transaction-{direction}", str(case["height"]), str(count), *map(str, digest)]))
    if transcripts is not None:
        size, digest = transcripts
        expected.append(" ".join(["transfer-transcripts", str(case["height"]), str(size), *map(str, digest)]))
    if execution is not None:
        size = execution["executed_wire_len"]
        digest = bytes.fromhex(execution["executed_wire_hash"])
        expected.append(" ".join(["executed-wire", str(case["height"]), str(size), *map(str, digest)]))
        for label, key in (("parent", "parent_state_root"), ("post", "post_state_root"),
                           ("writes", "ordinary_writes_root")):
            digest = bytes.fromhex(execution[key])
            expected.append(" ".join([f"witness-{label}", str(case["height"]), *map(str, digest)]))
    if preimage_size is not None:
        digest = bytes.fromhex(case["result"])
        expected.append(" ".join(["consensus-result", str(case["height"]), str(preimage_size), *map(str, digest)]))
    if result.stdout.splitlines() != expected:
        raise AssertionError(f"{case['case']}: expected {expected!r}, got {result.stdout!r}")


def require_refusal(result, description):
    if result.returncode not in (18, 19) or result.stdout:
        raise AssertionError(f"{description}: exit {result.returncode}, output {result.stdout!r}\n{result.stderr}")


def check(peer, fixtures, work):
    cases = sorted(fixtures.glob("*/manifest.json"))
    missing = REQUIRED_CASES.difference(manifest.parent.name for manifest in cases)
    if missing:
        raise ValueError(f"incomplete Rust fixture set, missing {', '.join(sorted(missing))}")
    for manifest in cases:
        case = json.loads(manifest.read_bytes())
        inputs = work / manifest.parent.name
        inputs.mkdir()
        # Only signed input and predecessor originals are present in the execution directory.
        for filename in INPUTS:
            shutil.copyfile(manifest.parent / filename, inputs / filename)
        verify_output(run(peer, inputs, case), case)
        store = work / (manifest.parent.name + "-output")
        store.mkdir()
        verify_output(run(peer, inputs, case, store), case)
        published = store / "instruction-world.nrt"
        if published.read_bytes() != (manifest.parent / "closing.nrt").read_bytes():
            raise AssertionError(f"{case['case']}: materialized World differs from the Rust snapshot")
        print(f"{case['case']}: {case['closing_root']}", flush=True)

    case = json.loads(cases[0].read_bytes())
    inputs = work / cases[0].parent.name
    store = work / (cases[0].parent.name + "-output")
    existing = (store / "instruction-world.nrt").read_bytes()
    again = run(peer, inputs, case, store)
    if again.returncode != 12 or again.stdout or (store / "instruction-world.nrt").read_bytes() != existing:
        raise AssertionError("repeat publication replaced the original or reported success")
    for field in ("opening_root", "parent_iroha_hash", "network_id"):
        require_refusal(run(peer, inputs, case, **{field: changed_hash(case[field])}), f"wrong {field}")
    require_refusal(run(peer, inputs, case, height=case["height"] + 1), "wrong height")
    for filename in ("block.nrt", "opening.nrt", "definition.bare", "parameters.bare"):
        path = inputs / filename
        original = path.read_bytes()
        path.write_bytes(original[:-1])
        try:
            require_refusal(run(peer, inputs, case), f"incomplete {filename}")
        finally:
            path.write_bytes(original)
    # Correctly formed but false predecessor holdings must also fail authentication.
    opening = inputs / "opening.json"
    original = opening.read_bytes()
    counterfeit = json.loads(original)
    counterfeit["accounts"][0]["balance"] = "7"
    opening.write_text(json.dumps(counterfeit))
    try:
        fresh = work / "rejected-output"
        fresh.mkdir()
        require_refusal(run(peer, inputs, case, fresh), "incorrect opening holding")
        if any(fresh.iterdir()):
            raise AssertionError("failed execution published a file")
    finally:
        opening.write_bytes(original)
    print(f"Matched {len(cases)} Rust roots, snapshots and decision sequences. "
          "All nine input controls and repeat publication were refused.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--oracle", type=Path, help="Rust makoto_world_execution example executable")
    source.add_argument("--fixtures", type=Path, help="directory already generated by the Rust oracle")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-world-") as tmp:
        temp = Path(tmp).resolve()
        fixtures = args.fixtures
        if args.oracle:
            fixtures = temp / "rust"
            fixtures.mkdir()
            subprocess.run([args.oracle.resolve(strict=True), fixtures], check=True, timeout=300)
        work = temp / "makoto"
        work.mkdir()
        check(args.peer.resolve(strict=True), fixtures.resolve(strict=True), work)
