#!/usr/bin/env python3
"""Compare a fresh native height-two proposal and its execution against the stock Rust round."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import MEMBERSHIP, transfer_map
from check_instruction_world import INPUTS, ROOT, changed_hash, require_refusal, verify_output
from tamper_replay import Block, compact, fields, reframe


def bootstrap(fixtures, inputs, checkpoint):
    """Supply the signed application originals and an independently derived fixture trust anchor."""
    inputs.mkdir()
    fresh = fixtures / "fresh-proposal"
    for name in (*INPUTS, "consensus-schedule.bare", "genesis-amx.bare", "asset-incarnation.bare",
                 "parent.wire"):
        src = fresh / "payload.nrt" if name == "block.nrt" else fixtures / name
        shutil.copyfile(src, inputs / name)
    fee_incarnation = fixtures / "fee-asset-incarnation.bare"
    if fee_incarnation.exists():
        shutil.copyfile(fee_incarnation, inputs / fee_incarnation.name)
    shutil.copyfile(fresh / "message.nrt", inputs / "proposal-message.nrt")
    case = json.loads((fixtures / "manifest.json").read_bytes())
    opening = json.loads((fixtures / "opening.json").read_bytes())
    genesis = case["network_id"]
    label = b"sumeragi-certified-test-chain"
    instance = bytearray(hashlib.blake2b(b"sumeragi/instance" + bytes.fromhex(genesis) + label + bytes(5),
                                         digest_size=32).digest())
    instance[-1] |= 1
    anchor = dict(height=1, genesis_hash=genesis, block_hash=genesis, execution_result=opening["parent_result"],
                  instance=instance.hex(), epochs=[], chain_id_hex=label.hex())
    checkpoint.write_text(json.dumps(anchor))
    return case, anchor


def check(peer, fixtures, work):
    inputs = work / "inputs"
    checkpoint = work / "checkpoint.json"
    case, anchor = bootstrap(fixtures, inputs, checkpoint)
    fresh = fixtures / "fresh-proposal"

    def run(root=case["opening_root"]):
        return subprocess.run([peer, "execute-round", inputs, checkpoint, root], cwd=inputs,
                              env={**os.environ, "PATH": ""}, capture_output=True, text=True, timeout=300)

    actual = run()
    outputs = actual.stdout.splitlines()
    signing = (fresh / "signing-preimage.bin").read_bytes()
    if len(signing) != 165 or signing[13:45].hex() != anchor["instance"]:
        raise AssertionError("Rust round and genesis instance disagree")
    meta = json.loads((fresh / "manifest.json").read_bytes())
    expected_round = " ".join(["round-proposal", str(meta["height"]), str(meta["leader"]), *map(str, signing[101:133])])
    if actual.returncode or not outputs or outputs[-1] != expected_round:
        raise AssertionError(f"stock proposal failed: {actual.returncode} {actual.stdout!r} {actual.stderr!r}")
    actual.stdout = "\n".join(outputs[:-1]) + "\n"
    result = (fresh / "result.bin").read_bytes()
    preimage = Block((fixtures / "2.wire").read_bytes()).preimage
    if result.hex() != case["result"]:
        raise AssertionError("stock fresh execution differs from its certified application result")
    verify_output(actual, case, stage="scheduled-world", events=True, membership=MEMBERSHIP[2],
                  execution=json.loads((fixtures / "execution.json").read_bytes()),
                  transcripts=transfer_map(fixtures), preimage_size=len(preimage))

    envelope = inputs / "proposal-message.nrt"
    original = envelope.read_bytes()
    for name in ("wrong-leader.nrt", "bad-signature.nrt"):
        shutil.copyfile(fresh / name, envelope)
        require_refusal(run(), name)
    # Preserve the signed proposal and all canonical lengths/CRCs. Only the
    # attached availability table belongs to the other (certified) proposer.
    (boxed,) = fields(original, 44, len(original), 1)
    (inner,) = fields(boxed, 0, len(boxed), 1)
    signed, table = fields(inner, 0, len(inner), 2)
    other_table = (fixtures / "availability.nrt").read_bytes()[40:]
    if other_table == table:
        raise AssertionError("expected distinct stock availability authors")
    envelope.write_bytes(reframe(original, original[40:44] + compact(compact(compact(signed, other_table)))))
    require_refusal(run(), "crossed availability authors")
    envelope.write_bytes(original)
    payload = inputs / "block.nrt"
    shutil.copyfile(fixtures / "height-3/block.nrt", payload)
    require_refusal(run(), "unrelated available body")
    shutil.copyfile(fresh / "payload.nrt", payload)
    require_refusal(run(changed_hash(case["opening_root"])), "substituted World root")
    checkpoint.write_text(json.dumps({**anchor, "execution_result": changed_hash(anchor["execution_result"])}))
    require_refusal(run(), "substituted genesis execution result")
    print(f"Stock leader {meta['leader']}, World {case['closing_root']}, R {result.hex()}. Six invalid openings refused.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--oracle", type=Path, help="compiled Rust makoto_certified_world_execution example")
    source.add_argument("--fixtures", type=Path, help="directory emitted by that Rust example")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="initial-round-") as temp:
        work = Path(temp).resolve()
        fixtures = args.fixtures
        if args.oracle:
            fixtures = work / "rust"
            subprocess.run([args.oracle.resolve(strict=True), fixtures], check=True, timeout=300)
        check(args.peer.resolve(strict=True), fixtures.resolve(strict=True), work)
