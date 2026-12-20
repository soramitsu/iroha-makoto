#!/usr/bin/env python3
"""Reproduce the pinned native-finality history and compare offline observer replay.

The Rust generator uses its public test keys and synthetic execution results.
The independent reference verifier reopens every carrier from disk. Regeneration
writes the new fixture set only after both implementations pass the comparison.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from bench_replay import native_receipts
from check_first_release_replay import IROHA, TOOLS, build_verifier
from rust_reference import PIN, check_pin
from tamper_replay import Block, byte_vector, compact, fields, reframe, vector

FIXTURES = TOOLS.parent / "fixtures"
OUT = FIXTURES / "native-finality"
LAST = 4
# Independent Ed25519 issuer pin for Rust's deterministic native-finality test chain.
ISSUER = "fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565"


def run(command, expected=0):
    result = subprocess.run(command, capture_output=True, text=True, timeout=300,
                            env={**os.environ, "PATH": ""})
    if result.returncode != expected:
        raise AssertionError(f"{command}: expected exit {expected}, got {result.returncode}"
                             f"\n{result.stdout}{result.stderr}")
    return result.stdout


def rust_rows(command, code=0):
    return [(int(h), block, result) for h, block, result in
            (line.split() for line in run(command, code).splitlines())]


def recorded():
    """Read a complete, internally consistent Rust capture without a compiler."""
    manifest = json.loads((OUT / "manifest.json").read_bytes())
    checkpoint = json.loads((OUT / "checkpoint.json").read_bytes())
    blocks = manifest["blocks"]
    if (manifest["rust_revision"] != json.loads(PIN.read_bytes())["revision"]
            or manifest["genesis_issuer"] != ISSUER
            or manifest["chain_id"].encode().hex() != checkpoint["chain_id_hex"]
            or [b["height"] for b in blocks] != list(range(1, LAST + 1))
            or checkpoint["genesis_hash"] != blocks[0]["block_hash"]
            or checkpoint["execution_result"] != blocks[0]["result"]):
        raise AssertionError("native-finality fixture metadata differs")
    rows = [(b["height"], b["core_hash"], b["result"]) for b in blocks]
    hashes = {b["height"]: b["block_hash"] for b in blocks}
    wires = {}
    for b in blocks:
        h = b["height"]
        wire = (OUT / f"{h}.wire").read_bytes()
        if len(wire) != b["bytes"] or hashlib.sha256(wire).hexdigest() != b["sha256"]:
            raise AssertionError(f"fixture mismatch at H{h}")
        wires[h] = wire
    return checkpoint, hashes, rows, wires


def generate(generator, verifier, rust, work, revision):
    lines = [line.split() for line in run([generator, work]).splitlines()]
    (chain,), (instance,), epoch, layout = [row[1:] for row in lines[:4]]
    roster = [dict(key=key, pop=pop) for label, key, pop in lines[4:] if label == "validator"]
    hashes = {int(height): digest for label, height, digest in lines[4:] if label == "block"}
    if len(roster) != 4 or sorted(hashes) != list(range(1, LAST + 1)):
        raise AssertionError("expected four validators and heights 1 through 4")
    oracle = [verifier, work, chain, hashes[1], str(LAST), "--include-genesis"]
    rows = rust_rows(oracle)
    if [row[0] for row in rows] != list(range(1, LAST + 1)) or rows[0][1] != hashes[1]:
        raise AssertionError("invalid reference prefix")
    if int(epoch[2]) != 1 or int(epoch[3]) < LAST:
        raise AssertionError("fixture leaves the initial epoch")
    names = ["chunk_size", "data_shards", "parity_shards", "max_payload", "max_chunks"]
    checkpoint = dict(height=1, block_hash=hashes[1], execution_result=rows[0][2],
                      instance=instance, wire_profile=2,
                      genesis_hash=hashes[1], chain_id_hex=chain.encode().hex(),
                      epochs=[dict(epoch=int(epoch[0]), context=epoch[1], first=2,
                                   last=int(epoch[3]), layout=dict(zip(names, map(int, layout),
                                                                     strict=True)), roster=roster)])
    blocks = []
    for h, core, result in rows:
        wire = (work / f"{h}.wire").read_bytes()
        # Also bind the generator to the independently published native proof corpus.
        source = "genesis-checkpoint.nrt" if h == 1 else f"advance/proof-{h}.nrt"
        capture = rust / "fixtures/sumeragi/native-finality" / source
        if capture.read_bytes().count(wire) != 1:
            raise AssertionError(f"generated H{h} carrier differs from {capture}")
        blocks.append(dict(height=h, block_hash=hashes[h], core_hash=core, result=result,
                           bytes=len(wire), sha256=hashlib.sha256(wire).hexdigest()))
    manifest = dict(rust_revision=revision, chain_id=chain, genesis_issuer=ISSUER, synthetic_execution=True,
                    blocks=blocks)
    for name, data in (("checkpoint", checkpoint), ("manifest", manifest)):
        (work / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n")
    return checkpoint, hashes, oracle, rows


def damaged_transactions(wire):
    """Mutate the single external entry, preserving every frame length and CRC."""
    block = Block(wire)
    payload = fields(block.proposal, 0, len(block.proposal), 8)
    entries = payload[1]
    (external,) = fields(entries, 8, len(entries), 1)
    if int.from_bytes(entries[:8], "little") != 1 or external[:4] != bytes(4):
        raise AssertionError("expected a single external entry")
    (envelope,) = fields(external, 4, len(external), 1)
    tx = fields(envelope, 0, len(envelope), 4)
    body = fields(tx[1], 0, len(tx[1]), 9)
    for label, target in (("transaction signature", tx[0]), ("account commitment", body[1]),
                          ("authority witness", tx[3])):
        if len(target) <= 1 or block.proposal.count(target) != 1:
            raise AssertionError(f"ambiguous {label}")
        altered = Block(wire)
        altered.proposal = block.proposal.replace(target, target[:-1] + bytes([target[-1] ^ 1]))
        yield label, altered.wire()


def damaged(wire):
    yield from damaged_transactions(wire)
    yield "truncated block", wire[:-1]
    original = Block(wire)
    parts = fields(original.qc, 40, len(original.qc), 9)
    signature = byte_vector(parts[-1])
    if len(signature) != 96:
        raise AssertionError("expected a counted BLS aggregate")
    for label, replacement in [
        ("wrapped-array signature", compact(signature)),
        ("short signature", vector(signature[:-1])),
        ("long signature", vector(signature + b"\0")),
        ("trailing byte", vector(signature) + b"\0"),
        ("bad count", (95).to_bytes(8, "little") + signature),
        ("bad aggregate", vector(signature[:-1] + bytes([signature[-1] ^ 1]))),
    ]:
        block = Block(wire)
        block.qc = reframe(block.qc, compact(*parts[:-1], replacement))
        yield label, block.wire()
    block = Block(wire)
    block.table = block.table[:-1] + bytes([block.table[-1] ^ 1])
    yield "bad availability row signature", block.wire()


def compare_genesis(peer, work, checkpoint, oracle):
    path = work / "1.wire"
    wire = path.read_bytes()
    digest = hashlib.sha256(wire).hexdigest()
    directory = work / "anchor"
    directory.mkdir()
    label = bytes.fromhex(checkpoint["chain_id_hex"]).decode()
    command = [peer, "genesis-anchor-current", path, digest, checkpoint["execution_result"],
               directory, label, ISSUER]
    run(command)
    anchor = directory / "checkpoint.json"
    expected = dict(checkpoint, iroha_block_hash=checkpoint["genesis_hash"])
    if json.loads(anchor.read_bytes()) != expected:
        raise AssertionError("derived checkpoint differs from Rust genesis")
    check = [peer, "genesis-roster", anchor, path]
    if run([*check, digest, ISSUER]).strip() != "genesis roster 4":
        raise AssertionError("expected four authenticated validators")
    run([*check, "00" * 32, ISSUER], 3)
    run([*check, digest, "00" * 32], 3)
    run([*check, digest], 64)
    run([*command, "753"], 64)
    # Supply fresh full-file digests so the refusals must happen after pinning.
    sigs, proposal, _, _ = fields(wire, 41, len(wire), 4)
    entries = fields(proposal, 0, len(proposal), 8)[1]
    (entry,) = fields(entries, 8, len(entries), 1)
    (envelope,) = fields(entry, 4, len(entry), 1)
    signature, _, _, witness = fields(envelope, 0, len(envelope), 4)
    for target in (sigs, signature, witness):
        if wire[41:].count(target) != 1:
            raise AssertionError("ambiguous genesis signature or witness")
        payload = wire[41:].replace(target, target[:-1] + bytes([target[-1] ^ 1]))
        broken = wire[:1] + reframe(wire[1:41], payload)
        path.write_bytes(broken)
        if oracle and rust_rows(oracle, 1):
            raise AssertionError("Rust certified an invalid genesis")
        if run([*check, hashlib.sha256(broken).hexdigest(), ISSUER], 3):
            raise AssertionError("invalid genesis produced a receipt or roster")
    path.write_bytes(wire)
    return anchor


def compare(peer, work, checkpoint, hashes, oracle, rows):
    anchor = compare_genesis(peer, work, checkpoint, oracle)
    replay = [peer, "replay-wire", anchor, work, str(LAST)]
    if native_receipts(run(replay)) != rows[1:]:
        raise AssertionError("receipt mismatch")
    export = work / "export"
    export.mkdir()
    prefix = run([peer, "checkpoint-wire", anchor, work, "2", export])
    new_anchor = export / "checkpoint.json"
    resumed = json.loads(new_anchor.read_bytes())
    if (resumed["height"], resumed["block_hash"], resumed["execution_result"]) != rows[1] or (
            resumed["iroha_block_hash"] != hashes[2] or resumed["wire_profile"] != 2):
        raise AssertionError("exported checkpoint differs from the certified prefix")
    suffix = run([peer, "replay-wire", new_anchor, work, str(LAST)])
    if native_receipts(prefix) != rows[1:2] or native_receipts(suffix) != rows[2:]:
        raise AssertionError("restarted replay differs from uninterrupted replay")
    for version, code in ((None, 19), (3, 1)):
        altered = dict(checkpoint)
        if version is None:
            del altered["wire_profile"]
        else:
            altered["wire_profile"] = version
        alternate = work / "alternate.json"
        alternate.write_text(json.dumps(altered))
        if run([peer, "replay-wire", alternate, work, "2"], code):
            raise AssertionError("unexpected receipt under the wrong checkpoint profile")
    target = work / "3.wire"
    wire = target.read_bytes()
    cases = [("out of order", (work / "4.wire").read_bytes()), *damaged(wire)]
    for label, broken in cases:
        target.write_bytes(broken)
        if oracle and rust_rows(oracle, 1) != rows[:2]:
            raise AssertionError(f"{label}: expected Rust to stop after H2")
        if native_receipts(run(replay, 19)) != rows[1:2]:
            raise AssertionError(f"{label}: expected Makoto to stop after H2")
    target.write_bytes(wire)
    print(f"Matched genesis, H2–H4 and restart, three rejected genesis blocks, "
          f"{len(cases)} rejected successor histories and two profile refusals.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, default=IROHA)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rust-model-lib", type=Path)
    source.add_argument("--recorded", action="store_true", help="replay saved Rust evidence offline")
    parser.add_argument("--peer", type=Path,
                        default=TOOLS.parent / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--regenerate", action="store_true", help="replace the compared fixtures")
    args = parser.parse_args()
    if args.regenerate and args.recorded:
        parser.error("regeneration needs --rust-model-lib")
    peer = args.peer.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="native-finality-") as tmp:
        work = Path(tmp)
        if args.recorded:
            checkpoint, hashes, rows, wires = recorded()
            for h, wire in wires.items():
                (work / f"{h}.wire").write_bytes(wire)
            compare(peer, work, checkpoint, hashes, None, rows)
            return
        rust = args.rust.resolve(strict=True)
        revision = check_pin(rust, model_comparison=not args.regenerate)
        model = args.rust_model_lib.resolve(strict=True)
        generator, verifier = work / "generate", work / "verify"
        build_verifier(model, generator, rust, TOOLS / "native_finality_fixture.rs")
        build_verifier(model, verifier, rust)
        compare(peer, work, *generate(generator, verifier, rust, work, revision))
        for name in ["checkpoint.json", "manifest.json", *(f"{i}.wire" for i in range(1, LAST + 1))]:
            original = (work / name).read_bytes()
            if args.regenerate:
                OUT.mkdir(parents=True, exist_ok=True)
                (OUT / name).write_bytes(original)
            else:
                if name == "manifest.json":
                    # Compare every generated field except the producer revision,
                    # which must continue to identify the original fixture build.
                    manifest = json.loads(original)
                    manifest["rust_revision"] = json.loads(PIN.read_bytes())["revision"]
                    original = (json.dumps(manifest, indent=2) + "\n").encode()
                if (OUT / name).read_bytes() != original:
                    raise AssertionError(f"stale {OUT / name}")


if __name__ == "__main__":
    main()
