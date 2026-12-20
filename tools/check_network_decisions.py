#!/usr/bin/env python3
"""Compare certified network decisions with Rust input and output membership proofs."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from check_first_release_replay import IROHA, TOOLS, build_verifier
from check_native_finality import ISSUER, OUT, PIN, check_pin, recorded, run
from tamper_replay import Block, byte_vector, compact, fields, reframe

MIXED = OUT / "c10-mixed"
LABEL = "certified mixed c10 payment"


def mixed_input(rust, genesis):
    directory = rust / "fixtures/sumeragi/native-finality/c10-mixed"
    signed, proposal, _, _ = fields(genesis, 41, len(genesis), 4)
    original = genesis[:1] + reframe(genesis[1:41], compact(signed, proposal, b"\0", b"\0"))
    if original != (directory / "signed-genesis.nrt").read_bytes():
        raise AssertionError("the mixed fixture requires another genesis")
    proof = (directory / "height-2-checkpoint.nrt").read_bytes()
    _, carrier, _ = fields(proof, 40, len(proof), 3)
    return byte_vector(carrier)


def damaged_results(wire, mixed):
    """Change a certified row without damaging any frame boundaries."""
    result = Block(wire).result
    (inner,) = fields(result, 1, len(result), 1)
    parts = fields(inner, 0, len(inner), 7)
    encoded = parts[0]
    rows = fields(encoded, 8, len(encoded), int.from_bytes(encoded[:8], "little"))
    altered = []
    if mixed:
        clock, first, c10, last = rows
        altered.append(("swapped network inputs", [clock, last, c10, first]))
        altered.append(("clock", [clock[:-1] + bytes([clock[-1] ^ 1]), first, c10, last]))
        before = (19).to_bytes(8, "little")
        if c10.count(before) != 1:
            raise AssertionError("unexpected C10 rejection")
        changed = c10.replace(before, (20).to_bytes(8, "little"))
        altered.append(("changed C10 rejection", [clock, first, changed, last]))
    else:
        (row,) = rows
        (body,) = fields(row, 4, len(row), 1)
        index, outcome, completions = fields(body, 0, len(body), 3)
        if index != bytes(4):
            raise AssertionError("expected input zero")
        changed = compact((1).to_bytes(4, "little"), outcome, completions)
        altered.append(("wrong input index", [row[:4] + compact(changed)]))
    for label, replacement in altered:
        block = Block(wire)
        outputs = encoded[:8] + compact(*replacement)
        block.result = b"\1" + compact(compact(outputs, *parts[1:]))
        yield label, block.wire()


def compare(work, peer, oracle, checkpoint, wires, label, mixed):
    folder = work / ("mixed" if mixed else "ordinary")
    folder.mkdir()
    for h, wire in wires.items():
        (folder / f"{h}.wire").write_bytes(wire)
    digest = hashlib.sha256(wires[1]).hexdigest()
    run([peer, "genesis-anchor-current", folder / "1.wire", digest, checkpoint["execution_result"],
         folder, label, ISSUER])
    last = len(wires)
    command = [peer, "network-decisions", folder / "checkpoint.json", folder, str(last)]
    rust = [oracle, folder, label, checkpoint["genesis_hash"], str(last), "--decisions"]
    control = run(command)
    expected = ("decision 2 0 1 1\ndecision 2 1 2 0\ndecision 2 2 3 1\n" if mixed else
                "".join(f"decision {h} 0 0 1\n" for h in range(2, last + 1)))
    if control != expected or (oracle and run(rust) != control):
        raise AssertionError(f"unexpected binding of network inputs to output positions: {control}")
    before = "".join(row for row in control.splitlines(keepends=True)
                     if int(row.split()[1]) < last)
    for name, damaged in damaged_results(wires[last], mixed):
        (folder / f"{last}.wire").write_bytes(damaged)
        if run(command, 19) != before or (oracle and run(rust, 1) != before):
            raise AssertionError(f"{name}: unexpected decision prefix")
    return [list(map(int, line.split()[1:])) for line in control.splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--recorded", action="store_true")
    source.add_argument("--rust-model-lib", type=Path)
    parser.add_argument("--regenerate", action="store_true")
    parser.add_argument("--rust", type=Path, default=IROHA)
    parser.add_argument("--peer", type=Path,
                        default=TOOLS.parent / "bins/iroha3_peer/target/debug/iroha3_peer")
    args = parser.parse_args()
    if args.recorded and args.regenerate:
        parser.error("regeneration needs --rust-model-lib")
    peer = args.peer.resolve(strict=True)
    checkpoint, _, _, wires = recorded()
    with tempfile.TemporaryDirectory(prefix="network-decisions-") as tmp:
        work = Path(tmp)
        oracle = None
        if args.recorded:
            mixed = (MIXED / "2.wire").read_bytes()
        else:
            rust = args.rust.resolve(strict=True)
            check_pin(rust, model_comparison=not args.regenerate)
            oracle = work / "verify"
            build_verifier(args.rust_model_lib.resolve(strict=True), oracle, rust, decisions=True)
            mixed = mixed_input(rust, wires[1])
        ordinary = bytes.fromhex(checkpoint["chain_id_hex"]).decode()
        plain = compare(work, peer, oracle, checkpoint, wires, ordinary, False)
        shifted = compare(work, peer, oracle, checkpoint, {1: wires[1], 2: mixed}, LABEL, True)
        manifest = dict(rust_revision=json.loads(PIN.read_bytes())["revision"], chain_id=LABEL,
                        sha256=hashlib.sha256(mixed).hexdigest(), synthetic_execution=True,
                        columns=["height", "input_index", "output_index", "applied"],
                        ordinary=plain, mixed=shifted)
        for name, data in (("2.wire", mixed), ("decisions.json", (json.dumps(manifest, indent=2) + "\n").encode())):
            if args.regenerate:
                MIXED.mkdir(exist_ok=True)
                (MIXED / name).write_bytes(data)
            elif data != (MIXED / name).read_bytes():
                raise AssertionError(f"stale {name}")
    print("Matched six network decisions including a C10 rejection and four refused histories.")


if __name__ == "__main__":
    main()
