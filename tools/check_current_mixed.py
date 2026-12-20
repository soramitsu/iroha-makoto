#!/usr/bin/env python3
"""Check a signed C10 branch selecting one of two Int arguments.

Run 'python3 -B tools/check_current_mixed.py --recorded --peer PEER'.
Replace --recorded by --fixtures DIR or --oracle EXAMPLE for fresh evidence.
For the default history build as in check_current_contract.py with
tools/current_contract.patch. For --case block-mixed use the unpatched
dev-tools example at cf3c10d80e6f with --contract-typed int block-mixed.
The second binding in the mixed admission corpus supplies C10_INT_IMAGE.
Use --bindings PATH to override that corpus or --rust-verifier PATH for an
independent certificate check. Add --regenerate to save a successful replay.

Height 3 selects -2 for 1064 gas. Height 4 selects 2^128 for 1082 gas.
The 84-byte and 100-byte Int envelopes each need an aligned allocation.
Nine signed siblings fail without a receipt. The first capture reused the
Boolean opening permissions after checking signed genesis. We verified
each applied root against the following Rust header.

Run the default case first to supply its signed deployment as a control.
In block-mixed three separate signatures share one height. The first
selects -2. The second selects 2^128 but its budget is one short of the
Int pointer charge at PC 56. The third swaps the integers, takes the true
branch again and returns the wider argument for 1080 gas.
"""

import hashlib
import sys
from dataclasses import replace
from itertools import islice
from pathlib import Path

import check_current_contract as calls
import check_current_deployment as deployment
import check_current_scalar as scalar
from check_current_outputs import u32, u64
from tamper_replay import compact, fields, reframe, vector

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from mixed import BINDINGS, argument_bytes, bindings, threshold
from values import number


BUNDLE = calls.BUNDLE.with_name("mixed.zip")
INDEX = 1
SOURCE = (b"seiyaku Sample { kotoage fn run(bool flag, int i, int j) authorize(anyone) "
          b"-> int { if flag { i } else { j } } }")
IMAGE_HASH = "35370280bcfcf01692d6d1b2215978d1653d37fea0c0deec72787513e3516e9f"
SCHEMA = scalar.schema_fields(((b"flag", 3), (b"i", 0), (b"j", 0)))
# Pin the original signed mutations so a damaged proposal cannot pass.
DENIED = {
    "extra-atom": "dace1cf24453732e7aaaecb2ecb86cc06d701921d2cd7ec9ba033025d443a578",
    "first-pointer": "b1b653823b3f8b9643ef69e6b34677b824e3f0129a72650f897bdb5e379d969e",
    "missing-record": "c79c0110820ea80dbc509237fcae6600c1cb620b8cef8cb5a0b20fa37f829b1d",
    "no-third": "f2d89c951a6fe89373cb78f94eba5a68892787b9065c807839915dbd5415ad60",
    "second-bool": "e3df3b3b92686f1223d9b8ed832e6d4125d9fa4dac7dcc4bdec57d179f864301",
    "short-cap": "8843aaccb8407021b12d1b2c80479297f5ca08671e36b6cbb469ecd5d8fb242c",
    "third-bool": "945c3f21759ca0c4f272ca922446b6b4176c10046904b133ef42a2d5bf9a4c05",
    "wrong-atom": "916f6a115de9e6b26635d3c99909c4f1b0600ab3050f848a20badb9d7e4f274f",
    "wrong-schema": "a4356a56183ca17331a2a6e13439bd2246e8241619ff4421803f032aafdd9a7c",
}


def image(path):
    binding = next(islice(bindings(path), INDEX, None))
    if (not binding.accepted or binding.entry != "run"
            or hashlib.sha256(binding.image).hexdigest() != IMAGE_HASH
            or binding.image.count(SCHEMA[40:]) != 1):
        raise AssertionError("unexpected signed mixed binding")
    return binding.image


LEFT, RIGHT = -2, 1 << 128
BLOCK_VALUES = ((True, LEFT, RIGHT), (False, LEFT, RIGHT), (True, RIGHT, LEFT))


def record(flag, variant=None, left=LEFT, right=RIGHT):
    boolean = u32(1) + compact(bytes([flag]))
    left, right = (u32(2) + compact(vector(number(17, value))) for value in (left, right))
    atoms = [boolean, left, right]
    if variant == "wrong-atom":
        atoms[0] = u32(0) + compact(bytes([flag]))
    elif variant == "first-pointer":
        atoms[0] = left
    elif variant == "second-bool":
        atoms[1] = boolean
    elif variant == "third-bool":
        atoms[2] = boolean
    elif variant == "no-third":
        atoms.pop()
    elif variant == "extra-atom":
        atoms.append(boolean)
    return scalar.record(SCHEMA, atoms, variant)


SCENARIO = scalar.Scenario(
    guest="mixed", bundle=BUNDLE, environment="C10_INT_IMAGE", source=SOURCE, image_hash=IMAGE_HASH,
    invocations=(scalar.Call("left", 1, 2000, 1064, 1), scalar.Call("right", 0, 2000, 1082, 1)),
    minimum=798, denied=DENIED, record=record, schema=SCHEMA, binding_index=INDEX,
)


def block_record(index, variant=None):
    flag, left, right = BLOCK_VALUES[index]
    return record(flag, variant, left, right)


def check_block(files, cases, scenario, refuse):
    target, code, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest=scenario.guest)
    manifest, inputs = cases[3]
    wire = inputs["block.nrt"]
    block, proposal, _ = calls.block_parts(wire)
    signed = calls.signed_transactions(proposal, len(BLOCK_VALUES))
    bodies = [fields(tx[1], 0, len(tx[1]), 9) for _, tx in signed]

    def alter(label, field, replacements):
        # Preserve the original signatures, other signed fields and order.
        rows = [entry for entry, _ in signed]
        for i, value in replacements.items():
            body = bodies[i]
            entry, tx = signed[i]
            changed = compact(*body[:field], value, *body[field + 1:])
            rows[i] = entry[:4] + compact(compact(tx[0], changed, *tx[2:]))
        updated = compact(proposal[0], u64(len(rows)) + compact(*rows), *proposal[2:])
        candidate = wire[:1] + reframe(wire[1:], compact(block[0], updated, *block[2:]))
        refuse(label, source_height=3, changes={"block.nrt": candidate})

    def executable(raw):
        return deployment.signed_call(target, code, b"\1" + compact(vector(raw)))

    for i, values in enumerate(BLOCK_VALUES):
        flag, left, right = values
        selected = left if flag else right
        limit = int.from_bytes(bodies[i][6][-8:], "little")
        # Both input allocations have the same combined aligned size after
        # the swap. Deduct the original result charge from each fully paid
        # branch, then price the actual selected Int at 16 plus TLV length.
        branch = SCENARIO.invocations[0 if flag else 1]
        spent = branch.gas - (16 + len(number(17, LEFT if flag else RIGHT)))
        cost = spent + 16 + len(number(17, selected))
        if (files[f"{i}.record"][73:] != argument_bytes(values)
                or limit < max(spent, threshold(values, len(SCHEMA)))
                or manifest["decisions"][i] != (1 if limit >= cost else 180)
                or int(inputs[f"gas-{i}.txt"]) != (cost if limit >= cost else spent)):
            raise AssertionError(f"wrong mixed argument or branch charge at 3/{i}")
        alter(f"opposite branch {i}", 3, {i: executable(record(not flag, None, left, right))})
        alter(f"wrong schema {i}", 3, {i: executable(block_record(i, "wrong-schema"))})
        alter(f"wrong Bool tag {i}", 3, {i: executable(block_record(i, "wrong-atom"))})
        other = cost if limit < cost else cost - 1
        alter(f"return budget {i}", 6, {i: bodies[i][6][:-8] + u64(other)})
        alter(f"below admission {i}", 6, {i: bodies[i][6][:-8] + u64(scenario.minimum - 1)})
    # Interchange the true branches together to keep their intents distinct.
    alter("swap true operands", 3, {0: bodies[2][3], 2: bodies[0][3]})
    alter("swap false operands", 3, {1: executable(record(False, None, RIGHT, LEFT))})


SCENARIOS = {
    "mixed": SCENARIO,
    "block-mixed": replace(
        SCENARIO, guest="mixed-block", bundle=BUNDLE.with_name("mixed-block.zip"),
        invocations=(scalar.Call(("0", "1", "2"), (0, 1, 2), (2000, 1081, 2000),
                                 (1064, 966, 1080), (1, 180, 1), fault_pc=56),),
        typed_args=("block-mixed",), state_type="int", exporter_revision="cf3c10d80e6fad4f7587ca661c0a2c49c7eedb6a",
        denied={}, record=block_record, single_call=SCENARIO, check_context=check_block,
    ),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, BINDINGS, image, scenarios=SCENARIOS)
