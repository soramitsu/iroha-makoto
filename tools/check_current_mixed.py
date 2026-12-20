#!/usr/bin/env python3
"""Check a signed C10 branch selecting one of two Int arguments.

Run 'python3 -B tools/check_current_mixed.py --recorded --peer PEER'.
Replace --recorded by --fixtures DIR or --oracle EXAMPLE for fresh evidence.
Build the example as in check_current_contract.py with tools/current_contract.patch.
The second binding in the mixed admission corpus supplies C10_INT_IMAGE.
Use --bindings PATH to override that corpus or --rust-verifier PATH for an
independent certificate check. Add --regenerate to save a successful replay.

Height 3 selects -2 for 1064 gas. Height 4 selects 2^128 for 1082 gas.
The 84-byte and 100-byte Int envelopes each need an aligned allocation.
Nine signed siblings fail without a receipt. The first capture reused the
Boolean opening permissions after checking signed genesis. We verified
each applied root against the following Rust header.
"""

import hashlib
import sys
from itertools import islice
from pathlib import Path

import check_current_contract as calls
import check_current_scalar as scalar
from check_current_outputs import u32
from tamper_replay import compact, vector

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from mixed import BINDINGS, bindings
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


def record(flag, variant=None):
    boolean = u32(1) + compact(bytes([flag]))
    left, right = (u32(2) + compact(vector(number(17, value))) for value in (-2, 1 << 128))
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


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, BINDINGS, image)
