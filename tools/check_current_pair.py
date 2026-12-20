#!/usr/bin/env python3
"""Check a signed C10 deployment and two calls with ordered Boolean arguments.

Run 'python3 -B tools/check_current_pair.py --recorded --peer PEER'. Replace
--recorded with --fixtures DIR or --oracle EXAMPLE for a Rust comparison.
Build the single-process example as in check_current_contract.py using
tools/current_contract.patch. The first binding of the multi-Bool corpus
is supplied as C10_BOOL_IMAGE. Use --bindings PATH to select another copy
and --rust-verifier PATH to check the certified history in Rust as well.
Add --regenerate only to a fresh comparison to replace the archive.

The signed guest returns flag1. Height 3 passes (false, true) with gas limit
1000. Height 4 passes (true, false) at the preparation minimum of 345. Each
consumes 306 gas. Seven signed siblings exercise both atom positions, the
number of arguments, a missing record, a wrong schema and an allowance of
344. All seven fail before Rust creates a receipt.

The first capture verified the same signed genesis as the single-Bool
deployment before reusing its opening snapshot and permission rows. Rust
provided the applied roots via the next three committed blocks.
"""

import hashlib
import sys
from pathlib import Path

import check_current_contract as calls
import check_current_scalar as scalar
from check_current_outputs import u32
from tamper_replay import compact

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from bool_call import bindings
from multi_bool import BINDINGS


BUNDLE = calls.BUNDLE.with_name("pair.zip")
SOURCE = b"seiyaku Sample { kotoage fn run(bool flag0, bool flag1) authorize(anyone) -> bool { flag1 } }"
IMAGE_HASH = "1bd54422cd10bd48ff61bda38f0bf6513ece7ed86398908c19281eb431550409"
SCHEMA = scalar.schema([b"flag0", b"flag1"], 3)
# Pin the signed candidates so an unrelated signature failure cannot satisfy a refusal.
DENIED = {
    "missing-record": "b7c6614a9f9399bc3fdd0cdefbd67f82c89653b23d7e4e075e8c12276fdbe592",
    "wrong-schema": "fe4373a1d30a4b69e165586700481f2e683c252628a25c4f9e692886f99a9c02",
    "wrong-atom": "40e1d98a2c6b9b55e97e0cc12867dd1be4997f6a1a29e379d70ab5f1496fb883",
    "short-cap": "67bd1ae280a317d04a6aeef56f9e8a863cdd444241299e935ad0dc50f1c77cbc",
    "wrong-second": "dee03412a1555c6cd79c822ce55ec8f80d601cf2aef190d01c0f052027b00c6e",
    "no-second": "58ae7ce9f3adda60528483c7d580bc34bb5f53128f442f15198fda7a1e8cd625",
    "extra-atom": "ebe60e07a84708f483d2cbad9c143549ce45849f90a3544c031bc51436c2afe4",
}


def image(path):
    binding, count = next(bindings(path, multi=True))
    if (not binding.accepted or binding.entry != "run" or count != 2
            or hashlib.sha256(binding.image).hexdigest() != IMAGE_HASH
            or binding.image.count(SCHEMA[40:]) != 1):
        raise AssertionError("unexpected two-Boolean binding")
    return binding.image


def record(value, variant=None):
    atoms = [u32(1) + compact(bytes([v])) for v in (not value, value)]
    if variant in ("wrong-atom", "wrong-second"):
        # Tag(true) in place of the first or second Bool.
        atoms[0 if variant == "wrong-atom" else 1] = u32(0) + compact(b"\1")
    elif variant == "no-second":
        atoms.pop()
    elif variant == "extra-atom":
        atoms.append(u32(1) + compact(b"\1"))
    return scalar.record(SCHEMA, atoms, variant)


SCENARIO = scalar.Scenario(
    guest="pair", bundle=BUNDLE, environment="C10_BOOL_IMAGE", source=SOURCE, image_hash=IMAGE_HASH,
    invocations=(scalar.Call("true", True, 1000, 306, 1), scalar.Call("false", False, 345, 306, 1)),
    minimum=345, denied=DENIED, record=record, schema=SCHEMA,
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, BINDINGS, image)
