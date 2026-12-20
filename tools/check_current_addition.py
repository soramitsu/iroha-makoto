#!/usr/bin/env python3
"""Check a signed C10 integer addition and a paid numeric overflow.

Run 'python3 -B tools/check_current_addition.py --recorded --peer PEER'.
Use --fixtures DIR or --oracle EXAMPLE to compare fresh Rust outputs. Build
the example as in check_current_contract.py with tools/current_contract.patch.
The first int-math binding supplies C10_MATH_IMAGE. Override the corpus with
--bindings PATH or add --rust-verifier PATH for independent certificate checks.
Add --regenerate to save a successfully checked fresh export.

The guest adds its signed argument to itself. At height 3 the argument is
one and the call consumes 1539 gas. At height 4 the largest 512-bit signed
integer triggers MantissaOverflow at Execute offset 40. Rust charges 1898
of the 2000 gas allowance and preserves the fee. Four signed siblings fail
before receipt creation. The initial export uses the verified single-Bool
genesis opening and the applied roots from subsequent signed commitments.
"""

import hashlib

import check_current_contract as calls
import check_current_scalar as scalar
from check_current_integer import record
from int_call import bindings
from int_math import BINDINGS, MAXIMUM


BUNDLE = calls.BUNDLE.with_name("addition.zip")
SOURCE = b"seiyaku Sample { kotoage fn run(int value) authorize(anyone) -> int { value + value } }"
IMAGE_HASH = "61e656bb4b03073d1a52ae0cca7acc6ed96cb40c8eee7dfc7082b10dd7cbbac8"
# Pin each signed mutation so an unrelated malformed transaction cannot pass.
DENIED = {
    "missing-record": "a036047558f2aa798ac0abed0ce88d7951aeb3703f2ed4f5e4efb20cd72ec59c",
    "wrong-schema": "7e6714dbca12e2092106d4f4024d8cfc48f1f933f3fe6e1cfab53cca764d612d",
    "wrong-atom": "90b3e23625dc3423987e7345c4de5ad0910dff06a07558032fa29694c6483711",
    "short-cap": "be93f73abf14f0059bfa2f7104ee94417804a772c7d6b8ec2b70d8529e85d6a6",
}


def image(path):
    binding = next(bindings(path))
    if (not binding.accepted or binding.entry != "run"
            or hashlib.sha256(binding.image).hexdigest() != IMAGE_HASH):
        raise AssertionError("unexpected signed addition binding")
    return binding.image


SCENARIO = scalar.Scenario(
    guest="addition", bundle=BUNDLE, environment="C10_MATH_IMAGE", source=SOURCE, image_hash=IMAGE_HASH,
    invocations=(scalar.Call("one", 1, 2000, 1539, 1), scalar.Call("maximum", MAXIMUM, 2000, 1898, 183)),
    minimum=484, denied=DENIED, record=record, fault_pc=40, numeric_tag=1,
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, BINDINGS, image)
