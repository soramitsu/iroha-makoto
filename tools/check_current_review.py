#!/usr/bin/env python3
r"""Compare the signed Unit guest with one reviewed Boolean input.

Build makoto_certified_world_execution with dev-tools at f97cf37652
and use its --contract-typed bool argument mode.

    python3 -B tools/check_current_review.py --peer "$PEER" --regenerate --oracle "$EXAMPLE"

Use --recorded for offline replay. Keep the metadata inserted by
contract_state::argument_review. Both signed records are valid inputs.
A false approval writes a nonzero Unit result and fails at RETURN, PC 20.
"""

import check_current_contract as calls
import check_current_scalar as scalar
from check_current_outputs import u32
from tamper_replay import compact


def record(value, variant=None):
    return scalar.record(scalar.schema([b"approved"], 3), [u32(1) + compact(bytes([value]))], variant)


SCENARIO = scalar.Scenario(
    guest="review", bundle=calls.BUNDLE.with_name("review.zip"), environment=None, source=None,
    image_hash="5ab592d18db70c31102caab7432d04e209d0abfecdff3a1862ccb1082e24d096",
    invocations=(scalar.Call("yes", 1, 200_000, 248, 1), scalar.Call("no", 0, 200_000, 248, 183)),
    minimum=0, denied={}, record=record, fault_pc=20, fault_kind="decode", typed_args=("argument",),
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO)
