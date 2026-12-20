#!/usr/bin/env python3
r"""Check typed C10 state records against the signed Rust guest literals.

Use makoto_certified_world_execution at 07ff34887b with dev-tools.

    for mode in string-write bytes-write name-write unit-write quantity-write \
                int-write decimal-write int-divide decimal-divide int-arithmetic decimal-arithmetic
    do
        python3 -B tools/check_current_state_record.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded for offline replay, --fixtures DIR for an existing Rust export
and --rust-verifier PATH to check the carrier chain independently.

The signed images select literal 1 on absence, literal 2 on replacement.
The values include empty text and 雪, old and binary 00ff, opening and updated
names, an unchanged Unit, 42 and -987, and 0.5 and 123.45 for both scaled
types. The division guests fail after SET and leave the slot absent.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def record(label, digest, first, second=None):
    ty, mode = label.split("-")
    if mode == "divide":
        calls = (scalar.Call("divide", 0, 200_000, first, 183),)
    else:
        calls = (scalar.Call("insert", 0, 200_000, first, 1, closing_literal=1),
                 scalar.Call("replace", 0, 200_000, second, 1, closing_literal=2))
    return scenario(f"record-{label}", image_hash=digest, state_type=ty, typed_args=(mode,),
                    invocations=calls, fault_pc=92, numeric_tag=3 if mode == "divide" else None)


SCENARIOS = {
    label: record(label, *values) for label, values in {
        "string-write": ("f0c71ae71908ee39ef2202b7ad08e001f98ac5356c8eae856d8c5e03b8f0d982", 719, 855),
        "bytes-write": ("b7aab82f90f36f5ac80df451afa97abdb7943dc9b30402cb6f8f6d4aa9d3a338", 725, 856),
        "name-write": ("1f86af903b078b2718d50ea0561e95d42db0b7ce28feedb911a17e2eae7a538a", 815, 993),
        "unit-write": ("2ec9c1d113a60672f3fd4d7b51a29044723a2d3dddf284e1719d4cf9571a5791", 633, 720),
        "quantity-write": ("fbe3f4ff20f4f8b1e4887aa2b58e2f513602344a75a17e7c3b3a48b5e79c6028", 811, 989),
        "int-write": ("64dd4c1eff020429de8f894d50df020a08bc463406068f09f96961ae68b55082", 1_718, 1_895),
        "decimal-write": ("ddd25fa577cd0cbcf153a55b4a4482866fb256244c387125f32a226b326371ba", 1_723, 1_901),
        "int-divide": ("25d669bfed5985e3fc8b42542203244c0fde101fce1bf35233e46bff607bfa8f", 1_501),
        "decimal-divide": ("f9bc2476f62970b73e2ee9fffbeed1d34b5c569578f6c427876dd30a93dd2b3d", 1_507),
        "int-arithmetic": ("9f7b15a3c5f6e3938ff3b10c09f4faf20aa3da5a5086d44a31a758fb4556da8c", 22_694, 22_871),
        "decimal-arithmetic": ("de9cbfa937b83a670eb401804179aba164d7b9ddec466ce7d006ea41b0cfed11", 15_057, 15_235),
    }.items()
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["string-write"], scenarios=SCENARIOS)
