#!/usr/bin/env python3
r"""Validate Boolean-key StateMap writes and rollback against signed Rust f97cf37652.

    for ty in bool int decimal quantity bytes name string unit
    do
        python3 -B tools/check_current_state_map.py --case "$ty" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded for offline checks. The map contains only the true key after
insertion. A second call at a gas cap of ten traps before SET. Confirm the
unchanged true entry and continued absence of the false key after settlement.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def writer(ty, digest, gas):
    # Rust canonical_state_map_path hex-encodes the entire key record,
    # including its Norito header and checksum, without a Vec length.
    names = tuple(b"balance/" + scalar.balance_record(bit)[8:].hex().encode() for bit in (False, True))
    return scenario(f"map-{ty}", image_hash=digest, state_names=names, state_type=ty,
                    typed_args=("map-write",), fault_pc=4,
                    invocations=(scalar.Call("insert", 0, 200_000, gas, 1, closing_literal=2),
                                 scalar.Call("exhausted", 0, 10, 10, 180, closing_group=True)))


SCENARIOS = {
    ty: writer(ty, *data) for ty, data in {
        "bool": ("f07d9d6241c64df74765ea4d79c58780c5ac21e6d24385921cd73a3b92c196df", 362),
        "int": ("694052330afc5274089ee0b56a905347d4840e2baf5e12b6a0ccf3625e289e24", 449),
        "decimal": ("48a9644bad1de7024b8475eec7d00a5fd7f28747bcdf0a29640c9f7d05a7b7e8", 450),
        "quantity": ("4204a04844f28135163441c2568120175b1a8c400796cdaf25f49f1ebd262500", 450),
        "bytes": ("2bb9ebd02122ce405b5bd07a5c7dd8e407daca9bac308ebfba22ecdde21f666f", 407),
        "name": ("a866a742116fc68288349980c2010c0effb030897574b12e299e61aa5011ff78", 452),
        "string": ("f85c8ed28f74e25f88eabd4c8b79922a99f6133ecf8e3110239e262ddcf1a7ef", 404),
        "unit": ("eac9b565d45dd31a12bf6f3a786b8b8de211e738316ce85ab011f1e5e6de86e4", 361),
    }.items()
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["bool"], scenarios=SCENARIOS)
