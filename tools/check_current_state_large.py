#!/usr/bin/env python3
r"""Verify two-slot C10 Bytes records against Rust 20cf7f37cf.

    for mode in multi-large-open multi-large-set
    do
        python3 -B tools/check_current_state_large.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

A 1,024-byte payload occupies 1,154 bytes in its KRV1 frame. The guest
writes the same first literal to both missing keys. The read-only guest
has a separate populated opening with one large and one short value.
Use --recorded to check each archive without rebuilding Rust.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def pair(mode, digest, *calls, seed=()):
    return scenario(f"group-{mode}", image_hash=digest, state_type="bytes",
                    typed_args=(mode,), state_names=(b"balance", b"reserve"),
                    group_seed=seed, invocations=calls)


SCENARIOS = {
    "multi-large-set": pair(
        "multi-large-set", "a8d54a39d04fc3e24c68b66082539b7b21d0706861972a0f4e448c56a24a6a07",
        scalar.Call("insert", 0, 200_000, 2631, 1, closing_literal=2)),
    "multi-large-open": pair(
        "multi-large-open", "22bac20b6699449a381725a35ccd89926aaebd40900289742e53aefe9e9cbf28",
        scalar.Call("read", 0, 200_000, 1451, 1, closing_group=True),
        scalar.Call("repeat", 0, 200_000, 1451, 1, closing_group=True),
        seed=(scalar.bytes_record(b"*" * 1024), scalar.bytes_record(bytes((0, 255))))),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["multi-large-set"], scenarios=SCENARIOS)
