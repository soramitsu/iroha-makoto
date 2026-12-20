#!/usr/bin/env python3
r"""Verify C10 Bytes records against Rust 7c60ceff30 (single) and 20cf7f37cf (grouped).

    for mode in multi-large-open multi-large-set large-write
    do
        python3 -B tools/check_current_state_large.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

A 1,024-byte payload occupies 1,154 bytes in its KRV1 frame. The guest
writes the same first literal to both missing keys. The read-only guest
has a separate populated opening with one large and one short value.
The single-key writer stores a full 2,048-byte record, reopens it under
a ten-gas cap, and then replaces the original with two binary bytes.
Use --recorded to check each archive without rebuilding Rust.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def pair(mode, digest, *calls, seed=()):
    return scenario(f"group-{mode}", image_hash=digest, state_type="bytes",
                    typed_args=(mode,), state_names=(b"balance", b"reserve"),
                    group_seed=seed, invocations=calls)


def full_record(files, cases, probe, refuse):
    # Recreate both envelopes independently of the signed literals.
    large = scalar.bytes_record(b"*" * 1918)
    replacement = scalar.bytes_record(bytes((0, 255)))
    if len(large) != 2056 or len(replacement) != 140:
        raise AssertionError("unexpected World original size")
    for h in (3, 4, 5):
        inputs = cases[h][1]
        if inputs["closing-state.bare"] != (replacement if h == 5 else large):
            raise AssertionError(f"height {h} published the wrong Bytes value")
        if h > 3:
            if inputs["state.bare"] != large:
                raise AssertionError(f"height {h} lost the retained 2,048-byte record")
            for size in (1917, 1918, 1919):
                changed = scalar.bytes_record(b"x" * size)
                refuse(f"different {size}-byte payload", source_height=h,
                       changes={"state.bare": changed})


SCENARIOS = {
    "large-write": scenario(
        "large-write", state_type="bytes", typed_args=("large-write",),
        image_hash="cdd75359fccc19e0d7c7aa39cf4583ad84d49d5077a9cf21a25ad3cac3b2d1c7",
        exporter_revision="7c60ceff306a3aa430fd5b8a1dfffdf457019bd5", check_context=full_record,
        invocations=(scalar.Call("insert", 0, 200_000, 4555, 1, closing_literal=1),
                     scalar.Call("retain", 0, 10, 10, 180, fault_pc=4, closing_literal=1),
                     scalar.Call("replace", 0, 200_000, 2771, 1, closing_literal=2))),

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
