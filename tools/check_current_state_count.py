#!/usr/bin/env python3
r"""Compare signed Boolean State writers that enumerate their logical prefix.

Build makoto_certified_world_execution with dev-tools from Iroha e89023bece.
The typed image is assembled by the Rust example. No compiler binding or
source patch is required. Run from the node root with the Rust executable
in EXAMPLE and a checked peer in PEER.

    for mode in write exact clear gas remove remove-gas
    do
        python3 -B tools/check_current_state_count.py --case "$mode" --peer "$PEER" \
            --oracle "$EXAMPLE" --regenerate || exit 1
    done

Replace --oracle "$EXAMPLE" --regenerate with --recorded for offline replay.
Use --fixtures DIR to check an existing Rust export. Supply --rust-verifier
PATH to independently verify the certified history.

Both guests observe their own provisional writes. The clear guest repeats
COUNT after deleting the slot. The populated histories also contain a and
balance_extra. Only the latter shares the text prefix. The second count
examines the deleted position and its neighbour. Neither is a live result.
"""

from dataclasses import replace

import check_current_scalar as scalar
from check_current_state_write import scenario


WRITE = scenario(
    "count-write", image_hash="222bc9aa7283149062dbdd87b950e547e7623fcda63a7b5efc67f25a41a9d425",
    typed_args=("write",),
    invocations=(scalar.Call("insert", 0, 200_000, 635, 1, True),
                 scalar.Call("replace", 0, 200_000, 723, 1, False)))
CLEAR = scenario(
    "count-clear", image_hash="e3ac0118ec2c56776d224b3aa89fda3315f8fcc3bc905bdfa54ea91b4e63ce8b",
    typed_args=("clear",), invocations=(scalar.Call("clear", 0, 200_000, 851, 1),))
REMOVE = scalar.Call("remove", 0, 200_000, 1103, 1)


def variant(base, name, args, calls):
    guest = f"state-count-{name}"
    return replace(base, guest=guest, bundle=base.bundle.with_name(f"{guest}.zip"),
                   state_probe=f"count-{name}", typed_args=args, invocations=calls)


SCENARIOS = {
    "write": WRITE,
    "exact": variant(WRITE, "exact", ("write", "635"),
                     (replace(WRITE.invocations[0], limit=635), WRITE.invocations[1])),
    "clear": CLEAR,
    "gas": variant(WRITE, "gas", ("gas", "450", "550", "632"), (
        scalar.Call("read", 0, 450, 450, 180, fault_pc=52),
        scalar.Call("count", 0, 550, 550, 180, fault_pc=60),
        scalar.Call("return", 0, 632, 627, 180, fault_pc=76))),
    "remove": variant(CLEAR, "remove", ("remove",), (REMOVE,)),
    "remove-gas": variant(CLEAR, "remove-gas", ("remove-gas", "650", "1050"), (
        scalar.Call("before-delete", 0, 650, 650, 180, fault_pc=60),
        scalar.Call("after-delete", 0, 1050, 1050, 180, fault_pc=76),
        REMOVE)),
}


if __name__ == "__main__":
    scalar.run(__doc__, WRITE, scenarios=SCENARIOS)
