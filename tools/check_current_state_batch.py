#!/usr/bin/env python3
r"""Replay a signed atomic Batch of two calls to the same C10 state writer.

Use makoto_certified_world_execution at 9eee2b778e with dev-tools.
Each history includes a deployment and one or two signed batches.

    for mode in batch-items-1 batch-items-2 batch-fail
    do
        python3 -B tools/check_current_state_batch.py --case "$mode" --peer "$PEER" \
            --oracle "$EXAMPLE" --regenerate || exit 1
    done

Use --fixtures DIR for an existing Rust export, or --recorded to replay
the checked archives. Add --rust-verifier PATH for independent carrier
verification. The signed single-call items-get and paired Bool archives
supply conflicting height-3 blocks with identical parents.

The output limits apply per invocation. With one item the second SET of
the first call fails at PC 76. Two items allow both calls to complete,
first inserting true and then replacing it with false for 499 + 675 gas.
The two calls draw from the same gas allowance. At 1,000 gas the second
call fails at PC 72 and the first call's writes must also disappear.
The next funded batch must observe two empty slots.
"""

import check_current_scalar as scalar
from check_current_state_group import SCENARIOS as groups
from check_current_state_group_record import SCENARIOS as pairs
from check_current_state_write import scenario


def batch(label, *calls, fault_kind=None):
    if label == "batch-fail":
        typed_args = (label,)
        single = pairs["bool"]
    else:
        mode, limit = label.rsplit("-", 1)
        typed_args = (mode, limit)
        single = groups[f"items-get-{limit}"]
    return scenario(label, image_hash=single.image_hash, state_names=single.state_names,
                    typed_args=typed_args, batch_size=2, single_call=single,
                    invocations=calls, fault_kind=fault_kind)


# Literal 3 is the false record selected for both slots after the initial
# insertions. Verify its bytes and both World hashes after a funded batch.
FUNDED = scalar.Call("funded", 0, 200_000, 499 + 675, 1, closing_literal=3)
SCENARIOS = {
    "batch-items-1": batch("batch-items-1", scalar.Call("limited", 0, 200_000, 483, 183, fault_pc=76),
                           fault_kind="output-items"),
    "batch-items-2": batch("batch-items-2", FUNDED),
    "batch-fail": batch("batch-fail", scalar.Call("rollback", 0, 1_000, 1_000, 180, fault_pc=72), FUNDED),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["batch-items-1"], scenarios=SCENARIOS)
