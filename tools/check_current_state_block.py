#!/usr/bin/env python3
r"""Replay signed C10 transactions sharing a block and a two-slot Bool writer.

Use makoto_certified_world_execution at 9eee2b778e34 with dev-tools.

    for mode in block-calls block-rollback
    do
        python3 -B tools/check_current_state_block.py --case "$mode" --peer "$PEER" \
            --oracle "$EXAMPLE" --regenerate || exit 1
    done

Use --fixtures DIR for existing Rust exports or --recorded for offline
replay. Add --rust-verifier PATH for separate finality checks. The paired
Bool archive supplies a signed single-call sibling for block-calls.

The first height-3 transaction inserts both slots. The middle transaction
runs out of gas and pays its fee. In block-rollback it deletes the first
slot before failing at PC 44. The third transaction must see both original
insertions and write false. Height 4 reopens the published state and
repeats the replacement. Every transaction has its own signed budget,
intent, decision, receipt, output and ordinary FASTPQ statement.
"""

import check_current_scalar as scalar
from check_current_state_group_record import SCENARIOS as pairs
from check_current_state_write import scenario


def block(name, digest, middle, charges, pc, single=None):
    return scenario(name, image_hash=digest, state_names=(b"balance", b"reserve"),
                    typed_args=(name,), single_call=single, invocations=(
                        scalar.Call("shared", 0, (200_000, middle, 199_999), charges,
                                    (1, 180, 1), closing_literal=3, fault_pc=pc),
                        scalar.Call("reopen", 0, 200_000, charges[-1], 1, closing_literal=3),
                    ))


SCENARIOS = {
    "block-calls": block("block-calls", pairs["bool"].image_hash, 498, (499, 498, 675), 68, pairs["bool"]),
    "block-rollback": block("block-rollback", "29a6cf6c35f7b26d9c3f42d0b5e8176b4cd753a93913656f2a5f789d17382ad2",
                            320, (569, 252, 745), 44),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["block-calls"], scenarios=SCENARIOS)
