#!/usr/bin/env python3
"""Replay the signed C10 StateProbe deployment and two read-only calls.

Run 'python3 -B tools/check_current_state_reads.py --recorded --peer PEER'.
Use --fixtures DIR or --oracle EXAMPLE to compare fresh Rust exports and
add --regenerate to save a checked history. With --rust-verifier PATH the
Rust first_release_receipts verifier checks the certified carriers too.

Use makoto_certified_world_execution at Rust revision 431517d743 as in
check_current_contract.py. This probe also works without the test patch.
With --contract-state and no image override the Rust example constructs
the C10 ABI V1 image itself. Its sole public entry declares the Boolean
state slot balance and reads the absent value with STATE_HAS and STATE_LEN.
Height 3 consumes 168 gas. At height 4 a 100-gas cap leaves 14 gas before
STATE_LEN traps at byte offset 16. The paid call spends 86 gas.

The first export reused the Boolean opening permissions after matching
signed genesis and checked each applied root against the next Rust header.
"""

import check_current_contract as calls
import check_current_scalar as scalar


SCENARIO = scalar.Scenario(
    guest="state-reads", bundle=calls.BUNDLE.with_name("state-reads.zip"),
    environment=None, source=None,
    image_hash="ef8933d1661088bf75f4bb5a81b00f146419fde4fc8adc1e5c20567f853e3b9f",
    invocations=(scalar.Call("complete", 0, 1000, 168, 1), scalar.Call("short", 0, 100, 86, 180)),
    minimum=0, denied={}, record=None, fault_pc=16, state_probe="absent",
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO)
