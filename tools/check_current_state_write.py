#!/usr/bin/env python3
r"""Check insertion, replacement, deletion and rollback of signed C10 Boolean state.

For example, run the recorded clear case with a checked peer.

    python3 -B tools/check_current_state_write.py --recorded --case clear --peer "$PEER"

Each case uses a separate signed archive. Use --rust-verifier PATH to check
each carrier independently. For a fresh comparison, follow the example
build in check_current_contract.py at 431517d743, substituting
tools/current_writer.patch for tools/current_contract.patch. This sets
the output capacity diagnostic to CALL_TRAPPED (183). The signed execution
must contain HostOutputBytesExceeded (26) at byte 40. Numeric traps also
use 183 but have a different wire encoding.

Set EXAMPLE to the resulting executable and run this loop from the node root.
Keep the checked-in write and clear archives available. Each supplies the
conflicting fifth block for the other.

    for mode in write clear reserved output-short output-exact output-above
    do
        python3 -B tools/check_current_state_write.py --case "$mode" --peer "$PEER" \
            --oracle "$EXAMPLE" --regenerate || exit 1
    done

Omit --regenerate to compare without updating the archives. Use --fixtures DIR
to check an existing Rust export. The write, clear and reserved cases invoke
--contract-state-NAME. The byte limits invoke --contract-output-NAME.

At height 3 the writer inserts true, then replaces it with false at height 4.
Both calls cost 632 gas. The third call deletes the value provisionally, then
exhausts its 220-gas allowance at STATE_SET, byte offset 40. The 162 spent gas
remain payable. The preceding false value survives. Each successor uses the
published World and state originals. The clear guest adds a final deletion.
It spends 702 gas on each successful call and leaves no value at any height.

The reserved path denies STATE_DEL at byte offset 16 and charges 206 gas.
The 226-byte output policy admits DEL and refuses SET at offset 40, charging
314 gas. Both the exact 227-byte and 228-byte policies allow SET.

The first exports used the signed genesis permission set for standard
openings. For the three distinct output limits the Rust test driver supplied
fresh permission rows and refreshed the corresponding entries in the opening
World. Each opening root matched the signed height-2 execution. Applied roots
were checked against the following Rust headers.
"""

from dataclasses import replace

import check_current_contract as calls
import check_current_scalar as scalar


SCENARIO = scalar.Scenario(
    guest="state-write", bundle=calls.BUNDLE.with_name("state-write.zip"),
    environment=None, source=None,
    image_hash="cd827785277d7a2f42f0218ab8a9fd29bf0c12cfe671b6f17444a0da7baad501",
    invocations=(
        scalar.Call("insert", 0, 2000, 632, 1, True),
        scalar.Call("replace", 0, 2000, 632, 1, False),
        scalar.Call("rollback", 0, 220, 162, 180, False),
    ),
    minimum=0, denied={}, record=None, fault_pc=40, state_probe="write",
)


def scenario(name, **options):
    guest = f"state-{name}"
    return replace(SCENARIO, guest=guest, bundle=calls.BUNDLE.with_name(f"{guest}.zip"),
                   state_probe=name, **options)


SCENARIOS = {
    "write": SCENARIO,
    "clear": scenario(
        "clear", image_hash="7150a55074262ce96fe25b528d0de7a6f97935cf0b5de352f68c2274501b4f5e",
        invocations=(scalar.Call("first", 0, 2000, 702, 1), scalar.Call("second", 0, 2000, 702, 1),
                     scalar.Call("rollback", 0, 220, 162, 180))),
    "reserved": scenario(
        "reserved", image_hash="ae4510281548914aeb0d335898496d3795dd87be7a1b8f5f84503d1b6d6a9565",
        invocations=(scalar.Call("denied", 0, 2000, 206, 182),), fault_pc=16),
    "output-short": scenario("output-short", fault_kind="output-bytes", invocations=(scalar.Call("exceeded", 0, 2000, 314, 183),)),
    "output-exact": scenario("output-exact"),
    "output-above": scenario("output-above"),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, scenarios=SCENARIOS)
