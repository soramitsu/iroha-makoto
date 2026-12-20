#!/usr/bin/env python3
r"""Replay paid failures of the signed C10 Boolean state guest.

Use makoto_certified_world_execution from Rust 07ff34887b with dev-tools.
This includes the missing-result correction to the e89023bece exporter.
The original typed guest images and signed ledger outputs are unchanged.

    for mode in cycle abort no-result bad-result divide-word wrong bad-record bad-path native
    do
        python3 -B tools/check_current_state_fault.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded instead of --regenerate --oracle "$EXAMPLE" to run offline.
An existing export directory can be checked with --fixtures DIR. The optional
--rust-verifier PATH checks each certified carrier independently.

The same local decision 183 represents several distinct wire rejections.
Only an actual ABORT produces AssertionFailed here. An unwritten result takes
the baseline executor admission projection. A nonzero Unit word instead
produces an execution DecodeError at the return instruction. None of these
failed invocations may publish a provisional write.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def fault(mode, digest, gas, pc, kind=None, numeric=None):
    verdict = 182 if mode == "native" else 183
    return scenario(f"fault-{mode}", image_hash=digest, typed_args=(mode,), fault_pc=pc,
                    fault_kind=kind, numeric_tag=numeric,
                    invocations=(scalar.Call(mode, 0, 200_000, gas, verdict),))


SCENARIOS = {
    "cycle": fault("cycle", "356ce95801f20c5cfbe3fbf4e1c3a6786347f2e187c98b99d2ba97d743366566",
                   473, 56, "cycle"),
    "abort": fault("abort", "3689b489b5322d40a43a9e39f3eb68512d2a3fca03be4c0d6fec301add452d31",
                   640, 68, "assertion"),
    "no-result": fault("no-result", "b13998e15c58de1a073270aacfdbab40ebba57c09a6af9c1ecfc7939caf4c88f",
                       632, 72, "control-flow"),
    "bad-result": fault("bad-result", "e7a0c8a23f957a4dba8400ac08a82ded7058463be5ddeabf9803f42df92db97e",
                        636, 80, "decode"),
    "divide-word": fault("divide-word", "31f363c68db065b7ae070a69fccf7ce61319d066b0ad4b4487d0fae445da8404",
                         629, 64, numeric=3),
    "wrong": fault("wrong", "4107a0694448c60683445264750ee9dcefeda82fdb56373bd3263676db7f8adb",
                   402, 44, "decode"),
    "bad-record": fault("bad-record", "7e8fd6e8b396157fdfd5829ea221709bc709160630fc9421f1723882c2cded95",
                        228, 44, "decode"),
    "bad-path": fault("bad-path", "b0a6bb0e7544259d57e0df000a59ce70249a94b3330a608bf9f2e89f6e81aa51",
                      32, 4, "decode"),
    "native": fault("native", "693599ac9c0d05d896675e04bc6db68fbc393858f33c4255be51549d69338abf",
                    80, 4),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["cycle"], scenarios=SCENARIOS)
