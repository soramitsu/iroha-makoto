#!/usr/bin/env python3
"""Replay signed C10 StateProbe calls on a populated test World.

Run 'python3 -B tools/check_current_state_present.py --recorded --peer PEER'.
Use --fixtures DIR or --oracle EXAMPLE to compare fresh exports. Build
makoto_certified_world_execution at 431517d743 as in check_current_contract.py,
applying tools/current_state_seed.patch to the archived Rust sources. The
patch enables --contract-state bool present. It seeds the derived balance
key before deployment and exports the original canonical record. Add
--regenerate to save a checked comparison. Use --rust-verifier PATH for
an independent check of the full certified history.

The signed genesis bytes match the absent-state case. The additional
opening entry changes the genesis result and all following World roots.
Height 3 reads the present value for 168 gas. Height 4 spends 86 gas
before STATE_LEN runs out of gas at byte offset 16. Both leave the
original state entry unchanged.
"""

from dataclasses import replace

import check_current_scalar as scalar
from check_current_state_reads import SCENARIO as EMPTY


SCENARIO = replace(
    EMPTY, guest="state-present", bundle=EMPTY.bundle.with_name("state-present.zip"), state_probe="present",
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO)
