#!/usr/bin/env python3
r"""Compare count and paginated scans of a Boolean-key StateMap to Iroha f97cf37652.

    for mode in count empty full-page scan exact scan-gas zero-limit bad-limit bad-cursor wrong-scope
    do
        python3 -B tools/check_current_state_range.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Replace --regenerate --oracle "$EXAMPLE" with --recorded for offline checks.
The populated map has both Boolean entries and a lexical neighbour. Scan
resumes twice with the returned cursor. All three original records survive.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def reader(label, digest, gas, *, kind=None, pc=36, args=None):
    names = tuple(b"balance/" + scalar.balance_record(bit)[8:].hex().encode() for bit in (False, True))
    names += (b"balance_extra",)
    seeded = label in ("count", "full-page", "scan", "exact", "scan-gas")
    seed = tuple(scalar.balance_record(i == 0) for i in range(3)) if seeded else ()
    if label == "scan-gas":
        invocations = tuple(scalar.Call(f"cap-{cap}", 0, cap, spent, 180, fault_pc=site)
                            for cap, spent, site in gas)
        args = ("scan-gas", *(str(cap) for cap, _, _ in gas))
    elif kind:
        invocations = (scalar.Call("fault", 0, 200_000, gas, 183),)
    else:
        invocations = (scalar.Call("first", 0, 86_959 if label == "exact" else 200_000, gas, 1),
                       scalar.Call("repeat", 0, 200_000, gas, 1))
    return scenario(f"range-{label}", image_hash=digest, state_names=names, typed_args=args or (label,),
                    group_seed=seed, invocations=invocations, fault_pc=pc, fault_kind=kind)


SCENARIOS = {
    "count": reader("count",
                     "14fb48251ef0bb41b353df175a9aad1970e57be1c88d8b8a37280eb3f029d191",
                     685),
    "empty": reader("empty",
                     "d4fea887b395ade5df29cff8436f1a2dc27e9f4252d217379a4e633582bae693",
                     357),
    "full-page": reader("full-page",
                     "cb0788a83a6a72f349461974eba0736cd143e503ad44141bb5f2e5f561ca2367",
                     1827),
    "scan": reader("scan",
                     "82a671c5f620c127a1b83a85618b8bc9f2853ed700d64b8e7996b747ced16ded",
                     3833),
    "exact": reader("exact",
                     "82a671c5f620c127a1b83a85618b8bc9f2853ed700d64b8e7996b747ced16ded",
                     3833, args=("scan", "86959")),
    "scan-gas": reader("scan-gas",
                     "82a671c5f620c127a1b83a85618b8bc9f2853ed700d64b8e7996b747ced16ded",
                     [(998, 679, 36), (84070, 84070, 36), (85514, 85514, 52), (85515, 85515, 68), (86958, 86958, 68)]),
    "zero-limit": reader("zero-limit",
                     "61393d4c9a42449aab0583309b40e8ec038745225346bb74a4984384e1b900fa",
                     91, kind="norito", pc=36),
    "bad-limit": reader("bad-limit",
                     "1bd146597c6887dda4e906e4bbd62f2ec7376b09f419adbaf0aafc82a9f26931",
                     91, kind="norito", pc=36),
    "bad-cursor": reader("bad-cursor",
                     "b4adbb40a6d581ab604cafc5a385f09d9026d1a21a1253351147baa5aab92de2",
                     200000, kind="norito", pc=36),
    "wrong-scope": reader("wrong-scope",
                     "b1cbab0d6fe8be56c42b89c8bd60d2b76bba4be32980c3f469d740f3b46b361f",
                     200000, kind="norito", pc=36),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["scan"], scenarios=SCENARIOS)
