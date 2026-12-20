#!/usr/bin/env python3
r"""Compare the two-key C10 state guest against Rust f97cf37652.

    for mode in multi-hints multi-hints-gas multi-cycle multi-contract-abort \
                multi-fee-read multi-foreign-get multi-malformed-open
    do
        python3 -B tools/check_current_state_group_fault.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded to replay the signed histories offline. The hint lists
only balance. Both declared keys must still be available. A charged
failure after SET must restore the opening, including malformed values.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario
from tamper_replay import vector


def group(label, digest, *calls, pc=0, kind=None, seed=()):
    other = b"ValidationFeeRewards" if label == "multi-fee-read" else b"reserve"
    return scenario(f"group-{label}", image_hash=digest, state_names=(b"balance", other),
                    typed_args=(label,), invocations=calls, fault_pc=pc, fault_kind=kind,
                    group_seed=seed)


# The same image runs with two different signed limits or initial values.
HINTS = "464f8ff63277c11a8f25a2045e3ce598dac6cf35679e7c17cf5ef38462f74803"
READ = "08af6b5ff5249760daad656a57607e35a30395d2a4f65a1669da81a5e63d756a"
# Canonical Bytes("old") from the first bytes-write publication. It is
# well formed, but the deployed slot declares Bool.
FOREIGN = vector(bytes.fromhex(
    "4e52543000001874b9c5a52de43e37b44335a3c97d3b005d000000000000008470a75cd900764d00"
    "55000000000000004b52563114d29de3b44bd455ecd8213a3bb51f0d3cbfce00f32c60eb81de6266"
    "67c0aae50100022a000000000601000000036f6c6467ee49075d01235b22a5a6eac6405fe5ef124e"
    "f714a4d92e845b039d8c9652cf"))

SCENARIOS = {
    "multi-hints": group("multi-hints", HINTS,
                         scalar.Call("insert", 0, 200_000, 499, 1, closing_group=True),
                         scalar.Call("replace", 0, 200_000, 675, 1, closing_group=True)),
    "multi-hints-gas": group("multi-hints-gas", HINTS,
                             scalar.Call("rollback", 0, 498, 491, 180), pc=92),
    "multi-cycle": group("multi-cycle",
                         "2f45d6e26baf6751ca4ca2c7fe01e95d8655de3fb6e795d97c770b9b5d067131",
                         scalar.Call("rollback", 0, 200_000, 319, 183), pc=56, kind="cycle"),
    "multi-contract-abort": group("multi-contract-abort",
                                  "a02e7a3062ded8b4a11a6b53527e8ac16876f5c32622b757ae29dcbfea38c0c8",
                                  scalar.Call("rollback", 0, 200_000, 591, 183), pc=104, kind="norito"),
    "multi-fee-read": group("multi-fee-read",
                            "e59a589b4512bcb88496df3d04163d3eeee29e64067deb498faee56a998a4415",
                            scalar.Call("read", 0, 200_000, 178, 1)),
    **{mode: group(mode, READ, scalar.Call("read", 0, 200_000, 200_000, 183, closing_group=True),
                   pc=4, kind="decode", seed=(original, scalar.balance_record(False)))
       for mode, original in (("multi-foreign-get", FOREIGN), ("multi-malformed-open", vector(b"\1")))},
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["multi-hints"], scenarios=SCENARIOS)
