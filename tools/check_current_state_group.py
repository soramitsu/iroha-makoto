#!/usr/bin/env python3
r"""Replay shared item limits and physically ordered C10 state writes.

Use makoto_certified_world_execution at 07ff34887b with dev-tools.
The sixteen-slot guest requires the expanded exporter at 9eee2b778e.

    for mode in items-1 items-2 items-get-1 items-get-2 multi-slots-3 \
                multi-slots-8 multi-slots-9 multi-slots-16 multi-delete-2 multi-delete-8
    do
        python3 -B tools/check_current_state_group.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded to replay offline. The one-item limit must roll back
the first SET on the second SET, both before and after certification.
Multi-slot guests declare the numbered keys in reverse order.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def group(label, digest, first, second):
    mode, number = label.rsplit("-", 1)
    count = 2 if mode.startswith("items") else int(number)
    names = (b"balance", b"reserve") if count == 2 else (
        b"balance", *(f"slot{i}".encode() for i in reversed(range(1, count))))
    limited = mode.startswith("items") and number == "1"
    calls = tuple(scalar.Call(f"call-{index}", 0, 200_000, gas, 183 if limited else 1,
                              closing_group=not limited)
                  for index, gas in enumerate((first, second)))
    return scenario(f"group-{label}", image_hash=digest, state_names=names, typed_args=(mode, number),
                    invocations=calls, fault_pc=76, fault_kind="output-items" if limited else None)


SCENARIOS = {
    label: group(label, *values) for label, values in {
        "items-1": ("61a228f2b2187bbd26b2c5a7526d74ee10afd81ce07a55b9d9cfb8e5331df5fe", 481, 481),
        "items-2": ("61a228f2b2187bbd26b2c5a7526d74ee10afd81ce07a55b9d9cfb8e5331df5fe", 497, 497),
        "items-get-1": ("d88d6e05e95bdcc24acbeb0055a65e844ae7995554b0afc75dc02cffdb5dada3", 483, 483),
        "items-get-2": ("d88d6e05e95bdcc24acbeb0055a65e844ae7995554b0afc75dc02cffdb5dada3", 499, 675),
        "multi-slots-3": ("fc1809e0d730593808106c12a42ec9a1ff6c6bb85400e05d530cac50adf0605d", 728, 992),
        "multi-slots-8": ("69b479e6668ef660be5931f0e2de15c1f8088f536ef82046d8349e77826e7cac", 1893, 2597),
        "multi-slots-9": ("e2338b9a75a06cba446487bd5e70fdf45cfe9aa81c6d7d74e124782efa56c8fb", 2126, 2918),
        "multi-slots-16": ("955ebdfae0a5155dae6c5d7c91c81b126de2ecd7aaadc4b67c7c90af8f0e4d17", 3769, 5177),
        "multi-delete-2": ("ce1e0fa4d0bfcb9d57b17e31b71b0806fed5b37e0fef3245da230222f97c488c", 253, 253),
        "multi-delete-8": ("3f5eddb0a7fe0933bbfed98b403e62d32a7e04908ecf4d1c741a536db7f662cc", 923, 923),
    }.items()
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["items-1"], scenarios=SCENARIOS)
