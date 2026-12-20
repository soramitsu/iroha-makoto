"""Compare signed C10 calls with two through sixteen ordered Boolean arguments."""
from dataclasses import dataclass
from struct import pack

import bool_call
from compare import HERE, REVISION
from unit import Binding


BINDINGS = bool_call.BINDINGS.with_name(f"multi-bool-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"multi_bool-{REVISION[:10]}.txt.gz"


@dataclass(frozen=True)
class Case:
    binding: Binding
    mask: int
    gas: int
    status: int
    result: int = 0
    change: int = 0
    count: int = 0
    cost: int = 0

    def frame(self):
        # Bit i is the value of the i-th declared parameter.
        return pack("<QHB", self.gas, self.mask, self.change) + self.binding.raw


def charges(index, count, mask):
    # Each flagN occupies 28 bytes in the canonical argument schema.
    # Include longer names and the Compact vector prefix expansion at five.
    schema = 49 + 28 * count + (count >= 5) + max(0, count - 10)
    if index == 18:  # amount, enabled
        schema += 3
    size = 82 + 7 * count
    precharge = 32 + schema + size + 8 * count
    # Preparation must reserve a second record length. The actual guest
    # execution of an identity validates one node and one word per argument.
    cost = precharge + 39 + 9 * count
    if index == 19:  # flag0 && flag1
        cost += 6 + (mask & 1)
    if index == 44:  # flag0 && flag8 && flag15
        cost += 12 + (mask & 1) + int((mask & 0x101) == 0x101)
    return precharge + size, cost


def programs(path):
    corpus = list(bool_call.bindings(path, multi=True))
    widths = [*range(2, 17), 16, 16, 3, 2, 2]
    if ([count for _, count in corpus] != widths + [0] * 24 + [16]
            or [b.accepted for b, _ in corpus] != [True] * len(widths) + [False] * 24 + [True]):
        raise SystemExit("unexpected signed multi-Boolean admission corpus")
    cases = {}

    def add(name, index, mask, gas=1_000_000, change=0):
        binding, count = corpus[index]
        gate, cost = charges(index, count, mask)
        status, result = 0, 0
        if not binding.accepted or change or gas < gate:
            status = 1
        elif gas < cost:
            status = 2
            cost -= 8  # failed result word debit
        elif index == 19:
            result = int(mask == 3)
        elif index == 44:
            result = int((mask & 0x8101) == 0x8101)
        else:
            slot = {15: 0, 16: 8, 17: 1, 18: 0}.get(index, count - 1)
            result = (mask >> slot) & 1
        cases["multi/" + name] = Case(binding, mask, gas, status, result, change, count, cost)

    for index in range(len(corpus)):
        add(f"binding-{index}", index, 1)
    for index, count in enumerate(widths):
        name = f"last-{count}" if index < 15 else ("first", "middle", "view", "named", "and")[index - 15]
        full = (1 << count) - 1
        # Probe each slot in isolation, then invert it. A swapped parameter
        # must be observable even when all values have the same ABI type.
        masks = {0, full, full & 0x5555, full & 0xaaaa}
        for bit in range(count):
            masks.update((1 << bit, full ^ (1 << bit)))
        for mask in sorted(masks):
            add(f"{name}-{mask}", index, mask)
        gate, cost = charges(index, count, full)
        for gas in (0, cost, gate - 1, gate, gate + 1):
            add(f"{name}-gas-{gas}", index, full, gas)

    # For the signed conjunction the admission gate is 1052, but the final
    # result word requires 1053..1055 depending on short-circuit evaluation.
    for pattern in range(8):
        mask = (pattern & 1) | ((pattern & 2) << 7) | ((pattern & 4) << 13)
        for gas in (1051, 1052, 1053, 1054, 1055, 1_000_000):
            add(f"and-16-{pattern}-{gas}", 44, mask, gas)

    # Both extremes of the supported arity include the full set of record
    # mutations. Every malformed record has ample gas for preparation.
    for index in (0, 14):
        count = widths[index]
        for change, label in enumerate((
            "schema", "tag-first", "tag-last", "short-arity", "extra-atom",
            "noncanonical-first", "noncanonical-last", "length", "huge-count",
            "empty-count", "checksum", "truncated", "trailing", "layout",
        ), 1):
            add(f"record-{count}-{label}", index, 1, change=change)
    return cases


def check_reference(cases, records, rows):
    for name, case in cases.items():
        row = rows[name]
        if row[0] != case.status or bool(records[name]) != case.binding.accepted:
            raise SystemExit(f"{name} expected status {case.status}, got {row}")
        if case.binding.accepted and not case.change:
            atoms = b"".join(b"\x06\x01\0\0\0\x01" + bytes([(case.mask >> i) & 1])
                             for i in range(case.count))
            record = records[name]
            if (len(record) != 82 + len(atoms)
                    or record[74:] != pack("<Q", case.count) + atoms):
                raise SystemExit(f"{name} unexpected argument table order")
        if row == (1,):
            continue
        if row[-2:] != (int(case.status == 0), case.result):
            raise SystemExit(f"{name} unexpected Boolean result {row[-2:]}")
        if case.status == 2 and (row[1], row[3]) != (1556, 17):
            raise SystemExit(f"{name} unexpected out-of-gas location")
        if row[2] != case.gas - case.cost:
            raise SystemExit(f"{name} unexpected charge {case.gas - row[2]}")
        if row[4 + 12] != 0x100000 + 8 * case.count or row[4 + 13] != 1:
            raise SystemExit(f"{name} unexpected root result table")


if __name__ == "__main__":
    bool_call.run_suite(__doc__, title="multi-Bool", binding_path=BINDINGS, fixture=FIXTURE,
                        adapter="multi_bool", build_cases=programs, check_cases=check_reference,
                        controls=("multi/last-2-3", "multi/named-3", "multi/last-16-0"))
