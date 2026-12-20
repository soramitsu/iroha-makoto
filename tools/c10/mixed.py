"""Compare public signed calls with mixed Bool and Int parameters on the C10 IVM."""
from dataclasses import dataclass
import operator
from struct import pack, unpack

import bool_call
from compare import HERE, REVISION
import int_call
from int_call import mantissa
from int_math import MAXIMUM, MINIMUM, allocation
from programs import HEADERS, INPUT
from unit import Binding
from values import number

BINDINGS = int_call.BINDINGS.with_name(f"mixed-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"mixed-{REVISION[:10]}.txt.gz"


def bindings(path):
    return int_call.bindings(path, mixed=True)


@dataclass(frozen=True)
class Case:
    binding: Binding
    args: tuple
    boolean: bool
    gas: int = 1_000_000
    status: int = 0
    result: int = 0
    pointer: int = 0
    mutation: int = 0
    index: int = 0
    cost: int | None = None
    unit: bool = False

    def frame(self):
        kind = 0 if self.unit else 1 if self.boolean else 2
        data = pack("<QBBBB", self.gas, kind, len(self.args),
                    self.mutation, self.index)
        for value in self.args:
            if type(value) is bool:
                data += bytes([value])
            else:
                raw = mantissa(value)
                data += pack("<BI", 2, len(raw)) + raw
        return data + self.binding.raw


def argument_bytes(values):
    def field(body):
        n = len(body)
        prefix = bytes([n]) if n < 128 else bytes([n & 127 | 128, n >> 7])
        return prefix + body

    def atom(value):
        if type(value) is bool:
            return pack("<IBB", 1, 1, value)
        envelope = number(17, value)
        return pack("<I", 2) + field(pack("<Q", len(envelope)) + envelope)

    return field(pack("<Q", len(values)) + b"".join(field(atom(v)) for v in values))


def threshold(values, schema_size):
    # The admission check reserves an entire extra record and up to seven
    # alignment bytes per pointer. Only Int parameters occupy the input arena.
    record_size = 40 + 33 + len(argument_bytes(values))
    pointers = sum(type(v) is int for v in values)
    return 32 + 2 * record_size + schema_size + 8 * len(values) + 7 * pointers


def quotient(a, b):
    # Public Int division truncates toward zero.
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


# In signed admission order. A returned Int can point at a declared slot,
# a new allocation after the last argument or a literal in the signed image.
INTEGER_TABLE = tuple(range(1, 17))
ALTERNATING = tuple(i + 1 if i % 2 else True for i in range(16))
SIGNATURES = (
    # label, sample arguments, schema bytes, sample gas used, selected slot, computation
    ("add", (1, 2), 97, 1866, None, operator.add),
    ("choose", (True, 2, 3), 124, 1016, lambda a: 1 if a[0] else 2, None),
    ("flag", (1, True, 3), 124, 908, lambda a: 1, None),
    ("second", (1, True, 3), 124, 1008, lambda a: 2, None),
    ("choose-last", (1, 2, True), 124, 1016, lambda a: 0 if a[2] else 1, None),
    ("subtract", (1, 2), 97, 1866, None, operator.sub),
    ("divide", (1, 2), 97, 1878, None, quotient),
    ("int-flag", (1, True), 100, 580, lambda a: 1, None),
    ("flag-int", (True, 2), 100, 680, lambda a: 1, None),
    ("last", INTEGER_TABLE, 456, 5558, lambda a: 15, None),
    ("middle", ALTERNATING, 456, 3326, lambda a: 9, None),
    ("late-flag", ALTERNATING, 456, 3226, lambda a: 14, None),
    *((name, (1, 2), 97, 1569, None, fn) for name, fn in (
        ("lt", operator.lt), ("le", operator.le), ("gt", operator.gt),
        ("ge", operator.ge), ("eq", operator.eq), ("ne", operator.ne),
    )),
    ("literal", (True, False), 97, 400, None, lambda a, b: int(a)),
)


def programs(path):
    corpus = list(bindings(path))
    accepted = len(SIGNATURES)
    if [b.accepted for b in corpus] != [True] * accepted + [False] * 24:
        raise SystemExit("unexpected signed mixed admission corpus")
    cases = {}

    def add(i, label, args, *, gas=1_000_000, cost=None, mutation=0, index=0):
        op, sample, size, _, select, fn = SIGNATURES[i]
        boolean = type(sample[select(sample)] if select else fn(*sample)) is bool
        status, value, ptr = 0, 0, 0
        if mutation or gas < threshold(args, size):
            status = 1
        elif cost is not None and gas < cost:
            status = 2
        else:
            try:
                slot = select(args) if select else len(args)
                value = args[slot] if select else fn(*args)
                if not MINIMUM <= value <= MAXIMUM:
                    status = 23
                if op == "literal":
                    # LDLIT returns a pointer into the original image. It
                    # does not allocate another copy on the input page.
                    ptr = corpus[i].image.index(number(17, value)) - len(HEADERS[0])
                elif not boolean:
                    ptr = INPUT + sum(allocation(v) for v in args[:slot] if type(v) is int)
            except ZeroDivisionError:
                status = 11
        cases[f"mixed/{op}-{label}"] = Case(
            corpus[i], args, boolean, gas, status, value, ptr, mutation, index,
            cost if status not in (1, 2) else None,
        )

    for i, (_, args, size, cost, _, _) in enumerate(SIGNATURES):
        add(i, "sample", args, cost=cost)
        gate = threshold(args, size)
        for gas in sorted({0, gate - 1, gate, gate + 1, (gate + cost) // 2,
                           cost - 1, cost, cost + 1}):
            add(i, f"gas-{gas}", args, gas=gas, cost=cost)

    # Both branches return an admitted literal from the code image.
    for a, cost in ((True, 400), (False, 401)):
        for b in (True, False):
            for gas in (cost - 1, cost, 1_000_000):
                add(18, f"branch-{int(a)}-{int(b)}-{gas}", (a, b), gas=gas, cost=cost)

    # Swapping the values of two Int parameters keeps the record well-typed.
    # Equal encodings must still allocate independent aligned envelopes.
    pairs = [(0, 0), (1, -1), (-7, 3), (-7, -3), (7, -3), (4, 0),
             (127, 128), (-129, -128), (1 << 39, (1 << 39) - 1),
             ((1 << 63) - 1, 1 << 63), (-(1 << 64), 1 << 64),
             ((1 << 255) + 1, 1 << 255), (MINIMUM, MINIMUM),
             (MAXIMUM, MAXIMUM), (MINIMUM, -1), (MAXIMUM, 1),
             (MINIMUM, 1), (MAXIMUM, -1), (MINIMUM, MAXIMUM), (MAXIMUM, MINIMUM)]
    for i in (0, 5, 6, *range(12, 18)):
        for n, pair in enumerate(pairs):
            add(i, f"pair-{n}", pair)

    # Separate out-of-gas during the syscall from its fully charged fault.
    for i, pair, cost in ((0, (MAXIMUM, 1), 2034), (5, (MINIMUM, 1), 2034),
                          (6, (4, 0), 1544), (6, (MINIMUM, -1), 2134)):
        for gas in (cost - 1, cost, cost + 1):
            add(i, f"fault-{gas}", pair, gas=gas, cost=cost)

    for n, (a, b) in enumerate(pairs):
        for flag in (False, True):
            name = f"branch-{n}-{int(flag)}"
            add(1, name, (flag, a, b))
            add(2, name, (a, flag, b))
            add(3, name, (a, flag, b))
            add(4, name, (a, b, flag))
            add(7, name, (a, flag))
            add(8, name, (flag, b))

    # These two calls also appear in signed ledger proposals.
    for flag, cost in ((True, 1064), (False, 1082)):
        args = (flag, -2, 1 << 128)
        for gas in (797, 798, cost - 1, cost, 2000):
            add(1, f"ledger-{int(flag)}-{gas}", args, gas=gas, cost=cost)

    # Compact atom length boundaries and pointer alignment independently
    # affect the second address. Exercise every possible first Int width.
    for width in range(65):
        first = -(1 << (8 * width - 1)) if width else 0
        add(3, f"width-{width}", (first, False, MAXIMUM))
    for i in (9, 10, 11):
        for j, value in enumerate((0, -129, MAXIMUM, MINIMUM)):
            args = tuple(value if type(v) is int else False for v in SIGNATURES[i][1])
            add(i, f"equal-{j}", args)
        for slot in range(16):
            args = list(SIGNATURES[i][1])
            args[slot] = MINIMUM if type(args[slot]) is int else False
            add(i, f"slot-{slot}", tuple(args))

    # Both signed result kinds reject malformed records. Every Int mutation
    # is enclosed in a canonical record, including faults in unused slots.
    for i in (1, 11):
        args = SIGNATURES[i][1]
        for mutation, label in ((1, "schema"), (3, "missing"), (4, "extra"),
                                (6, "swapped"), (7, "checksum")):
            add(i, f"bad-{label}", args, mutation=mutation, index=1)
        for slot in range(len(args)):
            for mutation in (2, 5):
                add(i, f"bad-type-{slot}-{mutation}", args, mutation=mutation, index=slot)
        for slot in (1, len(args) - 1):
            for mutation in range(8, 24):
                add(i, f"bad-int-{slot}-{mutation}", args, mutation=mutation, index=slot)
    for j, binding in enumerate(corpus[accepted:]):
        args = SIGNATURES[0 if j < 17 else 1][1]
        cases[f"mixed/refused-{j}"] = Case(binding, args, False, status=1)
    return cases


def check_reference(cases, records, rows):
    for name, case in cases.items():
        row = rows[name]
        if row[0] != case.status or bool(records[name]) != case.binding.accepted:
            raise SystemExit(f"{name} expected status {case.status}, got {row}")
        if case.binding.accepted and not case.mutation:
            if records[name][73:] != argument_bytes(case.args):
                raise SystemExit(f"{name} unexpected argument record")
        if row == (1,):
            continue
        result = (0,) * 10
        if not case.status:
            if case.boolean or case.unit:
                result = (1, int(case.result), *(0,) * 8)
            else:
                limbs = unpack("<8Q", case.result.to_bytes(64, "little", signed=True))
                result = (1, case.pointer, *limbs)
        if row[-10:] != result:
            raise SystemExit(f"{name} expected result {result}, got {row[-10:]}")
        if case.cost is not None and row[2] != case.gas - case.cost:
            raise SystemExit(f"{name} unexpected gas charge {case.gas - row[2]}")


def replay(peer, cases, records, expected, controls):
    # The transcript reserves eight limbs for every result. The Bool CLI
    # prints the scalar and omits those eight guaranteed zero limbs.
    integers = {k: v for k, v in cases.items() if not v.boolean}
    flags = {k: v for k, v in cases.items() if v.boolean}
    words = {k: expected[k][:len(bool_call.COLUMNS)] for k in flags}
    int_call.replay(peer, integers, records, expected, controls[0])
    bool_call.replay(peer, flags, records, words, controls[1])


if __name__ == "__main__":
    int_call.run_suite(
        __doc__, title="mixed", binding_path=BINDINGS, fixture=FIXTURE, adapter="mixed",
        build_cases=programs, check_cases=check_reference, replay_cases=replay, checks=39,
        controls=(("mixed/choose-sample", "mixed/choose-last-sample"),
                  ("mixed/flag-sample", "mixed/int-flag-sample", "mixed/late-flag-sample")),
    )
