"""Compare signed 512-bit Int arithmetic with the pinned Rust C10 IVM."""
from math import isqrt

import int_call
from compare import HERE, REVISION
from int_call import Case, charges, mantissa


BINDINGS = int_call.BINDINGS.with_name(f"int-math-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"int_math-{REVISION[:10]}.txt.gz"
MINIMUM = -(1 << 511)
MAXIMUM = (1 << 511) - 1


def reciprocal(x):
    # Signed division truncates toward zero, including 1 / (-2).
    if x == 0:
        raise ZeroDivisionError
    return x if abs(x) == 1 else 0


# Signed entries in admission order. The last column gives the Rust charge
# for x=1, used to probe the exact gas boundary for each generated program.
OPERATIONS = (
    ("add", lambda x: x + x, 1539),
    ("decrement", lambda x: x - 1, 1535),
    ("square", lambda x: x * x, 1539),
    ("negate", lambda x: -x, 1495),
    ("divide", lambda x: x // x, 1555),
    ("remainder", lambda x: x % x, 1551),
    ("subtract", lambda x: x - x, 1535),
    ("reciprocal", reciprocal, 1555),
    ("increment", lambda x: x + 1, 1539),
    ("twice-plus-one", lambda x: x * 2 + 1, 2441),
    ("view", lambda x: x + x, 1540),
)


def allocation(value):
    return (83 + len(mantissa(value)) + 7) & ~7


def programs(path):
    corpus = list(int_call.bindings(path))
    if [b.accepted for b in corpus] != [True] * len(OPERATIONS) + [False] * 24:
        raise SystemExit("unexpected signed arithmetic admission corpus")
    cases = {}

    def add(index, label, value, *, gas=1_000_000, cost=None):
        name, evaluate, _ = OPERATIONS[index]
        pointer = 0x200000 + allocation(value)
        if name == "twice-plus-one":
            pointer += allocation(2 * value)
        gate, _, _ = charges(value, 78 if name == "view" else 77)
        status, result = 0, None
        if gas < gate:
            status = 1
        elif cost is not None and gas < cost:
            status = 2
        else:
            try:
                result = evaluate(value)
                if not MINIMUM <= result <= MAXIMUM:
                    status = 23
            except ZeroDivisionError:
                status = 11
        cases[f"math/{name}-{label}"] = Case(
            corpus[index], gas, value, status, result=result, pointer=pointer,
            cost=cost if status not in (1, 2) else None,
        )

    # Exercise both sides of signed addition and squaring overflow, small
    # negative operands, pointer alignment and carries across limb boundaries.
    root = isqrt(MAXIMUM)
    operands = {
        "zero": 0, "one": 1, "minus-one": -1, "two": 2, "minus-two": -2,
        "byte-max": 127, "byte-min": -128, "aligned": (1 << 39) - 1,
        "unaligned": 1 << 39, "limb": (1 << 64) - 1, "borrow": -(1 << 64),
        "last-square": root, "first-square-overflow": root + 1,
        "negative-square": -root, "negative-square-overflow": -(root + 1),
        "half-min": MINIMUM // 2, "below-half-min": MINIMUM // 2 - 1,
        "half-max": MAXIMUM // 2, "above-half-max": MAXIMUM // 2 + 1,
        "minimum": MINIMUM, "maximum": MAXIMUM,
    }
    for index, (name, _, cost) in enumerate(OPERATIONS):
        for label, value in operands.items():
            add(index, label, value)
        gate, _, _ = charges(1, 78 if name == "view" else 77)
        # Sample admission, argument validation, syscall staging and
        # protected result validation. The chained program has two syscalls.
        limits = [gate - 1, gate, 531, 900, 1000, 1200, cost - 1, cost, cost + 1]
        if name == "twice-plus-one":
            limits += [1500, 1800, 2100, 2250]
        for gas in limits:
            add(index, f"gas-{gas}", 1, gas=gas, cost=cost)

    # A fully funded arithmetic error consumes its own charge. One less
    # unit fails during staged metering before the arithmetic trap is due.
    for index, value, cost in (
        (0, MAXIMUM, 1898), (1, MINIMUM, 1708), (2, MINIMUM, 2178),
        (3, MINIMUM, 1724), (4, 0, 1215), (5, 0, 1215), (7, 0, 1217),
        (8, MAXIMUM, 1708), (9, MAXIMUM, 1708),
    ):
        for gas in (cost - 1, cost, cost + 1):
            add(index, f"fault-{gas}", value, gas=gas, cost=cost)

    for index, binding in enumerate(corpus):
        if not binding.accepted:
            cases[f"math/refused-{index}"] = Case(binding, 1_000_000, 1, 1)
    return cases


if __name__ == "__main__":
    int_call.run_suite(__doc__, title="Int math", binding_path=BINDINGS, fixture=FIXTURE,
                       build_cases=programs, controls=("math/add-one", "math/view-one"))
