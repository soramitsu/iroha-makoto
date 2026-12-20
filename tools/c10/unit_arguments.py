"""Compare signed Unit calls with one to sixteen public Boolean and Int arguments."""

import bool_call
from compare import HERE, REVISION
import int_call
import mixed

BINDINGS = int_call.BINDINGS.with_name(f"unit-args-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"unit_arguments-{REVISION[:10]}.txt.gz"


def programs(path):
    corpus = list(int_call.bindings(path, unit=True))
    samples = {
        0: (True,), 1: (True,), 4: (-1,), 7: (2**128, False),
        10: tuple(i - 8 if i % 2 else i % 4 == 0 for i in range(16)),
    }
    if [i for i, b in enumerate(corpus) if b.accepted] != list(samples):
        raise SystemExit("unexpected Unit argument admissions")
    cases = {}

    def add(i, label, args, *, gas=200_000, status=0, mutation=0, index=0, cost=None):
        cases[f"unit-args/{i}/{label}"] = mixed.Case(
            corpus[i], args, False, gas, status, mutation=mutation, index=index, cost=cost, unit=True,
        )

    for i, binding in enumerate(corpus):
        args = samples.get(i, (True,))
        add(i, "signed", args, status=0 if binding.accepted else 1)
        if not binding.accepted:
            continue
        for index in sorted({0, len(args) - 1}):
            for mutation in (1, 2, 3, 4, 5, 7):
                add(i, f"bad-{index}-{mutation}", args, status=1, mutation=mutation, index=index)
        add(i, "unfunded", args, gas=0, status=1)

    # The approval guest requires 298 gas for argument preparation. The false
    # record is well typed but the guest writes one into a Unit result.
    for approved in (False, True):
        for gas in (297, 298, 299, 200_000):
            status = 1 if gas < 298 else 0 if approved else 15
            add(0, f"approve-{int(approved)}-{gas}", (approved,), gas=gas, status=status,
                cost=248 if status != 1 else None)
    return cases


def replay(peer, cases, records, expected, controls):
    words = {name: row[:len(bool_call.COLUMNS)] for name, row in expected.items()}
    bool_call.replay(peer, cases, records, words, controls, prefix="unit")


if __name__ == "__main__":
    int_call.run_suite(
        __doc__, title="Unit arguments", binding_path=BINDINGS, fixture=FIXTURE, adapter="mixed",
        build_cases=programs, check_cases=mixed.check_reference, replay_cases=replay, checks=20,
        controls=("unit-args/0/signed", "unit-args/1/signed", "unit-args/4/signed"),
    )
