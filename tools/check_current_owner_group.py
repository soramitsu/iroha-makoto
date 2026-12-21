r"""Compare batches with address-scoped groups of Boolean State and ledger effects.

    python3 -B tools/check_current_owner_group.py --case ledger-cross-owners-group --recorded --peer PEER
    python3 -B tools/check_current_owner_group.py --case ledger-cross-owners-group --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

A declares balance, slot2, slot1. B declares balance, reserve. The untyped
writers test each key for presence and choose opposite literals on odd
slots. H7 reopens both groups in the other order and either replaces both
or restores the entire H6 publication on a late trap.
"""

from dataclasses import replace

import check_current_owner_batch as batch
import check_current_owner_typed as typed
import check_current_owners as owners
import check_current_scalar as scalar
import check_current_state_count as count
import check_current_targets as targets
from tamper_replay import compact

REVISION = "c8f009b896826b4a412d2d13bdaaaefdcd67f35f"
MISSING_REVISION = "cd5ce8e3df164ed6e82f31cedac6ce93318cec81"
BASE = "ledger-cross-owners-group"
IMAGE_HASHES = {
    targets.PROGRAM_A: "794de313898602feb530b027c7f01da767e8f98c8f48390f4ae307a6492ce60a",
    owners.DEBIT: "717f4543de48623134b01b02ca6660cfc41f638bb043fa97f5c37bc75c7e8770",
    owners.DRAIN: "8246385262f9f2cc64759ffb7f0bdc11f15afd2877bd281812e2db0fc387ee06",
}
REVERSE = (1, 0, 1)


def slots(n):
    if n == 2:
        return b"balance", b"reserve"
    return b"balance", *(f"slot{i}".encode() for i in reversed(range(1, n)))


def literal(schema, slot, present):
    # Odd slots exchange the two signed literals.
    return schema.first if slot % 2 == int(present) else schema.second


def group_gas(names, schema, visits):
    # The stand-alone multi-slots and items-get comparisons meter 21
    # instruction gas per slot and 25 fixed gas per call. GET and SET
    # both charge 16 plus the framed path and actual value, excluding
    # the outer Vec length. A second replacement reads the prior one.
    gas = 25
    for i, name in enumerate(names):
        path_length = 40 + len(compact(name))
        read = len(literal(schema, i, visits > 1)) - 8 if visits else 0
        written = len(literal(schema, i, visits > 0)) - 8
        gas += 21 + 2 * (16 + path_length) + read + written
    return gas


class Groups(typed.TypedBatch):
    typed_targets = ()
    state_names = slots(3), slots(2)

    def closing_record(self, target, previous, slot=0):
        if len(self.state_names[target]) == 1:
            return super().closing_record(target, previous, slot)
        for writer in self.committed:
            if writer == target:
                previous = literal(self.state_types[target], slot, previous is not None)
        return previous


class Mixed(Groups):
    state_names = ((b"balance",), Groups.state_names[1])


class Parameterized(Mixed):
    typed_targets = (0,)


class History(typed.History):
    @property
    def revision(self):
        # The later exporter also saves the native FindError AssetId.
        return MISSING_REVISION if self.deplete else REVISION

    @property
    def image_hashes(self):
        if len(self.calls.state_names[0]) > 1:
            return IMAGE_HASHES
        source = typed if self.calls.typed_targets else owners
        return {**IMAGE_HASHES, targets.PROGRAM_A: source.IMAGE_HASHES[targets.PROGRAM_A]}


def transaction(kind=Groups, order=(0, 1), *, decision=1, present=(), limit=200000, pc=0, trap_cost=None):
    """Combine independently metered State and ledger writers for each call."""
    values, costs = [], []
    for i, target in enumerate(order):
        visits = int(target in present) + order[:i].count(target)
        prior = int(visits > 0)
        value = typed.A if target in kind.typed_targets else None
        if i == len(order) - 1 and decision == 198:
            value, gas = replace(typed.A, layout=0), 0
        elif i == len(order) - 1 and decision == 180:
            gas = trap_cost
        elif value is not None:
            gas = typed.FIRST_GAS
        elif target not in kind.ledger_targets:
            gas = group_gas(kind.state_names[target], kind.state_types[target], visits)
        else:
            # In a grouped image the State instructions of the scalar
            # guest are replaced by the independently tested GET/SET loop.
            gas = batch.transaction((target,), present=(target,) if prior else ()).gas[0]
            if len(kind.state_names[target]) > 1:
                gas += group_gas(kind.state_names[target], kind.state_types[target], visits)
                gas -= count.WRITE.invocations[prior].gas
        values.append(value)
        costs.append(gas)
    return typed.transaction(tuple(costs), tuple(values), order=order, decision=decision, limit=limit, pc=pc, kind=kind)


NORMAL = transaction()
SCENARIOS = {case.guest: case for case in (
    History(BASE, NORMAL),
    History(BASE + "-reverse", transaction(order=REVERSE)),
    History(BASE + "-payer", NORMAL, swapped=True),
    History(BASE + "-denied", transaction(decision=138)),
    History(BASE + "-missing", transaction(decision=144), deplete=True),
    History(BASE + "-extra", transaction(decision=198)),
    History(BASE + "-gas", transaction(decision=180, limit=2742, trap_cost=842, pc=144)),
    History(BASE + "-replace", NORMAL, following=transaction(order=REVERSE, present=NORMAL.committed)),
    History(BASE + "-reopen", NORMAL, following=transaction(order=REVERSE, present=NORMAL.committed,
                                                          decision=180, limit=4379, trap_cost=858, pc=120)),
    History(BASE + "-mixed", transaction(Mixed, REVERSE)),
    History(BASE + "-mixed-forward", transaction(Mixed)),
    History(BASE + "-mixed-typed", transaction(Parameterized)),
)}


def load_rust(root, case):
    # The shared loader compares each applied original with the executed
    # World. Require the exporter to have supplied one for every height.
    for height in case.heights:
        if not (root / targets.directory(height) / "applied.nrt").is_file():
            raise AssertionError(f"H{height}: missing Rust applied World")
    files = typed.load_rust(root, case)
    # Reject stray originals even when the signed batch rolled back all writes.
    for folder, stem in [("", "state-path"), *((targets.directory(h), "closing-state") for h in case.blocks)]:
        expected = {key for key in files if key.startswith(tuple(folder + p + stem for p in targets.PREFIXES))}
        actual = {folder + p.name for p in (root / folder).glob(f"*{stem}*.bare")}
        if actual != expected:
            raise AssertionError(f"wrong set of {stem} originals: {actual ^ expected}")
    return files


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=typed.check, loader=lambda root, _program, case: load_rust(root, case))
