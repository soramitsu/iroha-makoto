r"""Compare two signatures sharing grouped State in one C10 block.

    python3 -B tools/check_current_owner_group_block.py --case ledger-cross-owners-group-block --recorded --peer PEER
    python3 -B tools/check_current_owner_group_block.py --case ledger-cross-owners-group-block --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

B writes two State slots under its own signature. A separate signature
covers A's three slots, ledger instructions and a second call to B. A
late trap rolls back only that batch, in either transaction order.
"""

import check_current_owner_combined as combined
import check_current_owner_group as group
import check_current_owner_group_state as state
import check_current_owner_typed as typed
import check_current_owners as owners
import check_current_scalar as scalar

REVISION = "cd5ce8e3df164ed6e82f31cedac6ce93318cec81"
BASE = group.BASE + "-block"


class Singleton(state.Mixed):
    batched = False


class Block(combined.Combined):
    state_names = state.Mixed.state_names
    typed_targets = state.Mixed.typed_targets
    ledger_targets = state.Mixed.ledger_targets

    @property
    def values(self):
        return tuple(value for tx in self.transactions for value in tx.values)

    def closing_record(self, target, previous, slot=0):
        for tx in self.transactions:
            previous = tx.closing_record(target, previous, slot)
        return previous


class History(state.History):
    revision = REVISION


def scenario(suffix, first, second):
    block = Block(first.gas + second.gas, first.decisions + second.decisions, first.order + second.order,
                  first.limits + second.limits, first.fault_pc or second.fault_pc, (first, second))
    return History(BASE + suffix, block)


SINGLE = group.transaction(Singleton, (1,))
BATCH = group.transaction(state.Mixed)
# A consumes 1,742 gas. B's replacement has 500 left and fails before the second SET.
# In reverse order B's insertion has 498 left and fails during return.
SCENARIOS = {case.guest: case for case in (
    scenario("", SINGLE, group.transaction(state.Mixed, limit=199999, present=SINGLE.committed)),
    scenario("-gas", SINGLE, group.transaction(state.Mixed, limit=2242, present=SINGLE.committed,
                                               decision=180, trap_cost=498, pc=68)),
    scenario("-reverse", BATCH, group.transaction(Singleton, (1,), limit=199999, present=BATCH.committed)),
    scenario("-reverse-gas", group.transaction(state.Mixed, limit=2240, decision=180, trap_cost=491, pc=92),
             group.transaction(Singleton, (1,), limit=199999)),
)}


def check(peer, verifier, files, work, case):
    owners.check(peer, verifier, files, work, case, validator=typed.validate, damaged=combined.damaged,
                 swap_fees=(0, 1))


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=check, loader=lambda root, _program, case: group.load_rust(root, case))
