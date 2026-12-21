#!/usr/bin/env python3
r"""Compare a mixed-owner C10 batch and a separate signature in the same block.

    python3 -B tools/check_current_owner_combined.py --case ledger-cross-owners-combined --recorded --peer PEER
    python3 -B tools/check_current_owner_combined.py --case ledger-cross-owners-combined --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

H6 has three calls but two budgets, receipts and rollback points. A late
batch trap keeps the preceding writer's committed State. An early missing
holding leaves the following writer a fresh State and its own fee charge.
"""

from dataclasses import dataclass

import check_current_contract as calls
import check_current_owner_batch as batch
import check_current_owners as owners
import check_current_result as result
import check_current_scalar as scalar
import check_current_targets as targets
from check_current_outputs import u32
from tamper_replay import compact, fields, reframe


REVISION = "f55347f9516f44a12a7478bcf9280a90fc4f0154"
BASE = "ledger-cross-owners-combined"


@dataclass(frozen=True)
class Combined(targets.Invocations):
    transactions: tuple[batch.Batch, ...] = ()
    inputs = (*targets.GRANT_INPUTS, "gas-1.txt", "call-limit.txt")
    observations = (*targets.GRANT_EVIDENCE, *result.fast_files(1))

    @property
    def committed(self):
        return tuple(target for tx in self.transactions for target in tx.committed)

    @property
    def grant_reads(self):
        return set().union(*(tx.grant_reads for tx in self.transactions))

    @property
    def fault_item(self):
        return next((tx.fault_item for tx in self.transactions if tx.fault_item is not None), None)


class History(batch.History):
    revision = REVISION


def scenario(suffix, first, second):
    entries = first, second
    block = Combined(first.gas + second.gas, first.decisions + second.decisions, first.order + second.order,
                     first.limits + second.limits, first.fault_pc or second.fault_pc, entries)
    return History(BASE + suffix, block, deplete=144 in block.decisions)


# When B has already committed, its appearance inside the batch replaces
# that record. A paid failure leaves the preceding State intact.
FIRST = batch.transaction((1,))
SCENARIOS = {case.guest: case for case in (
    scenario("", FIRST, batch.transaction(limit=199999, present=FIRST.committed)),
    scenario("-gas", FIRST, batch.transaction(limit=2649, decision=180, present=FIRST.committed)),
    scenario("-missing", batch.transaction(decision=144), batch.transaction((0,), limit=199999)),
)}


def damaged(inputs):
    yield from batch.damaged(inputs)
    # The singleton can also appear as an item in the batch. Alter only
    # the singleton, preserving the complete neighbouring signed envelope.
    addresses = tuple(targets.signed_addresses(inputs))
    wire = inputs["block.nrt"]
    block, proposal, _ = calls.block_parts(wire)
    for i, (entry, signed) in enumerate(calls.signed_transactions(proposal, 2)):
        executable = fields(signed[1], 0, len(signed[1]), 9)[3]
        if executable[:4] != u32(1):
            continue
        target, = (address for source, address in addresses if source == entry)
        other = next(address for _, address in addresses if address != target)
        altered = block[1].replace(entry, entry.replace(target, other))
        yield f"redirected singleton {i}", wire[:1] + reframe(wire[1:], compact(block[0], altered, *block[2:]))


def check(peer, verifier, files, work, case):
    owners.check(peer, verifier, files, work, case, validator=batch.validate, damaged=damaged, swap_fees=(0, 1))


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=check, loader=lambda root, _program, case: batch.load_rust(root, case))
