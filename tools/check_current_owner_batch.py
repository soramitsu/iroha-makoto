#!/usr/bin/env python3
r"""Compare a signed C10 batch invoking contracts deployed by different owners.

    python3 -B tools/check_current_owner_batch.py --case ledger-cross-owners-batch --recorded --peer PEER
    python3 -B tools/check_current_owner_batch.py --case ledger-cross-owners-batch --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

A single signature covers all items, one gas budget and one fee. Successful
items feed the next call's provisional State and business holdings. A rejection
drops the entire guest journal, including all preceding successful items.
"""

from dataclasses import dataclass, replace

import check_current_contract as calls
import check_current_deployment as deployment
import check_current_ledger as ledger
import check_current_outputs as outputs
import check_current_owners as owners
import check_current_result as result
import check_current_scalar as scalar
import check_current_targets as targets
import current_cross
from check_current_outputs import u32, u64
from tamper_replay import compact, fields, reframe


REVISION = "f39f599f9869816a162ca5e37949e3cf5fc733ce"
BASE = "ledger-cross-owners-batch"


@dataclass(frozen=True)
class Batch(targets.Invocations):
    inputs = (*targets.GRANT_INPUTS, "call-limit.txt")
    observations = targets.GRANT_EVIDENCE
    ledger_targets = (0, 1)
    vm_fault = 180

    @property
    def transactions(self):
        return (self,)

    def argument(self, item):
        return b"\0"

    @property
    def batched(self):
        return len(self.order) > 1

    def preparation_error(self, item):
        return None

    @property
    def committed(self):
        return self.order if self.decisions == (1,) else ()

    @property
    def fault_item(self):
        return len(self.order) - 1 if self.decisions == (180,) else None

    @property
    def grant_reads(self):
        return set(self.order[:self.fault_item])


def fault_name(i, count):
    return "fault.bare" if count == 1 else f"fault-{i}.bare"


@dataclass(frozen=True)
class History(owners.Owners):
    revision = REVISION
    following: Batch | None = None

    def movement_scopes(self, target):
        return current_cross.grants(self.policies[target])

    @property
    def blocks(self):
        return {6: self.calls, 7: self.following} if self.following else {6: self.calls}

    @property
    def heights(self):
        return (2, 3, 4, 5, *self.blocks)

    @property
    def fault_pc(self):
        return (self.following or self.calls).fault_pc

    @property
    def files(self):
        files = super().files
        faults = [targets.directory(h) + fault_name(i, len(block.transactions)) for h, block in self.blocks.items()
                  for i, tx in enumerate(block.transactions) if tx.fault_item is not None]
        return (*files, *faults)

    def payers(self, h):
        # The signer is independent of the holder selected by each guest.
        if h not in self.blocks:
            return super().payers(h)
        return tuple(1 - tx.order[0] if self.swapped else tx.order[0] for tx in self.blocks[h].transactions)


def transaction(order=(0, 1), *, decision=1, limit=200000, present=()):
    # Both writers insert on first use. Returning to B replaces its
    # provisional record. The last call can trap with 1,000 gas left.
    gas, pc = 0, 0
    for i, target in enumerate(order):
        fresh = target not in present and target not in order[:i]
        if limit - gas == 1000:
            if target != 1 or i != len(order) - 1 or decision != 180:
                raise AssertionError("expected a trap on B's last invocation")
            used, pc = (978, 128) if fresh else (906, 104)
        else:
            used = (1649, 1333)[target] + (0 if fresh else 88)
        gas += used
    return Batch((gas,), (decision,), order, (limit,), pc)


def scenario(suffix="", *, swapped=False, reopen=False, **options):
    block = transaction(**options)
    following = transaction((1, 0, 1), decision=180, limit=4158, present=block.committed) if reopen else None
    return History(BASE + suffix, block, swapped=swapped, deplete=block.decisions == (144,), following=following)


SCENARIOS = {case.guest: case for case in (
    scenario(),
    scenario("-reverse", order=(1, 0, 1)),
    scenario("-payer", swapped=True),
    scenario("-denied", decision=138),
    scenario("-missing", decision=144),
    scenario("-gas", limit=2649, decision=180),
    scenario("-return", order=(1, 0, 1), limit=3982, decision=180),
    scenario("-reopen", reopen=True),
)}


def load_rust(root, case):
    files = owners.load_rust(root, case)
    for h, block in case.blocks.items():
        count = len(block.transactions)
        originals = ["closing-state.bare", "b-closing-state.bare"]
        for i in range(count):
            originals.extend((f"missing-{i}.bare", fault_name(i, count)))
        for original in originals:
            name = targets.directory(h) + original
            if (root / name).exists() != (name in files):
                raise AssertionError(f"unexpected Rust batch original {original}")
    return files


def replay(case, h, tx, records, opening, payer):
    """Apply each guest under its own grants and defer fee settlement to the end."""
    provisional = opening
    steps, subjects = [], []
    for i, target in enumerate(tx.order):
        _, _, subject, _, _, _ = records[target]
        error = tx.preparation_error(i)
        if error is not None:
            return error, current_cross.Outcome(opening, opening, ()), ()
        if i == tx.fault_item:
            return tx.vm_fault, current_cross.Outcome(opening, opening, ()), ()
        if target not in tx.ledger_targets:
            continue
        decision, outcome = current_cross.settle(case.programs[target], h, i, provisional, 0, payer,
                                                 scopes=case.movement_scopes(target), source=target)
        if decision != 1:
            return decision, current_cross.Outcome(opening, opening, (), outcome.missing, target), ()
        provisional = outcome.after
        steps.extend(outcome.steps)
        subjects.extend([subject] * len(outcome.steps))
    return 1, current_cross.Outcome(opening, provisional, tuple(steps)), tuple(subjects)


def reject_journal(row, evidence, journal, index, subjects):
    """Changing an item's authority or ordinal cannot preserve the certified statement."""
    entry = journal.transactions[index]
    if entry is None:
        return
    if len(subjects) != len(entry.effects) or len(set(subjects)) != 2:
        raise AssertionError("expected ordered effects from both subjects")
    first_other = next(i for i, subject in enumerate(subjects) if subject != subjects[0])
    effect = entry.effects[first_other]
    ordinal, authority, binding, operation = fields(effect, 0, len(effect), 4)
    wrong = fields(entry.effects[0], 0, len(entry.effects[0]), 4)[1]
    for label, altered in (("first authority", compact(ordinal, wrong, binding, operation)),
                           ("reset ordinal", compact(u32(0), authority, binding, operation))):
        effects = list(entry.effects)
        effects[first_other] = altered
        transactions = list(journal.transactions)
        transactions[index] = replace(entry, effects=tuple(effects))
        changed = replace(journal, transactions=tuple(transactions))
        try:
            result.controls(row, evidence, transfer=changed)
        except AssertionError as exc:
            if f"fastpq-effects-{index}" not in str(exc):
                raise
        else:
            raise AssertionError(f"accepted {label} at the subject boundary")


def validate_transaction(case, h, tx, index, records, before, inputs, body, payer, controller):
    gas, = tx.gas
    limit, = tx.limits
    authority, = fields(body[6], 4, len(body[6]), 1)
    _, cap = fields(authority, 0, len(authority), 2)
    items = [deployment.signed_call(records[t][0], records[t][1], tx.argument(i)) for i, t in enumerate(tx.order)]
    executable = u32(4) + compact(u64(len(items)) + compact(*items)) if tx.batched else items[0]
    allowance = limit + controller
    if (body[3] != executable or body[7:] != [u64(0), b"\0"] or cap != b"\1" + compact(u64(limit))
            or inputs[f"gas-{index}.txt"] != str(gas).encode() or not controller <= gas <= allowance
            or before[2][payer] < allowance + 2):
        raise AssertionError(f"transaction {index}: wrong signed calls, budget or fee")
    verdict, outcome, subjects = replay(case, h, tx, records, before, payer)
    if (verdict,) != tx.decisions:
        raise AssertionError(f"transaction {index}: unexpected batch settlement")
    fees = outcome.after[2].copy()
    fees[payer] -= gas + 2
    return outcome, subjects, [*outcome.after[:2], fees]


def validate_batch(files, case, h, evidence, records, actors, before, manifest, inputs):
    payers = case.payers(h)
    block = case.blocks[h]
    if (inputs["call-limit.txt"] != b"\n".join(str(n).encode() for n in block.limits)
            or manifest["fees"] != [str(gas + 2) for gas in block.gas]
            or manifest["decisions"] != list(block.decisions)):
        raise AssertionError("wrong signed budgets, decisions or fees")
    bodies = list(owners.signed_bodies(inputs, manifest, payers, actors))
    count = len(bodies)
    outcomes, groups = [], []
    opening = before
    # A and B first signed during deployment. Any subsequent first-use
    # controller write is paid separately from the signed VM budget.
    recorded = {0, 1}
    for prior in case.blocks:
        if prior < h:
            recorded.update(case.payers(prior))
    controllers = ledger.controller_charges(payers, recorded)
    for i, (tx, body, payer) in enumerate(zip(block.transactions, bodies, payers, strict=True)):
        outcome, subjects, opening = validate_transaction(case, h, tx, i, records, opening, inputs, body, payer,
                                                         controllers[i])
        outcomes.append(outcome)
        groups.append(subjects)

    primary, currency = outputs.asset_ids(inputs)
    holders = [compact(actor, primary, u32(0)) for actor in actors]
    fee_holders = [compact(actor, currency, u32(0)) for actor in actors]
    ledger.check_custody(manifest, inputs, holders, before[0], (), records[0][2], case,
                         fee_holders=fee_holders, fee_balances=before[2], replayed=outcomes,
                         controllers=recorded, permission_rows=owners.permission_rows(records, h))
    ledger.check_events(inputs["events.nrt"], manifest, holders, sum(before[0]), (), (), records[0][2],
                        case.operation, fee_holders=fee_holders, fee_supply=sum(before[2]),
                        payers=payers, dual=False, replayed=outcomes)
    label = f"{case.guest}/{h}"
    journal = ledger.cross_effects(label, bodies, groups, actors, evidence, outcomes, currency, batch=True)
    prefix = targets.directory(h)
    raw = {name: files[prefix + name] for name in outputs.output_files(count)}
    for i, tx in enumerate(block.transactions):
        if journal.missing[i] != files.get(prefix + f"missing-{i}.bare"):
            raise AssertionError(f"transaction {i}: wrong missing holding after rollback")
        if tx.fault_item is not None:
            code = records[tx.order[tx.fault_item]][1]
            site = compact(code, u32(1) + compact(u32(0)), u32(1) + compact(u64(tx.fault_pc)))
            fault = compact(u32({180: 0, 182: 20}[tx.decisions[0]]), site)
            if files[prefix + fault_name(i, count)] != fault or raw[f"output-{i}.bare"].count(fault) != 1:
                raise AssertionError(f"transaction {i}: wrong original fault code or program counter")
    _, execution = outputs.verify(manifest, inputs, raw, fault_pc=block.fault_pc, fault_item=block.fault_item,
                                  transcripts=journal.executed, missing_holding=journal.missing)
    row = label, manifest, inputs, raw, execution
    result.controls(row, evidence, transfer=journal)
    for i, tx in enumerate(block.transactions):
        if len(set(tx.targets).intersection(tx.ledger_targets)) > 1:
            reject_journal(row, evidence, journal, i, groups[i])
    return row, journal, opening


def validate(files, case):
    cases, rows, evidence, records, actors, before = owners.validate_setup(files, case)
    for h in case.blocks:
        row, journal, before = validate_batch(files, case, h, evidence, records, actors, before, *cases[h])
        rows.append((row, journal))
    return cases, rows, evidence


def replace_executable(wire, index, executable):
    """Rebuild every enclosing length when an item changes its argument width."""
    block, proposal, _ = calls.block_parts(wire)
    count = int.from_bytes(proposal[1][:8], "little")
    rows = fields(proposal[1], 8, len(proposal[1]), count)
    entry, signed = calls.signed_transactions(proposal, count)[index]
    body = fields(signed[1], 0, len(signed[1]), 9)
    body[3] = executable
    signed[1] = compact(*body)
    rows[index] = entry[:4] + compact(compact(*signed))
    proposal[1] = u64(count) + compact(*rows)
    block[1] = compact(*proposal)
    return wire[:1] + reframe(wire[1:], compact(*block))


def damaged(inputs):
    """Redirect individual calls while leaving other items and all outer frames intact."""
    wire = inputs["block.nrt"]
    _, proposal, _ = calls.block_parts(wire)
    signed_count = int.from_bytes(proposal[1][:8], "little")
    for index, (_, signed) in enumerate(calls.signed_transactions(proposal, signed_count)):
        executable = fields(signed[1], 0, len(signed[1]), 9)[3]
        if executable[:4] != u32(4):
            continue
        batch, = fields(executable, 4, len(executable), 1)
        count = int.from_bytes(batch[:8], "little")
        yield from scalar.damaged_batch(wire, count, transaction=index, signed_count=signed_count)
        items = fields(batch, 8, len(batch), count)
        addresses = []
        for item in items:
            call, = fields(item, 4, len(item), 1)
            addresses.append(fields(call, 0, len(call), 4)[0])
        if len(set(addresses)) < 2:
            continue
        for i, address in enumerate(addresses):
            other = next(row for j, row in enumerate(items) if addresses[j] != address)
            rows = items.copy()
            rows[i] = other
            replacement = u32(4) + compact(u64(count) + compact(*rows))
            yield f"redirected batch item {i}", replace_executable(wire, index, replacement)


def check(peer, verifier, files, work, case):
    owners.check(peer, verifier, files, work, case, validator=validate, damaged=damaged, swap_fees=(0, 1))


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=check, loader=lambda root, _program, case: load_rust(root, case))
