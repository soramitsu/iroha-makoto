r"""Compare grouped State-only contracts with a signed ledger/State batch.

    python3 -B tools/check_current_owner_group_state.py --case ledger-cross-owners-group-state --recorded --peer PEER
    python3 -B tools/check_current_owner_group_state.py --case ledger-cross-owners-group-state --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

The two owners retain their signed deployments and grants. Only the ledger
writer in -mixed invokes those grants. The wider case uses twelve keys on A
and four on B. The Bytes cases use unequal lengths and carry both groups
into a second block in B/A/B order.
"""

import check_current_owner_group as group
import check_current_owner_typed as typed
import check_current_owners as owners
import check_current_scalar as scalar
import check_current_targets as targets

REVISION = "8bd8f51cd7b92f0c3a269b168d89edfeec6eb769"
BYTES_REVISION = "cd5ce8e3df164ed6e82f31cedac6ce93318cec81"
BYTES_IMAGE = "ebd8efa0d63b582eca4ef0a32228fcf629eef2284a6061d48c7fc7bcfa2055f6"
BASE = group.BASE + "-state"
IMAGES = {
    2: "4b1cd037c43824f4efe8c664d711a7601ec4b484b549309829612354a32d586c",
    3: "22d45b487004f593be05fd9239a724f1a950038ba95738f55d023f71986f81e4",
    4: "6c1fbfb27b30a3f51d96aae20daf5e21cee62a207ff3cbee414646aa4f050bc2",
    12: "9f6a04264faec040aa42d992fa823698f51343cc44ab932f40fffc46332e4747",
}


class StateOnly(group.Groups):
    ledger_targets = ()


class Mixed(StateOnly):
    ledger_targets = (0,)


class Wide(StateOnly):
    state_names = group.slots(12), group.slots(4)


class Bytes(StateOnly):
    state_types = (targets.BOOLEAN, targets.StateType(5, scalar.bytes_record(b"old"), scalar.bytes_record(b"\0\xff")))


class History(typed.History):
    @property
    def revision(self):
        return BYTES_REVISION if isinstance(self.calls, Bytes) else REVISION

    @property
    def image_hashes(self):
        a, b = self.calls.state_names
        image = group.IMAGE_HASHES[targets.PROGRAM_A] if 0 in self.calls.ledger_targets else IMAGES[len(a)]
        debit = BYTES_IMAGE if isinstance(self.calls, Bytes) else IMAGES[len(b)]
        return {targets.PROGRAM_A: image, owners.DEBIT: debit}


WIDE = group.transaction(Wide)
PAIR = group.transaction(Bytes)
SCENARIOS = {case.guest: case for case in (
    History(BASE, group.transaction(StateOnly)),
    History(BASE + "-reverse", group.transaction(StateOnly, group.REVERSE)),
    History(BASE + "-mixed", group.transaction(Mixed)),
    History(BASE + "-gas", group.transaction(StateOnly, group.REVERSE, decision=180,
                                             limit=1727, trap_cost=498, pc=68)),
    History(BASE + "-wide", WIDE),
    History(BASE + "-wide-reopen", WIDE, following=group.transaction(
        Wide, group.REVERSE, present=WIDE.committed, decision=180, limit=5698, trap_cost=500, pc=76)),
    History(BASE + "-bytes", PAIR, following=group.transaction(Bytes, group.REVERSE, present=PAIR.committed)),
    History(BASE + "-bytes-reopen", PAIR, following=group.transaction(
        Bytes, group.REVERSE, present=PAIR.committed, decision=180, limit=2495, trap_cost=640, pc=76)),
)}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=typed.check, loader=lambda root, _program, case: group.load_rust(root, case))
