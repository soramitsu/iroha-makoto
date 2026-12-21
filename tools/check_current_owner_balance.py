r"""Compare signed C10 ledger writers reading balances across contract owners.

    python3 -B tools/check_current_owner_balance.py --case ledger-cross-owners-balance --recorded --peer PEER
    python3 -B tools/check_current_owner_balance.py --case ledger-cross-owners-balance --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

Each contract queues its owner's movements and queries the signer or
another authorized account before releasing that queue. Later calls see
earlier successful movements.
A fee first becomes visible on the next signature, including in this block.
"""

import json
from dataclasses import dataclass
from struct import unpack_from

import check_current_context as context
import check_current_contract as calls
import check_current_ledger as ledger
import check_current_outputs as outputs
import check_current_owner_batch as batch
import check_current_owner_combined as combined
import check_current_owner_typed as typed
import check_current_owners as owners
import check_current_result as result
import check_current_scalar as scalar
import check_current_targets as targets
import current_cross
from check_current_denied import value_hash, world_rows
from check_current_outputs import u32, u64
from tamper_replay import byte_vector, compact, fields, reframe, vector

BASE = "ledger-cross-owners-balance"
REVISION = "dde8340932f00ecca4e809947113ba30f88f47d5"
EXTENDED_REVISION = "6eaac617dba6f89a3530f0d51b451dedf368aaeb"
GRANTED_REVISION = "9bd2a6a903f77fdc075cfecd4b8da65495793a94"
# Account grants name the canonical I105 commitments of B or C from
# these signed genesis records. Check the decoded identifier below.
READ_ACCOUNTS = {
    1: "soraQｹDmrjSw5ﾘヱﾂaﾑｴﾃﾂﾜﾂZAzhZRﾍwｦ3ﾁ6qﾛpuﾂhPUjV81mKVGJﾀn44ﾎDrｸｳ2WXTYB7E",
    2: "soraQｹYｾjtAxQw6naQｻヰｷvPﾗjBYbｳｱｸCBﾂNｼH3d6ﾜmﾗgfﾍﾋｵqﾉﾔﾊAﾘｺmRﾜ8ﾑﾅiS2A41BR",
}
ALL_ACCOUNTS = -1
GRANTED_PINS = {
    1: (
        "764fb66267829d715afa60a4657251f164c19ef9d44bb6c548ab01a136e1da5b",
        "bf7c58819f9986b5704c63c0c1e998ec0a770badc4cb1f5d89bd942514171c99",
        "0f6f4d10f77e000cd60b7e1a29fe74b988e1fca4e230f46a535e8d7dbd442e1d",
    ),
    2: (
        "9d5a60766b96e3856a6aed4ee782714abce9a9453432e6ea4c8b3a77787a6918",
        "61db325d4661e5dfe8b36f4ea4d106527c030911b4ff8eaa33d823796ba0a60d",
        "1ecdc404c4984b917042d8f3dcef00f0cf71a69072c45be8ec2b1be1c018a810",
    ),
    ALL_ACCOUNTS: (
        "0d03685cd57b45fba10eba1b1b16583d1f48bd98a1787b5d3a3ceaae4da69fb5",
        "08beb9852e1080bb2cdb6e692d62c007eb01d94a6605f7f79303e335f56a2427",
        "696a80b058bc7390365ab1b325408939cee8d89ca3cbdbb610dbbce24e16d274",
    ),
}
BUSINESS_REVISION = "1831ce3af72ec635860e4a1c603e54c3d27cb2dc"
RECIPIENT_REVISION = "c996313ca44a00cbc149d41272661dd57019f5bf"
PRIMARY, ADDITIONAL, FEE = range(3)
EMPTY = "ledger-owner-empty"


@dataclass(frozen=True)
class Reader:
    # Each test pairs one definition index with an exact Quantity literal.
    tests: tuple[tuple[int, int], ...]
    # A literal selects the deployer (0), the other deployer (1) or the
    # shared recipient (2). None means GET_AUTHORITY for that one probe.
    literals: tuple[int | None, ...] = ()

    def literal(self, index):
        return self.literals[index] if self.literals else None

    def holder(self, index, target, payer):
        literal = self.literal(index)
        return payer if literal is None else (target, 1 - target, 2)[literal]


def business(primary=None, additional=None, *, fee=None, literal=False):
    tests = tuple((asset, n) for asset, n in enumerate((primary, additional, fee)) if n is not None)
    return Reader(tests, (0,) * len(tests) if literal else ())


def recipient(additional, *, fee=None):
    tests = business(50, additional, fee=fee).tests
    return Reader(tests, (2,) * len(tests))


A = Reader(((FEE, 998692),))
B = Reader(((FEE, 998886),))
OWN = Reader(B.tests, (0,))
EXACT = Reader(((FEE, 998886 - 2872 - 2),))
SPONSOR = Reader(((FEE, 1_000_000),))
AFTER_FIRST_USE = Reader(((FEE, 1_000_000 - 6060 - ledger.CONTROLLER_GAS - 2),))
OPEN_PAIR = business(1000, 250)
CREDITED_PAIR = business(117, 80, literal=True)
MIXED_READ = Reader(business(117, 59, fee=998692).tests, (0, 2, None))
IMAGES = {
    (targets.PROGRAM_A, recipient(40)): "05035255620c3a2e57594af40c3fb53c96a2da2228f785f4335a347c30ff04d7",
    (targets.PROGRAM_A, recipient(57)): "52fa10c9d4020ae3ee9057d38a938c593e2e8ca3180ad2e72808465b573d931c",
    (owners.DEBIT, recipient(59, fee=50)): "1ef5de5680bde0fc5b94cbd57675c47f8eadd7fb9ad87a5eb2fd30597dce770d",
    (owners.DEBIT, recipient(40, fee=50)): "fc3675d6deac12bcaf9c4d0da4963571c9f627f82976edbf79821b0bd5b36210",
    (owners.DEBIT, recipient(76, fee=50)): "2400fdd853c416f86abefee25ad9594427766dbf1fed37827cadc4a21a3980dd",
    (owners.DEBIT, MIXED_READ): "10f6aae8e4145bce188c9a756474c67aca1d29f63898c5932826cc43fc45f0a3",
    (owners.DEBIT, business(additional=80, literal=True)): "b6d94348a730f5db2d3f6afc77642705e71b613fd25265e1ea319f2bd9bd71f5",
    (owners.DEBIT, business(100, 80, literal=True)): "1fe40f0503c2cbaad15c3bc97056e7be7a9e70c49807fe5b612e4bf085f7029b",
    (targets.PROGRAM_A, business(1011, 250)): "3ace0fbf6987f73c7938d7daadc65edb88453771f463ecfef6311ba6957771db",
    (owners.DEBIT, business(97, 56, literal=True)): "f661da37be1e01a373836f2594563c75f54ca196be5aae4d44db5a73383c898a",
    (targets.PROGRAM_A, business(1000, 250, fee=998692)): "90c5ccde6cb609c7ab1949dbcacd8232b15acb636856d32d475abc96ae87e238",
    (owners.DEBIT, business(117, 80, fee=998886, literal=True)): "078ff1106ac1e70771c8b1a7d40ea9d3a676c8f40a28ab7d42301f9e4d89b71c",
    (owners.DEBIT, CREDITED_PAIR): "e3d34ab988a3e2cc940b5a436be800c05ef56e5d6018fd7dc624e05f38b4693d",
    (targets.PROGRAM_A, SPONSOR): "0aac0d8cdd2b910bcde2704baa87fedb5da2474272825bd211aa26a679b06014",
    (owners.DEBIT, AFTER_FIRST_USE): "fc3d305888136394b8506e8737df3d228f96aa6c780233584518d37e1425f60a",
    (targets.PROGRAM_A, EXACT): "c653bee0023f71a12de60ca99e426e76c6926392ef7a79b704a4af8d669351de",
    (targets.PROGRAM_A, business(80)): "874c3d6337d864c51e8cc5e42ebce085863d4899b402316d98602806aa7b2647",
    (owners.DEBIT, business(100)): "7efbd9fc4ca21195c2ca7d43de84463cb0c2dd7445f247a44b8dc6b91636e4c6",
    (targets.PROGRAM_A, business(additional=250)): "31c69799b9c1e0a6bdb14432080403a9cb08b8b4e7e42953b8f5d353e4fc28d4",
    (owners.DEBIT, business(additional=267)): "da6c21e8b16fa408c01bc112dc2d87870101f02c118238d6b7cddced951f87b4",
    (targets.PROGRAM_A, business(1000, 250)): "62215d32a8c9050dc9e86d2bbea2a17b793e8fe5584f4487a698f0806a02a28c",
    (owners.DEBIT, business(1004, 267)): "49186b886e1c2ef12a2146386d9dd6d672a6e77c628ebd6c36ae00e73af259e6",
    (owners.DEBIT, business(1004, 250)): "2a2cd148766196f2509ea7c946b00f70e167816e4eeb2810f28a9af48d9a35b4",
    (targets.PROGRAM_A, business(80, 0)): "66012b9535bd780093f11b7fe29e0af1f8f3298c10f3fa5103827be50ea74277",
    (EMPTY, business(100, 80)): "8caf430d65957f916c1d00d09606c2862826ac7c92ec411071e9d305f87035f3",
    (targets.PROGRAM_A, None): owners.IMAGE_HASHES[targets.PROGRAM_A],
    (targets.PROGRAM_A, A): "dbc01e4e9dabc9d947506ebc0347a2463d07a6f3e903c784399456edacf9caa5",
    (owners.DEBIT, B): "b7c2de50ca40ccc4d1468564ac3c66a5fbee1019f66534e83384098d2a00805c",
    (owners.DEBIT, OWN): "4d30b1db8437f8fed2e4f54ec56450a653b5709dfab226a7522c77236c00ce48",
    (targets.PROGRAM_A, business(1000)): "8342ba8ba561b3fae3b428cbf91866ddb41a713e0e1dbed116ecce516f78a334",
    (owners.DEBIT, business(1004)): "4b7cec7dc98461a4cc453b45825b735b90c18b0cda54c6f4b3914cef1de232d6",
}


@dataclass(frozen=True)
class Transaction(batch.Batch):
    payer: int = 0
    values: tuple[bool, ...] = ()

    @property
    def fault_item(self):
        return len(self.order) - 1 if self.decisions[0] in (180, 182) else None

    @property
    def vm_fault(self):
        return self.decisions[0]

    def closing_record(self, target, previous, slot=0):
        if self.committed:
            for writer, value in zip(self.committed, self.values, strict=True):
                if writer == target:
                    previous = scalar.balance_record(value)
        return previous


class Block(combined.Combined):
    def closing_record(self, target, previous, slot=0):
        for transaction in self.transactions:
            previous = transaction.closing_record(target, previous, slot)
        return previous


@dataclass(frozen=True)
class History(batch.History):
    readers: tuple[Reader | None, Reader] = (A, B)
    second: str = owners.DEBIT
    grant: int | None = None

    @property
    def genesis_pins(self):
        return GRANTED_PINS[self.grant] if self.grant is not None else super().genesis_pins

    @property
    def read_permission(self):
        if self.grant == ALL_ACCOUNTS:
            return b"CanReadAllLedgerData", None
        if self.grant is not None:
            return b"CanReadAccountData", {"account": READ_ACCOUNTS[self.grant]}
        return None

    @property
    def queries_recipient(self):
        return any(reader and 2 in reader.literals for reader in self.readers)

    @property
    def revision(self):
        if self.queries_recipient:
            return RECIPIENT_REVISION
        if self.grant is not None:
            if self.readers[1] != OWN:
                return BUSINESS_REVISION
            return GRANTED_REVISION
        if (self.sponsored and self.following) or self.guest.endswith("-permission"):
            return EXTENDED_REVISION
        return REVISION

    @property
    def programs(self):
        return targets.PROGRAM_A, self.second

    @property
    def image_hashes(self):
        return {program: IMAGES[program, reader] for program, reader in zip(self.programs, self.readers, strict=True)}

    def payers(self, h):
        if h not in self.blocks:
            return super().payers(h)
        return tuple(tx.payer for tx in self.blocks[h].transactions)


def route_words(program):
    # Preserve the Unit return pointer across the movement syscalls.
    return 2 + sum(6 if kind == "transfer" else 4 for kind, *_ in current_cross.STEPS[program])


def query(reader, program, target, payer, balances, present, remaining, accounts, definitions, grant):
    """Return metered VM gas, verdict, failing PC and comparison result."""
    if reader is None:
        return 1649 + 88 * present, 1, 0, not present
    # The two ADDIs surrounding the queue cost one each. A transfer
    # adds five register operations, SCALL and the 180 gas host charge.
    gas = 9 + 2 + sum(5 + 5 + 180 if kind == "transfer" else 3 + 5 + 150
                      for kind, *_ in current_cross.STEPS[program])
    equal = True
    for index, (asset, expected) in enumerate(reader.tests):
        # A literal consumes one word. GET_AUTHORITY returns the canonical
        # account frame. Load the definition, then issue GET_ACCOUNT_BALANCE.
        owner = reader.holder(index, target, payer)
        gas += 1 if reader.literal(index) is not None else 5 + 16 + len(context.frame(context.ACCOUNT, accounts[payer]))
        gas += 1 + 5
        pc = 4 * (route_words(program) + 6 * index + 2)
        if gas > remaining:
            raise AssertionError("comparison did not reach the balance syscall")
        available = remaining - gas
        if available < 1000:
            return gas, 180, pc, False
        # Rust checks that the remaining query budget covers at least
        # one item before the executor consults the signer's grants.
        if available < 1250:
            return remaining, 180, pc, False
        if owner != payer and not (payer == 0 and grant in (owner, ALL_ACCOUNTS)):
            # A permission refusal after reservation retains the budget.
            return remaining, 182, pc, False
        holding = balances[asset][owner]
        holder = compact(accounts[owner], definitions[asset], u32(0))
        # A fully depleted Global holding requires an extra lookup to
        # distinguish an absent row from an unknown definition.
        charge = context.query_gas(holder, holding) + (250 if not holding else 0)
        if available < charge:
            return remaining, 180, pc, False
        gas += charge
        gas += 1 + 5 + 16 + len(context.quantity_frame(holding)) + len(context.quantity_frame(expected)) + 1
        equal &= holding == expected
    # GET is charged against the previous successful visit to this
    # address. SET then publishes the Bool selected by the comparisons.
    gas += 235 + 88 * present + 16
    if gas > remaining:
        raise AssertionError("comparison did not reach the Unit return")
    return gas, 1, 0, equal


def simulate(readers, programs, policies, h, order, payer, limit, opening, present, recorded, accounts, definitions, grant):
    """Hold the current item's queue until its last read and roll back at the signature boundary."""
    provisional = opening
    pending = set(present)
    used, values = 0, []
    for i, target in enumerate(order):
        program = programs[target]
        gas, decision, pc, value = query(readers[target], program, target, payer, provisional, target in pending,
                                         limit - used, accounts, definitions, grant)
        used += gas
        if decision != 1:
            if i != len(order) - 1:
                raise AssertionError("expected final-item balance fault")
            break
        values.append(value)
        pending.add(target)
        decision, released = current_cross.settle(program, h, i, provisional, 0, payer, source=target,
                                                   scopes=current_cross.grants(policies[target]))
        if decision != 1:
            break
        provisional = released.after
    if decision != 1:
        provisional, pending = opening, present
    used += ledger.controller_charges((payer,), recorded)[0]
    recorded.add(payer)
    closing = [row.copy() for row in provisional]
    closing[FEE][payer] -= used + 2
    tx = Transaction((used,), (decision,), order, (limit,), pc, payer, tuple(values))
    return tx, closing, pending


def scenario(suffix="", *, readers=(A, B), order=(0, 1), payer=0, limit=200000, denied=False, second=owners.DEBIT,
             reopen=False, singleton=False, grant=None):
    # The fresh-case loader needs the number of committed originals before
    # it can open the signed chain. Derive those from the expected genesis
    # and H2-H5 charges, then replay again on authenticated accounts below.
    fees = [998692, 998983 if denied else 998886, 1_000_000 if payer == 2 else 50]
    balances = [[1000, 100, 50], [250, 80, 40], fees]
    present, recorded = set(), {0, 1}
    programs = targets.PROGRAM_A, second
    policies = targets.PROGRAM_A, owners.DEBIT + ("-denied" if denied else "")

    def sign(h, targets_in_order, signer, budget):
        nonlocal balances, present
        tx, balances, present = simulate(readers, programs, policies, h, targets_in_order, signer, budget,
                                         balances, present, recorded, (bytes(58),) * 3, (bytes(32),) * 3, grant)
        return tx

    if singleton:
        first = sign(6, (1,), 1, 200000)
        last = sign(6, order, payer, 199999)
        block = Block(first.gas + last.gas, first.decisions + last.decisions, first.order + last.order,
                      first.limits + last.limits, first.fault_pc or last.fault_pc, (first, last))
    else:
        block = sign(6, order, payer, limit)
    following = sign(7, order, payer, 199999) if reopen else None
    return History(BASE + suffix, block, sponsored=payer == 2, readers=readers, second=second, following=following, grant=grant)


SCENARIOS = {case.guest: case for case in (
    scenario(),
    scenario("-reverse", order=(1, 0, 1), payer=1),
    scenario("-payer", payer=1),
    scenario("-sponsor", payer=2),
    scenario("-sponsor-reopen", payer=2, readers=(SPONSOR, AFTER_FIRST_USE), reopen=True),
    scenario("-sponsor-denied", payer=2, readers=(A, OWN), reopen=True),
    scenario("-one", readers=(None, B)),
    scenario("-literal", readers=(A, OWN), payer=1),
    scenario("-denied", readers=(A, OWN)),
    scenario("-account", readers=(A, OWN), grant=1),
    scenario("-global", readers=(A, OWN), grant=ALL_ACCOUNTS),
    scenario("-other-account", readers=(A, OWN), grant=2),
    scenario("-account-dual", readers=(OPEN_PAIR, CREDITED_PAIR), grant=1),
    scenario("-global-dual", readers=(OPEN_PAIR, CREDITED_PAIR), grant=ALL_ACCOUNTS),
    scenario("-other-account-dual", readers=(OPEN_PAIR, CREDITED_PAIR), grant=2),
    scenario("-other-account-additional", readers=(OPEN_PAIR, business(additional=80, literal=True)), grant=2),
    scenario("-account-stale", readers=(OPEN_PAIR, business(100, 80, literal=True)), grant=1),
    scenario("-account-return", readers=(business(1011, 250), business(97, 56, literal=True)),
             order=(1, 0, 1), grant=1),
    scenario("-account-all", readers=(business(1000, 250, fee=998692),
                                      business(117, 80, fee=998886, literal=True)), grant=1),
    scenario("-account-burn-denied", readers=(OPEN_PAIR, CREDITED_PAIR), grant=1, denied=True),
    scenario("-recipient", readers=(recipient(40), recipient(59, fee=50)), grant=2),
    scenario("-recipient-global", readers=(recipient(40), recipient(59, fee=50)), grant=ALL_ACCOUNTS),
    scenario("-recipient-stale", readers=(recipient(40), recipient(40, fee=50)), grant=2),
    scenario("-recipient-denied", readers=(OPEN_PAIR, recipient(59, fee=50)), grant=1),
    scenario("-recipient-return", readers=(recipient(57), recipient(76, fee=50)), order=(1, 0, 1), grant=2),
    scenario("-recipients", readers=(OPEN_PAIR, MIXED_READ), grant=ALL_ACCOUNTS),
    scenario("-recipients-denied", readers=(OPEN_PAIR, MIXED_READ), grant=1),
    scenario("-before-permission", readers=(A, OWN), limit=5151),
    scenario("-at-permission", readers=(A, OWN), limit=5152),
    scenario("-burn-denied", denied=True),
    scenario("-gas", limit=4188),
    scenario("-meter", limit=5020),
    scenario("-reopen", reopen=True),
    scenario("-block", singleton=True, payer=1),
    scenario("-block-switch", singleton=True),
    scenario("-block-exact", singleton=True, payer=1, readers=(EXACT, B)),
    scenario("-business", readers=(business(1000), business(1004))),
    scenario("-business-reverse", order=(1, 0, 1), payer=1, readers=(business(80), business(100))),
    scenario("-additional", readers=(business(additional=250), business(additional=267))),
    scenario("-dual", readers=(business(1000, 250), business(1004, 267))),
    scenario("-dual-stale", readers=(business(1000, 250), business(1004, 250))),
    scenario("-absent", order=(1, 0), payer=1, readers=(business(80, 0), business(100, 80)), second=EMPTY),
)}


def check_image(files, index, program, reader, actors, definitions):
    """Tie the oracle's account, definition and expected amount to the signed guest."""
    typed.deployment_schema(files, index, parameterized=False, state_names=(b"balance",), ledger=True,
                            wildcard=reader is not None)
    if reader is None:
        return
    image = byte_vector(files[targets.PREFIXES[index] + "2.code.bare"])
    literals = [(1, context.frame(context.ACCOUNT, actors[t])) for t in (index, 1 - index, 2)]
    literals.extend((2, context.frame(context.ASSET, definition, flags=2)) for definition in definitions[:2])
    literals.extend((16, context.quantity_frame(amount)) for *_, amount in current_cross.STEPS[program])
    expected_words = []
    for i, (asset, expected) in enumerate(reader.tests):
        if asset == FEE:
            definition = 3 + len(literals)
            literals.append((2, context.frame(context.ASSET, definitions[FEE], flags=2)))
        else:
            definition = 6 + asset
        ordinal = 3 + len(literals)
        literals.append((16, context.quantity_frame(expected)))
        # Select an account literal or GET_AUTHORITY, query the selected
        # Global asset, then TLV_EQ against a Quantity. Later comparisons
        # combine their Bool with the preceding result.
        literal = reader.literal(i)
        expected_words.extend((0x34500003 + literal if literal is not None else 0x600000A4,
                               0x34580000 | definition, 0x600000F9, 0x34580000 | ordinal,
                               0x6000005F, 0x03295400 if i else 0x202A8000))
    context.check_literals(image, literals)
    table = image.index(b"LTLB")
    count, pad, size = unpack_from("<III", image, table + 4)
    start = table + 16 + 8 * count + pad + size + 4 * route_words(program)
    if unpack_from(f"<{len(expected_words)}I", image, start) != tuple(expected_words):
        raise AssertionError(f"target {index}: wrong balance authority, definition or comparison")


def foreign_reader(files, inputs, actors, payer, case):
    """Reopen the signer's proved grant set and verify the account named by a scoped grant."""
    if case.grant in READ_ACCOUNTS:
        # The complete literal including its checksum is pinned above.
        alphabet = ("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
                    "ｲﾛﾊﾆﾎﾍﾄﾁﾘﾇﾙｦﾜｶﾖﾀﾚｿﾂﾈﾅﾗﾑｳヰﾉｵｸﾔﾏｹﾌｺｴﾃｱｻｷﾕﾒﾐｼヱﾋﾓｾｽ")
        value = 0
        for digit in READ_ACCOUNTS[case.grant][4:-6]:
            value = 105 * value + alphabet.index(digit)
        if vector(value.to_bytes(50, "big")) != actors[case.grant]:
            raise AssertionError("scoped read names a different account")
    raw = None
    if payer in (0, 1):
        raw = files[targets.directory(payer + 2) + "permissions.bare"]
        if raw != targets.deployer_permissions((targets.ALIASES[payer],), read_certified=payer == 0,
                                                query=case.read_permission):
            raise AssertionError("unexpected signer permissions")
        inputs[f"{payer + 1}.reader-permissions.bare"] = raw
    # C has no permission row. Absence is proved by the World itself.
    location = "world.account_permissions", value_hash(actors[payer]).hex()
    for original in ("opening.nrt", "closing.nrt"):
        rows = world_rows(inputs[original])
        if (rows.get(location) != (value_hash(raw).hex() if raw else None)
                or any("role" in table for table, _ in rows)):
            raise AssertionError("unproven foreign balance permission set")


def validate(files, case):
    cases, rows, evidence, records, actors, before = owners.validate_setup(files, case)
    primary, currency = outputs.asset_ids(cases[6][1])
    definitions = primary, current_cross.ADDITIONAL, currency
    for i, (program, reader) in enumerate(zip(case.programs, case.readers, strict=True)):
        check_image(files, i, program, reader, actors, definitions)
    present, recorded = set(), {0, 1}
    for h, block in case.blocks.items():
        manifest, inputs = cases[h]
        expected = before
        for tx in block.transactions:
            observed, expected, present = simulate(case.readers, case.programs, case.policies, h, tx.order, tx.payer,
                                                   tx.limits[0], expected, present, recorded, actors, definitions, case.grant)
            if observed != tx:
                raise AssertionError(f"H{h}: balance reads differ from authenticated holdings")
            if observed.decisions == (182,) or case.grant is not None:
                foreign_reader(files, inputs, actors, tx.payer, case)
        row, journal, before = batch.validate_batch(files, case, h, evidence, records, actors, before, manifest, inputs)
        if case.sponsored:
            # Insertion is retained on a paid fault. Delay, duplication or
            # omission must fail even if the business rows did not move.
            writes = [c for c in manifest["execution_changes"] if c["field"] == "world.account_controllers"]
            if len(writes) != (1 if h == 6 else 0):
                raise AssertionError("wrong controller publication for the sponsor")
        if before != expected:
            raise AssertionError(f"H{h}: wrong custody or retained fee after the read")
        rows.append((row, journal))
    return cases, rows, evidence


def load_rust(root, case):
    for height in case.heights:
        if not (root / targets.directory(height) / "applied.nrt").is_file():
            raise AssertionError(f"H{height}: missing Rust applied World")
    return batch.load_rust(root, case)


def damaged(inputs):
    """Retain both the guest literals and calls while substituting the signer's account and controller."""
    wire = inputs["block.nrt"]
    block, proposal, _ = calls.block_parts(wire)
    count = int.from_bytes(proposal[1][:8], "little")
    yield from (combined.damaged(inputs) if count == 2 else batch.damaged(inputs))
    actors = json.loads(inputs["opening.json"])["accounts"]
    for i, (entry, signed) in enumerate(calls.signed_transactions(proposal, count)):
        body = fields(signed[1], 0, len(signed[1]), 9)
        other = next(actor["key"] for actor in actors if result.account(actor["key"]) != body[1])
        body[1] = result.account(other)
        signed[1] = compact(*body)
        signed[3] = u32(0) + compact(u32(0), vector(bytes.fromhex(other)))
        changed = block[1].replace(entry, entry[:4] + compact(compact(*signed)))
        yield f"substituted balance reader {i}", wire[:1] + reframe(wire[1:], compact(block[0], changed, *block[2:]))


def check(peer, verifier, files, work, case):
    def refusals(refuse, inputs, h):
        for name in outputs.reader_inputs(inputs):
            refuse("missing reader permissions", changes={name: None}, expected=(12,))
            read_all = compact(compact(b"CanReadAllLedgerData"), compact(compact(b"null")))
            for problem, raw in (("truncated", inputs[name][:-1]), ("empty", u64(0)),
                                 ("wrong deployer", files[targets.directory(3) + "permissions.bare"]),
                                 ("forged read", u64(1) + compact(read_all))):
                refuse(problem + " reader permissions", changes={name: raw})
            for subject in (ledger.PERMISSIONS, "1-" + ledger.PERMISSIONS):
                refuse("subject as reader " + subject, changes={name: inputs[subject]})
                refuse("swapped reader and " + subject, changes={name: inputs[subject], subject: inputs[name]})
        # Exchange individual balances without disturbing supply or any
        # signed key in the opening, including on the H7 continuation.
        for asset, name in enumerate(("opening.json", "additional-opening.json")):
            if not any(reader and any(a == asset for a, _ in reader.tests) for reader in case.readers):
                continue
            opening = json.loads(inputs[name])
            a, b = opening["accounts"][:2]
            a["balance"], b["balance"] = b["balance"], a["balance"]
            changed = json.dumps(opening, separators=(",", ":")).encode()
            refuse(f"exchanged queried holdings H{h} {name}", changes={name: changed})
            if case.queries_recipient:
                opening = json.loads(inputs[name])
                b, c = opening["accounts"][1:3]
                b["balance"], c["balance"] = c["balance"], b["balance"]
                changed = json.dumps(opening, separators=(",", ":")).encode()
                refuse(f"exchanged recipient holdings H{h} {name}", changes={name: changed})

    owners.check(peer, verifier, files, work, case, validator=validate, damaged=damaged,
                 swap_fees=(0, 2) if case.queries_recipient else (0, 1), extra_refusals=refusals)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=check, loader=lambda root, _program, case: load_rust(root, case))
