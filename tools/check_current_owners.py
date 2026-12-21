#!/usr/bin/env python3
r"""Execute two independent deployments, grants, and a block of interleaved calls.

    python3 -B tools/check_current_owners.py --case ledger-cross-owners --recorded --peer PEER
    python3 -B tools/check_current_owners.py --case ledger-cross-owners --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

Each owner deploys at nonce zero. The addresses select different subjects,
State paths and debit accounts. Fees always debit the current signed payer.
A third signer may pay twice and retain its controller after a first-call trap.
"""

from dataclasses import dataclass, replace
import json

import check_current_certified as certified
import check_current_contract as calls
import check_current_deployment as deployment
import check_current_ledger as ledger
import check_current_outputs as outputs
import check_current_result as result
import check_current_scalar as scalar
import check_current_targets as targets
import current_cross
from check_current_denied import value_hash, world_rows
from check_current_outputs import u32, u64
from check_current_targets import Invocations, directory
from tamper_replay import compact, fields, vector


REVISION = "2fdcf7a0fe4a839acc671a676cd042c3ecdbc389"
SPONSOR_REVISION = "4642764801b00c411dac54ecfd083e1cfbba51e7"
SPONSOR_PINS = (
    "9b579de14c35175a9472630c9847adb4719a300dcba85db80f9c3978a410a663",
    "2af32a562bf50146c0c6756dac368bee8c110a40c7b28ff5b2235573ac478993",
    "bf25e87c7758965b89283dd7a29d85bc985d5e68b73b16f6302c91ec5ac6efd4",
)
PINS = (
    "be98b4cc4737874142510666d92d018f8eddb1b3dbd76bd0d971713666055e29",
    "088500b3d52bf4f412dd3018cddc38e13754527e9a4f97059cd4057c929f0ad9",
    "ed5b4dcf00a4491874c916109618d9e5b085945ad0d6ac838f8bc75d9e98f481",
)
DEBIT = "ledger-owner-debit"
DRAIN = "ledger-owner-drain"
IMAGE_HASHES = {
    targets.PROGRAM_A: ledger.SCENARIOS[targets.PROGRAM_A].image_hash,
    DEBIT: "3d7b77cec944d097d114c9bfa8790128f6e72d2be5c5592f330270518ebd2f18",
    DRAIN: "df2cfaf3e1120e21aa8b18ae16a30e57f3071db85687f304edfcf3fad2508df0",
}
GRANT_DIGESTS = {
    targets.PROGRAM_A: ledger.SCENARIOS[targets.PROGRAM_A].grant_digest,
    DEBIT: "2c78c98792d878b74d78b7530518dea8aae2d923049db70a8b7ed5419552ac2b",
    DEBIT + "-denied": "8927ba420656f712017ce4a79a6daf561dc9e1452ad37fdfa72412f615997573",
}
ALIASES = "contract-aliases.bare"


@dataclass(frozen=True)
class Grant:
    guest: str
    cross = True

    @property
    def grant_digest(self):
        return GRANT_DIGESTS[self.guest]

    @property
    def grant_operations(self):
        return tuple(kind for kind, _ in current_cross.grants(self.guest))


@dataclass(frozen=True)
class Owners:
    guest: str
    calls: Invocations
    swapped: bool = False
    deplete: bool = False
    sponsored: bool = False
    heights = (2, 3, 4, 5, 6)
    image_hashes = IMAGE_HASHES
    environment = None
    # The shared custody verifier checks two business assets, a separate
    # fee asset, and the explicit per-source journals below.
    cross = multi = separate = True
    dual = False
    operation = "transfer"
    fault_kind = None
    read_permission = None
    direct = (True, True)

    @property
    def programs(self):
        return targets.PROGRAM_A, DRAIN if self.deplete else DEBIT

    @property
    def blocks(self):
        return {6: self.calls}

    @property
    def profile(self):
        return self

    @property
    def fault_pc(self):
        return self.calls.fault_pc

    def payers(self, h):
        if h < 6:
            return (0,) if h in (2, 4) else (1,)
        if self.sponsored:
            return (2, 1, 2)
        return tuple(1 - owner if self.swapped else owner for owner in self.calls.order)

    @property
    def genesis_pins(self):
        return SPONSOR_PINS if self.sponsored else PINS

    @property
    def policies(self):
        return (self.programs[0], DEBIT + "-denied" if 138 in self.calls.decisions else DEBIT)

    def signed_grants(self, height, index, subject, permissions):
        tokens, executable = ledger.grant_body(permissions, subject, Grant(self.policies[index]))
        return [(2, 3, subject, token) for token in tokens], executable

    @property
    def oracle_args(self):
        return ("--contract-typed", "bool", self.guest)

    @property
    def revision(self):
        return SPONSOR_REVISION if self.sponsored else REVISION

    @property
    def origin(self):
        return {"example_revision": self.revision, "chain": certified.CHAIN, "issuer": certified.ISSUER,
                "example": " ".join(("makoto_certified_world_execution", *self.oracle_args)),
                "images": list(self.programs)}

    @property
    def bundle(self):
        return calls.BUNDLE.with_name(self.guest + ".zip")

    @property
    def files(self):
        files = ["genesis.wire", result.AMX]
        present = set()
        for i, prefix in enumerate(targets.PREFIXES):
            files.extend(prefix + "2." + name for name in targets.DEPLOY_ORIGINALS)
            if self.direct[i]:
                files.append(prefix + ledger.PERMISSIONS)
            files.extend(targets.state_file(i, "state-path", j) for j in range(len(self.calls.state_names[i])))
        for h in self.heights:
            if h in (2, 3):
                source, evidence = targets.DEPLOY_INPUTS, targets.DEPLOY_EVIDENCE
                if h == 3:
                    source = (*source, ALIASES)
            elif h not in self.blocks:
                source, evidence = targets.GRANT_INPUTS, targets.GRANT_EVIDENCE
            else:
                source, evidence = self.blocks[h].inputs, self.blocks[h].observations
            outputs_count = len(self.blocks[h].decisions) if h in self.blocks else 1
            files.extend(directory(h) + key for key in (*source, *outputs.output_files(outputs_count), *evidence)
                         if h == 2 or key != "opening.nrt")
            if h in self.blocks:
                block = self.blocks[h]
                present.update(block.committed)
                files.extend(directory(h) + targets.state_file(t, "closing-state", j)
                             for t in sorted(present) for j in range(len(block.state_names[t])))
                files.extend(directory(h) + f"missing-{i}.bare" for i, code in enumerate(block.decisions) if code == 144)
                files.append(directory(h) + "closing-keys.bare")
        tip = self.heights[-1]
        return (*files, directory(tip) + f"{tip}.wire")

    def unpack(self, data):
        return calls.unpack(data, self.files, origin=self.origin)


def sponsored_calls(name, block):
    """C pays for A twice. The first signature records C even on a paid trap."""
    case = Owners(name, block, sponsored=True)
    record = ledger.controller_charges(case.payers(6), (0, 1))
    gas = tuple(vm + cost for vm, cost in zip(block.gas, record, strict=True))
    return replace(case, calls=replace(block, gas=gas))


SCENARIOS = {case.guest: case for case in (
    Owners("ledger-cross-owners", Invocations((1649, 1333, 1737))),
    Owners("ledger-cross-owners-reverse", Invocations((1333, 1649, 1421), order=(1, 0, 1))),
    Owners("ledger-cross-owners-denied", Invocations((1649, 1333, 1737), (1, 138, 1))),
    Owners("ledger-cross-owners-gas", Invocations((1649, 978, 1737), (1, 180, 1),
                                                limits=(200000, 1000, 199998), fault_pc=128)),
    Owners("ledger-cross-owners-payer", Invocations((1649, 1333, 1737)), swapped=True),
    Owners("ledger-cross-owners-missing", Invocations((1333, 1649, 1333), (144, 1, 144), order=(1, 0, 1)),
           swapped=True, deplete=True),
    sponsored_calls("ledger-cross-owners-sponsor", Invocations((1649, 1333, 1737))),
    sponsored_calls("ledger-cross-owners-sponsor-gas", Invocations((976, 1333, 1649), (180, 1, 1),
                                                                limits=(1000, 199999, 199998), fault_pc=120)),
)}


def load_rust(root, case):
    # Each deployment requires its own genesis permission original.
    _, proposal, _ = calls.block_parts((root / directory(3) / "block.nrt").read_bytes())
    second = calls.transaction_body(proposal)[1]
    folder = root / "genesis-originals/account_permissions"
    key, = (p for p in folder.glob("*.key") if p.read_bytes() == second)
    extra = {directory(3) + "permissions.bare": key.with_suffix(".bare").read_bytes()}
    if "roles.bare" in case.files:
        roles = []
        for path in sorted((root / "genesis-originals/roles").glob("*.key")):
            role_id = path.read_bytes()
            original = path.with_suffix(".bare").read_bytes()
            if value_hash(role_id).hex() != path.stem or fields(original, 0, len(original), 3)[0] != role_id:
                raise AssertionError("Rust role original differs from its World key")
            roles.append(original)
        extra["roles.bare"] = u64(len(roles)) + compact(*roles)
    return targets.load_rust(root, case, extra=extra)


def signed_bodies(inputs, manifest, payers, owners):
    _, proposal, _ = calls.block_parts(inputs["block.nrt"])
    accounts = json.loads(inputs["opening.json"])["accounts"]
    if [result.account(actor["key"]) for actor in accounts] != owners:
        raise AssertionError("wrong account order")
    for payer, (_, signed) in zip(payers, calls.signed_transactions(proposal, len(payers)), strict=True):
        body = fields(signed[1], 0, len(signed[1]), 9)
        public = bytes.fromhex(accounts[payer]["key"])
        if (body[0] != u32(0) + compact(bytes.fromhex(manifest["network_id"])) or body[1] != owners[payer]
                or signed[2] != b"\0" or signed[3] != u32(0) + compact(u32(0), vector(public))):
            raise AssertionError("wrong signed network, account or controller")
        yield body


def signed_body(inputs, manifest, payer, owners):
    body, = signed_bodies(inputs, manifest, (payer,), owners)
    return body


def prepare(files, case, cases, owners):
    records = []
    for i, h in enumerate((2, 3)):
        manifest, inputs = cases[h]
        body = signed_body(inputs, manifest, i, owners)
        deploys = targets.instructions(body[3])
        if len(deploys) != 3:
            raise AssertionError("expected one registration and deployment per owner")
        program = case.programs[i]
        record = targets.signed_target(files, i, owners[i], program, case.image_hashes[program], case.policies[i],
                                       iter(deploys), {}, 0, case.calls.state_names[i], direct=case.direct[i])
        records.append(record)
    if records[0][0] == records[1][0] or records[0][2] == records[1][2]:
        raise AssertionError("the two instances must have distinct addresses and subjects")
    # B's signed block opens after A. Derive the complete prior alias
    # inventory from A's authenticated registration originals.
    before = world_rows(cases[3][1]["opening.nrt"])
    aliases = {key: digest for (table, key), digest in before.items() if table == "world.contract_alias_bindings"}
    address, binding = files["2.address.bare"], files["2.alias-binding.bare"]
    if aliases != {value_hash(address).hex(): value_hash(binding).hex()}:
        raise AssertionError("incomplete alias inventory before the second deployment")
    inventory = files[directory(3) + ALIASES]
    if inventory != u64(1) + compact(address, binding):
        raise AssertionError("Rust alias inventory differs from the first registration")
    cases[3][1][ALIASES] = inventory
    return records


def permission_rows(records, height):
    """Each grant publishes only its direct set. Role-only grants leave the row absent."""
    for i, (_, _, subject, _, _, originals) in enumerate(records):
        raw = originals.get(ledger.PERMISSIONS)
        digest = value_hash(raw).hex() if raw is not None else None
        h = 4 + i
        yield subject, digest if height > h else None, digest if height >= h else None


def validate_native(files, case, evidence, records, owners, cases, h, before):
    manifest, inputs = cases[h]
    payer, = case.payers(h)
    _, _, subject, _, _, originals = records[payer]
    if inputs["contract-keys.bare"] != cases[h + 1][1]["contract-keys.bare"]:
        raise AssertionError(f"unexpected change to State keys at H{h}")
    deploy = h in (2, 3)
    if deploy:
        permission = case.read_permission if payer == 0 else None
        events = targets.deployment_events(files, records, manifest, inputs, owners, payer, (payer,),
                                           query=permission)
        # A controller is persisted on each owner's first paid transaction.
        gas, count = 128 + 320 + 128 + 143, 3
    else:
        body = signed_body(inputs, manifest, payer, owners)
        # A later assignment changes membership without republishing the
        # direct set already retained from the owner's H4 or H5 grant.
        permissions = originals.get(ledger.PERMISSIONS) if h == 4 + payer else None
        events, executable = case.signed_grants(h, payer, subject, permissions)
        if body[3] != executable:
            raise AssertionError(f"H{h}: grants differ from the selected owner or approved scopes")
        inputs["closing-" + ledger.PERMISSIONS] = permissions
        count = len(events)
        gas = count * 96

    fee = gas + count + 2
    if (manifest["decisions"] != [1] or manifest["fees"] != [str(fee)]
            or inputs["gas-0.txt"] != str(gas).encode()):
        raise AssertionError(f"H{h}: wrong decision or fee")
    primary, currency = outputs.asset_ids(inputs)
    holders = [compact(actor, primary, u32(0)) for actor in owners]
    fee_holders = [compact(actor, currency, u32(0)) for actor in owners]
    opening = before[2] if deploy else before[0]
    replay = [current_cross.Outcome(before, before, ())]
    ledger.check_custody(manifest, inputs, holders, opening, (), subject, case,
                         fee_holders=fee_holders, fee_balances=before[2], replayed=replay,
                         originals=cases[4][1], controllers=range(min(h - 2, 2)),
                         permission_rows=permission_rows(records, h))
    ledger.check_events(inputs["events.nrt"], manifest, holders, sum(opening), (), (), subject, case.operation,
                        fee_holders=fee_holders, fee_supply=sum(before[2]), payers=(payer,),
                        dual=False, deployment_events=events)
    raw = {key: files[directory(h) + key] for key in outputs.output_files(1)}
    _, execution = outputs.verify(manifest, inputs, raw)
    row = f"{case.guest}/{h}", manifest, inputs, raw, execution
    result.controls(row, evidence)
    remaining = before[2].copy()
    remaining[payer] -= fee
    return row, [*before[:2], remaining]


def controller_refusals(manifest, inputs, replay):
    """A controller survives a rollback, and its charge belongs to first use."""
    def reject(label, changed, data, expected):
        try:
            replay(changed, data)
        except AssertionError as exc:
            if expected not in str(exc):
                raise
            return
        raise AssertionError(f"accepted {label} first-use controller")

    changes = manifest["execution_changes"]
    record, = [row for row in changes if row["field"] == "world.account_controllers"]
    reject("dropped", {**manifest, "execution_changes": [r for r in changes if r != record]},
           inputs, "wrong ledger changes")
    reject("duplicated", {**manifest, "execution_changes": [*changes, record]},
           inputs, "wrong ledger changes")

    # Delay C's charge from its first signature to its last. Total gas,
    # supply, and every closing balance are still identical.
    cost = ledger.CONTROLLER_GAS
    fees, delayed = list(manifest["fees"]), dict(inputs)
    for i, delta in ((0, -cost), (2, cost)):
        fees[i] = str(int(fees[i]) + delta)
        key = f"gas-{i}.txt"
        delayed[key] = str(int(inputs[key]) + delta).encode()
    reject("delayed", {**manifest, "fees": fees}, delayed, "wrong transaction decisions, limits or fees")


def validate_setup(files, case):
    cases, evidence = targets.captures(files, case)
    deployment.verify_parent(cases[2][1])
    actors = json.loads(cases[2][1]["opening.json"])["accounts"]
    owners = [result.account(actor["key"]) for actor in actors]
    if len(owners) != 3 or len(set(owners)) != 3:
        raise AssertionError("expected three distinct accounts")
    records = prepare(files, case, cases, owners)
    fees = [1_000_000, 1_000_000, 1_000_000 if case.sponsored else 50]
    before = [[1000, 100, 50], [250, 80, 40], fees]
    rows = []
    for h in range(2, min(case.blocks)):
        row, before = validate_native(files, case, evidence, records, owners, cases, h, before)
        rows.append((row, None))
    retained = {}
    for h, block in case.blocks.items():
        manifest, inputs = cases[h]
        targets.target_state(files, block, records, inputs, manifest, retained)
    return cases, rows, evidence, records, owners, before


def validate(files, case):
    cases, rows, evidence, records, owners, before = validate_setup(files, case)
    manifest, inputs = cases[6]

    def replay(proposal, originals):
        return targets.validate_block(files, case, evidence, records, owners, proposal, originals, before,
                                      sources=(0, 1), controllers=(0, 1),
                                      permission_rows=permission_rows(records, 6))

    row, journal, _ = replay(manifest, inputs)
    if case.sponsored:
        controller_refusals(manifest, inputs, replay)
    for i, actual in enumerate(journal.missing):
        if actual != files.get(directory(6) + f"missing-{i}.bare"):
            raise AssertionError(f"transaction {i}: wrong depleted holding in Rust FindError")
    rows.append((row, journal))
    return cases, rows, evidence


def reopen(cases, h, case, folder):
    """Use the immediately preceding published World and both retained permission sets."""
    _, inputs = cases[h]
    if h == 2:
        return inputs
    if h - 1 in case.blocks:
        opened = targets.carry(folder(h - 1), cases[h - 1][1], inputs, case.blocks[h - 1])
    else:
        previous = (folder(h - 1) / "instruction-world.nrt").read_bytes()
        if previous != inputs["opening.nrt"]:
            raise AssertionError(f"H{h}: previous publication differs from the Rust opening")
        opened = {**inputs, "opening.nrt": previous}
    if h in case.blocks:
        for slot, target in enumerate(case.blocks[h].targets):
            name = ("" if slot == 0 else f"{slot}-") + ledger.PERMISSIONS
            path = folder(4 + target) / ledger.PERMISSIONS
            if not case.direct[target]:
                if path.exists() or name in inputs:
                    raise AssertionError("role assignment unexpectedly published direct permissions")
                continue
            data = path.read_bytes()
            if inputs[name] != data:
                raise AssertionError(f"target {target} lost its own grant")
            opened[name] = data
    return opened


def ordinary_deploy(peer, work, cases, manifest, inputs):
    h = manifest["height"]
    names = deployment.INPUTS if h == 2 else (*deployment.INPUTS, ALIASES)
    names += outputs.role_inputs(inputs)
    calls.compare_call(peer, work, deployment.MODE, manifest, inputs, names, int(inputs["gas-0.txt"]))
    refuse = calls.refusal_checks(peer, work, {h: (manifest, inputs)}, deployment.MODE, h)
    for key in ("network_id", "opening_root", "parent_iroha_hash"):
        refuse(key, **{key: calls.changed_hash(manifest[key])})
    for name in names:
        refuse("truncated " + name, changes={name: inputs[name][:-1]})
    for name in ("permissions.bare", "parent.wire", "block.nrt", "consensus-schedule.bare"):
        refuse("missing " + name, changes={name: None}, expected=(12,))
    for field, altered in outputs.damaged_transactions(inputs["block.nrt"]):
        refuse("changed " + field, changes={"block.nrt": altered})
    other = cases[5 - h][1]["permissions.bare"]
    refuse("other deployer's grants", changes={"permissions.bare": other})
    refuse("no alias rights", changes={"permissions.bare": u64(0)})
    if h == 3:
        inventory = inputs[ALIASES]
        address, binding = fields(inventory, 8, len(inventory), 2)
        refuse("missing alias inventory", changes={ALIASES: None}, expected=(12,))
        refuse("omitted alias", changes={ALIASES: u64(0)})
        refuse("duplicate alias", changes={ALIASES: u64(2) + inventory[8:] * 2})
        refuse("trailing alias bytes", changes={ALIASES: inventory + b"\0"})
        altered = binding.replace(b"state_probe::", b"other_probe::")
        refuse("different alias", changes={ALIASES: u64(1) + compact(address, altered)})
        _, proposal, _ = calls.block_parts(inputs["block.nrt"])
        sequence = targets.instructions(calls.transaction_body(proposal)[3])
        target = deployment.unpack_instruction(sequence[-1], b"CommitContractDeployment", 6)[1]
        refuse("wrong prior address", changes={ALIASES: u64(1) + compact(target, binding)})
    return refuse.count


def check(peer, verifier, files, work, case, *, validator=validate, damaged=targets.redirected_transactions,
          swap_fees=None, extra_refusals=None, grant_refusals=None):
    cases, rows, evidence = validator(files, case)
    tip = case.heights[-1]
    saved = {"unit/genesis.wire": files["genesis.wire"],
             f"{case.guest}/{tip}.wire": files[directory(tip) + f"{tip}.wire"]}
    histories = certified.certified_history(peer, verifier, work / "chain", case.guest, {case.guest: cases},
                                            saved, evidence, evidence, heights=case.heights,
                                            genesis_pins=case.genesis_pins)
    altered = 0
    for row, journal in rows:
        label, manifest, inputs, raw, execution = row
        h = manifest["height"]
        opened = reopen(cases, h, case, lambda n: work / f"published-{n}")
        if h in (2, 3):
            altered += ordinary_deploy(peer, work, cases, manifest, opened)
        elif h not in case.blocks:
            altered += targets.ordinary_grants(peer, work, manifest, opened, extra_refusals=grant_refusals)
        else:
            altered += targets.ordinary(peer, work, case.blocks[h], manifest, opened, damaged=damaged,
                                        swap_fees=(0, 2) if case.sponsored else swap_fees,
                                        extra_refusals=extra_refusals)

        def chained(root):
            data = reopen(cases, h, case, lambda n: root / case.guest / str(n) / "published")
            return label, manifest, data, raw, execution

        fault_item = case.blocks[h].fault_item if h in case.blocks else None
        ledger.evidence_refusals(row, journal, evidence, case, fault_item=fault_item)
        outputs.check(peer, work / "outputs", *chained(work / "outputs"))
        extra, lines = result.controls(row, evidence, transfer=journal)
        outputs.check(peer, work / "result", *chained(work / "result"), extra_inputs=extra, result_lines=lines)
        # An adjacent, otherwise valid certificate on this same chain
        # cannot authorize publication of the current proposal.
        other = histories[f"{case.guest}/{3 if h == 2 else h - 1}"][1]
        certified.check(peer, work, chained(work), evidence, histories, other_wire=other, transfer=journal)
    print(f"Matched {case.guest} through H{tip}, including independent deployment nonces, grant scopes, "
          f"holdings, payers and certified results. Refused {altered} altered calls.")


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["ledger-cross-owners"], scenarios=SCENARIOS,
               checker=check, loader=lambda root, _program, case: load_rust(root, case))
