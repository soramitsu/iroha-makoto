r"""Check direct and inherited C10 movement grants across two deployments.

    python3 -B tools/check_current_owner_movement.py --case ledger-cross-owners-movement --recorded --peer PEER
    python3 -B tools/check_current_owner_movement.py --case ledger-cross-owners-movement --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

A and B each hold their own roles at genesis. They can assign roles at
H4/H5 or later at H6/H7 after signing direct grants. Each deployed
subject may spend only the union of its own grants at the next height.
"""

from dataclasses import dataclass, replace

import check_current_contract as calls
import check_current_ledger as ledger
import check_current_owner_balance as balance
import check_current_owner_batch as batch
import check_current_owners as owners
import check_current_scalar as scalar
import check_current_targets as targets
import current_role_seal
from check_current_denied import value_hash, world_rows
from check_current_outputs import u32, u64
from tamper_replay import compact, fields, vector


BASE = "ledger-cross-owners-movement"
REVISION = "7e4c5018d876516746b4dc3b7591e27aa8dd29a5"
DEFINITION_REVISION = "677fbcb9d6cd6a7d393fafa02440054a22e48a0d"
LATE_REVISION = "24d6a9103fc1c8bb0719b44dbf0c603ee5dcd15c"
FOREIGN_REVISION = "c18b8ed3ccada3b94b74f6d6e9fb549b1b232393"
DEFINITIONS = ("4duzSgjwqUaRgefhy4TQdnpTCMkF", "4hAC2zJjJ4tYEMd8horLmLxRfxh9")
KINDS = (("mint", "burn", "transfer"), ("burn", "transfer"))
# Independent Rust genesis-anchor SHA-256, network and H1 execution result.
PINS = {
    "base": (
        "058945948772e769e8f22297c87b52e945d02393e4fda24b2c0ac47656ba2863",
        "342f35050c4e16ac8fd6f1fe3bf99295e2cedcf27ef2963363fa1addca503b9b",
        "b90f333867141c418feb0d974eb609ae0f1dccda04b0ab2d3836719d002ee536",
    ),
    "only": (
        "7e7206b9464aa36f8f1a40a8b7d95e73fcedc447dd3f09ea6f46e3011160b608",
        "a3e612ec0ca65b944568d769ee76bc350ed22d614800c4bbf187197261713301",
        "b174c78e6ee0581b36fe3998809a1537cca2d7ade5ca80d8ec1938844285e848",
    ),
    "split": (
        "3884882a4f47516a7a341ac904aa418880327b537c674295f81d0a6017a91a81",
        "ded5c01b3e01ad4a6a476c6633537ab792c03c7019db30c3a58bbd9dff55d355",
        "0ac926a2efe6a5a3c1aa3b6a28eb841d55b4de52538bc04ffe20f490e61208d2",
    ),
    "mint-denied": (
        "5309aa044765daba677448fc4887e4525b52d9be90d5fc28a09bbe02cdd9ebbd",
        "973b9dd93f748d5df8f37e730ffa39d3fe373077ecbb3265292a272775d38389",
        "31ac34e2fb6673833e3dd2d3b6d041e619699faaaff748d25d7ecc9202c5c998",
    ),
    "burn-denied": (
        "d07d327741504885e0d4be083088e08ecc991b2426e4c4607d9b2968ceb4dfde",
        "6161ee1370d27b1d207afdfa6fdf67712e5ce52056558f3c7cd8e13a6b3c596f",
        "39dac9e195d0952095c9c6297ff1af6afe58f3b75c2e4799795c1fdd2fd88079",
    ),
    "transfer-denied": (
        "cc01e647c743d01057293a59ffb0a7b9ba82fa223b3d4f5040fa0193d4b75af6",
        "b364f8b9858fac4e5d7f6fcaaa1fa29819816054ea8ae1211ddeb47c2287aa35",
        "734cd39f756c488488824abec3ec257945509049264b511c3725acfb7558e2f2",
    ),
    "definition": (
        "fa5fbbc11d3b10d95e95d2e8a2cbf0ebe16aa61f30cb09eb6ea4e3da758992b4",
        "d3c91239bcfa66c3fc17184ab1418b3606df4e8bcc1c6a38ca8dc8761a2e56d5",
        "35988316a8c038c3076b61c24afec294da5acc1172b4973686c90aa4ee4c97a8",
    ),
    "definition-denied": (
        "9fce3c46ccef488660fd441860d6d207b3e655937f3d4ead1abd4e233ecc3e8c",
        "cfc37dc8690b462d33f96c1e625ab38f34edee8dab4409f2e007608bd016d34f",
        "72bc810021550d35b4a7b1733da8b69364e51de85e8a8620a94ea280d00e6d35",
    ),
    "foreign": (
        "dc2d2b191eaaf5d5a357551127d28ede66c143901a4f80c7d238b5c1a3b0f6e6",
        "b7891aa955a41db0ebb3005a95825157edfb410d6e554c7df71201af37037463",
        "ff01f8a1b812a7b7e6da1155513c2f35466cf831f2a3c7e2bbef5b86635be5a5",
    ),
    "foreign-denied": (
        "2c3b7990609f94a8c1de5edfd7e2ef62c9ce1d98a5fd8a810354e6da7f131944",
        "8cd8fde02ab63fefb62a15c8c352219e12725cfd6db9ca67047201418fc04a4f",
        "1286a6b22fe914b4f9862dc5b8a0166e72ee8de5c2ac193ed4d213d78318a87a",
    ),
}


def token(holder, kind, index):
    """Rebuild either an exact grant or a definition-wide grant (no holder)."""
    definition = DEFINITIONS[index]
    if holder is None:
        name = f"Can{kind.title()}AssetWithDefinition".encode()
        return targets.grant(name, {"asset_definition": definition})
    account = balance.READ_ACCOUNTS[holder]
    payload = ({"account": account, "asset_definition": definition}
               if kind == "mint" else {"asset": f"{definition}#{account}"})
    return targets.grant(ledger.GRANTS[kind][0], payload)


def role_id(holder, stem="debits"):
    return compact(compact(f"{stem}_{'ab'[holder]}".encode()))


def grant_instruction(variant, value, subject):
    schema = bytes.fromhex("0ff2ef6b29cba22cc60985135bec47de")
    body = ledger.frame(schema, u32(variant) + compact(compact(value, subject)), flags=2)
    return compact(compact(b"iroha.grant"), vector(body))


def executable(instructions):
    return u32(0) + compact(u64(len(instructions)) + compact(*instructions))


@dataclass(frozen=True)
class History(batch.History):
    mode: str = "mixed"
    missing: tuple[int, str, int] | None = None
    role_first: bool = False
    unassigned: int | None = None
    effective: tuple[frozenset[tuple[str, int]], ...] = ()

    @property
    def revision(self):
        return {
            "definition": DEFINITION_REVISION,
            "late": LATE_REVISION,
            "foreign": FOREIGN_REVISION,
        }.get(self.mode, REVISION)

    @property
    def direct(self):
        return (self.mode in ("mixed", "late"),) * 2

    @property
    def call_height(self):
        return 8 if self.mode == "late" else 6

    @property
    def blocks(self):
        return {self.call_height: self.calls}

    @property
    def heights(self):
        return tuple(range(2, self.call_height + 1))

    def payers(self, h):
        if h < self.call_height:
            return (h % 2,)
        return super().payers(h)

    @property
    def files(self):
        return (*super().files, "roles.bare")

    @property
    def genesis_pins(self):
        suffix = self.guest[len(BASE) + 1:]
        if suffix in ("", "reverse", "unassigned", "late"):
            return PINS["base"]
        return PINS["burn-denied" if suffix == "late-denied" else suffix]

    def movement_scopes(self, target):
        return self.effective[target]

    def roles(self, holder):
        """A member can delegate the exact movement tokens held through that role."""
        scope = None if self.mode == "definition" and holder == 0 else holder

        def permissions(asset):
            return tuple(token(scope, kind, asset) for kind in KINDS[holder]
                         if self.missing != (holder, kind, asset))

        primary, additional = permissions(0), permissions(1)
        if self.mode == "foreign":
            # Both subjects hold an exact burn for the other account. Only
            # B's own primary burn is removed from B's role in the denial.
            kinds = KINDS[0] if holder == 0 else ("burn",)
            primary += tuple(token(1 - holder, kind, 0) for kind in kinds)
        if self.mode in ("only", "definition", "foreign"):
            return {role_id(holder): primary + additional}
        if self.mode == "split":
            return {role_id(holder, "primary"): primary, role_id(holder): additional}
        return {role_id(holder): additional}

    def assignments(self, height, index):
        if self.unassigned == index or height != self.call_height - 2 + index:
            return ()
        return tuple(self.roles(index))

    def signed_grants(self, height, index, subject, permissions):
        kinds = KINDS[index] if self.direct[index] and height == 4 + index else ()
        # Both the stored Permission set and signed grant order are observed
        # independently. Only the stored set is sorted by permission name.
        ordered = [token(index, kind, 0) for kind in sorted(kinds, key=lambda kind: ledger.GRANTS[kind][0])]
        expected = u64(len(ordered)) + compact(*ordered) if ordered else None
        if permissions != expected:
            raise AssertionError("the direct publication includes unexpected grants")
        grants = [(0, token(index, kind, 0)) for kind in kinds]
        memberships = [(1, key) for key in self.assignments(height, index)]
        signed = memberships + grants if self.role_first else grants + memberships
        events = [(2, (3, 5)[variant], subject, value) for variant, value in signed]
        return events, executable([grant_instruction(variant, value, subject) for variant, value in signed])


SCENARIOS = {case.guest: case for case in (
    History(BASE, batch.transaction()),
    History(BASE + "-reverse", batch.transaction((1, 0, 1)), role_first=True),
    History(BASE + "-only", batch.transaction(), mode="only"),
    History(BASE + "-split", batch.transaction(), mode="split"),
    History(BASE + "-mint-denied", batch.transaction((1, 0), decision=137), missing=(0, "mint", 1)),
    History(BASE + "-burn-denied", batch.transaction(decision=138), missing=(1, "burn", 1)),
    History(BASE + "-transfer-denied", batch.transaction(decision=142), missing=(1, "transfer", 1)),
    History(BASE + "-unassigned", batch.transaction(decision=142), unassigned=1),
    History(BASE + "-definition", batch.transaction((1, 0)), mode="definition"),
    History(BASE + "-definition-denied", batch.transaction((1, 0), decision=138),
            mode="definition", missing=(0, "burn", 1)),
    History(BASE + "-late", batch.transaction(), mode="late"),
    History(BASE + "-late-denied", batch.transaction(decision=138), mode="late", missing=(1, "burn", 1)),
    History(BASE + "-foreign", batch.transaction(), mode="foreign"),
    History(BASE + "-foreign-denied", batch.transaction(decision=138), mode="foreign", missing=(1, "burn", 0)),
)}


def assignment(account, role):
    return value_hash(compact(account, role)).hex()


def inheritance(files, case, cases, records, actors):
    """Verify exact role epochs, every membership and every membership change."""
    roles = files["roles.bare"]
    observed = current_role_seal.role_records(roles)
    expected, assigned = {}, {}
    unit = value_hash(b"").hex()
    for index, account in enumerate(actors[:2]):
        balance.check_read_account(actors, index)
        for role, grants in case.roles(index).items():
            expected[role] = dict.fromkeys(grants, 1)
            assigned[assignment(account, role)] = unit
    if observed != expected:
        raise AssertionError("role scopes or grant epochs differ from genesis")

    for height, (manifest, inputs) in cases.items():
        added = {assignment(record[2], role): unit for index, record in enumerate(records)
                 for role in case.assignments(height, index)}
        delta = [{"field": "world.account_roles", "key": key, "before": None, "after": unit}
                 for key in sorted(added)]
        if [row for row in manifest["execution_changes"]
                if row["field"] in ("world.roles", "world.account_roles")] != delta:
            raise AssertionError(f"H{height}: wrong role or assignment change")
        for name in ("opening.nrt", "closing.nrt"):
            if name == "closing.nrt":
                assigned.update(added)
            current_role_seal.permission_root(inputs[name], roles)
            rows = world_rows(inputs[name])
            members = {key: value for (table, key), value in rows.items() if table == "world.account_roles"}
            if members != assigned:
                raise AssertionError(f"H{height}: incomplete membership proof in {name}")

    # Resolve each subject independently. A role held by the signer or by
    # another protocol subject cannot supply a permission to this queue.
    opening = world_rows(cases[case.call_height][1]["opening.nrt"])
    effective = []
    for index, (_, _, subject, _, _, originals) in enumerate(records):
        raw = originals.get(ledger.PERMISSIONS, u64(0))
        grants = set(fields(raw, 8, len(raw), int.from_bytes(raw[:8], "little")))
        for role, entries in observed.items():
            if ("world.account_roles", assignment(subject, role)) in opening:
                grants.update(entries)
        effective.append(frozenset((kind, asset) for kind in ledger.GRANTS for asset in range(2)
                                   if token(index, kind, asset) in grants or token(None, kind, asset) in grants))
    return tuple(effective)


def validate(files, case):
    cases, rows, evidence, records, actors, before = owners.validate_setup(files, case)
    verified = replace(case, effective=inheritance(files, case, cases, records, actors))
    height = case.call_height
    row, journal, _ = batch.validate_batch(files, verified, height, evidence, records, actors, before, *cases[height])
    rows.append((row, journal))
    return cases, rows, evidence


def load_rust(root, _program, case):
    for index, prefix in enumerate(targets.PREFIXES):
        if (root / (prefix + ledger.PERMISSIONS)).exists() != case.direct[index]:
            raise AssertionError("unexpected Rust direct permission publication")
    for h in case.heights:
        if not (root / targets.directory(h) / "applied.nrt").is_file():
            raise AssertionError(f"H{h}: missing Rust applied World")
    return batch.load_rust(root, case)


def check(peer, verifier, files, work, case):
    def refusals(refuse, inputs, h):
        refuse("missing roles", changes={"roles.bare": None}, expected=(12,))
        for problem, changed in balance.damaged_roles(inputs["roles.bare"]):
            refuse(problem + " roles", changes={"roles.bare": changed})
        if h in case.blocks:
            return
        index, = case.payers(h)
        subject = files[targets.PREFIXES[index] + "2.subject.bare"]
        other = files[targets.PREFIXES[1 - index] + "2.subject.bare"]
        wire = inputs["block.nrt"]
        _, proposal, _ = calls.block_parts(wire)
        signed = targets.instructions(calls.transaction_body(proposal)[3])
        if not case.assignments(h, index):
            extra = [*signed, grant_instruction(1, role_id(index), subject)]
            altered = batch.replace_executable(wire, 0, executable(extra))
            refuse("unsigned role assignment", changes={"block.nrt": altered})
            return
        at = signed.index(grant_instruction(1, role_id(index), subject))
        for label, role, account in (("other owner's role", role_id(1 - index), subject),
                                     ("other subject", role_id(index), other)):
            changed = signed.copy()
            changed[at] = grant_instruction(1, role, account)
            refuse(label, changes={"block.nrt": batch.replace_executable(wire, 0, executable(changed))})

    # The role-only signers pay equal grant fees. Swapping A and B
    # would preserve every byte, so exchange the payer with C instead.
    payer, = case.payers(case.call_height)
    swap = (0, 1) if case.direct[0] else (payer, 2)
    owners.check(peer, verifier, files, work, case, validator=validate, damaged=batch.damaged,
                 swap_fees=swap, extra_refusals=refusals, grant_refusals=refusals)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS, checker=check, loader=load_rust)
