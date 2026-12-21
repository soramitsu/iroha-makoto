#!/usr/bin/env python3
"""Compare interleaved, separately signed C10 calls to two deployed contracts.

    python3 -B tools/check_current_targets.py --case ledger-cross-targets --recorded --peer PEER
    python3 -B tools/check_current_targets.py --case ledger-cross-targets --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

Replay the certified history from genesis. Execute the signed deployment
and grants and use their publications to invoke both targets. Reopen each
published World and select retained State by address, even when the order
of first use changes between blocks.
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
import current_cross
from check_current_denied import value_hash, world_rows
from check_current_outputs import u32, u64
from tamper_replay import Block, compact, fields, reframe, vector


REVISION = "84ac1c57eba58f59b701c8b640cf8423fcb59fe3"
REOPEN_REVISION = "8be7243fb92d4f0c08d1082c5b97b6cbd9559a83"
REOPEN = "ledger-cross-targets-reopen"
# The second contract alias is registered at genesis.
PINS = (
    "eb2e864997a679469fc77fdb790ba8c11a8b2ab005e9dd566fed0c7b9e86adb4",
    "5e2485bdeb548857b308e6ce36a99bede731e7150530292ee7f5641495266643",
    "42c1318f69b49d1474110e96f943fd936bbdccd0c49bfc2e9209d2be8d0fec1e",
)
PREFIXES = ("", "b-")  # Rust names follow deployment order.
DEPLOYMENT = (*calls.DEPLOYMENT, ledger.PERMISSIONS)
PROGRAM_A = "ledger-cross-block"
PROGRAM_B = "ledger-cross-reverse"
ALIASES = ("state_probe", "state_probe_b")
DEPLOY_ORIGINALS = (*calls.DEPLOYMENT, "address.bare", "owner.bare", "owner-account.bare",
                    "subject.bare", "subject-account.bare", "alias-binding.bare")
DEPLOY_INPUTS = (*deployment.INPUTS, *calls.REFERENCE, "events.nrt")
DEPLOY_EVIDENCE = ("witness.nrt", result.INCARNATION, *result.fast_files(0))
OBSERVATIONS = ("witness.nrt", result.INCARNATION, result.FEE_INCARNATION, result.ADDITIONAL_INCARNATION,
                *(name for i in range(3) for name in result.fast_files(i)))
GRANT_INPUTS = (*calls.PROPOSAL, *outputs.ADDITIONAL_INPUTS, *calls.REFERENCE, "events.nrt")
GRANT_EVIDENCE = ("witness.nrt", result.INCARNATION, result.FEE_INCARNATION,
                  result.ADDITIONAL_INCARNATION, *result.fast_files(0))
EXECUTION = (*calls.PROPOSAL, *outputs.ADDITIONAL_INPUTS, *calls.REFERENCE,
             "gas-1.txt", "gas-2.txt", "events.nrt", "call-limit.txt")


def directory(height):
    return "" if height == 2 else f"fresh-height-{height}/"


def state_file(target, stem, index):
    """Rust exports one original per declared slot, in declaration order."""
    suffix = f"-{index}" if index else ""
    return f"{PREFIXES[target]}{stem}{suffix}.bare"


@dataclass(frozen=True)
class StateType:
    tag: int
    first: bytes
    second: bytes


BOOLEAN = StateType(3, scalar.balance_record(True), scalar.balance_record(False))


@dataclass(frozen=True)
class Invocations:
    gas: tuple[int, ...]
    decisions: tuple[int, ...] = (1, 1, 1)
    order: tuple[int, ...] = (0, 1, 0)
    limits: tuple[int, ...] = (200000, 199999, 199998)
    fault_pc: int = 0
    fault_item = None
    inputs = EXECUTION
    observations = OBSERVATIONS
    state_names = ((b"balance",), (b"balance",))
    state_types = (BOOLEAN, BOOLEAN)

    @property
    def targets(self):
        return tuple(dict.fromkeys(self.order))

    @property
    def committed(self):
        return tuple(t for t, code in zip(self.order, self.decisions, strict=True) if code == 1)

    @property
    def grant_reads(self):
        return {t for t, code in zip(self.order, self.decisions, strict=True) if code != 180}

    def closing_record(self, target, previous, slot=0):
        # Unit writers insert true on absence and replace any prior value
        # with false. A paid trap keeps the last successful record verbatim.
        for index in self.committed:
            if index == target:
                previous = scalar.balance_record(previous is None)
        return previous


@dataclass(frozen=True)
class Targets:
    guest: str
    first: Invocations
    following: Invocations | None = None
    programs: tuple[str, str] = (PROGRAM_A, PROGRAM_B)
    environment = None

    @property
    def blocks(self):
        return {4: self.first, 5: self.following} if self.following else {4: self.first}

    @property
    def heights(self):
        return (2, 3, *self.blocks)

    @property
    def oracle_args(self):
        return ("--contract-typed", "bool", self.guest)

    @property
    def profile(self):
        # Both blocks have the same fee payer, initial permissions and
        # ledger currencies as the existing signed three-entry writer.
        writer = ledger.SCENARIOS["ledger-cross-block-three"]
        calls = [scalar.Call("signed", 0, b.limits, b.gas, b.decisions) for b in self.blocks.values()]
        return replace(writer, invocations=(writer.invocations[0], *calls))

    @property
    def bundle(self):
        return calls.BUNDLE.with_name(self.guest + ".zip")

    @property
    def origin(self):
        revision = REOPEN_REVISION if self.following else REVISION
        return {"example_revision": revision, "chain": certified.CHAIN, "issuer": certified.ISSUER,
                "example": " ".join(("makoto_certified_world_execution", *self.oracle_args)),
                "images": list(self.programs)}

    @property
    def files(self):
        deployed = [prefix + "2." + key for prefix in PREFIXES for key in DEPLOY_ORIGINALS]
        scopes = [prefix + key for prefix in PREFIXES for key in (ledger.PERMISSIONS, "state-path.bare")]
        files = ["genesis.wire", result.AMX, *deployed, *scopes]
        files.extend((*DEPLOY_INPUTS, *outputs.output_files(1), *DEPLOY_EVIDENCE))
        files.extend(directory(3) + key for key in (*GRANT_INPUTS, *outputs.output_files(1), *GRANT_EVIDENCE)
                     if key != "opening.nrt")
        present = set()
        for h, block in self.blocks.items():
            present.update(block.committed)
            records = [PREFIXES[t] + "closing-state.bare" for t in sorted(present)]
            tip = (*EXECUTION, *outputs.output_files(3), *OBSERVATIONS, *records, "closing-keys.bare")
            files.extend(directory(h) + key for key in tip if key != "opening.nrt")
        height = self.heights[-1]
        return (*files, directory(height) + f"{height}.wire")

    def unpack(self, data):
        return calls.unpack(data, self.files, origin=self.origin)


SCENARIOS = {case.guest: case for case in (
    Targets("ledger-cross-targets", Invocations((1649, 1839, 1737))),
    Targets("ledger-cross-targets-same", Invocations((1649, 1649, 1737)), programs=(PROGRAM_A, PROGRAM_A)),
    Targets("ledger-cross-targets-reverse", Invocations((1839, 1649, 1927), order=(1, 0, 1))),
    Targets("ledger-cross-targets-denied", Invocations((1649, 1839, 1737), (1, 138, 1))),
    Targets("ledger-cross-targets-gas", Invocations((1649, 976, 1737), (1, 180, 1),
                                                   limits=(200000, 1000, 199998), fault_pc=120)),
    Targets("ledger-cross-targets-return", Invocations((1649, 1839, 876), (1, 1, 180),
                                                      limits=(200000, 199999, 1000), fault_pc=104)),
    Targets(REOPEN, Invocations((1649, 1839, 1927), order=(0, 1, 1)),
            Invocations((1927, 876, 1927), (1, 180, 1), order=(1, 0, 1),
                        limits=(199997, 1000, 199996), fault_pc=104)),
)}


def load_rust(root, case, *, extra=None):
    data = deployment.opening_files(root)
    data.update(extra or {})
    for name in case.files:
        if name not in data:
            data[name] = (root / name).read_bytes()
    for h in case.heights:
        applied = root / directory(h) / "applied.nrt"
        if applied.exists() and data[directory(h) + "closing.nrt"] != applied.read_bytes():
            raise AssertionError(f"H{h} publication changed the World")
    for h in case.heights[1:]:
        prior = directory(h - 1)
        next_height = root / directory(h)
        if (data[prior + "closing.nrt"] != (next_height / "opening.nrt").read_bytes()
                or data[directory(h) + "parent.wire"] != (root / prior / f"{h-1}.wire").read_bytes()
                or data["genesis.wire"] != (next_height / "genesis.wire").read_bytes()):
            raise AssertionError(f"H{h} does not extend the preceding Rust World and certified carrier")
    return data


def names(inputs, block):
    """Peer sidecar names follow address encounter order, not deployment order."""
    if len(block.targets) not in (1, 2):
        raise AssertionError("expected one or two executed targets")
    state = (name for name in ("state.bare", "1-state.bare") if name in inputs)
    originals = tuple(prefix + name for prefix in ("", "1-")[:len(block.targets)] for name in DEPLOYMENT
                      if name != ledger.PERMISSIONS or prefix + name in inputs)
    return (*calls.PROPOSAL, *outputs.ADDITIONAL_INPUTS, *originals, *state,
            *outputs.reader_inputs(inputs), *outputs.role_inputs(inputs))


def captures(files, case):
    """Authenticate preparation headers and use their closing originals as openings."""
    cases, evidence = {}, {result.AMX: files[result.AMX]}
    for h in case.heights:
        prefix = directory(h)
        label = f"{case.guest}/{h}"
        if prefix + "permissions.bare" in files:
            inputs, observations = DEPLOY_INPUTS, DEPLOY_EVIDENCE
        elif h in case.blocks:
            block = case.blocks[h]
            inputs, observations = block.inputs, block.observations
        else:
            inputs, observations = GRANT_INPUTS, GRANT_EVIDENCE
        data = {name: files[prefix + name] for name in (*inputs, "core-header.nrt", "executed.wire")
                if h == 2 or name != "opening.nrt"}
        if "roles.bare" in files:
            data["roles.bare"] = files["roles.bare"]
        if h > 2:
            parent, originals = cases[h - 1]
            data["opening.nrt"] = originals["closing.nrt"]
        evidence.update({f"{label}/{key}": files[prefix + key] for key in observations})
        if h - 1 in case.blocks and data["contract-keys.bare"] != files[directory(h - 1) + "closing-keys.bare"]:
            raise AssertionError("opening key inventory differs from previous publication")
        manifest = json.loads(data["manifest.json"])
        _, _, header = calls.block_parts(data["block.nrt"])
        _, _, previous = calls.block_parts(data["parent.wire"])
        parent_hash = calls.application_hash(previous)
        if (header[0] != u64(h) or previous[0] != u64(h - 1) or manifest["height"] != h
                or header[1] != b"\1" + compact(parent_hash) or manifest["parent_iroha_hash"] != parent_hash.hex()
                or header[7] != u64(manifest["block_time_ms"]) or previous[7] != u64(manifest["parent_time_ms"])
                or manifest["block_time_ms"] <= manifest["parent_time_ms"]
                or manifest["closing_root"] != manifest["applied_root"] or manifest["publication_changes"]
                or (h > 2 and (parent["closing_root"] != manifest["opening_root"]
                               or parent["network_id"] != manifest["network_id"]))):
            raise AssertionError(f"{label}: inconsistent signed parent or World")
        wire = (files[prefix + f"{h}.wire"] if h == case.heights[-1]
                else files[directory(h + 1) + "parent.wire"])
        evidence[f"{label}/core-header.nrt"] = data["core-header.nrt"]
        evidence[f"{label}/executed.wire"] = data["executed.wire"]
        evidence[f"{label}/preimage.bin"] = Block(wire).preimage
        cases[h] = manifest, data
    return cases, evidence


def instructions(executable):
    sequence, = fields(executable, 4, len(executable), 1)
    if executable[:4] != u32(0):
        raise AssertionError("expected native preparation instructions")
    return fields(sequence, 8, len(sequence), int.from_bytes(sequence[:8], "little"))


def signed_target(files, i, owner, program, image_hash, policy, remaining, registered, expected_nonce,
                  state_names=(b"balance",), *, direct=True):
    """Derive an address-specific subject and State path from its signed deployment."""
    prefix = PREFIXES[i]
    originals = {key: files[prefix + "2." + key] for key in calls.DEPLOYMENT}
    image = originals["code.bare"][8:]
    code = calls.deployment_hash({**originals, program + ".to": image}, guest=program,
                                 source=None, image_hash=image_hash)
    if code not in registered:
        artifact, raw = deployment.unpack_instruction(next(remaining), b"RegisterSmartContractBytes", 2)
        key, manifest = deployment.unpack_instruction(next(remaining), b"RegisterSmartContractCode", 2)
        if artifact != key:
            raise AssertionError("registration does not select the original artifact")
        registered[code] = artifact, raw, manifest
    if registered[code] != (originals["artifact.bare"], originals["code.bare"], originals["manifest.bare"]):
        raise AssertionError("sidecars differ from signed code or manifest")
    commit = deployment.unpack_instruction(next(remaining), b"CommitContractDeployment", 6)
    nonce, target, digest, alias, expiry, previous = commit
    address, = fields(target, 0, len(target), 1)
    name = ALIASES[i].encode()
    binding = deployment.derive_binding(address, owner, code)
    subject, _ = fields(binding, 0, len(binding), 2)
    scope = b"sc/" + calls.iroha_hash(address).hex().encode() + b"/"
    paths = tuple(compact(scope + field) for field in state_names)
    if (nonce != u64(expected_nonce) or len(address) != 60 or digest != code or expiry != b"\0" or previous != b"\0"
            or alias != compact(name + b"::universal") or originals["subject-binding.bare"] != binding
            or not paths or len(set(paths)) != len(paths)
            or any(files[state_file(i, "state-path", j)] != p for j, p in enumerate(paths))):
        raise AssertionError("signed target does not match its nonce, image, subject or State path")
    if direct:
        originals[ledger.PERMISSIONS] = files[prefix + ledger.PERMISSIONS]
    return target, code, subject, paths, policy, originals


def prepare(files, cases, case, owner):
    """Reconstruct A and B from signed deployment and grant instructions in nonce order."""
    deployment_manifest, body = deployment.verify_parent(cases[2][1])
    deploys = instructions(body[3])
    register_count = len(set(case.programs))
    # RegisterBytes and CommitDeployment cost 128 each, RegisterCode
    # costs 320. The signer is recorded once, even for two deployments.
    gas = register_count * (128 + 320) + 2 * 128 + 143
    if (body[1] != owner or len(deploys) != register_count * 2 + 2 or deployment_manifest["decisions"] != [1]
            or cases[2][1]["gas-0.txt"] != str(gas).encode()
            or deployment_manifest["fees"] != [str(gas + 2 + len(deploys))]):
        raise AssertionError("wrong deployment signer, charge or instruction count")

    grant_manifest, grant_files = cases[3]
    _, proposal, _ = calls.block_parts(grant_files["block.nrt"])
    grant_batch = calls.transaction_body(proposal)
    expected_grants = []
    records = []
    registered = {}
    remaining = iter(deploys)
    for i, program in enumerate(case.programs):
        policy = "ledger-cross-burn-denied" if i == 1 and case.first.decisions[1] == 138 else program
        record = signed_target(files, i, owner, program, ledger.SCENARIOS[program].image_hash, policy,
                               remaining, registered, i)
        _, _, subject, _, _, originals = record
        _, grant = ledger.grant_body(originals[ledger.PERMISSIONS], subject, ledger.SCENARIOS[policy])
        expected_grants.extend(instructions(grant))
        records.append(record)
    if records[0][0] == records[1][0] or records[0][2] == records[1][2]:
        raise AssertionError("the two instances must have distinct addresses and subjects")
    n = len(expected_grants)
    if (grant_batch[:2] != body[:2] or instructions(grant_batch[3]) != expected_grants
            or grant_files["gas-0.txt"] != str(96 * n).encode() or grant_manifest["decisions"] != [1]
            or grant_manifest["fees"] != [str(97 * n + 2)]):
        raise AssertionError("wrong scopes, subjects or fees in signed grants")
    return records


def inventory(raw, world=None):
    keys = fields(raw, 8, len(raw), int.from_bytes(raw[:8], "little"))
    paths = [fields(key, 0, len(key), 1)[0] for key in keys]
    if paths != sorted(set(paths)):
        raise AssertionError("unordered or duplicate State paths")
    if world is not None:
        actual = {key for table, key in world if table == "world.smart_contract_state"}
        if actual != {value_hash(key).hex() for key in keys}:
            raise AssertionError("physical inventory differs from the World")
    return keys


def target_state(files, block, records, inputs, manifest, retained):
    """Build the raw publication in first encounter order, including only present rows."""
    h = manifest["height"]
    before, after = (world_rows(inputs[name]) for name in ("opening.nrt", "closing.nrt"))
    keys = set(inventory(inputs["contract-keys.bare"], before))
    changes = []
    published = []
    for slot, target_index in enumerate(block.targets):
        target, code, subject, paths, _, originals = records[target_index]
        artifact = originals["artifact.bare"]
        for table, key, value in (
            ("world.contract_instances", target, code),
            ("world.contract_subject_bindings", target, originals["subject-binding.bare"]),
            ("world.contract_code", artifact, originals["code.bare"]),
            ("world.contract_manifests", artifact, originals["manifest.bare"]),
            ("world.account_permissions", subject, originals.get(ledger.PERMISSIONS)),
        ):
            location = table, value_hash(key).hex()
            expected = value_hash(value).hex() if value is not None else None
            if before.get(location) != expected or after.get(location) != expected:
                raise AssertionError(f"target {slot}: unexpected {table} proof")
        prefix = "" if slot == 0 else f"{slot}-"
        inputs.update({prefix + name: data for name, data in originals.items()})
        # Publication follows physical path order within each deployment.
        # Sort the path bytes, excluding the compact length prefix.
        prior = []
        for field, j, path in sorted((fields(p, 0, len(p), 1)[0], j, p) for j, p in enumerate(paths)):
            key = value_hash(path).hex()
            location = "world.smart_contract_state", key
            old = retained.get(path)
            if old is not None:
                prior.append(old)
            value = block.closing_record(target_index, old, j)
            if value is not None:
                raw = files[directory(h) + state_file(target_index, "closing-state", j)]
                if raw != value:
                    raise AssertionError(f"wrong original for target {slot} State path {field!r}")
                retained[path] = raw
                keys.add(path)
                published.append(raw)
            opening = value_hash(old).hex() if old is not None else None
            closing = value_hash(value).hex() if value is not None else None
            if opening != closing:
                changes.append({"field": location[0], "key": key, "before": opening, "after": closing})
            if before.get(location) != opening or after.get(location) != closing:
                raise AssertionError(f"target {slot}: State effect differs from the Rust World")
        if prior:
            inputs[prefix + "state.bare"] = b"".join(prior)
    state_changes = [row for row in manifest["execution_changes"] if row["field"] == "world.smart_contract_state"]
    if state_changes != sorted(changes, key=lambda row: row["key"]):
        raise AssertionError("unexpected changed State paths")
    if set(inventory(files[directory(h) + "closing-keys.bare"], after)) != keys:
        raise AssertionError("retained State paths differ from the successful contract calls")
    if published:
        inputs["closing-state.bare"] = b"".join(published)


def validate(files, case):
    cases, evidence = captures(files, case)
    actors = json.loads(cases[4][1]["opening.json"])["accounts"]
    owners = [result.account(row["key"]) for row in actors]
    if len(set(owners)) != 3 or len(owners) != 3:
        raise AssertionError("expected three distinct registered accounts")
    records = prepare(files, cases, case, owners[0])
    deployed = validate_deployments(files, case, evidence, records, owners, cases)
    spent = sum(int(cases[h][0]["fees"][0]) for h in (2, 3))
    before = [[1000, 100, 50], [250, 80, 40], [1_000_000 - spent, 1000, 50]]
    grant = validate_grants(files, case, evidence, records, owners, *cases[3], before)
    retained, rows = {}, [(deployed, None), (grant, None)]
    for h, block in case.blocks.items():
        manifest, inputs = cases[h]
        target_state(files, block, records, inputs, manifest, retained)
        row, journal, before = validate_block(files, case, evidence, records, owners, manifest, inputs, before)
        rows.append((row, journal))
    return cases, rows, evidence


def grant(name, payload):
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return compact(compact(name), compact(compact(body)))


def deployer_permissions(aliases=ALIASES, *, read_certified=True, query=None):
    roles = []
    for label in aliases:
        canonical = {"label": label, "dataspace": "universal", "domain": None}
        alias = {"canonical_name": canonical, "dataspace_id": 0}
        roles.append(grant(b"CanManageAccountAlias", {"scope": {"scope": "alias", "value": alias}}))
    if query is not None:
        roles.append(grant(*query))
    if read_certified:
        roles.append(grant(b"CanReadCertifiedOriginals", None))
    return u64(len(roles)) + compact(*roles)


def deployment_events(files, records, manifest, inputs, owners, deployer, indices, *, query=None):
    """Authenticate a signer's registrations and contiguous sequence of deployment nonces."""
    accounts = json.loads(inputs["opening.json"])["accounts"]
    public = bytes.fromhex(accounts[deployer]["key"])
    owner = owners[deployer]
    permissions = inputs["permissions.bare"]
    aliases = [ALIASES[i] for i in indices]
    before, after = (world_rows(inputs[name]) for name in ("opening.nrt", "closing.nrt"))
    if ([result.account(row["key"]) for row in accounts] != owners
            or permissions != deployer_permissions(aliases, read_certified=deployer == 0, query=query)
            or before.get(("world.account_permissions", value_hash(owner).hex())) != value_hash(permissions).hex()):
        raise AssertionError("wrong genesis authority or alias permissions")
    expected, events = [], []

    def claim(table, key, value, old=None):
        index = value_hash(key).hex()
        digest = value_hash(value).hex()
        original = value_hash(old).hex() if old is not None else None
        if before.get((table, index)) != original or after.get((table, index)) != digest:
            raise AssertionError(f"wrong deployment effect for {table}")
        expected.append({"field": table, "key": index, "before": original, "after": digest})

    empty = compact(u64(0), b"\0", b"\0", u64(0))
    name = compact(b"contract_deploy_nonce")
    # The exporter captures both accounts after the entire transaction.
    metadata = u64(1) + compact(compact(name, compact(compact(str(len(indices)).encode()))))
    account = compact(metadata, b"\0", b"\0", u64(0))
    registered = set()
    for nonce_index, i in enumerate(indices, 1):
        target, code, subject, _, _, originals = records[i]
        artifact = originals["artifact.bare"]
        if artifact not in registered:
            provenance = fields(originals["manifest.bare"], 0, len(originals["manifest.bare"]), 15)[-1]
            proof, = fields(provenance, 1, len(provenance), 1)
            signer, signature = fields(proof, 0, len(proof), 2)
            if (provenance[:1] != b"\1" or len(signature) != 136
                    or signer != u64(33) + compact(*(bytes([b]) for b in b"\0" + public))):
                raise AssertionError("manifest signer differs from deployer")
            claim("world.contract_code", artifact, originals["code.bare"])
            claim("world.contract_manifests", artifact, originals["manifest.bare"])
            events.append((12, 0, artifact, owner))
            registered.add(artifact)
        binding = originals["subject-binding.bare"]
        _, lifecycle = fields(binding, 0, len(binding), 2)
        alias = compact(compact(ALIASES[i].encode() + b"::universal"), b"\0", b"\0", u64(manifest["block_time_ms"]))
        nonce = compact(compact(str(nonce_index).encode()))
        events.extend(((2, 0, compact(subject) + empty), (12, 2, target, code, owner, lifecycle),
                       (2, 7, owner, name, nonce)))
        claim("world.accounts", subject, empty)
        claim("world.contract_instances", target, code)
        claim("world.contract_subject_bindings", target, binding)
        claim("world.contract_alias_bindings", target, alias)
        issued = {"address.bare": target, "owner.bare": owner, "owner-account.bare": account,
                  "subject.bare": subject, "subject-account.bare": empty, "alias-binding.bare": alias}
        if any(files[PREFIXES[i] + "2." + key] != value for key, value in issued.items()):
            raise AssertionError(f"target {i} differs from Rust deployment originals")
    claim("world.accounts", owner, account, empty)
    tables = {row["field"] for row in expected}
    if ([row for row in manifest["execution_changes"] if row["field"] in tables]
            != sorted(expected, key=lambda row: (row["field"], row["key"]))):
        raise AssertionError("deployment changes differ from the signed batch")

    return events


def validate_deployments(files, case, evidence, records, owners, cases):
    """Derive registration, instance, controller and fee effects from the signed batch."""
    manifest, inputs = cases[2]
    if inputs["contract-keys.bare"] != cases[3][1]["contract-keys.bare"]:
        raise AssertionError("deployment changed State inventory")
    events = deployment_events(files, records, manifest, inputs, owners, 0, (0, 1))
    _, fee_asset = outputs.asset_ids(inputs)
    fee_holders = [compact(account, fee_asset, u32(0)) for account in owners]
    fees = [1_000_000, 1_000, 50]
    opening = [[1000, 100, 50], [250, 80, 40], fees]
    replay = [current_cross.Outcome(opening, opening, ())]
    ledger.check_custody(manifest, inputs, fee_holders, fees, (), records[0][2], case.profile,
                         fee_holders=fee_holders, fee_balances=fees, replayed=replay, originals=cases[3][1],
                         other_grants=((records[1][2], ledger.SCENARIOS[records[1][4]].grant_digest),))
    ledger.check_events(inputs["events.nrt"], manifest, fee_holders, sum(fees), (), (), records[0][2],
                        case.profile.operation, fee_holders=fee_holders, fee_supply=sum(fees),
                        payers=(0,), dual=False, deployment_events=events)
    raw = {key: files[key] for key in outputs.output_files(1)}
    _, execution = outputs.verify(manifest, inputs, raw)
    row = case.guest + "/2", manifest, inputs, raw, execution
    result.controls(row, evidence)
    return row


def validate_grants(files, case, evidence, records, owners, manifest, inputs, after):
    """Check both grants, every ordered event and the exact resulting World at H3."""
    primary, fee_asset = outputs.asset_ids(inputs)
    holders = [compact(owner, primary, u32(0)) for owner in owners]
    fee_holders = [compact(owner, fee_asset, u32(0)) for owner in owners]
    opening = [row.copy() for row in after]
    opening[2][0] += int(manifest["fees"][0])
    replay = [current_cross.Outcome(opening, opening, ())]
    originals, recipients, permissions, digests = [], [], [], []
    for _, _, subject, _, policy, deployment_files in records:
        data = deployment_files[ledger.PERMISSIONS]
        group = ledger.SCENARIOS[policy]
        tokens, _ = ledger.grant_body(data, subject, group)
        originals.append(data)
        recipients.append(subject)
        permissions.append(tokens)
        digests.append(group.grant_digest)
    inputs["closing-" + ledger.PERMISSIONS] = b"".join(originals)
    ledger.check_custody(manifest, inputs, holders, opening[0], (), recipients[0], case.profile,
                         fee_holders=fee_holders, fee_balances=opening[2], replayed=replay,
                         other_grants=((recipients[1], digests[1]),))
    ledger.check_events(inputs["events.nrt"], manifest, holders, sum(opening[0]), (), permissions[0],
                        recipients[0], case.profile.operation, fee_holders=fee_holders, fee_supply=sum(opening[2]),
                        payers=(0,), dual=False, other_grants=((recipients[1], permissions[1]),))
    raw = {key: files[directory(3) + key] for key in outputs.output_files(1)}
    _, execution = outputs.verify(manifest, inputs, raw)
    row = case.guest + "/3", manifest, inputs, raw, execution
    result.controls(row, evidence)
    return row


def validate_block(files, case, evidence, records, owners, manifest, inputs, before, *,
                   sources=(0, 0), controllers=None, permission_rows=None):
    h = manifest["height"]
    label = f"{case.guest}/{h}"
    block = case.blocks[h]
    actors = json.loads(inputs["opening.json"])["accounts"]
    if owners != [result.account(row["key"]) for row in actors]:
        raise AssertionError(f"{label}: wrong account order")
    _, proposal, _ = calls.block_parts(inputs["block.nrt"])
    if (manifest["decisions"] != list(block.decisions)
            or manifest["fees"] != [str(g + 2) for g in block.gas]
            or inputs["call-limit.txt"] != b"\n".join(str(n).encode() for n in block.limits)):
        raise AssertionError(f"{label}: wrong transaction decisions, limits or fees")
    # Each signed invocation opens on the previous retained business balances,
    # regardless of whether the next address was touched earlier in this block.
    primary, fee_asset = outputs.asset_ids(inputs)
    holders = [compact(owner, primary, u32(0)) for owner in owners]
    fee_holders = [compact(owner, fee_asset, u32(0)) for owner in owners]
    balances, _, fee_balances = before
    profile = case.profile
    payers = profile.payers(h)
    record_gas = ledger.controller_charges(payers, (0,) if controllers is None else controllers)
    bodies, subjects, replayed = [], [], []
    for i, (_, signed) in enumerate(calls.signed_transactions(proposal, 3)):
        t = block.order[i]
        payer = payers[i]
        # The quote reserves the controller write separately from the
        # VM allowance. The receipt includes both, even on a paid trap.
        allowance = block.limits[i] + record_gas[i]
        target, code, subject, _, policy, _ = records[t]
        body = fields(signed[1], 0, len(signed[1]), 9)
        executable = deployment.signed_call(target, code, b"\0")
        if (signed[2] != b"\0" or signed[3] != u32(0) + compact(u32(0), vector(bytes.fromhex(actors[payer]["key"])))
                or body[0] != u32(0) + compact(bytes.fromhex(manifest["network_id"]))
                or body[1] != owners[payer] or body[3] != executable or body[7:] != [u64(0), b"\0"]
                or not body[6].endswith(b"\1\x08" + u64(block.limits[i]))
                or inputs[f"gas-{i}.txt"] != str(block.gas[i]).encode()
                or not record_gas[i] <= block.gas[i] <= allowance):
            raise AssertionError(f"{label}/{i}: wrong signed caller, executable or gas")
        fee = block.gas[i] + 2
        if block.limits[i] == 1000:
            # The VM traps before releasing any queued effects.
            verdict, outcome = 180, current_cross.Outcome(before, before, ())
        else:
            verdict, outcome = current_cross.settle(case.programs[t], h, i, before, fee, payer,
                                                     scopes=current_cross.grants(policy), source=sources[t])
        if verdict != block.decisions[i] or before[2][payer] < allowance + 2:
            raise AssertionError(f"{label}/{i}: wrong settlement or fee quote")
        remaining = outcome.after[2].copy()
        remaining[payer] -= fee
        before = [*outcome.after[:2], remaining]
        subjects.append(subject)
        bodies.append(body)
        replayed.append(outcome)

    ledger.check_custody(manifest, inputs, holders, balances, (), records[0][2], profile,
                         fee_holders=fee_holders, fee_balances=fee_balances, replayed=replayed,
                         controllers=controllers, permission_rows=permission_rows)
    ledger.check_events(inputs["events.nrt"], manifest, holders, sum(balances), (), (), records[0][2],
                        profile.operation, fee_holders=fee_holders, fee_supply=sum(fee_balances),
                        payers=payers, dual=False, replayed=replayed)
    journal = ledger.cross_effects(label, bodies, subjects, owners, evidence, replayed, fee_asset)
    raw = {key: files[directory(h) + key] for key in outputs.output_files(3)}
    _, execution = outputs.verify(manifest, inputs, raw, fault_pc=block.fault_pc, transcripts=journal.executed,
                                  missing_holding=journal.missing)
    row = label, manifest, inputs, raw, execution
    result.controls(row, evidence, transfer=journal)
    return row, journal, before


def signed_addresses(inputs):
    _, proposal, _ = calls.block_parts(inputs["block.nrt"])
    count = int.from_bytes(proposal[1][:8], "little")
    for entry, signed in calls.signed_transactions(proposal, count):
        executable = fields(signed[1], 0, len(signed[1]), 9)[3]
        items = [executable]
        if executable[:4] == u32(4):
            batch, = fields(executable, 4, len(executable), 1)
            items = fields(batch, 8, len(batch), int.from_bytes(batch[:8], "little"))
        for item in items:
            call, = fields(item, 4, len(item), 1)
            yield entry, fields(call, 0, len(call), 4)[0]


def split_state(data, count):
    """Split consecutive bare Vec originals without assuming equal widths."""
    records = []
    for _ in range(count):
        width = 8 + int.from_bytes(data[:8], "little")
        if len(data) < width:
            raise AssertionError("incomplete prior State publication")
        records.append(data[:width])
        data = data[width:]
    if data:
        raise AssertionError("trailing State original")
    return records


def carry(directory, previous, inputs, block):
    """Reopen a full publication by address, preserving each target's key order."""
    opening = (directory / "instruction-world.nrt").read_bytes()
    if opening != inputs["opening.nrt"]:
        raise AssertionError("publication does not match the next authenticated opening")
    # A rejected first batch can pay for a controller without ever
    # inserting a State row. Reopen the fee and controller changes alone.
    if "closing-state.bare" not in previous:
        calls.published_state(directory, previous)
        if any(prefix + "state.bare" in inputs for prefix in ("", "1-")):
            raise AssertionError("unexpected State original after an empty publication")
        return {**inputs, "opening.nrt": opening}
    data = (directory / "state.bare").read_bytes()
    if data != previous["closing-state.bare"]:
        raise AssertionError("publication does not match the previous State")
    records = {}
    addresses = dict.fromkeys(address for _, address in signed_addresses(previous))
    counts = [len(block.state_names[t]) for t in block.targets]
    originals = split_state(data, sum(counts))
    for address, count in zip(addresses, counts, strict=True):
        records[address] = b"".join(originals[:count])
        originals = originals[count:]
    reopened = {**inputs, "opening.nrt": opening}
    for i, target in enumerate(dict.fromkeys(address for _, address in signed_addresses(inputs))):
        name = "state.bare" if i == 0 else f"{i}-state.bare"
        original = records.pop(target)
        if original != inputs[name]:
            raise AssertionError(f"wrong opening for {name}")
        reopened[name] = original
    if records:
        raise AssertionError("leftover records after reopening State")
    return reopened


def redirected_transactions(inputs):
    # Preserve the frame, other signatures and original code digest. This
    # also tests an address change when both deployments share an image.
    wire = inputs["block.nrt"]
    entries = list(signed_addresses(inputs))
    for i, (entry, target) in enumerate(entries):
        other = next(address for _, address in entries if address != target)
        altered = wire[41:].replace(entry, entry.replace(target, other))
        yield f"redirected transaction {i}", wire[:1] + reframe(wire[1:], altered)


def ordinary(peer, work, block, manifest, inputs, *, swap_fees=None, damaged=redirected_transactions,
             extra_refusals=None):
    h = manifest["height"]
    calls.compare_call(peer, work, calls.MODE, manifest, inputs, names(inputs, block), block.gas)
    refuse = calls.call_refusals(peer, {h: (manifest, inputs)}, work)
    if swap_fees is not None:
        # Keep the opening fee supply unchanged and change only who holds it.
        first, second = swap_fees
        balances = json.loads(inputs["fee-holdings.json"])
        balances[first], balances[second] = balances[second], balances[first]
        altered = json.dumps(balances, separators=(",", ":")).encode()
        refuse("exchanged owner and payer fees", changes={"fee-holdings.json": altered})
    keys = inventory(inputs["contract-keys.bare"])
    for cause, rows in (("missing", keys[:-1]), ("unordered", keys[::-1]), ("duplicate", [keys[0], *keys])):
        refuse(cause + " State keys", changes={"contract-keys.bare": u64(len(rows)) + compact(*rows)})
    for label, altered in damaged(inputs):
        refuse(label, changes={"block.nrt": altered})
    swaps = {}
    # A call that traps in the VM never requests the guest's ledger grants.
    unused = {("" if i == 0 else "1-") + ledger.PERMISSIONS
              for i, target in enumerate(block.targets) if target not in block.grant_reads}
    state = ("state.bare",) if "state.bare" in inputs else ()
    for name in (*DEPLOYMENT, *state):
        other = "1-" + name
        for slot, key in enumerate((name, other)[:len(block.targets)]):
            if key in calls.DEPLOYMENT or key in unused or (name == ledger.PERMISSIONS and key not in inputs):
                continue
            refuse(f"missing {key}", changes={key: None}, expected=(12,))
            refuse(f"truncated {key}", changes={key: inputs[key][:-1]})
            if name == "state.bare":
                target = block.targets[slot]
                values = split_state(inputs[key], len(block.state_names[target]))
                schema = block.state_types[target]
                for i, old in enumerate(values):
                    wrong = schema.first if old == schema.second else schema.second
                    changed = [*values[:i], wrong, *values[i + 1:]]
                    refuse(f"wrong {key} slot {i}", changes={key: b"".join(changed)})
                if len(values) > 1:
                    refuse("missing first slot " + key, changes={key: b"".join(values[1:])})
                    refuse("duplicate last slot " + key, changes={key: inputs[key] + values[-1]})
                    if values != values[::-1]:
                        refuse("reversed slots " + key, changes={key: b"".join(values[::-1])})
                refuse("trailing bytes " + key, changes={key: inputs[key] + b"\0"})
            if name == ledger.PERMISSIONS:
                refuse("empty permissions " + key, changes={key: u64(0)})
        if (len(block.targets) == 2 and name in inputs and other in inputs
                and not {name, other} <= unused and inputs[name] != inputs[other]):
            exchanged = {name: inputs[other], other: inputs[name]}
            refuse("exchanged " + name, changes=exchanged)
            swaps.update(exchanged)
    # A coherent other deployment is still the wrong target. In the
    # shared-image case only the address-bound subject differs.
    if len(swaps) > 2:
        refuse("exchanged complete target evidence", changes=swaps)
    ledger.additional_refusals(refuse, inputs, h)
    if extra_refusals is not None:
        extra_refusals(refuse, inputs, h)
    return refuse.count


def grant_publication(folder, previous, inputs, case):
    world = (folder / "instruction-world.nrt").read_bytes()
    if world != inputs["opening.nrt"]:
        raise AssertionError("next proposal lost the grant World")
    value = (folder / ledger.PERMISSIONS).read_bytes()
    if value != previous["closing-" + ledger.PERMISSIONS]:
        raise AssertionError("published permission sets differ from Rust")
    # The original sets are in deployment order. H4 numbers its evidence
    # independently using first appearance in the signed proposal.
    first = ledger.PERMISSIONS
    second = "1-" + ledger.PERMISSIONS
    a, b = (first, second) if case.first.order[0] == 0 else (second, first)
    split = len(inputs[a])
    if value != inputs[a] + inputs[b]:
        raise AssertionError("permission sets changed between H3 and H4")
    return {**inputs, "opening.nrt": world, a: value[:split], b: value[split:]}


def changed_commits(wire):
    """Change only the second signed deployment, preserving both frame checksums."""
    _, proposal, _ = calls.block_parts(wire)
    batch = instructions(calls.transaction_body(proposal)[3])
    first = deployment.unpack_instruction(batch[2], b"CommitContractDeployment", 6)
    last = deployment.unpack_instruction(batch[-1], b"CommitContractDeployment", 6)
    name, payload = fields(batch[-1], 0, len(batch[-1]), 2)
    for index, label in enumerate(("nonce", "address", "code", "alias")):
        replacement = first[index] if index != 3 else last[3].replace(b"_b::", b"_c::")
        if last[index] == replacement:
            continue  # The shared-image profile uses the same code hash.
        changed = list(last)
        changed[index] = replacement
        nested = reframe(deployment.byte_vector(payload), compact(*changed))
        instruction = compact(name, vector(nested))
        if len(instruction) != len(batch[-1]) or wire.count(batch[-1]) != 1:
            raise AssertionError("expected one fixed-width deployment mutation")
        yield label, wire[:1] + reframe(wire[1:], wire[41:].replace(batch[-1], instruction))


def ordinary_deployments(peer, work, cases):
    manifest, inputs = cases[2]
    calls.compare_call(peer, work, deployment.MODE, manifest, inputs, deployment.INPUTS, int(inputs["gas-0.txt"]))
    refuse = calls.refusal_checks(peer, work, cases, deployment.MODE, 2)
    refuse("wrong height", height=3)
    refuse("wrong invocation profile", mode=calls.MODE)
    for field in ("network_id", "opening_root", "parent_iroha_hash"):
        refuse(field, **{field: calls.changed_hash(manifest[field])})
    for name in deployment.INPUTS:
        refuse(f"truncated deployment {name}", changes={name: inputs[name][:-1]})
    for name in ("block.nrt", "permissions.bare", "parent.wire", "consensus-schedule.bare"):
        refuse(f"missing {name}", changes={name: None}, expected=(12,))
    for source in (outputs.damaged_transactions, changed_commits):
        for field, altered in source(inputs["block.nrt"]):
            refuse(f"changed deployment {field}", changes={"block.nrt": altered})
    refuse("wrong genesis time", changes={"parent.wire": calls.altered_parent(inputs["parent.wire"], 7)})
    permissions = inputs["permissions.bare"]
    tokens = fields(permissions, 8, len(permissions), 3)
    for index, label in enumerate(ALIASES):
        kept = tokens[:index] + tokens[index + 1:]
        refuse("missing alias " + label, changes={"permissions.bare": u64(len(kept)) + compact(*kept)})
    refuse("empty genesis permissions", changes={"permissions.bare": u64(0)})
    return refuse.count


def ordinary_grants(peer, work, manifest, inputs, *, extra_refusals=None):
    h = manifest["height"]
    originals = (*calls.PROPOSAL, *outputs.ADDITIONAL_INPUTS, *outputs.role_inputs(inputs))
    calls.compare_call(peer, work, calls.MODE, manifest, inputs, originals, int(inputs["gas-0.txt"]))
    refuse = calls.refusal_checks(peer, work, {h: (manifest, inputs)}, calls.MODE, h)
    ledger.additional_refusals(refuse, inputs, h)
    for name in calls.PROPOSAL:
        refuse(f"truncated grant {name}", changes={name: inputs[name][:-1]}, expected=(12, 19))
    for field, damaged in outputs.damaged_transactions(inputs["block.nrt"]):
        refuse(f"changed grant {field}", changes={"block.nrt": damaged})
    if extra_refusals is not None:
        extra_refusals(refuse, inputs, h)
    return refuse.count


def check(peer, verifier, files, work, case):
    cases, rows, evidence = validate(files, case)
    tip = case.heights[-1]
    saved = {"unit/genesis.wire": files["genesis.wire"],
             f"{case.guest}/{tip}.wire": files[directory(tip) + f"{tip}.wire"]}
    histories = certified.certified_history(peer, verifier, work / "chain", case.guest, {case.guest: cases},
                                            saved, evidence, evidence, heights=case.heights, genesis_pins=PINS)
    altered = 0
    for row, journal in rows:
        label, manifest, inputs, *_ = row
        h = manifest["height"]

        def previous(folder, h=h, inputs=inputs):
            if h == 3:
                world = (folder / "instruction-world.nrt").read_bytes()
                if world != inputs["opening.nrt"]:
                    raise AssertionError("grant does not open on the published deployment World")
                return {**inputs, "opening.nrt": world}
            if h == 4:
                return grant_publication(folder, cases[3][1], inputs, case)
            return carry(folder, cases[h - 1][1], inputs, case.blocks[h - 1])

        def reopen(folder):
            if h == 2:
                return row
            prior = folder / case.guest / str(h - 1) / "published"
            return label, manifest, previous(prior), *row[3:]

        profile = case.profile
        if h == 2:
            altered += ordinary_deployments(peer, work, cases)
        elif h == 3:
            altered += ordinary_grants(peer, work, manifest, previous(work / "published-2"))
        else:
            block = case.blocks[h]
            opening = previous(work / f"published-{h - 1}")
            altered += ordinary(peer, work, block, manifest, opening)
            profile = replace(case.profile, fault_pc=block.fault_pc)
        ledger.evidence_refusals(row, journal, evidence, profile)
        outputs.check(peer, work / "outputs", *reopen(work / "outputs"))
        extra, lines = result.controls(row, evidence, transfer=journal)
        outputs.check(peer, work / "result", *reopen(work / "result"), extra_inputs=extra, result_lines=lines)
        if h == 5:
            from check_current_state_write import SCENARIOS as writers
            writer = writers["write"]
            other = writer.unpack(writer.bundle.read_bytes())["5.wire"]
        elif h == 4:
            other = certified.unpack(certified.BUNDLE.read_bytes())["unit/4.wire"]
        else:
            other = calls.unpack(calls.BUNDLE.read_bytes())[f"fresh-height-{h + 1}/parent.wire"]
        certified.check(peer, work, reopen(work), evidence, histories, other_wire=other, transfer=journal)
    print(f"Matched {case.guest} through H{tip}, including both contracts, ledger effects, State and "
          f"certified results. Refused {altered} altered calls.")


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["ledger-cross-targets"], scenarios=SCENARIOS, checker=check,
               loader=lambda root, _program, case: load_rust(root, case))
