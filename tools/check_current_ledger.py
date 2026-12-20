#!/usr/bin/env python3
"""Compare signed C10 transfers, minting, burning, fees, rollback and direct grants.

    python3 -B tools/check_current_ledger.py --recorded --peer PEER
    python3 -B tools/check_current_ledger.py --case ledger-transfer-ds --fixtures DIR --regenerate --peer PEER

For a grant history the peer executes a signed, operation-specific grant
at H3. H4 consumes the published grant and H5 the published State. Each
step checks the full local result against the corresponding Rust certificate.
"""

from dataclasses import dataclass
import hashlib
import json

import check_current_certified as certified
import check_current_contract as calls
import check_current_deployment as deployment
import check_current_outputs as outputs
import check_current_result as result
import check_current_scalar as scalar
from check_current_context import ACCOUNT, ASSET, check_literals, frame, quantity_frame
from check_current_denied import value_hash, world_rows
from check_current_outputs import amount, u32, u64
from tamper_replay import Block, compact, fields, reframe, vector


REVISION = "10f26b14a44110c22fb6f56fb9376b37d0ab6510"
SUPPLY_REVISION = "8bdcfffc2cb081915429bf62f357229eb7a6dd7d"
PERMISSIONS = "subject-permissions.bare"
# Operation, singleton permission original and signed H3 entry.
GRANTS = {
    "transfer": (b"CanTransferAsset",
                 "0e157d166b1842cbdeb7e1388fb0ba4115087a709968afd72dd737ef5a7f668d",
                 "e096adb8274764e64626abb078f68f7ef7073a279a1efe0f068e19b484517b33"),
    "mint": (b"CanMintAssetToAccount",
             "c6fd72b525b7446ce549d9323d4c79a26db0eba1491e6fa3c9b2181e669dfa57",
             "2ab269618ec0c39a78b5210ee7c619042cab4514b32eb79073df59cc4caa1949"),
    "burn": (b"CanBurnAsset",
             "e66f9ae1606f8e2fbfa2f2c653d838c1a99ec659a31d6b3c84aa4afff6853abd",
             "32fee550d5f18672d083089688f97079077d664354fcf6d1c75566935ac1f7b7"),
}
MINT = "e72b6a09b4e378e2ed2c027e9a8461128b5bd359a717055e12b1fb47e8ede4c4"
BURN = "47750e1e4c5992945aa0564c4dd152e1c3d2170343b8597e55b5b9fb67bccae6"
MINT_PAIR = "239f2d9b97adda372c7883c4420b81814377087de7d9d491c9f172acf37d823b"
BURN_PAIR = "32dde2a6d8dbf30489710f43a3eff08c1d5bfa3dd4117a6e06fee187a6fab633"
BURN_READ = "538ade6da21496a23a57823e0e6de3d0598145587b801283b7e7eac78009f9b1"
BURN_SHORT = "19bcd39e0934c7d049162a650e776c17bf988450e29871eae9330aef10258c81"
BURN_OVERDRAW = "0fdc87cc320302aca4f10bd56751eeb2a52ecc2c56e383e939bfebe2eef73958"
IMAGE = "8b97f15d886211a8db21a295197d4c0ff94d9a01ccd54ab807db7655bcbebeee"
SCOPED = "efb2253a4e88e2db3bf833127c9ba87a98c7ea00d5cb6fafeb4e408e8fdeb886"
FAILED = "d22462e631984644be283bbd9e8ffe9e2859cb181cdbba5d2bcdd5dd8fd9f593"
# Original per-instruction Poseidon values. The peer computes these itself. Check
# both Rust transcript encodings against every independently derived delta.
PAIR = "ea68be9a3f26209d6dd0df46bb4fb8385df78808e40c66a342eaf7219016a7cb"
RETURN = "995a6b85efd073f637a209f2d7b93ee7b75af3b0ab0214880bc19eac5d34eeca"
OVERDRAW = "bc7a061d8e1922a17e2f611319adba16d62ce7b9b5f4773ab8a0cbb6b58bcc66"
REPEAT = "9309dd1e95e58249ef57ecf116a6d8fcd46ec53c59de80aa2f9bf62ed95913bf"
SHORT = "23360c0f7a1990eed4889aafbee588d020857074e7e1d3809804742f3d95c73b"
POSEIDON = {
    "ledger-transfer-return": (
        "32b778517eb646b85b230045456c4b40eb9e67b00051f186dad6244b61159f2b",
        "96d0ef6978730accd818b3ad9638b4523c69178f3475a79a57c580ed3584ce09"),
    "ledger-pair": (
        ("7868a7d1204f863851ee1814d5210c5755b0ace51ba27eedfdf106a2a6eb302f",
         "a066c338fe1f552657457b91c9d67fad9df17cd02df4daaad7a983f53775ab25"),
        ("896a04a2b5dcce2dcc5c78373e2804a76662913774b610ee4a7205f72c20b719",
         "5af48af7beb7c773b53592d25b636deca0eab9dec0cb369832141e889f246b1b")),
    "ledger-repeat": (
        ("59ba8e5dc624962986a8bd34010096a7618d852e394a58f7818340bb850ad913",
         "25aee02f3f75ee859bafe8095511ac685bd163aaeae585acbe21683055c46427"),),
    "ledger-transfer": (
        "e660c9b07e0f3708f71b28a40ecb3e4ead4c91dd562f406c4f99dfffe8444d2d",
        "fd004f20e52dd726193bb68c736a5aa3c483aa0c6faea57f79eeaf6970cc8a0d"),
    "ledger-transfer-ds": (
        "b1b4205bf6c6f33fcfec94e4045b4acd7b8c13aecd731f8a2690aed4ced4db0d",
        "5570ea2b02c0e87952344dd781c7fe5e21ea85817fe6c6e7ba4d556f4f802323"),
}


class Ledger(scalar.Scenario):
    @property
    def has_grant(self):
        return self.invocations[0].name == "grant"

    @property
    def operation(self):
        family = self.guest.split("-")[1]
        return family if family in ("mint", "burn") else "transfer"

    @property
    def grant_operation(self):
        if self.guest.endswith("-wrong-grant"):
            return "transfer" if self.operation == "burn" else "burn"
        return self.operation

    @property
    def quantities(self):
        if self.guest == "ledger-repeat":
            return (300000, 200000)
        if self.guest in ("ledger-short", "ledger-burn-short"):
            return (999000,)
        if self.guest in ("ledger-overdraw", "ledger-burn-overdraw"):
            return (600000, 500000)
        if self.guest.endswith(("-pair", "-pair-bytes")):
            return (30, 17)
        return (30,)

    @property
    def files(self):
        return (*super().files, *((PERMISSIONS,) if self.has_grant else ()))

    def observations(self, height):
        return (*super().observations(height), "events.nrt")


def scenario(name, image=IMAGE, *, failure=None, gas=828, pc=112, reason=None):
    if name in ("ledger-repeat", "ledger-burn-read"):
        rejection = 183 if name == "ledger-burn-read" else 0
        invocations = (scalar.Call("grant", 0, 0, 96, 1),
                       scalar.Call("insert", 0, 200000, gas, 1, True),
                       scalar.Call("rollback", 0, 200000, gas + 88, rejection, True))
    elif failure is None:
        invocations = (scalar.Call("grant", 0, 0, 96, 1),
                       scalar.Call("insert", 0, 200000, gas, 1, True),
                       scalar.Call("replace", 0, 200000, gas + 88, 1, False))
    elif failure in (0, 130) or name.endswith("-wrong-grant"):
        invocations = (scalar.Call("grant", 0, 0, 96, 1),
                       scalar.Call("rollback", 0, 200000, gas, failure))
    else:
        invocations = (scalar.Call("refused", 0, 200000, gas, failure),)
    supply = name.startswith(("ledger-mint", "ledger-burn")) or name.endswith("-wrong-grant")
    return Ledger(name, calls.BUNDLE.with_name(f"{name}.zip"), None, None, image,
                  invocations, 0, {}, None, fault_pc=pc, fault_kind=reason,
                  state_probe=name, typed_args=(name,),
                  exporter_revision=SUPPLY_REVISION if supply else REVISION)


SCENARIOS = {case.guest: case for case in (
    scenario("ledger-transfer"),
    scenario("ledger-mint", MINT, gas=795),
    scenario("ledger-burn", BURN, gas=795),
    scenario("ledger-mint-denied", MINT, gas=795, failure=137),
    scenario("ledger-burn-denied", BURN, gas=795, failure=138),
    scenario("ledger-mint-bytes", MINT, gas=778, failure=183, pc=80, reason="output-bytes"),
    scenario("ledger-burn-bytes", BURN, gas=778, failure=183, pc=80, reason="output-bytes"),
    scenario("ledger-mint-pair", MINT_PAIR, gas=953),
    scenario("ledger-burn-pair", BURN_PAIR, gas=953),
    scenario("ledger-mint-pair-bytes", MINT_PAIR, gas=936, failure=183, pc=96, reason="output-bytes"),
    scenario("ledger-burn-pair-bytes", BURN_PAIR, gas=936, failure=183, pc=96, reason="output-bytes"),
    scenario("ledger-burn-read", BURN_READ, gas=2592, pc=124, reason="decode"),
    scenario("ledger-mint-wrong-grant", MINT, gas=795, failure=137),
    scenario("ledger-burn-wrong-grant", BURN, gas=795, failure=138),
    scenario("ledger-transfer-wrong-grant", failure=142),
    scenario("ledger-burn-short", BURN_SHORT, failure=130, gas=795),
    scenario("ledger-burn-overdraw", BURN_OVERDRAW, failure=130, gas=953),
    scenario("ledger-transfer-ds", SCOPED),
    scenario("ledger-transfer-return", RETURN),
    scenario("ledger-pair", PAIR, gas=1015),
    scenario("ledger-repeat", REPEAT, gas=1015),
    scenario("ledger-overdraw", OVERDRAW, failure=0, gas=1015),
    scenario("ledger-short", SHORT, failure=130),
    scenario("ledger-pair-bytes", PAIR, failure=183, gas=997, pc=100, reason="output-bytes"),
    scenario("ledger-transfer-denied", failure=142),
    scenario("ledger-transfer-fail", FAILED, failure=183, reason="decode"),
    scenario("ledger-transfer-items", failure=183, gas=810, pc=88, reason="output-items"),
    scenario("ledger-transfer-bytes", failure=183, gas=810, pc=88, reason="output-bytes"),
)}


def authorization(subject, source, destination, quantity):
    """Bind the debit principal, policy and scoped holdings into the Rust journal."""
    account = b"iroha_data_model::account::model::AccountId"
    asset = b"iroha_data_model::asset::id::model::AssetId"
    string = b"alloc::string::String"
    blob = b"alloc::vec::Vec<u8>"

    def part(name, data, flags=2):
        schema = hashlib.sha256(b"norito:v1:type-name\0" + name).digest()[:16]
        return vector(frame(schema, data, flags))

    return calls.iroha_hash(
        b"iroha:fastpq:quantity-authorization:v1\0"
        + part(b"(" + string + b", core::option::Option<" + account + b">)",
               compact(compact(b"user"), b"\1" + compact(subject)))
        + part(b"(" + string + b", " + string + b", " + blob + b")",
               compact(compact(b"transaction"), compact(b"asset transfer"), u64(0)))
        + part(b"(" + string + b", " + blob + b")", compact(compact(b"User"), u64(0)))
        + part(b"(" + string + b", " + string + b")", compact(compact(b"Enforce"), compact(b"implicit-receive")))
        + part(account, subject, flags=0)
        + part(b"alloc::vec::Vec<(" + asset + b", " + asset + b", iroha_primitives::numeric::Quantity)>",
               u64(1) + compact(compact(source, destination, amount(quantity))))
    )


@dataclass(frozen=True)
class LedgerEffects:
    balance_delta: int
    supply_delta: int
    effects: tuple[bytes, ...]
    executed: bytes
    witness: bytes


def transfer(intent, subject, asset, incarnation, owners, balances, quantities, poseidon):
    source, destination = (compact(owner, asset, u32(0)) for owner in owners)
    authority = calls.iroha_hash(b"iroha:fastpq:v1:authority|" + subject)
    accounts = [compact(compact(asset, incarnation), owner, u32(0)) for owner in owners]
    debit, credit = balances
    effects, transcripts = [], []
    empty = compact(bytes(32), bytes(32), u64(0), u64(0))
    digests = (poseidon,) if isinstance(poseidon, str) else poseidon
    for index, (q, digest) in enumerate(zip(quantities, digests, strict=True)):
        if not 0 < q <= debit:
            raise AssertionError("invalid successful debit")
        binding = authorization(subject, source, destination, q)
        amounts = [amount(x) for x in (q, debit, debit - q, credit, credit + q)]
        payload = compact(*accounts, *amounts)
        effects.append(compact(u32(index), authority, binding, u32(0) + compact(payload)))
        delta = compact(*owners, asset, *amounts, empty, empty)
        transcripts.append(compact(intent, u64(1) + compact(delta), authority, b"\1" + compact(bytes.fromhex(digest))))
        debit -= q
        credit += q
    entry = compact(intent, u64(len(transcripts)) + compact(*transcripts))
    return LedgerEffects(-sum(quantities), 0, tuple(effects), u64(1) + entry, u64(1) + compact(entry))


def account(key):
    commitment = hashlib.blake2b(b"\x04\0\x01\x20" + bytes.fromhex(key), digest_size=48,
                                person=b"iroha:acct:id:v1").digest()
    return vector(b"\x04\x01" + commitment)


def captures(files, case):
    originals = dict(files)
    cases = {2: (deployment.verify(originals, **case.profile), originals)}
    for h, (gas, verdict) in case.expected.items():
        data = {name: files[f"fresh-height-{h}/{name}"] for name in (*calls.PROPOSAL, *calls.REFERENCE)
                if name != "opening.nrt"}
        prior, previous = cases[h - 1]
        data["opening.nrt"] = previous["closing.nrt"]
        data.update({name: files[name] for name in calls.DEPLOYMENT})
        if h == 3 and case.has_grant:
            data["closing-" + PERMISSIONS] = files[PERMISSIONS]
        if h >= 4:
            data[PERMISSIONS] = files[PERMISSIONS]
        m = json.loads(data["manifest.json"])
        _, signed, parent = calls.block_parts(data["parent.wire"])
        _, proposal, header = calls.block_parts(data["block.nrt"])
        body = calls.transaction_body(proposal)
        parent_hash = calls.application_hash(parent)
        if (signed != calls.block_parts(previous["block.nrt"])[1] or parent[0] != u64(h - 1)
                or header[0] != u64(h) or header[1] != b"\1" + compact(parent_hash)
                or parent[7] != u64(m["parent_time_ms"]) or header[7] != u64(m["block_time_ms"])
                or prior["block_time_ms"] != m["parent_time_ms"] or m["parent_time_ms"] >= m["block_time_ms"]
                or prior["network_id"] != m["network_id"] or parent_hash.hex() != m["parent_iroha_hash"]
                or body[0] != u32(0) + compact(bytes.fromhex(m["network_id"]))
                or prior["closing_root"] != m["opening_root"] or m["closing_root"] != m["applied_root"]):
            raise AssertionError(f"height {h} does not extend the exact signed Rust parent")
        if (m["height"] != h or m["decisions"] != [verdict] or data["gas-0.txt"] != str(gas).encode()
                or m["fees"] != [str(gas + 2 + int(h == 3 and case.has_grant))]):
            raise AssertionError(f"height {h} has the wrong charge or verdict")
        cases[h] = m, data
    scalar.state_inputs(files, cases, case)
    return cases


def carry(directory, inputs, previous):
    if (directory / "instruction-world.nrt").read_bytes() != inputs["opening.nrt"]:
        raise AssertionError("wrong prior Makoto World")
    if "closing-" + PERMISSIONS in previous:
        granted = (directory / PERMISSIONS).read_bytes()
        if granted != inputs[PERMISSIONS]:
            raise AssertionError("published grant differs from the contract opening")
        return {**inputs, PERMISSIONS: granted}
    return deployment.from_publication(directory, inputs, previous)


def ordinary(peer, work, files, case, cases):
    deployment.check(peer, files, work, **case.profile)
    active = {}
    for h in case.expected:
        manifest, inputs = cases[h]
        inputs = carry(work / f"published-{h - 1}", inputs, cases[h - 1][1])
        names = calls.PROPOSAL
        if h != 3 or not case.has_grant:
            active[h] = manifest, inputs
            names = (*names, *calls.DEPLOYMENT, *(n for n in ("state.bare", PERMISSIONS) if n in inputs))
        calls.compare_call(peer, work, calls.MODE, manifest, inputs, names, case.expected[h][0])
        if h in active and "closing-state.bare" not in inputs:
            # The World attests absence. Never accept an orphaned State
            # original left at the publication path, even on a paid refusal.
            calls.check_conflict(work / f"published-{h}", lambda directory:
                                 calls.run(peer, work / f"call-{h}", manifest, directory, mode=calls.MODE))
    refuse = calls.call_refusals(peer, active, work)
    scalar.state_refusals(files, case, cases, refuse, heights=active)
    if case.has_grant:
        reject = calls.refusal_checks(peer, work, cases, calls.MODE, 3)
        grant_inputs = cases[3][1]
        for name in calls.PROPOSAL:
            reject(f"truncated grant {name}", changes={name: grant_inputs[name][:-1]}, expected=(12, 19))
        for field, damaged in outputs.damaged_transactions(grant_inputs["block.nrt"]):
            reject(f"changed grant {field}", changes={"block.nrt": damaged})
        refuse.count += reject.count
    return refuse


def grant(files, subject, proposal, operation):
    expected, original, signed_hash = GRANTS[operation]
    # H3 grants for the same scope share an exact transaction. The pinned
    # entry includes the controller and its verified Ed25519 signature.
    # The Rust verifier separately authenticates the enclosing certificate.
    entry, signed = calls.signed_transactions(proposal, 1)[0]
    if hashlib.sha256(entry).hexdigest() != signed_hash:
        raise AssertionError("unexpected grant signature or payload")
    permissions = files[PERMISSIONS]
    permission, = fields(permissions, 8, len(permissions), 1)
    name, _ = fields(permission, 0, len(permission), 2)
    if (permissions[:8] != u64(1) or value_hash(permissions).hex() != original
            or name != compact(expected) or signed[2] != b"\0"):
        raise AssertionError("unexpected direct grant")
    schema = bytes.fromhex("0ff2ef6b29cba22cc60985135bec47de")
    body = frame(schema, u32(0) + compact(compact(permission, subject)), flags=2)
    instruction = compact(compact(b"iroha.grant"), vector(body))
    return permission, u32(0) + compact(u64(1) + compact(instruction))


def check_events(raw, manifest, holders, supply, movement, permission, subject, operation):
    def event(category, variant, *values):
        payload = u32(category) + compact(u32(variant) + compact(compact(*values)))
        return u32(2) + compact(compact(compact(payload)))

    h = manifest["height"]
    count = manifest["event_count"]
    rows = fields(raw, 48, len(raw), count)
    if (raw[:4] != b"NRT0" or raw != reframe(raw, u64(count) + compact(*rows))
            or outputs.merkle_root([calls.iroha_hash(row) for row in rows]).hex() != manifest["event_root"]):
        raise AssertionError(f"height {h}: wrong ordered event commitment")
    expected = []
    asset = fields(holders[0], 0, len(holders[0]), 3)[1]
    for q in movement:
        if operation in ("mint", "burn"):
            supply += q if operation == "mint" else -q
            expected.extend((event(4, 6, asset, amount(supply)),
                             event(3, 2 if operation == "mint" else 3, holders[0], amount(q))))
            continue
        expected.extend((event(3, 3, holders[0], amount(q)),
                         event(3, 2, holders[1], amount(q)),
                         event(3, 4, *holders, amount(q))))
    if permission:
        expected.append(event(2, 3, subject, permission))
    prior = manifest["parent_time_ms"]
    fee = int(manifest["fees"][0])
    interval = compact(u64(prior), u64(manifest["block_time_ms"] - prior))
    expected.extend((event(4, 6, asset, amount(supply - fee)), event(3, 3, holders[0], amount(fee)),
                     u32(3) + compact(compact(interval))))
    if h == 2:  # Four deployment events precede the fee and interval.
        rows = rows[4:]
    if rows != expected:
        raise AssertionError(f"height {h}: wrong asset, permission or fee events")


def check_custody(manifest, inputs, holders, balances, movement, subject, case):
    """Check both holdings, fee burn, definition supply and subject permission before and after."""
    h = manifest["height"]
    raw = inputs["definition.bare"]
    definition = fields(raw, 0, len(raw), 13)
    asset = fields(holders[0], 0, len(holders[0]), 3)[1]
    amounts = list(map(str, balances))
    opening = json.loads(inputs["opening.json"])
    accounts = opening["accounts"]
    if (definition[0] != asset or definition[11] != amount(sum(balances))
            or raw != inputs["fee-definition.bare"] or json.loads(inputs["fee-holdings.json"]) != amounts
            or [a["balance"] for a in accounts] != amounts
            or [compact(account(a["key"]), asset, u32(0)) for a in accounts] != holders
            or compact(*(bytes([v]) for v in bytes.fromhex(opening["definition"]))) != asset):
        raise AssertionError(f"height {h}: wrong custody or fee-asset inputs")
    fee = int(manifest["fees"][0])
    if case.grant_operation == "mint" and case.has_grant and definition[10] != fields(holders[0], 0, len(holders[0]), 3)[0]:
        raise AssertionError("mint grantor does not own this definition")
    delta = movement if case.operation == "mint" else -movement
    closing = [balances[0] + delta - fee, balances[1] + (movement if case.operation == "transfer" else 0)]
    opening_world, closing_world = (world_rows(inputs[name]) for name in ("opening.nrt", "closing.nrt"))
    changes = []

    def check_row(table, key, old, new):
        key = value_hash(key).hex()
        if opening_world.get((table, key)) != old or closing_world.get((table, key)) != new:
            raise AssertionError(f"height {h}: {table} differs from asset or fee effects")
        if old != new:
            changes.append({"field": table, "key": key, "before": old, "after": new})

    original = GRANTS[case.grant_operation][1] if case.has_grant else None
    check_row("world.account_permissions", subject, original if h >= 4 else None,
              original if h >= 3 else None)
    after = compact(*definition[:11], amount(sum(closing)), definition[12])
    check_row("world.asset_definitions", asset, value_hash(raw).hex(), value_hash(after).hex())
    for holder, old, new in zip(holders, balances, closing, strict=True):
        check_row("world.assets", holder, value_hash(amount(old)).hex(), value_hash(amount(new)).hex())
    tables = {"world.assets", "world.asset_definitions", "world.account_permissions"}
    if ([row for row in manifest["execution_changes"] if row["field"] in tables]
            != sorted(changes, key=lambda row: (row["field"], row["key"]))):
        raise AssertionError(f"height {h}: wrong ledger changes")
    return closing


def validate(files, case):
    cases = captures(files, case)
    target, code, owner, derived = deployment.deployment_inputs(files, files["signing.nrt"], guest=case.guest)
    if any(files[name] != data for name, data in derived.items()):
        raise AssertionError("inconsistent signed deployment originals")
    binding = derived["subject-binding.bare"]
    subject = fields(binding, 0, len(binding), 2)[0]
    opening = json.loads(files["opening.json"])
    owners = [account(a["key"]) for a in opening["accounts"]]
    if owners[0] != owner or len(set(owners)) != 2:
        raise AssertionError("expected transfer to a distinct registered recipient")
    asset = compact(*(bytes([x]) for x in bytes.fromhex(opening["definition"])))
    holders = [compact(a, asset, u32(0)) for a in owners]
    literals = [(1, frame(ACCOUNT, owner)), (1, frame(ACCOUNT, owners[1])),
                (2, frame(ASSET, asset, flags=2)), *((16, quantity_frame(q)) for q in case.quantities)]
    if case.operation != "transfer":
        del literals[1]
    if case.guest == "ledger-burn-read":
        literals.append((16, quantity_frame(999177)))
    if case.guest == "ledger-transfer-ds":
        schema = bytes.fromhex("3d41714fe9a3947921daca6132402f7a")
        literals.append((10, frame(schema, compact(u64(7)), flags=2)))
    check_literals(files[f"{case.guest}.to"], literals)
    evidence = dict(files)
    rows = []
    prior = None
    balances = [1_000_000, 1_000]
    for h, (manifest, inputs) in cases.items():
        label = f"{case.guest}/{h}"
        _, proposal, _ = calls.block_parts(inputs["block.nrt"])
        body = calls.transaction_body(proposal)
        policy = inputs["parameters.bare"]
        contracts = fields(policy, 0, len(policy), 6)[4]
        if fields(contracts, 0, len(contracts), 5)[3] != u64(1 if case.fault_kind == "output-items" else 4096):
            raise AssertionError(f"{label}: wrong item limit")
        permission = None
        if h == 3 and case.has_grant:
            permission, executable = grant(files, subject, proposal, case.grant_operation)
        elif h > 2:
            executable = deployment.signed_call(target, code, b"\0")
            if not body[6].endswith(b"\1\x08" + u64(200000)):
                raise AssertionError(f"{label}: wrong signed gas limit")
        if h > 2 and (body[1] != owner or body[3] != executable or body[7:] != [u64(0), b"\0"]):
            raise AssertionError(f"{label}: wrong authority, selector or argument")
        if case.guest == "ledger-burn-read" and h >= 4:
            if (balances[0] == 999177) != (manifest["decisions"] == [1]):
                raise AssertionError("balance query must see the holding before this burn and fee")
        movement = case.quantities if h >= 4 and manifest["decisions"] == [1] else ()
        overdraw = case.guest.endswith("-overdraw") or case.guest == "ledger-repeat" and h == 5
        if h >= 4 and overdraw and not (0 < case.quantities[0] < balances[0] < sum(case.quantities)):
            raise AssertionError("only the second debit should exhaust the source")
        if case.guest.endswith("-short") and h == 4 and not (0 <= balances[0] - sum(case.quantities) < int(manifest["fees"][0])):
            raise AssertionError("the debit should succeed before the fee fails")
        journal = None
        if movement and case.operation != "transfer":
            effects = []
            delta = 0
            for index, q in enumerate(movement):
                step = q if case.operation == "mint" else -q
                effects.append(result.supply_effect(subject, owner, asset, files[f"{label}/{result.INCARNATION}"],
                                                    balances[0] + delta, sum(balances) + delta, step, index))
                delta += step
            journal = LedgerEffects(delta, delta, tuple(effects), u64(0), u64(0))
        elif movement:
            intent = calls.iroha_hash(u32(0) + compact(compact(*body)))
            journal = transfer(intent, subject, asset, files[f"{label}/{result.INCARNATION}"],
                               owners, balances, movement, POSEIDON[case.guest][h - 4])
        check_events(files[f"{label}/events.nrt"], manifest, holders, sum(balances), movement, permission, subject, case.operation)
        balances = check_custody(manifest, inputs, holders, balances, sum(movement), subject, case)
        raw = {name: files[f"{label}/{name}"] for name in outputs.output_files(1)}
        tip, execution = outputs.verify(manifest, inputs, raw, fault_pc=case.fault_pc,
                                        fault_kind=case.fault_kind, transcripts=journal.executed if journal else u64(0))
        opening = json.loads(inputs["opening.json"])
        if prior and prior != (opening["parent_hash"], opening["parent_result"]):
            raise AssertionError(f"{label}: wrong previous certificate")
        prior = tip, manifest["result"]
        wire = files[f"{h}.wire"] if h == case.heights[-1] else cases[h + 1][1]["parent.wire"]
        evidence[f"{label}/preimage.bin"] = Block(wire).preimage
        row = label, manifest, inputs, raw, execution
        result.controls(row, evidence, transfer=journal)
        rows.append((row, journal))
    return cases, rows, evidence


def ledger_refusals(peer, work, case, cases, refuse):
    for h in case.expected:
        if h == 3 and case.has_grant:
            continue
        inputs = cases[h][1]
        if h >= 4:
            value = inputs[PERMISSIONS]
            for reason, replacement in (("missing", None), ("empty", u64(0)), ("truncated", value[:-1]),
                                        ("wrong asset", value.replace(b"6TEAJ", b"7TEAJ"))):
                if case.expected[h][1] == 183:
                    # A protected return fault destroys the entire queue before
                    # authorization. No permission original may affect settlement.
                    path = work / f"call-{h}" / PERMISSIONS
                    out = work / f"trapped-{h}-{reason}"
                    out.mkdir()
                    try:
                        if replacement is None:
                            path.unlink()
                        else:
                            path.write_bytes(replacement)
                        manifest = cases[h][0]
                        response = calls.run(peer, path.parent, manifest, out, mode=calls.MODE)
                        calls.compare(response, manifest, case.expected[h][0])
                        if ((out / "instruction-world.nrt").read_bytes() != inputs["closing.nrt"]
                                or (out / "state.bare").read_bytes() != inputs["state.bare"]
                                or (out / PERMISSIONS).exists()):
                            raise AssertionError("unused grant changed a trapped publication")
                    finally:
                        path.write_bytes(value)
                else:
                    refuse(f"{reason} permission", source_height=h, changes={PERMISSIONS: replacement},
                           expected=(12,) if replacement is None else (19,))
        # Change both supplied descriptions of each amount, leaving the
        # signed World fixed. Even a recipient introduced by a literal
        # must have its own authenticated holding.
        for index in range(2):
            for value in (None, "1234"):
                amounts = json.loads(inputs["fee-holdings.json"])
                opening = json.loads(inputs["opening.json"])
                amounts[index] = opening["accounts"][index]["balance"] = value
                refuse(f"wrong holding {index}", source_height=h, changes={
                    "fee-holdings.json": json.dumps(amounts, separators=(",", ":")).encode(),
                    "opening.json": json.dumps(opening, separators=(",", ":")).encode(),
                })


def evidence_refusals(row, journal, evidence, case):
    label, manifest, inputs, raw, _ = row
    alternatives = []
    if journal and not journal.supply_delta:
        alternatives.append(("missing transfer transcript", {}))
    if manifest["decisions"] == [183]:
        alternatives.extend((
            ("wrong trap offset", dict(fault_pc=case.fault_pc ^ 4, fault_kind=case.fault_kind)),
            ("wrong trap kind", dict(fault_pc=case.fault_pc, fault_kind="assertion")),
        ))
    if manifest["decisions"] != [1]:
        try:
            outputs.verify({**manifest, "decisions": [1]}, inputs, raw)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"{label} accepted a missing paid rejection")
    for reason, options in alternatives:
        try:
            outputs.verify(manifest, inputs, raw, **options)
        except AssertionError:
            continue
        raise AssertionError(f"{label} accepted {reason}")
    if journal:
        for name in ("fastpq-effects-0.nrt", "fastpq-statement-0.nrt", "witness.nrt"):
            if journal.supply_delta and name == "witness.nrt":
                continue  # No separate transfer transcript for a supply change.
            key = f"{label}/{name}"
            data = evidence[key]
            payload = data[40:]
            if name == "witness.nrt":
                if payload.count(journal.witness) != 1:
                    raise AssertionError(f"{label} missing original transcript")
                bad = journal.witness[:-1] + bytes([journal.witness[-1] ^ 1])
                payload = payload.replace(journal.witness, bad)
            elif name == "fastpq-effects-0.nrt":
                # Keep the fee effect and ordinal intact. Change only
                # the last quantity of the operation, before the fee burn.
                last = journal.effects[-1]
                if payload.count(last) != 1:
                    raise AssertionError(f"{label} missing original ledger effect")
                bad = last[:-1] + bytes([last[-1] ^ 1])
                payload = payload.replace(last, bad)
            else:
                payload = payload[:-1] + bytes([payload[-1] ^ 1])
            changed = reframe(data, payload)
            try:
                result.controls(row, {**evidence, key: changed}, transfer=journal)
            except AssertionError:
                continue
            raise AssertionError(f"{label} accepted a changed {name}")


def check(peer, verifier, files, work, case):
    cases, rows, evidence = validate(files, case)
    # Authenticate the entire signed sequence before executing each entry locally.
    tip = f"{case.heights[-1]}.wire"
    saved = {"unit/genesis.wire": files["genesis.wire"], f"{case.guest}/{tip}": files[tip]}
    histories = certified.certified_history(peer, verifier, work / "chain", case.guest,
                                            {case.guest: cases}, saved, files, evidence, heights=case.heights)
    refuse = ordinary(peer, work, files, case, cases)
    ledger_refusals(peer, work, case, cases, refuse)
    unit = calls.unpack(calls.BUNDLE.read_bytes())
    for row, journal in rows:
        label, manifest, inputs, raw, execution = row
        h = manifest["height"]
        if h > 2:
            prior = work / case.guest / str(h - 1) / "published"
            row = label, manifest, carry(prior, inputs, cases[h - 1][1]), raw, execution
        evidence_refusals(row, journal, evidence, case)
        if h > 2:
            outputs.check(peer, work / "outputs", *row)
            extra, lines = result.controls(row, evidence, transfer=journal)
            outputs.check(peer, work / "result", *row, extra_inputs=extra, result_lines=lines)
        if h == 5:
            from check_current_state_write import SCENARIOS as writers
            writer = writers["write"]
            other = writer.unpack(writer.bundle.read_bytes())["5.wire"]
        elif h == 4:
            other = certified.unpack(certified.BUNDLE.read_bytes())["unit/4.wire"]
        else:
            other = unit[f"fresh-height-{h + 1}/parent.wire"]
        certified.check(peer, work, row, evidence, histories, other_wire=other, transfer=journal)
    print(f"Matched {case.guest} through H{case.heights[-1]}, including both holdings, fees, "
          f"ordered effects and certified results. Refused {refuse.count} altered calls.")


if __name__ == "__main__":
    scalar.run(__doc__, next(iter(SCENARIOS.values())), scenarios=SCENARIOS, checker=check)
