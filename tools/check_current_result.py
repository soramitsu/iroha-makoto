#!/usr/bin/env python3
"""Check the seven published Worlds, outputs, witness roots and consensus results.

    python3 -B tools/check_current_result.py --recorded --peer PEER

Regenerate with --peer PEER --oracle EXAMPLE --regenerate following the isolated
example build in tools/check_current_contract.py. Existing Rust exports work
with --unit-fixtures DIR --bool-fixtures DIR --denied-fixtures DIR.

The peer receives genesis AMX parameters and an incarnation for each
selected business or fee asset. Rust's witness, FASTPQ source
originals and exact preimage from each certified block stay outside the
peer input directory. This compares execution and result construction without
validating the commit certificates.
"""

import hashlib
import json
from pathlib import Path
import tempfile

import check_current_contract as calls
import check_current_outputs as outputs
import current_role_seal
from check_current_denied import value_hash, world_rows
from check_current_outputs import ADDITIONAL_INCARNATION, FEE_INCARNATION, INCARNATION, u32, u64
from tamper_replay import Block, byte_vector, compact, fields, reframe, vector


BUNDLE = calls.BUNDLE.with_name("result.zip")
ORIGIN = {**outputs.ORIGIN, "outputs": "outputs.zip", "preimage": "Block({height}.wire).preimage"}
AMX = "genesis-amx.bare"


def fast_files(index):
    return tuple(f"fastpq-{kind}-{index}.nrt" for kind in ("entry", "effects", "statement"))


FASTPQ = fast_files(0)
EVIDENCE = (INCARNATION, "witness.nrt", "preimage.bin", *FASTPQ)
FILES = (AMX, *(f"{guest}/{height}/{name}" for guest, heights in outputs.HEIGHTS.items()
                for height in heights for name in EVIDENCE))


def load_rust(roots, rows):
    """Pair the certified source with the header and executed wire in outputs.zip."""
    saved = {AMX: (roots["unit"] / AMX).read_bytes()}
    for label, manifest, _, originals, _ in rows:
        guest = label.split("/")[0]
        height = manifest["height"]
        path = roots[guest] if height == 2 else roots[guest] / f"fresh-height-{height}"
        if (roots[guest] / AMX).read_bytes() != saved[AMX]:
            raise AssertionError("unexpected AMX variation in the Global fixture")
        certified = Block((path / f"{height}.wire").read_bytes())
        executed = calls.block_parts(originals["executed.wire"])[0]
        if (certified.header != originals["core-header.nrt"]
                or [certified.signatures, certified.proposal, certified.result] != executed[:3]):
            raise AssertionError(f"{label}: source block differs from the executed Rust block")
        saved[f"{label}/preimage.bin"] = certified.preimage
        for name in (INCARNATION, "witness.nrt", *FASTPQ):
            saved[f"{label}/{name}"] = (path / name).read_bytes()
    return saved


def fast_frame(name, payload):
    typename = b"iroha_data_model::fastpq::Fastpq" + name + b"V1"
    schema = hashlib.sha256(b"norito:v1:type-name\0" + typename).digest()[:16]
    return reframe(b"NRT0\0\0" + schema + b"\0", payload, flags=2)


def supply_effect(signer, payer, asset, incarnation, balance, supply, delta, ordinal=0):
    """Mint or burn against a physical holding, with the distinct signing subject."""
    if not delta or min(balance + delta, supply + delta) < 0:
        raise AssertionError("invalid ledger supply transition")
    quantity = outputs.amount(abs(delta))
    authority = calls.iroha_hash(b"iroha:fastpq:v1:authority|" + signer)
    name = (b"(alloc::string::String, bool, alloc::string::String, alloc::vec::Vec<u8>, "
            b"iroha_data_model::account::model::AccountId, iroha_data_model::asset::id::model::AssetId, "
            b"iroha_primitives::numeric::Quantity)")
    schema = hashlib.sha256(b"norito:v1:type-name\0" + name).digest()[:16]
    holder = compact(payer, asset, u32(0))
    purpose = b"ordinary-mint" if delta > 0 else b"ordinary-burn"
    payload = compact(compact(b"iroha:fastpq:supply-authorization:v1"), bytes([delta > 0]),
                      compact(purpose), u64(0), signer, holder, quantity)
    binding = calls.iroha_hash(reframe(b"NRT0\0\0" + schema + b"\0", payload, flags=2))
    account = compact(compact(asset, incarnation), payer, u32(0))
    amounts = (balance, balance + delta, supply, supply + delta)
    operation = compact(account, quantity, *(outputs.amount(n) for n in amounts))
    return compact(u32(ordinal), authority, binding, u32(1 if delta > 0 else 2) + compact(operation))


def burn_effect(receipt, incarnation, balance, supply, fee, ordinal=0):
    payer, asset, quantity = receipt[5][5:], receipt[6], receipt[9]
    if quantity != outputs.amount(fee):
        raise AssertionError("fee burn and receipt disagree")
    return supply_effect(payer, payer, asset, incarnation, balance, supply, -fee, ordinal)


def account(key):
    """Account wire commitment for a selected Ed25519 public key."""
    commitment = hashlib.blake2b(b"\x04\0\x01\x20" + bytes.fromhex(key), digest_size=48,
                                person=b"iroha:acct:id:v1").digest()
    return vector(b"\x04\x01" + commitment)


def fast_manifest(manifest, files, originals, fee_incarnation, amx, observations, transfer=None):
    """Rebuild every ordinary statement and its D7 manifest from signed inputs and fees."""
    digest = calls.iroha_hash
    context = compact(bytes.fromhex(manifest["network_id"]), u64(manifest["height"]))
    marker = b"nexus.lane_lifecycle.incarnation" + u64(32)
    if amx.count(marker) != 1:
        raise AssertionError("unexpected lane incarnation")
    permissions = current_role_seal.permission_root(files["closing.nrt"], files.get("roles.bare", b""))
    lane = u32(1) + compact(compact(compact(u32(0)), amx.partition(marker)[2][:32]))
    count = len(manifest["fees"])
    wires = [b"\1" + originals[f"input-{i}.bare"] for i in range(count)]
    wire_set = digest(b"iroha:axt:ordered-transaction-wire-set:v1\0" + u64(count)
                      + b"".join(u64(len(wire)) + wire for wire in wires))
    business, fee_asset = outputs.asset_ids(files)
    accounts = json.loads(files["opening.json"])["accounts"]
    holdings = json.loads(files["fee-holdings.json"])
    if (not accounts or len(holdings) != len(accounts)
            or (business == fee_asset and holdings != [a["balance"] for a in accounts])):
        raise AssertionError("inconsistent fee holdings")
    balances = list(map(int, holdings))
    payers = {u32(0) + compact(account(row["key"])): i for i, row in enumerate(accounts)}
    if len(payers) != len(accounts):
        raise AssertionError("duplicate fee payer in the opening")
    supply = sum(balances)
    definition = files["fee-definition.bare"]
    if fields(definition, 0, len(definition), 13)[11] != outputs.amount(supply):
        raise AssertionError("fee holdings do not cover the opening supply")
    transfers = (None,) * count if transfer is None else transfer.transactions
    if len(transfers) != count:
        raise AssertionError("ledger journals do not cover the signed sources")
    entries, statements = [], []
    for i, (charge, observed) in enumerate(zip(manifest["fees"], observations, strict=True)):
        raw = originals[f"receipt-{i}.bare"]
        receipt = fields(raw, 0, len(raw), 12)
        if receipt[6] != fee_asset or receipt[5] not in payers:
            raise AssertionError("fee receipt identifies a different asset or unselected payer")
        payer = payers[receipt[5]]
        parts = receipt[1], u32(0), lane, compact(u64(0))
        entry = fast_frame(b"SourceExecutionEntry", compact(*parts))
        source = compact(context, entry[40:])
        # Each signed transaction pays even when its contract writes roll back.
        journal = []
        movement = transfers[i]
        if movement is not None:
            if manifest["decisions"][i] != 1:
                raise AssertionError("unexpected successful transfer journal")
            journal.extend(movement.effects)
            # The guest's explicit debits belong to its selected source.
            # The automatic fee belongs to this signature's authority.
            if business == fee_asset:
                balances[0] += movement.balance_delta
                supply += movement.supply_delta
            else:
                balances[0] -= movement.secondary_burn
                supply -= movement.secondary_burn
        fee = int(charge)
        journal.append(burn_effect(receipt, fee_incarnation, balances[payer], supply, fee, len(journal)))
        balances[payer] -= fee
        supply -= fee
        effects = fast_frame(b"ExecutionEffects", compact(source, u64(len(journal)) + compact(*journal)))
        domain = b"fastpq:execution-effects:v1:"
        chain = digest(domain + b"empty|")
        for ordinal, effect in enumerate(journal):
            value = digest(domain + b"effect|" + fast_frame(b"ExecutionEffect", effect))
            chain = digest(domain + b"step|" + chain + u32(ordinal) + value)
        ctx = digest(domain + b"context|" + fast_frame(b"ExecutionEffectContext", source))
        journal_hash = digest(domain + b"source|" + ctx + u32(len(journal)) + chain)
        leaf = compact(context, u32(i), u32(i), u32(len(journal)), *parts, journal_hash,
                       u64(manifest["block_time_ms"] * 1_000_000), permissions, wire_set)
        statement = fast_frame(b"OrdinarySourceStatementLeaf", leaf)
        for name, expected, actual in zip(fast_files(i), (entry, effects, statement), observed, strict=True):
            if expected != actual:
                raise AssertionError(f"{name} differs from signed sources and fee burns")
        entries.append(u32(len(entry)) + entry)
        statements.append(digest(statement))
    ordered = digest(b"iroha:fastpq:source-execution-entries:v1\0" + u32(count) + b"".join(entries))
    root = outputs.merkle_root(statements)
    return fast_frame(b"OrdinarySourceStatementManifest",
                      compact(context, u32(count), ordered, u32(0), u32(count), root))


def witnessed_root(wire, expected, transcripts=u64(0)):
    """Project the five original writes into the 256-bit sparse tree, low bit first."""
    reads, writes, proofs, other = fields(wire, 40, len(wire), 4)
    if (wire[:4] != b"NRT0" or wire != reframe(wire, wire[40:])
            or reads != u64(0) or proofs != transcripts or other != u64(0) or writes[:8] != u64(5)):
        raise AssertionError("unexpected witness structure or nonempty read set")
    nodes = {}
    d7 = None
    for row in fields(writes, 8, len(writes), 5):
        key, value = map(byte_vector, fields(row, 0, len(row), 2))
        if key == b"\xd7iroha:fastpq:ordinary-source-statements:v1":
            d7 = value
        digest = calls.iroha_hash(key)
        path = int.from_bytes(digest, "little")
        if path in nodes:
            raise AssertionError("duplicate Rust witness key")
        nodes[path] = calls.iroha_hash(b"\0" + digest + calls.iroha_hash(value))
    if d7 != expected:
        raise AssertionError("FASTPQ source manifest differs from Rust's D7 witness")
    empty = calls.iroha_hash(b"")
    for index in reversed(range(256)):
        bit = 1 << index
        parents = {node & ~bit for node in nodes}
        nodes = {p: calls.iroha_hash(b"\1" + nodes.get(p, empty) + nodes.get(p | bit, empty))
                 for p in parents}
    return nodes[0]


def verify_inputs(files, receipt, amx, incarnation, fee_incarnation=None, *, additional_incarnation=None):
    """Authenticate each selected definition and incarnation under its own World key."""
    parameters = files["parameters.bare"]
    business, fee = outputs.asset_ids(files)
    if fields(receipt, 0, len(receipt), 12)[6] != fee or (business != fee) != (fee_incarnation is not None):
        raise AssertionError("fee receipt or incarnation selection differs from the opening assets")
    fingerprint = b'"nexus_amx_context_hash":"' + calls.iroha_hash(amx).hex().upper().encode() + b'"'
    rows = world_rows(files["opening.nrt"])
    if parameters.count(fingerprint) != 1 or rows["world.parameters", None] != value_hash(parameters).hex():
        raise AssertionError("AMX fingerprint differs from the opening World")
    originals = [(business, files["definition.bare"], incarnation)]
    if business != fee:
        originals.append((fee, files["fee-definition.bare"], fee_incarnation))
    additional = outputs.additional_asset(files, rows)
    if (additional is not None) != (additional_incarnation is not None):
        raise AssertionError("missing or unexpected additional asset incarnation")
    if additional is not None:
        originals.append((additional, files["additional-definition.bare"], additional_incarnation))
    for asset, definition, selected in originals:
        key = value_hash(asset).hex()
        if (len(selected) != 33 or selected[0] != 32
                or rows.get(("world.asset_definitions", key)) != value_hash(definition).hex()
                or rows.get(("world.axt_asset_incarnations", key)) != value_hash(selected).hex()):
            raise AssertionError("asset definition or incarnation differs from the opening World")


def verify_result(preimage, manifest, execution, witness, source, transcripts=u64(0)):
    """Recompute the domain-separated result and check all execution fields it binds."""
    height = manifest["height"]
    prefix, body = preimage[:221], preimage[221:]
    expected = (b"SCCP/FINALITY/V1" + bytes.fromhex(manifest["network_id"])
                + height.to_bytes(8, "big") + manifest["block_time_ms"].to_bytes(8, "big"))
    body_hash = calls.iroha_hash(b"iroha/sumeragi/result-body/v1" + body)
    result = hashlib.sha256(b"iroha/sumeragi/result/v1" + prefix + body_hash).digest()
    if (len(preimage) != 10463 or not prefix.startswith(expected) or body[:4] != b"NRT0"
            or reframe(body, body[40:]) != body or result.hex() != manifest["result"]):
        raise AssertionError("wrong result preimage, header or digest")

    def commitment(root, count):
        return b"\1" + compact(compact(bytes.fromhex(root), u64(count)))

    parent, post = calls.iroha_hash(b""), witnessed_root(witness, source, transcripts)
    count = len(manifest["decisions"])
    actual_height, projection, _, _, _ = fields(body, 40, len(body), 5)
    expected = compact(parent, post, post, bytes.fromhex(manifest["opening_root"]),
                       bytes.fromhex(manifest["closing_root"]),
                       commitment(manifest["event_root"], manifest["event_count"]),
                       u64(execution["executed_wire_len"]), bytes.fromhex(execution["executed_wire_hash"]),
                       commitment(execution["input_root"], count), commitment(execution["output_root"], count))
    if (actual_height != u64(height) or projection != expected
            or execution["parent_state_root"] != parent.hex()
            or execution["post_state_root"] != post.hex()
            or execution["ordinary_writes_root"] != post.hex()):
        raise AssertionError("certified execution projection differs from the Rust witness and outputs")
    return [
        outputs.line("witness-parent", height, parent, False),
        outputs.line("witness-post", height, post, False),
        outputs.line("witness-writes", height, post, False),
        " ".join(["consensus-result", str(height), str(len(preimage)), *map(str, result)]),
    ]


def unpack(data):
    return calls.unpack(data, FILES, origin=ORIGIN)


def controls(row, evidence, *, transfer=None):
    """Authenticate the extra peer inputs and derive result lines from Rust originals."""
    label, manifest, files, execution_files, execution = row
    inputs = {AMX: evidence[AMX], INCARNATION: evidence[f"{label}/{INCARNATION}"]}
    outputs.additional_inputs(label, manifest["height"], files)
    for name in (FEE_INCARNATION, ADDITIONAL_INCARNATION):
        if f"{label}/{name}" in evidence:
            inputs[name] = evidence[f"{label}/{name}"]
    verify_inputs(files, execution_files["receipt-0.bare"], inputs[AMX], inputs[INCARNATION],
                  inputs.get(FEE_INCARNATION), additional_incarnation=inputs.get(ADDITIONAL_INCARNATION))
    observations = [tuple(evidence[f"{label}/{name}"] for name in fast_files(i))
                    for i in range(len(manifest["decisions"]))]
    fee_incarnation = inputs.get(FEE_INCARNATION, inputs[INCARNATION])
    source = fast_manifest(manifest, files, execution_files, fee_incarnation, inputs[AMX], observations, transfer)
    lines = verify_result(evidence[f"{label}/preimage.bin"], manifest, execution,
                          evidence[f"{label}/witness.nrt"], source,
                          transfer.witness if transfer is not None else u64(0))
    return inputs, lines


def main():
    args = outputs.parse_args(__doc__)
    peer = args.peer.resolve(strict=True)
    cases = outputs.checked_cases(args)
    original = outputs.unpack(outputs.BUNDLE.read_bytes())
    rows = outputs.validate(cases, original)
    with tempfile.TemporaryDirectory(prefix="makoto-current-result-") as tmp:
        work = Path(tmp)
        if args.recorded:
            evidence = unpack(BUNDLE.read_bytes())
        else:
            roots = outputs.export(args, work)
            if outputs.load_rust(roots, cases) != original:
                raise AssertionError("fresh execution differs from outputs.zip")
            evidence = load_rust(roots, rows)
        for row in rows:
            inputs, lines = controls(row, evidence)
            outputs.check(peer, work, *row, extra_inputs=inputs, result_lines=lines)
        if args.regenerate:
            data = calls.pack(evidence, FILES, origin=ORIGIN)
            if unpack(data) != evidence:
                raise AssertionError("consensus result archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and unpack(BUNDLE.read_bytes()) != evidence:
            raise AssertionError("fresh Rust witness or result differs from the archive")
    print("Matched seven Rust execution outputs, Worlds, FASTPQ statements, witness roots and consensus digests "
          "with 10463-byte preimages. "
          "Refused 49 missing or damaged inputs and seven repeat publications.")


if __name__ == "__main__":
    main()
