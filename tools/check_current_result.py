#!/usr/bin/env python3
"""Check the seven published Worlds, outputs, witness roots and consensus results.

    python3 -B tools/check_current_result.py --recorded --peer PEER

Regenerate with --peer PEER --oracle EXAMPLE --regenerate following the isolated
example build in tools/check_current_contract.py. Existing Rust exports work
with --unit-fixtures DIR --bool-fixtures DIR --denied-fixtures DIR.

The peer receives genesis AMX parameters and the selected asset incarnation
in addition to the original proposal inputs. Rust's witness, FASTPQ source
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
from check_current_denied import value_hash, world_rows
from check_current_outputs import u32, u64
from tamper_replay import Block, byte_vector, compact, fields, reframe


BUNDLE = calls.BUNDLE.with_name("result.zip")
ORIGIN = {**outputs.ORIGIN, "outputs": "outputs.zip", "preimage": "Block({height}.wire).preimage"}
AMX = "genesis-amx.bare"
INCARNATION = "asset-incarnation.bare"
FASTPQ = ("fastpq-entry-0.nrt", "fastpq-effects-0.nrt", "fastpq-statement-0.nrt")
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


def fast_manifest(manifest, files, originals, incarnation, entry, effects, statement):
    """Bind the single fee burn and role projection to the D7 witness value."""
    context = compact(bytes.fromhex(manifest["network_id"]), u64(manifest["height"]))
    receipt = fields(originals["receipt-0.bare"], 0, len(originals["receipt-0.bare"]), 12)
    parts = fields(entry, 40, len(entry), 4)
    if (parts[0] != receipt[1] or entry != fast_frame(b"SourceExecutionEntry", compact(*parts))
            or any(name == "world.roles" for name, _ in world_rows(files["closing.nrt"]))):
        raise AssertionError("unexpected FASTPQ source or nonempty role projection")
    # Each public guest has one economic effect. The fee burn survives either
    # rejection. No direct role assignments enter the empty permission root.
    source, journal = fields(effects, 40, len(effects), 2)
    effect, = fields(journal, 8, len(journal), 1)
    index, _, _, kind = fields(effect, 0, len(effect), 4)
    burn, = fields(kind, 4, len(kind), 1)
    account = compact(compact(receipt[6], incarnation), receipt[5][5:], u32(0))
    balances = [int(a["balance"]) for a in json.loads(files["opening.json"])["accounts"]]
    fee = int(manifest["fees"][0])
    amounts = (balances[0], balances[0] - fee, sum(balances), sum(balances) - fee)
    if (effects != fast_frame(b"ExecutionEffects", compact(source, journal))
            or source != compact(context, entry[40:]) or journal[:8] != u64(1)
            or index != u32(0) or kind[:4] != u32(2)
            or burn != compact(account, receipt[9], *(outputs.amount(n) for n in amounts))):
        raise AssertionError("FASTPQ effect differs from the authenticated fee burn")
    digest = calls.iroha_hash
    domain = b"fastpq:execution-effects:v1:"
    value = digest(domain + b"effect|" + fast_frame(b"ExecutionEffect", effect))
    chain = digest(domain + b"step|" + digest(domain + b"empty|") + u32(0) + value)
    ctx = digest(domain + b"context|" + fast_frame(b"ExecutionEffectContext", source))
    journal_hash = digest(domain + b"source|" + ctx + u32(1) + chain)
    wire = b"\1" + originals["input-0.bare"]
    wire_set = digest(b"iroha:axt:ordered-transaction-wire-set:v1\0" + u64(1) + u64(len(wire)) + wire)
    leaf = compact(context, u32(0), u32(0), u32(1), *parts, journal_hash,
                   u64(manifest["block_time_ms"] * 1_000_000), bytes(32), wire_set)
    if statement != fast_frame(b"OrdinarySourceStatementLeaf", leaf):
        raise AssertionError("FASTPQ statement, signed wire set or permission root differs")
    entries = digest(b"iroha:fastpq:source-execution-entries:v1\0" + u32(1) + u32(len(entry)) + entry)
    root = digest(b"iroha:merkle:leaf:v1\0" + digest(statement))
    return fast_frame(b"OrdinarySourceStatementManifest",
                      compact(context, u32(1), entries, u32(0), u32(1), root))


def witnessed_root(wire, expected):
    """Project the five original writes into the 256-bit sparse tree, low bit first."""
    reads, writes, proofs, other = fields(wire, 40, len(wire), 4)
    if (wire[:4] != b"NRT0" or wire != reframe(wire, wire[40:])
            or reads != u64(0) or proofs != u64(0) or other != u64(0) or writes[:8] != u64(5)):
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


def verify_inputs(files, receipt, amx, incarnation):
    parameters = files["parameters.bare"]
    asset = fields(receipt, 0, len(receipt), 12)[6]
    fingerprint = b'"nexus_amx_context_hash":"' + calls.iroha_hash(amx).hex().upper().encode() + b'"'
    rows = world_rows(files["opening.nrt"])
    if (parameters.count(fingerprint) != 1 or rows["world.parameters", None] != value_hash(parameters).hex()
            or rows["world.axt_asset_incarnations", value_hash(asset).hex()] != value_hash(incarnation).hex()):
        raise AssertionError("AMX fingerprint or asset incarnation differs from the opening World")


def verify_result(preimage, manifest, execution, witness, source):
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

    parent, post = calls.iroha_hash(b""), witnessed_root(witness, source)
    actual_height, projection, _, _, _ = fields(body, 40, len(body), 5)
    expected = compact(parent, post, post, bytes.fromhex(manifest["opening_root"]),
                       bytes.fromhex(manifest["closing_root"]),
                       commitment(manifest["event_root"], manifest["event_count"]),
                       u64(execution["executed_wire_len"]), bytes.fromhex(execution["executed_wire_hash"]),
                       commitment(execution["input_root"], 1), commitment(execution["output_root"], 1))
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


def controls(row, evidence):
    """Authenticate the two extra peer inputs and derive result lines from Rust originals."""
    label, manifest, files, execution_files, execution = row
    inputs = {AMX: evidence[AMX], INCARNATION: evidence[f"{label}/{INCARNATION}"]}
    verify_inputs(files, execution_files["receipt-0.bare"], inputs[AMX], inputs[INCARNATION])
    source = fast_manifest(manifest, files, execution_files, inputs[INCARNATION],
                           *(evidence[f"{label}/{name}"] for name in FASTPQ))
    lines = verify_result(evidence[f"{label}/preimage.bin"], manifest, execution,
                          evidence[f"{label}/witness.nrt"], source)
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
