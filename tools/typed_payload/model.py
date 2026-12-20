import struct
"""Build the wire table from the Rust schema dump and check it on Rust fixtures.

Usage: python3 model.py <evidence-dir> <rust-tree>
"""

import json
import sys
from pathlib import Path

import codec_leaf
import key_leaf
import contract_leaf
import json_leaf
import schema as S
import unicodedata
import wire as W

FIXTURES = [
    "instruction_record",
    "instruction_box",
    "instruction_enum",
    "instruction_mint_burn",
    "musubi",
    "nexus_instruction",
    "privacy",
    "governance",
]


def overrides(type_id, name, shape, c):
    """Wire forms that differ from the derived structural form."""
    if type_id == "SettleAtomic" and c.schema.types["AccountId"][1].kind == "vec":
        return (W.CHECKED, c.plain(type_id), "atomic_settlement")
    if type_id == "AccountId":
        if shape.kind == "vec" and shape.args == ["u8"]:
            return (W.LEAF, "account_commitment")
        if shape.kind == "struct" and shape.items == [("controller", "AccountController")]:
            return c.alias("AccountController")
        raise ValueError("Review the AccountId wire rule for the new schema")
    if type_id in REJECT:
        return (W.REJECT, type_id)
    if type_id in CHECKED:
        return (W.CHECKED, c.plain(type_id), CHECKED[type_id])
    if type_id in NEWTYPE:
        # A derived tuple newtype whose schema copies its field's schema.
        return (W.RECORD, [c.node(NEWTYPE[type_id])])
    if type_id == "ProofAttachment":
        # proof.rs: three required fields, then an optional tail without trailing Nones.
        return (W.TAIL, c.plain(type_id), "proof_attachment", 3)
    if type_id == "ValidationFail":
        # executor.rs InternalError(#[codec(skip)] String): the schema drops the field, but
        # the Norito derive ignores `codec(skip)` and reads the String (as ivm_c10.rs notes).
        kind, variants = c.structural(type_id, name, shape)
        return (kind, [(d, c.node("String"), False) if (d, p) == (9, None) else (d, p, i) for d, p, i in variants])
    if type_id.startswith("Box<"):
        # norito core.rs DecodeFromSlice for Box<T>: the owned payload frame holds
        # decode_field_canonical::<T>, one more field frame around T.
        return (W.RECORD, [c.node(type_id[len("Box<") : -1])])
    if type_id == "ContractArgumentRecord":
        # Hand-written DecodeFromSlice: [u64 n][n raw bytes] with n <= 1 MiB.
        return (W.BOUNDED_BYTES, 1 << 20)
    if type_id.startswith("NonZero<"):
        width = W.INT_WIDTH[type_id[len("NonZero<") : -1]]
        return (W.NONZERO, width)
    if type_id == "ConstVec<u8>":
        return (W.VEC, c.node("u8"))
    if type_id in ("String", "ConstString"):
        return (W.STRING,)
    if shape.kind == "bitmap":
        # iroha_data_model_derive event_set: `struct Set(u32 or u64)` with the derived
        # codec, so the integer sits in its own field frame; every bit pattern decodes.
        return (W.RECORD, [c.node(shape.args[0])])
    if type_id in LEAVES:
        return (W.LEAF, LEAVES[type_id])
    if type_id.startswith("HashOf<"):
        return (W.LEAF, "hash")
    if type_id.startswith("SignatureOf<"):
        return (W.LEAF, "signature")
    if type_id == "iroha_data_model::isi::InstructionBox":
        return (W.BOX,)
    if type_id == "Metadata":
        return (W.ENTRIES, c.node("Name"), c.node("Json"))
    if type_id in TRANSPARENT:
        inner = shape.items[0] if shape.kind == "tuple" else shape.items[0][1]
        return c.alias(inner)
    return None


# Hand-written decoders that write their single field without a field frame.
TRANSPARENT = {"EscrowId", "NetworkId", "PrivacyX509KeyUsageRequirementV1"}

# Types whose Rust decoder enforces more than structure, mapped to a ported leaf check.
LEAVES = {
    "Name": "name",
    "Json": "json",
    "Numeric": "numeric",
    "Quantity": "quantity",
    "XorQuantity": "xor_quantity",
    "NumericSpec": "numeric_spec",
    "PublicKey": "public_key",
    "Hash": "hash",
    "Signature": "signature",
    "DomainId": "domain_id",
    "AssetDefinitionId": "asset_definition_id",
    "ContractAddress": "contract_address",
    "ContractAlias": "contract_alias",
    "KaigiAuthorizationScalarV1": "kaigi_scalar",
    "GoldilocksDigest384V1": "goldilocks48",
    "BfvGoldilocksDigest384V1": "goldilocks48",
    "PrivacyZkAceIdentityCommitmentV1": "goldilocks48",
    "PrivacyZkAceReplayNullifierV1": "goldilocks48",
    "PrivacyProofWireMagicV1": "proof_magic",
    "PrivacyExact12CatalogCommitmentV1": "exact12_commitment",
    "ManifestRootCid": "manifest_root_cid",
    "ChainId": "chain_id",
    # define_hash32_newtype (governance/types.rs) encodes these as HashWire32.
    "ContractCodeHash": "hash_wire32",
    "ContractAbiHash": "hash_wire32",
    "AgendaItemId": "hash_wire32",
    "DraftId": "hash_wire32",
    "ProposalContentId": "hash_wire32",
    "GovernanceAttemptId": "hash_wire32",
    "BodyInstanceId": "hash_wire32",
    "BodyElectionAttemptId": "hash_wire32",
    "AssignmentId": "hash_wire32",
    "SortitionRequestId": "hash_wire32",
    "BallotAttemptId": "hash_wire32",
    "BeaconSessionId": "hash_wire32",
    "BeaconPulseId": "hash_wire32",
    "TleSessionId": "hash_wire32",
    "TleKeySessionId": "hash_wire32",
    "GovernanceCertificateId": "hash_wire32",
}
NEWTYPE = {"AxtAssetIncarnationV1": "Hash"}


# Types whose derived structure is decoded first and then checked semantically.
CHECKED = {
    "EntrypointValueTypeV1": "entrypoint_type",
    "Action": "trigger_action",
    "ActionC10V1": "trigger_action",
    # #[norito(validate = ...)] rules applied after the derived decode.
    "MultisigPolicy": "multisig_policy",
    "MultisigMember": "multisig_member",
    "SccpForgedMintPayloadV1": "sccp_bytes_4k",
    "SccpLcAdvanceBytesV1": "sccp_bytes_1m",
    "SccpLcEvidenceBytesV1": "sccp_bytes_1m",
    "SccpSourceProofBytesV1": "sccp_bytes_8m",
}
# The table's LEAF and CHECKED operands (payload_leaf::check). Never renumber.
LEAF_IDS = {
    "asset_definition_id": 0, "domain_id": 1, "hash": 2, "json": 3, "name": 4, "numeric": 5,
    "numeric_spec": 6, "public_key": 7, "quantity": 8, "signature": 9, "xor_quantity": 10,
    "contract_address": 11, "entrypoint_type": 12, "contract_alias": 13,
    "kaigi_scalar": 14, "goldilocks48": 15, "proof_magic": 16, "exact12_commitment": 17,
    "manifest_root_cid": 18, "chain_id": 19, "trigger_action": 20, "proof_attachment": 21,
    "hash_wire32": 22, "multisig_policy": 23, "multisig_member": 24, "sccp_bytes_4k": 25,
    "sccp_bytes_1m": 26, "sccp_bytes_8m": 27,
    "account_commitment": 100, "atomic_settlement": 101,
}

# Hand-written decoders with semantic rules this release does not port, and the two
# instructions whose transaction-level binding requires signed attachments. A value
# that contains one is refused. SettleAtomic is refused only by the earlier
# controller-based profile. The commitment-based profile checks its legs above.
REJECT = {
    "ActionIntentV1", "SettleAtomic", "SignedAttachmentOccurrenceV1", "SignedAttachmentsV1",
    "BootstrapPrivacyPgcAccountsV1", "SubmitPrivacyZkX509CertificateV1",
}


def leaf_stub(v, data, start, end, depth):
    return start <= end


def leaf_account_commitment(v, data, start, end, depth):
    """Compact minor 0, account_id_commitment.md section 2.3."""
    if end - start != 58 or data[start:start + 8] != W_u64(50):
        return False
    header, curve = data[start + 8:start + 10]
    return (header == 0x04 and curve != 0) or (header in (0x0C, 0x14) and curve == 0)


def text(data, start, end):
    """[len][bytes] filling data[start:end]."""
    f = W.field(data, start, end)
    if f is None or f[1] != end:
        return None
    return data[f[0] : f[1]]


NAME_EXCLUDED = set("@#$")


def valid_name(raw, limit=255):
    if raw is None or not 1 <= len(raw) <= limit or not W.valid_utf8(raw):
        return False
    t = raw.decode()
    for ch in t:
        if ch.isspace() or unicodedata.category(ch) in ("Cc", "Zs", "Zl", "Zp") or ch in NAME_EXCLUDED:
            return False
        if ch in "\u061c\u200e\u200f" or "\u202a" <= ch <= "\u202e" or "\u2066" <= ch <= "\u2069":
            return False
    return unicodedata.is_normalized("NFC", t)


def leaf_name(v, data, start, end, depth):
    return valid_name(text(data, start, end))


def domain_label(raw):
    if raw is None or not 1 <= len(raw) <= 63:
        return False
    if any(b not in b"abcdefghijklmnopqrstuvwxyz0123456789-_" for b in raw):
        return False
    return raw[0:1] != b"-" and raw[-1:] != b"-" and raw[2:4] != b"--"


def leaf_domain_id(v, data, start, end, depth):
    a = W.field(data, start, end)
    if a is None:
        return False
    b = W.field(data, a[1], end)
    return b is not None and b[1] == end and domain_label(text(data, *a)) and domain_label(text(data, *b))


def framed_bytes(data, start, end):
    r = W.u64(data, start, end)
    if r is None or r[0] * 2 != end - r[1]:
        return None
    out = bytearray()
    for i in range(r[0]):
        if data[r[1] + 2 * i] != 1:
            return None
        out.append(data[r[1] + 2 * i + 1])
    return bytes(out)


def leaf_public_key(v, data, start, end, depth):
    key = framed_bytes(data, start, end)
    if not key:
        return False
    # BLS-normal G1 keys, and key_leaf for every other algorithm including Ed25519.
    if key[0] == 2:
        return contract_leaf.bls_g1_key(key[1:])
    return key_leaf.valid(key[0], key[1:])


def leaf_contract_address(v, data, start, end, depth):
    raw = text(data, start, end)
    return raw is not None and contract_leaf.contract_address(raw)


def contract_alias(raw):
    """Rust `ContractAlias::from_str` acceptance (smart_contract.rs): `name::dataspace` or
    `name::domain.dataspace`, each segment a canonical Name without `:`. The trim and
    control-character checks are implied by the Name rule on every segment."""
    if raw is None or b"::" not in raw:
        return False
    name, right = raw.split(b"::", 1)
    if b"::" in right or b"@" in right or right.count(b".") > 1:
        return False
    segments = [name] + right.split(b".")
    return all(seg and b":" not in seg and valid_name(seg) for seg in segments)


def leaf_contract_alias(v, data, start, end, depth):
    return contract_alias(text(data, start, end))


def leaf_entrypoint_type(v, data, start, end, depth):
    return contract_leaf.entrypoint_type(data, start, end)


def leaf_hash(v, data, start, end, depth):
    return end - start == 32 and data[end - 1] & 1 == 1


def leaf_signature(v, data, start, end, depth):
    sig = framed_bytes(data, start, end)
    return bool(sig) and any(sig)


def leaf_asset_definition_id(v, data, start, end, depth):
    if end - start != 32 or any(data[start + 2 * i] != 1 for i in range(16)):
        return False
    b = [data[start + 2 * i + 1] for i in range(16)]
    return b[6] >> 4 == 4 and b[8] & 0xC0 == 0x80


def numeric_parts(data, start, end):
    m = W.field(data, start, end)
    if m is None:
        return None
    sc = W.field(data, m[1], end)
    if sc is None or sc[1] != end or sc[1] - sc[0] != 4 or m[1] - m[0] < 4:
        return None
    n = int.from_bytes(data[m[0] : m[0] + 4], "little")
    if n != m[1] - m[0] - 4 or n > 64:
        return None
    raw = data[m[0] + 4 : m[1]]
    if raw == b"\x00" or len(raw) >= 2 and (
        (raw[-1] == 0 and raw[-2] & 0x80 == 0) or (raw[-1] == 0xFF and raw[-2] & 0x80)
    ):
        return None
    value = int.from_bytes(raw, "little", signed=True) if raw else 0
    scale = int.from_bytes(data[sc[0] : sc[1]], "little")
    if scale > 28 or (scale and (value == 0 or value % 10 == 0)):
        return None
    return value, scale


def leaf_numeric(v, data, start, end, depth):
    return numeric_parts(data, start, end) is not None


def leaf_quantity(v, data, start, end, depth):
    p = numeric_parts(data, start, end)
    return p is not None and p[0] >= 0


def leaf_atomic_settlement(v, data, start, end, depth):
    """Post-structural validation of the commitment-based settlement box."""
    def fields(span, size):
        return codec_leaf.fields(data, *span, size)

    def raw(span):
        return data[span[0]:span[1]]

    _, business, movements, escrows, _, _ = fields((start, end), 6)
    owner = raw(fields(business, 2)[0])
    debited = False
    for wrapper, is_escrow, limit in ((movements, False, 255), (escrows, True, 16)):
        a, b = fields(wrapper, 1)[0]
        count, at = W.u64(data, a, b)
        if count > limit:
            return False
        previous = None
        for span in fields((at, b), count):
            leg = fields(span, 7 if is_escrow else 3)
            account, definition, scope = fields(leg[0], 3)
            debited |= raw(account) == owner
            amount = leg[3] if is_escrow else leg[2]
            if numeric_parts(data, *amount)[0] == 0:
                return False
            global_scope = raw(scope) == bytes(4)
            if is_escrow:
                if not global_scope:
                    return False
                key = raw(leg[1])
            else:
                if raw(account) == raw(leg[1]):
                    return False
                space = -1 if global_scope else int.from_bytes(raw(scope)[-8:], "little")
                key = raw(account), raw(definition), space, raw(leg[1])
            if previous is not None and previous >= key:
                return False
            previous = key
    return debited


def leaf_xor_quantity(v, data, start, end, depth):
    p = numeric_parts(data, start, end)
    return p is not None and p[0] >= 0 and p[1] <= 9


def leaf_numeric_spec(v, data, start, end, depth):
    if end - start == 1:
        return data[start] == 0
    return end - start == 6 and data[start] == 1 and data[start + 1] == 4 and int.from_bytes(data[start + 2 : end], "little") <= 28


def leaf_json(v, data, start, end, depth):
    raw = text(data, start, end)
    inner = None if raw is None else text(raw, 0, len(raw))
    # Rust charges the JSON nesting against the shared decode budget, after a
    # derive-dependent number of enclosing levels that this model does not
    # reproduce exactly (observed: 0 to 2 beyond the walk's own levels). Admit
    # only nesting that fits even with two extra levels.
    return inner is not None and json_leaf.canonical(inner, min(json_leaf.MAX_DEPTH, depth - 1))


def leaves():
    return {
        "account_commitment": leaf_account_commitment,
        "atomic_settlement": leaf_atomic_settlement,
        "name": leaf_name,
        "json": leaf_json,
        "numeric": leaf_numeric,
        "quantity": leaf_quantity,
        "xor_quantity": leaf_xor_quantity,
        "numeric_spec": leaf_numeric_spec,
        "public_key": leaf_public_key,
        "hash": leaf_hash,
        "signature": leaf_signature,
        "domain_id": leaf_domain_id,
        "asset_definition_id": leaf_asset_definition_id,
        "contract_address": leaf_contract_address,
        "entrypoint_type": leaf_entrypoint_type,
        "contract_alias": leaf_contract_alias,
        **codec_leaf.LEAVES,
    }


def leaf_mutations(name, body, start, end):
    """Type-specific edits of one leaf value: (label, start, end, replacement)."""
    out = codec_leaf.mutations(name, body, start, end)
    if name == "name":
        s = W.field(body, start, end)
        if s and s[1] > s[0]:
            text = body[s[0] : s[1]]
            for label, new in (
                ("name-empty", b""),
                ("name-space", text + b" "),
                ("name-at", text + b"@"),
                ("name-hash", b"#" + text),
                ("name-control", text + b"\x01"),
                ("name-nfd", text + "e\u0301".encode()),
                ("name-nfc", text + "\u00e9".encode()),
                ("name-256", b"a" * 256),
                ("name-255", b"a" * 255),
                ("name-bidi", text + "\u202e".encode()),
            ):
                out.append((label, start, end, varint(len(new)) + new))
    elif name == "json":
        for label, text in (
            ("json-space", b"{ }"),
            ("json-unsorted", b'{"b":1,"a":2}'),
            ("json-duplicate", b'{"a":1,"a":2}'),
            ("json-float", b"1.5"),
            ("json-float-exp", b"1e3"),
            ("json-neg-zero", b"-0"),
            ("json-leading-zero", b"01"),
            ("json-escape-u", b'"\\u0041"'),
            ("json-escape-slash", b'"\\/"'),
            ("json-big", b"340282366920938463463374607431768211456"),
            ("json-u128", b"340282366920938463463374607431768211455"),
            ("json-i64-min", b"-9223372036854775808"),
            ("json-nested", b'{"a":[1,{"b":null}],"c":"x"}'),
            ("json-true", b"true"),
            ("json-escape-control", b'"\\u001f"'),
            ("json-escape-upper", b'"\\u001F"'),
            ("json-escape-newline-u", b'"\\u000a"'),
            ("json-escape-n", b'"a\\nb"'),
            ("json-del", b'"\x7f"'),
            ("json-unicode", '"\u00e9"'.encode()),
            ("json-key-escape-order", b'{"a\\"":1,"a#":2}'),
            ("json-key-escape-order-ok", b'{"a#":2,"a\\"":1}'),
            *((f"json-depth-{k:02}", b"[" * k + b"]" * k) for k in range(1, 35)),
            ("json-i64-below", b"-9223372036854775809"),
            ("json-float-neg", b"-1.5"),
            ("json-float-int", b"1.0"),
            ("json-empty", b""),
            ("json-trailing", b"1 "),
            ("json-control", b'"\x01"'),
            ("json-deep", b"[" * 70 + b"]" * 70),
        ):
            inner = varint(len(text)) + text
            out.append((label, start, end, varint(len(inner)) + inner))
    elif name == "public_key":
        r = W.u64(body, start, end)
        if r and r[0] >= 2:
            out.append(("key-algorithm-unknown", r[1] + 1, r[1] + 2, b"\x63"))
            out.append(("key-flip-last", end - 1, end, bytes([body[end - 1] ^ 0xFF])))
            out.append(("key-short", start, end, W_u64(r[0] - 1) + body[r[1] : end - 2]))
        if r and r[0] == 49 and body[r[1] + 1] == 2:
            out.extend(contract_leaf.public_key_mutations(start, end))
        out.extend(key_leaf.mutations(start, end))
    elif name == "contract_address":
        out.extend(contract_leaf.address_mutations(start, end))
    elif name == "contract_alias":
        out.extend(contract_leaf.alias_mutations(start, end))
    elif name in ("numeric", "quantity", "xor_quantity"):
        out.extend(numeric_mutations(body, start, end))
    elif name == "hash":
        out.append(("hash-lsb-zero", end - 1, end, bytes([body[end - 1] & 0xFE])))
        out.append(("hash-zero-marked", start, end, bytes(31) + b"\x01"))
    elif name == "signature":
        r = W.u64(body, start, end)
        if r:
            out.append(("signature-all-zero", r[1], end, b"\x01\x00" * r[0]))
            out.append(("signature-empty", start, end, W_u64(0)))
    elif name == "asset_definition_id":
        out.append(("aid-version", start + 13, start + 14, bytes([body[start + 13] & 0x0F | 0x50])))
        out.append(("aid-variant", start + 17, start + 18, bytes([body[start + 17] & 0x3F | 0xC0])))
    elif name == "numeric_spec":
        for label, new in (("spec-none", b"\x00"), ("spec-28", b"\x01\x04" + (28).to_bytes(4, "little")),
                           ("spec-29", b"\x01\x04" + (29).to_bytes(4, "little"))):
            out.append((label, start, end, new))
    elif name == "domain_id":
        for label, a, b in (("domain-upper", b"Wonderland", b"universal"), ("domain-hyphen", b"-a", b"universal"),
                            ("domain-xn", b"xn--r8jz45g", b"universal"), ("domain-dots", b"a.b", b"universal"),
                            ("domain-empty-label", b"a..b", b"universal"), ("domain-underscore", b"a_b", b"universal"),
                            ("domain-63", b"a" * 63, b"universal"), ("domain-dot-end", b"a.", b"universal"), ("domain-64", b"a" * 64, b"universal"),
                            ("domain-digits", b"123", b"universal"), ("domain-unicode", "例え".encode(), b"universal"),
                            ("domain-ab--c", b"ab--c", b"universal"), ("domain-space", b"a b", b"universal"),
                            ("domain-dataspace-upper", b"wonderland", b"Universal")):
            fa = varint(len(a) + len(varint(len(a)))) + varint(len(a)) + a
            fb = varint(len(b) + len(varint(len(b)))) + varint(len(b)) + b
            out.append((label, start, end, fa + fb))
    return out


def W_u64(n):
    return n.to_bytes(8, "little")


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def numeric_record(mantissa: bytes, scale: int) -> bytes:
    m = len(mantissa).to_bytes(4, "little") + mantissa
    s = scale.to_bytes(4, "little")
    return varint(len(m)) + m + varint(len(s)) + s


def numeric_mutations(body, start, end):
    cases = (
        ("numeric-zero", b"", 0),
        ("numeric-one", b"\x01", 0),
        ("numeric-zero-scaled", b"", 2),
        ("numeric-redundant-zero", b"\x00", 0),
        ("numeric-redundant-sign", b"\x05\x00", 0),
        ("numeric-negative", b"\xfb", 0),
        ("numeric-negative-redundant", b"\xfb\xff", 0),
        ("numeric-high-bit", b"\x80\x00", 0),
        ("numeric-divisible-by-ten", b"\x0a", 1),
        ("numeric-scaled", b"\x0b", 1),
        ("numeric-scale-28", b"\x0b", 28),
        ("numeric-scale-29", b"\x0b", 29),
        ("numeric-scale-9", b"\x0b", 9),
        ("numeric-scale-10", b"\x0b", 10),
        ("numeric-64-bytes", b"\xff" * 63 + b"\x7f", 0),
        ("numeric-65-bytes", b"\xff" * 64 + b"\x00", 0),
        ("numeric-min-64", b"\x00" * 63 + b"\x80", 0),
    )
    return [(label, start, end, numeric_record(m, scale)) for label, m, scale in cases]


def load_fixtures(rust: Path):
    frames = {}
    base = rust / "crates/iroha_data_model/tests/fixtures"
    for stem in FIXTURES:
        for row in json.loads((base / f"{stem}_generated_identity_frames.json").read_text()):
            for case in row["cases"]:
                frames.setdefault(row["nominal"], []).append(bytes.fromhex(case["frame"]))
    return frames


def build(evidence: Path, rust: Path):
    key_leaf.configure(rust)
    sc = S.load(evidence)
    literal = frozenset((evidence / "byte_fields.txt").read_text().split())
    c = W.Compiler(sc, overrides, literal)
    instructions = {}
    for entry in sc.instructions:
        root = c.node(entry["root"])
        instructions[entry["wire_id"].encode()] = (
            root,
            entry["hash"],
            entry["align"],
            entry["tolerant"],
        )
    roots = {}
    for line in (evidence / "roots.tsv").read_text().splitlines():
        label, type_id = line.split("\t")
        roots[label] = c.node(type_id)
    return sc, c, instructions, roots


def main():
    evidence, rust = Path(sys.argv[1]), Path(sys.argv[2])
    sc, c, instructions, roots = build(evidence, rust)
    v = W.Validator(c.table, instructions, leaves())
    print(f"{len(c.table.nodes)} nodes, unknown types: {sorted(c.unknown)[:20]}")
    fixtures = load_fixtures(rust)
    good = bad = missing = 0
    for entry in sc.instructions:
        frames = fixtures.get(entry["frame"])
        if not frames:
            missing += 1
            continue
        root, hash16, align, _tolerant = instructions[entry["wire_id"].encode()]
        for frame in frames:
            v.trace = []
            if v.frame(root, hash16, align, frame, 0, len(frame), W.MAX_DEPTH + 1):
                good += 1
            else:
                bad += 1
                if bad <= 40:
                    print("FAIL", entry["wire_id"], entry["frame"], v.trace[:3])
    print(f"fixtures: {good} accepted, {bad} refused, {missing} instructions without fixture")


if __name__ == "__main__":
    main()


LEGACY_METADATA_KEYS = (b"fee_sponsor", b"gas_limit", b"gas_asset_id")


def transaction_rules(p: bytes) -> bool:
    """Checks Rust applies to a decoded payload before verifying its signature.

    `SignedTransaction::verify_signature` (transaction/signed.rs:2051) first runs
    `FeePaymentIntent::validate` and `validate_metadata` (transaction/signed.rs:999).
    """
    spans, at = [], 0
    while at < len(p):
        span = W.field(p, at, len(p))
        spans.append(span)
        at = span[1]
    fee, meta = spans[6], spans[7]
    tag = struct.unpack_from("<I", p, fee[0])[0]
    body = W.field(p, fee[0] + 4, fee[1])
    at = body[0]
    if tag == 1:
        program = W.field(p, at, body[1])
        revision = W.field(p, program[1], body[1])
        if not any(p[revision[0] : revision[1]]):
            return False
        at = revision[1]
    limits = W.field(p, at, body[1])
    count = struct.unpack_from("<Q", p, limits[0])[0]
    at, previous = limits[0] + 8, None
    for _ in range(count):
        entry = W.field(p, at, limits[1])
        kind = W.field(p, entry[0], entry[1])
        asset = W.field(p, kind[1], entry[1])
        quantity = W.field(p, asset[1], entry[1])
        mantissa = W.field(p, quantity[0], quantity[1])
        if not any(p[mantissa[0] + 4 : mantissa[1]]):
            return False
        k = struct.unpack_from("<I", p, kind[0])[0]
        if previous is not None and k <= previous:
            return False
        previous, at = k, entry[1]
    count = struct.unpack_from("<Q", p, meta[0])[0]
    at = meta[0] + 8
    for _ in range(count):
        entry = W.field(p, at, meta[1])
        key = W.field(p, entry[0], entry[1])
        name = W.field(p, key[0], key[1])
        if p[name[0] : name[1]] in LEGACY_METADATA_KEYS:
            return False
        at = entry[1]
    return True
