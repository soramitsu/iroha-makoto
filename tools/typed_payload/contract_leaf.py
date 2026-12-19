"""Semantic rules of the contract and key types the node executes.

Each function mirrors one Makoto rule in `iroha_data_model::payload_leaf` and is
checked against the Rust oracle by the corpus. Rust sources:

- ContractAddress: smart_contract.rs `decode_contract_address`, bech32.rs `decode_borrowed`.
- EntrypointValueTypeV1: smart_contract/entrypoint.rs `analyze`,
  `is_canonical_kotodama_struct_name`, `is_canonical_kotodama_identifier`,
  `is_canonical_kotodama_package_identity`, type_structure.rs
  `validate_reserved_nominal_shapes_v1`.
- BLS-normal public keys: signature/bls/canonical.rs `public_key` (a canonical
  compressed non-identity G1 point of the prime-order subgroup).
"""

import wire as W

# --- ContractAddress -------------------------------------------------------------------------

CHARSET = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_RESIDUES = (1, 0x2BC830A3)


def polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= GENERATOR[i]
    return chk


def contract_address(raw: bytes) -> bool:
    """A V1 address: `irohac1`, 47 payload and 6 checksum digits, lowercase.

    Rust accepts either checksum constant, preserves the HRP spelling (so only the
    lowercase HRP is admitted, and mixed case is refused), needs exactly 29 payload
    bytes (47 digits; three trailing pad bits are not inspected) and version byte 1.
    """
    if len(raw) != 60 or raw[:7] != b"irohac1":
        return False
    if any(b not in CHARSET for b in raw[7:]):
        return False
    values = [CHARSET.index(b) for b in raw[7:]]
    hrp = [c >> 5 for c in b"irohac"] + [0] + [c & 31 for c in b"irohac"]
    if polymod(hrp + values) not in BECH32_RESIDUES:
        return False
    return values[0] == 0 and values[1] >> 2 == 1


# --- EntrypointValueTypeV1 -------------------------------------------------------------------

FORBIDDEN_IDENTIFIERS = {b"Amount"}
KEYWORDS = {
    b"as", b"authorize", b"break", b"const", b"continue", b"decimal", b"else", b"enum", b"emit",
    b"event", b"error", b"export", b"false", b"fn", b"for", b"hajimari", b"if", b"import",
    b"include", b"in", b"int", b"kaizen", b"kotoage", b"let", b"match", b"module", b"permission",
    b"quantity", b"return", b"seiyaku", b"state", b"struct", b"trigger", b"true", b"var", b"view",
}
RESERVED_TYPE_DECLARATIONS = {
    b"int", b"decimal", b"quantity", b"bool", b"string", b"bytes", b"Json", b"AccountId",
    b"AssetDefinitionId", b"AssetId", b"DomainId", b"Name", b"NftId", b"DataSpaceId", b"Option",
    b"Result", b"List", b"ListError", b"NumericError", b"StateMap", b"StateCursor", b"StatePage",
    b"Secret", b"AccountView", b"AssetView", b"AssetDefinitionView", b"DomainView", b"NftView",
    b"QueryPage", b"AssetUidHoldingQuote", b"PendingAction", b"AxtDescriptor",
    b"AxtAnchoredSpendV1", b"ProofBlob", b"SoracloudRequest", b"SoracloudResponse",
    b"state_map_get", b"__kotodama_state_page", b"__kotodama_state_take",
    b"__kotodama_list_len", b"__kotodama_list_get", b"__kotodama_list_set",
    b"__kotodama_list_push", b"__kotodama_list_try_set", b"__kotodama_list_try_push",
    b"__kotodama_list_pop", b"__kotodama_list_contains", b"__kotodama_list_take",
    b"__kotodama_list_enumerate", b"__kotodama_decimal_div_round",
    b"__kotodama_decimal_mul_div_round", b"__kotodama_quantity_mul_div_round",
    b"__kotodama_quantity_div_round", b"__kotodama_quantity_ratio_round",
    b"__kotodama_decimal_to_int_trunc", b"__kotodama_decimal_to_int_round",
    b"__kotodama_option_ok_or", b"__kotodama_result_or_err", b"i8", b"i16", b"i32", b"i64",
    b"i128", b"isize", b"u8", b"u16", b"u32", b"u64", b"u128", b"usize", b"num", b"Int",
    b"Integer", b"float", b"f32", b"f64", b"Decimal", b"Fixed", b"FixedPoint", b"Amount",
    b"amount", b"money", b"Quantity", b"number",
}
LINK = b"__kotodama_link_"
ALNUM = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
ALPHA = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
HEX = set(b"0123456789abcdef")
MAX_NODES = 256


def identifier(v: bytes) -> bool:
    if not v or not (v[0] in ALPHA or v[0] == 0x5F):
        return False
    if any(not (b in ALNUM or b == 0x5F) for b in v[1:]):
        return False
    return v not in FORBIDDEN_IDENTIFIERS and v not in KEYWORDS


def declaration(v: bytes) -> bool:
    return identifier(v) and not v.startswith(LINK) and v not in RESERVED_TYPE_DECLARATIONS


def package_component(v: bytes) -> bool:
    if not v or not (v[0] in ALNUM or v[0] == 0x5F):
        return False
    return all(b in ALNUM or b in b"_.-" for b in v[1:])


def package_identity(v: bytes) -> bool:
    if not v or len(v) > 1024 or LINK in v:
        return False
    parts = v.split(b"@")
    if len(parts) > 2:
        return False
    return all(package_component(c) for c in parts[0].split(b"/")) and all(package_component(c) for c in parts[1:])


def struct_name(v: bytes) -> bool:
    """Rust `is_canonical_kotodama_struct_name`, except the eight reserved `kotodama::`
    nominal names, which this release refuses (their fixed shapes are not ported)."""
    if len(v) > 1024 or b"::" not in v or LINK in v:
        return False
    parts = v.split(b"::")
    if len(parts) == 2:
        return parts[0] != b"kotodama" and declaration(parts[0]) and declaration(parts[1])
    if len(parts) == 4:
        return (parts[0] == b"local" and len(parts[1]) == 64 and all(b in HEX for b in parts[1])
                and declaration(parts[2]) and declaration(parts[3]))
    if len(parts) == 3:
        return package_identity(parts[0]) and declaration(parts[1]) and declaration(parts[2])
    return False


def string_value(data, start, end):
    """A String value region `[len][bytes]` filling data[start:end]."""
    s = W.field(data, start, end)
    if s is None or s[1] != end:
        return None
    return data[s[0] : s[1]]


def nodes_of(data, start, end):
    """Parse the structurally valid node vector: (tag, detail) per node, or None."""
    rec = W.field(data, start, end)
    if rec is None or rec[1] != end:
        return None
    r = W.u64(data, rec[0], rec[1])
    if r is None:
        return None
    count, at = r
    out = []
    for _ in range(count):
        el = W.field(data, at, rec[1])
        if el is None or el[1] - el[0] < 4:
            return None
        tag = int.from_bytes(data[el[0] : el[0] + 4], "little")
        body = (el[0] + 4, el[1])
        detail = None
        if tag == 0:  # Struct { name, fields }
            outer = W.field(data, *body)
            name_f = W.field(data, outer[0], outer[1])
            name = string_value(data, *name_f)
            fields_f = W.field(data, name_f[1], outer[1])
            n, fat = W.u64(data, fields_f[0], fields_f[1])
            fields = []
            for _ in range(n):
                f = W.field(data, fat, fields_f[1])
                fields.append(string_value(data, *f))
                fat = f[1]
            detail = (name, fields)
        elif tag == 1:  # Tuple(u16)
            f = W.field(data, *body)
            detail = int.from_bytes(data[f[0] : f[1]], "little")
        elif tag == 4:  # List { capacity: u8 }
            outer = W.field(data, *body)
            f = W.field(data, outer[0], outer[1])
            detail = data[f[0]]
        elif tag == 5:  # Leaf(kind)
            detail = None
        out.append((tag, detail))
        at = el[1]
    return out


def entrypoint_type(data, start, end) -> bool:
    """Rust `EntrypointValueTypeV1::analyze` on a structurally valid value.

    Error, StateCursor and Enum nodes (tags 7..=9) and the reserved `kotodama::`
    nominal structs are refused: their descriptor and fixed-shape rules are not ported.
    """
    nodes = nodes_of(data, start, end)
    if nodes is None or not 1 <= len(nodes) <= MAX_NODES:
        return False
    stack = []  # remaining children per open parent
    for index, (tag, detail) in enumerate(nodes):
        while stack and stack[-1] == 0:
            stack.pop()
        if index:
            if not stack:
                return False
            stack[-1] -= 1
        if tag in (7, 8, 9):
            return False
        children = 0
        if tag == 0:
            name, fields = detail
            if not struct_name(name) or len(fields) > MAX_NODES:
                return False
            if any(not identifier(f) for f in fields) or len(set(fields)) != len(fields):
                return False
            children = len(fields)
        elif tag == 1:
            if detail < 2:
                return False
            children = detail
        elif tag == 2 or tag == 4:
            if tag == 4 and not 1 <= detail <= 64:
                return False
            children = 1
        elif tag == 3:
            children = 2
        if children:
            stack.append(children)
    while stack and stack[-1] == 0:
        stack.pop()
    return not stack


# --- BLS12-381 G1 public keys ----------------------------------------------------------------

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = 3 * x1 * x1 * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _mul(point, k):
    acc = None
    while k:
        if k & 1:
            acc = _add(acc, point)
        point = _add(point, point)
        k >>= 1
    return acc


def bls_g1_key(key: bytes) -> bool:
    if len(key) != 48 or key[0] & 0x80 == 0 or key[0] & 0x40:
        return False
    x = int.from_bytes(bytes([key[0] & 0x1F]) + key[1:], "big")
    if x >= P:
        return False
    rhs = (x * x * x + 4) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs or y == 0:
        return False  # y = 0 has order two, outside the prime-order subgroup
    if (y > P - y) != bool(key[0] & 0x20):
        y = P - y
    return _mul((x, y), R) is None


# --- Corpus edits ----------------------------------------------------------------------------


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _fld(b):
    return _varint(len(b)) + b


def _u16(n):
    return n.to_bytes(2, "little")


def _u32(n):
    return n.to_bytes(4, "little")


def _u64(n):
    return n.to_bytes(8, "little")


def address_text(payload: bytes, hrp=b"irohac", residue=0x2BC830A3, pad=0, sep=b"1") -> bytes:
    bits = "".join(f"{b:08b}" for b in payload)
    bits += "0" * (-len(bits) % 5)
    values = [int(bits[i : i + 5], 2) for i in range(0, len(bits), 5)]
    if pad and len(bits) > len(payload) * 8:
        values[-1] |= pad & ((1 << (len(bits) - len(payload) * 8)) - 1)
    lower = hrp.lower()
    expand = [c >> 5 for c in lower] + [0] + [c & 31 for c in lower]
    pm = polymod(expand + values + [0] * 6) ^ residue
    checksum = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + sep + bytes(CHARSET[v] for v in values + checksum)


def address_mutations(start, end):
    """Whole-value edits of one ContractAddress: (label, start, end, replacement)."""
    good = bytes([1]) + bytes(range(8)) + bytes(range(100, 120))
    cases = [
        ("address-bech32m", address_text(good)),
        ("address-bech32", address_text(good, residue=1)),
        ("address-pad-bits", address_text(good, pad=7)),
        ("address-upper", address_text(good).upper()),
        ("address-mixed-case", address_text(good)[:-1] + address_text(good)[-1:].upper()),
        ("address-hrp-other", address_text(good, hrp=b"irohad")),
        ("address-hrp-upper", address_text(good, hrp=b"IROHAC")),
        ("address-version-0", address_text(bytes([0]) + good[1:])),
        ("address-version-2", address_text(bytes([2]) + good[1:])),
        ("address-payload-28", address_text(good[:-1])),
        ("address-payload-30", address_text(good + b"\x00")),
        ("address-bad-checksum", address_text(good)[:-1] + (b"q" if address_text(good)[-1:] != b"q" else b"p")),
        ("address-invalid-char", address_text(good)[:10] + b"b" + address_text(good)[11:]),
        ("address-trailing-space", address_text(good) + b" "),
        ("address-empty", b""),
    ]
    return [(label, start, end, _fld(text)) for label, text in cases]


ALIASES = [
    ("alias-name-dataspace", b"counter::universal"),
    ("alias-name-domain-dataspace", b"counter::wonderland.universal"),
    ("alias-two-dots", b"counter::a.b.c"),
    ("alias-dot-in-name", b"coun.ter::universal"),
    ("alias-no-separator", b"counter"),
    ("alias-single-colon", b"counter:universal"),
    ("alias-colon-in-name", b"co:unter::universal"),
    ("alias-colon-in-dataspace", b"counter::uni:versal"),
    ("alias-triple-colon", b"counter:::universal"),
    ("alias-double-separator", b"counter::a::b"),
    ("alias-at", b"counter::a@b"),
    ("alias-hash", b"counter::a#b"),
    ("alias-empty-name", b"::universal"),
    ("alias-empty-dataspace", b"counter::"),
    ("alias-empty-domain", b"counter::.universal"),
    ("alias-trailing-dot", b"counter::universal."),
    ("alias-space", b"coun ter::universal"),
    ("alias-trailing-space", b"counter::universal "),
    ("alias-tab", b"\tcounter::universal"),
    ("alias-control", b"counter\x01::universal"),
    ("alias-nfc", "café::universal".encode()),
    ("alias-nfd", "café::universal".encode()),
    ("alias-bidi", "counter‮::universal".encode()),
    ("alias-upper", b"Counter::Universal"),
    ("alias-segment-255", b"a" * 255 + b"::universal"),
    ("alias-segment-256", b"a" * 256 + b"::universal"),
    ("alias-nbsp", "counter ::universal".encode()),
    ("alias-empty", b""),
]


def alias_mutations(start, end):
    return [(label, start, end, _fld(text)) for label, text in ALIASES]


def node_unit():
    return _u32(6)


def node_option():
    return _u32(2)


def node_result():
    return _u32(3)


def node_tuple(n):
    return _u32(1) + _fld(_u16(n))


def node_list(capacity):
    return _u32(4) + _fld(_fld(bytes([capacity])))


def node_leaf(kind):
    return _u32(5) + _fld(_u32(kind))


def node_struct(name: bytes, fields):
    body = _fld(_fld(name)) + _fld(_u64(len(fields)) + b"".join(_fld(_fld(f)) for f in fields))
    return _u32(0) + _fld(body)


def entrypoint_value(nodes):
    return _fld(_u64(len(nodes)) + b"".join(_fld(n) for n in nodes))


def node_state_cursor(nodes):
    return _u32(8) + _fld(entrypoint_value(nodes))


LOCAL = b"local::" + b"0123456789abcdef" * 4


def entrypoint_cases():
    u, int_leaf = node_unit(), node_leaf(0)
    return [
        ("ep-unit", [u]),
        ("ep-leaf-int", [int_leaf]),
        ("ep-option-unit", [node_option(), u]),
        ("ep-option-open", [node_option()]),
        ("ep-two-roots", [u, u]),
        ("ep-empty", []),
        ("ep-result", [node_result(), u, int_leaf]),
        ("ep-result-short", [node_result(), u]),
        ("ep-tuple-2", [node_tuple(2), u, u]),
        ("ep-tuple-1", [node_tuple(1), u]),
        ("ep-tuple-0", [node_tuple(0)]),
        ("ep-list-0", [node_list(0), u]),
        ("ep-list-1", [node_list(1), u]),
        ("ep-list-64", [node_list(64), u]),
        ("ep-list-65", [node_list(65), u]),
        ("ep-nested", [node_option(), node_tuple(2), node_list(3), int_leaf, node_result(), u, u]),
        ("ep-struct", [node_struct(b"Main::Point", [b"x", b"y"]), int_leaf, int_leaf]),
        ("ep-struct-empty", [node_struct(b"Main::Empty", [])]),
        ("ep-struct-duplicate-field", [node_struct(b"Main::Point", [b"x", b"x"]), int_leaf, int_leaf]),
        ("ep-struct-unowned", [node_struct(b"Point", [b"x"]), int_leaf]),
        ("ep-struct-keyword-field", [node_struct(b"Main::Point", [b"struct"]), int_leaf]),
        ("ep-struct-amount-field", [node_struct(b"Main::Point", [b"Amount"]), int_leaf]),
        ("ep-struct-digit-field", [node_struct(b"Main::Point", [b"1x"]), int_leaf]),
        ("ep-struct-reserved-declaration", [node_struct(b"Main::int", [b"x"]), int_leaf]),
        ("ep-struct-kotodama-owner", [node_struct(b"kotodama::Point", [b"x"]), int_leaf]),
        ("ep-struct-core-view", [node_struct(b"kotodama::AccountView", [b"id", b"metadata"]),
                                 node_leaf(7), node_leaf(5)]),
        ("ep-struct-link", [node_struct(b"Main::__kotodama_link_x", [b"x"]), int_leaf]),
        ("ep-struct-package", [node_struct(b"std/math@1.0.0::Main::Point", [b"x"]), int_leaf]),
        ("ep-struct-package-two-at", [node_struct(b"a@1@2::Main::Point", [b"x"]), int_leaf]),
        ("ep-struct-package-empty-component", [node_struct(b"a//b::Main::Point", [b"x"]), int_leaf]),
        ("ep-struct-local", [node_struct(LOCAL + b"::Main::Point", [b"x"]), int_leaf]),
        ("ep-struct-local-upper", [node_struct(LOCAL.upper().replace(b"LOCAL", b"local") + b"::Main::Point", [b"x"]),
                                   int_leaf]),
        ("ep-struct-five-parts", [node_struct(b"a::b::c::d::e", [b"x"]), int_leaf]),
        ("ep-struct-triple-colon", [node_struct(b"Main:::Point", [b"x"]), int_leaf]),
        ("ep-struct-fields-missing", [node_struct(b"Main::Point", [b"x", b"y"]), int_leaf]),
        ("ep-tuple-255", [node_tuple(255)] + [u] * 255),
        ("ep-tuple-256", [node_tuple(256)] + [u] * 256),
        ("ep-state-cursor", [node_state_cursor([int_leaf])]),
    ]


def entrypoint_mutations(start, end):
    return [(label, start, end, entrypoint_value(nodes)) for label, nodes in entrypoint_cases()]


G1 = (
    0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
    0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
)


def compress(point) -> bytes:
    x, y = point
    out = bytearray(x.to_bytes(48, "big"))
    out[0] |= 0x80 | (0x20 if y > P - y else 0)
    return bytes(out)


def _curve_point(x):
    rhs = (x * x * x + 4) % P
    y = pow(rhs, (P + 1) // 4, P)
    return (x, y) if y * y % P == rhs else None


def bls_keys():
    """(label, 48-byte key) edits of a BLS-normal key."""
    key = compress(_mul(G1, 0x1234567))
    other = _mul(G1, 0x1234567)
    negated = compress((other[0], P - other[1]))
    x = 1
    while _curve_point(x) is None or _mul(_curve_point(x), R) is None:
        x += 1
    off_subgroup = compress(_curve_point(x))
    x = 1
    while _curve_point(x) is not None:
        x += 1
    off_curve = bytes([0x80]) + x.to_bytes(47, "big")
    return [
        ("bls-key", key),
        ("bls-generator", compress(G1)),
        ("bls-negated", negated),
        ("bls-identity", bytes([0xC0]) + bytes(47)),
        ("bls-no-compression-flag", bytes([key[0] & 0x7F]) + key[1:]),
        ("bls-infinity-flag", bytes([key[0] | 0x40]) + key[1:]),
        ("bls-x-equals-p", bytes([0x80 | (P >> 376)]) + (P % (1 << 376)).to_bytes(47, "big")),
        ("bls-off-curve", off_curve),
        ("bls-off-subgroup", off_subgroup),
        ("bls-zero", bytes(48)),
    ]


def framed(raw: bytes) -> bytes:
    return _u64(len(raw)) + b"".join(b"\x01" + bytes([b]) for b in raw)


def public_key_mutations(start, end):
    out = [(label, start, end, framed(b"\x02" + key)) for label, key in bls_keys()]
    out.append(("bls-small-random", start, end, framed(b"\x03" + bytes(range(96)))))
    out.append(("bls-short", start, end, framed(b"\x02" + compress(G1)[:47])))
    return out
