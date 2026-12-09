"""Public-key payload rules Rust applies on decode (iroha_crypto public_key_decode::validate)
for the algorithms other than BLS-normal (2), and the corpus edits that exercise them. The
Makoto counterpart is iroha_data_model::key_leaf, and for Ed25519 payload_leaf with
curve25519_dalek's edwards::is_prime_order_key.

Exact for every algorithm except BLS-small (3), where this model checks the length and
the compression flags only; the Makoto leaf decompresses the G2 point and checks the
subgroup, and the differential corpus compares it with Rust directly.
"""

import gost_curves

# Rust decodes the compact key into MAX_PUBLIC_KEY_PAYLOAD_BYTES + 1 bytes of scratch.
MAX_PAYLOAD = 2 + 65535 // 8 + 65

SECP_P = 2**256 - 2**32 - 977
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798

SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
SM2_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
SM2_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
SM2_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0

# The compressed BLS12-381 G2 generator.
G2_GENERATOR = bytes.fromhex(
    "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
    "334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051"
    "c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
)


# Ed25519 (tag 0). Rust decodes a key through public_key_decode::validate ->
# ed25519_decode_cache::validate -> public_key::validate: 32 bytes that pass
# strict_point::is_strict_encoding, the canonical encoding of a nonidentity point of
# prime order. Its cache stores only accepted keys and never changes a verdict.
ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, -1, ED_P)) % ED_P
ED_IDENTITY = (0, 1)


def _ed_add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = ED_D * x1 * x2 * y1 * y2 % ED_P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, ED_P) % ED_P,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, ED_P) % ED_P)


def _ed_multiple(k, a):
    out = ED_IDENTITY
    while k:
        if k & 1:
            out = _ed_add(out, a)
        a, k = _ed_add(a, a), k >> 1
    return out


def _ed_decompress(key):
    """The canonical point a compressed key encodes, or None."""
    n = int.from_bytes(key, "little")
    y, sign = n & ((1 << 255) - 1), n >> 255
    if y >= ED_P:
        return None
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_P) % ED_P
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if x * x % ED_P != x2:
        x = x * pow(2, (ED_P - 1) // 4, ED_P) % ED_P
    if x * x % ED_P != x2 or (x == 0 and sign):
        return None
    return ((ED_P - x) % ED_P if x & 1 != sign else x, y)


def _ed_compress(a):
    return (a[1] | ((a[0] & 1) << 255)).to_bytes(32, "little")


_ED_VERDICTS = {}


def ed25519(key):
    if len(key) != 32:
        return False
    if key not in _ED_VERDICTS:
        point = _ed_decompress(key)
        _ED_VERDICTS[key] = (point is not None and point != ED_IDENTITY
                             and _ed_multiple(ED_L, point) == ED_IDENTITY)
    return _ED_VERDICTS[key]


def ed25519_samples():
    """Prime-order keys, each torsion component, noncanonical and off-curve encodings."""
    base = _ed_decompress(ED25519_BASE)
    eighth = next(t for t in (_ed_multiple(ED_L, q) for q in map(
        _ed_decompress, (y.to_bytes(32, "little") for y in range(2, 100))) if q is not None)
        if _ed_multiple(4, t) != ED_IDENTITY)
    out = [("ed25519-base", 0, ED25519_BASE)]
    point = _ed_multiple(0x1D3C6B, base)
    for k in range(8):
        torsion = _ed_multiple(k, eighth)
        for sign in (0, 0x80):
            small = bytearray(_ed_compress(torsion))
            small[31] ^= sign
            mixed = bytearray(_ed_compress(_ed_add(point, torsion)))
            mixed[31] ^= sign
            out.append((f"ed25519-torsion-{k}-sign-{sign >> 7}", 0, bytes(small)))
            out.append((f"ed25519-coset-{k}-sign-{sign >> 7}", 0, bytes(mixed)))
    for offset in (0, 1, 2, 18, 19, 20):
        for sign in (0, 0x80):
            y = ((1 << 255) - 1 - offset).to_bytes(32, "little")
            out.append((f"ed25519-y-max-minus-{offset}-sign-{sign >> 7}", 0, y[:31] + bytes([y[31] | sign])))
    out += [
        ("ed25519-zero", 0, bytes(32)),
        ("ed25519-off-curve", 0, (2).to_bytes(32, "little")),
        ("ed25519-high-multiple", 0, _ed_compress(_ed_multiple(ED_L - 1, base))),
    ]
    return out


_GOST = None


def configure(rust):
    """Load the GOST parameters from the pinned Rust tree (model.build calls this)."""
    global _GOST
    if rust is not None:
        _GOST = gost_curves.parameters(rust)


def gost_params():
    assert _GOST is not None, "key_leaf.configure(rust) first"
    return _GOST


GOST_TAGS = {5: "256_A", 6: "256_B", 7: "256_C", 8: "512_A", 9: "512_B"}


def secp256k1(key):
    if len(key) != 33 or key[0] not in (2, 3):
        return False
    x = int.from_bytes(key[1:], "big")
    if x >= SECP_P:
        return False
    rhs = (x**3 + 7) % SECP_P
    return pow(rhs, (SECP_P - 1) // 2, SECP_P) in (0, 1)


def sm2(key):
    if len(key) < 2:
        return False
    n = int.from_bytes(key[:2], "big")
    if n > 8191 or len(key) != 2 + n + 65:
        return False
    try:
        key[2 : 2 + n].decode("utf-8")
    except UnicodeDecodeError:
        return False
    point = key[2 + n :]
    if point[0] != 4:
        return False
    x, y = int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")
    if x >= SM2_P or y >= SM2_P:
        return False
    return (y * y - (x**3 - 3 * x + SM2_B)) % SM2_P == 0


def gost(tag, key):
    c = gost_params()[GOST_TAGS[tag]]
    w = c["width"]
    if len(key) != 2 * w or not any(key):
        return False
    x, y = int.from_bytes(key[:w], "little"), int.from_bytes(key[w:], "little")
    p = c["p"]
    if x >= p or y >= p:
        return False
    return (y * y - (x**3 - 3 * x + c["b"])) % p == 0


def valid(tag, key):
    """Whether Rust decodes payload `key` (after the algorithm byte) for `tag`."""
    if len(key) > MAX_PAYLOAD:
        return False
    if tag == 0:
        return ed25519(key)
    if tag == 1:
        return secp256k1(key)
    if tag == 3:
        return len(key) == 96 and key[0] & 0xC0 == 0x80
    if tag == 4:
        return len(key) == 1952 and any(key)
    if tag == 11:
        return len(key) == 2592 and any(key)
    if tag in GOST_TAGS:
        return gost(tag, key)
    if tag == 10:
        return sm2(key)
    if tag == 12:
        return len(key) == 1312 and all(b <= 236 for b in key[32:]) and any(key[32:])
    return False


def encode(tag, payload):
    raw = bytes([tag]) + payload
    return len(raw).to_bytes(8, "little") + b"".join(b"\x01" + bytes([b]) for b in raw)


def samples():
    """(label, algorithm, payload) keys around each rule."""
    out = []
    g = SECP_GX.to_bytes(32, "big")
    x_off = next(x for x in range(5, 100) if pow((x**3 + 7) % SECP_P, (SECP_P - 1) // 2, SECP_P) != 1)
    out += [
        ("secp-even", 1, b"\x02" + g),
        ("secp-odd", 1, b"\x03" + g),
        ("secp-compact-tag", 1, b"\x05" + g),
        ("secp-tag-4", 1, b"\x04" + g),
        ("secp-off-curve", 1, b"\x02" + x_off.to_bytes(32, "big")),
        ("secp-x-p", 1, b"\x02" + SECP_P.to_bytes(32, "big")),
        ("secp-short", 1, b"\x02" + g[:31]),
    ]
    flip = bytearray(G2_GENERATOR)
    flip[95] ^= 1
    out += [
        ("bls-small-generator", 3, G2_GENERATOR),
        ("bls-small-flip", 3, bytes(flip)),
        ("bls-small-infinity", 3, b"\xc0" + bytes(95)),
        ("bls-small-uncompressed-flag", 3, bytes([G2_GENERATOR[0] & 0x7F]) + G2_GENERATOR[1:]),
        ("bls-small-short", 3, G2_GENERATOR[:95]),
    ]
    out += [
        ("mldsa65", 4, bytes(1951) + b"\x01"),
        ("mldsa65-zero", 4, bytes(1952)),
        ("mldsa65-long", 4, bytes(1952) + b"\x01"),
        ("mldsa87", 11, b"\x01" + bytes(2591)),
        ("mldsa87-zero", 11, bytes(2592)),
        ("mldsa87-short", 11, b"\x01" + bytes(2590)),
    ]
    for tag, name in GOST_TAGS.items():
        c = gost_params()[name]
        w = c["width"]
        gx, gy, p = c["gx"], c["gy"], c["p"]
        good = gx.to_bytes(w, "little") + gy.to_bytes(w, "little")
        out += [
            (f"gost{tag}-generator", tag, good),
            (f"gost{tag}-negated", tag, gx.to_bytes(w, "little") + (p - gy).to_bytes(w, "little")),
            (f"gost{tag}-off-curve", tag, gx.to_bytes(w, "little") + ((gy + 1) % p).to_bytes(w, "little")),
            (f"gost{tag}-x-plus-p", tag, (gx + p).to_bytes(w, "little") if gx + p < 2 ** (8 * w) else good[:-1] + b"\xff"),
            (f"gost{tag}-zero", tag, bytes(2 * w)),
            (f"gost{tag}-short", tag, good[:-1]),
        ]
    point = b"\x04" + SM2_GX.to_bytes(32, "big") + SM2_GY.to_bytes(32, "big")
    distid = b"1234567812345678"
    off = b"\x04" + SM2_GX.to_bytes(32, "big") + ((SM2_GY + 1) % SM2_P).to_bytes(32, "big")
    out += [
        ("sm2-generator", 10, len(distid).to_bytes(2, "big") + distid + point),
        ("sm2-empty-id", 10, b"\x00\x00" + point),
        ("sm2-longest-id", 10, (8191).to_bytes(2, "big") + b"a" * 8191 + point),
        ("sm2-id-8192", 10, (8192).to_bytes(2, "big") + b"a" * 8192 + point),
        ("sm2-id-not-utf8", 10, b"\x00\x02\xc3\x28" + point),
        ("sm2-compressed", 10, b"\x00\x00\x02" + SM2_GX.to_bytes(32, "big")),
        ("sm2-off-curve", 10, b"\x00\x00" + off),
        ("sm2-id-too-long", 10, b"\x00\x05ab" + point),
    ]
    out += ed25519_samples()
    aigis = bytearray(1312)
    aigis[1311] = 1
    bound = bytearray(aigis)
    bound[40] = 236
    over = bytearray(aigis)
    over[40] = 237
    seed_only = bytearray(1312)
    seed_only[0] = 1
    out += [
        ("aigis", 12, bytes(aigis)),
        ("aigis-236", 12, bytes(bound)),
        ("aigis-237", 12, bytes(over)),
        ("aigis-seed-only", 12, bytes(seed_only)),
        ("aigis-short", 12, bytes(aigis[:1311])),
        ("key-tag-13", 13, bytes(31) + b"\x01"),
    ]
    return out


def mutations(start, end):
    return [(label, start, end, encode(tag, payload)) for label, tag, payload in samples()]


# Valid keys of three algorithms whose tag order differs from their name order:
# the Ed25519 base point, the BLS12-381 G1 generator and the secp256k1 generator.
ED25519_BASE = bytes.fromhex("58" + "66" * 31)
G1_GENERATOR = bytes.fromhex(
    "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
    "6c55e83ff97a1aeffb3af00adb22c6bb"
)


def _fld(b):
    n, out = len(b), bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out) + b


def member(tag, payload, weight):
    return _fld(encode(tag, payload)) + _fld(weight.to_bytes(2, "little"))


def policy(members, threshold, version=1):
    vec = len(members).to_bytes(8, "little") + b"".join(_fld(m) for m in members)
    return _fld(bytes([version])) + _fld(threshold.to_bytes(2, "little")) + _fld(vec)


def validated_mutations(rule, start, end):
    """Rebuilt values around each #[norito(validate)] rule (codec_leaf multisig_*, sccp_bytes)."""
    out = []
    ed = member(0, ED25519_BASE, 1)
    bls = member(2, G1_GENERATOR, 2)
    secp = member(1, b"\x02" + SECP_GX.to_bytes(32, "big"), 1)
    low = member(4, b"\x01" + bytes(1951), 1)
    high = member(4, b"\x02" + bytes(1951), 1)
    if rule == "multisig_policy":
        for label, value in (
            ("msig-one", policy([ed], 1)),
            ("msig-name-order", policy([bls, ed, secp], 4)),
            ("msig-tag-order", policy([ed, bls], 1)),
            ("msig-key-order", policy([low, high], 2)),
            ("msig-key-reversed", policy([high, low], 2)),
            ("msig-duplicate", policy([ed, ed], 1)),
            ("msig-threshold-total", policy([bls, ed], 3)),
            ("msig-threshold-over", policy([bls, ed], 4)),
            ("msig-threshold-zero", policy([ed], 0)),
            ("msig-version-0", policy([ed], 1, 0)),
            ("msig-version-2", policy([ed], 1, 2)),
            ("msig-empty", policy([], 1)),
            ("msig-weight-zero", policy([member(0, ED25519_BASE, 0)], 1)),
        ):
            out.append((label, start, end, value))
    elif rule == "multisig_member":
        out.append(("member-weight-1", start, end, ed))
        out.append(("member-weight-0", start, end, member(0, ED25519_BASE, 0)))
    else:
        limit = {"sccp_bytes_4k": 4096, "sccp_bytes_1m": 1 << 20, "sccp_bytes_8m": 8 << 20}[rule]
        for label, n in (("sccp-empty", 0), ("sccp-one", 1), ("sccp-max", min(limit, 4096)), ("sccp-over", limit + 1)):
            if n > 4097:
                continue
            out.append((label, start, end, _fld(n.to_bytes(8, "little") + bytes([7]) * n)))
    return out
