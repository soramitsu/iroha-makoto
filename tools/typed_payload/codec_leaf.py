"""Reference model of `iroha_data_model::codec_leaf`: hand-written Rust decoders
with fixed-width or constant rules, and the trigger Action rule.

Each leaf receives the payload of its field (the bytes inside the field frame).
Rust sources (pinned reference tree):
  KaigiAuthorizationScalarV1   kaigi/scalar.rs          32 raw bytes, LE < Pasta Fp modulus
  GoldilocksDigest384V1 (and   privacy.rs, fastpq_isi   48 raw bytes, six LE u64 words,
  the ZK-ACE wrappers), Bfv    iroha_crypto/fhe_bfv.rs   each < 0xffffffff00000001
  PrivacyProofWireMagicV1      privacy.rs               exactly b"IRHZK1\\xA5\\x5A"
  PrivacyExact12Catalog...V1   iroha_crypto/privacy.rs  exactly the pinned 32 bytes
  ManifestRootCid              sorafs/pin_registry.rs   36 element-framed bytes: 01 71 1f 20
                                                        then a nonzero 32-byte digest
  ChainId                      iroha_model_base/chain.rs [len][len n][n bytes], n <= 128,
                                                        alnum ends, alnum or . _ : - inside
  Action, ActionC10V1          trigger/model.rs,         filter is not TriggerCompleted; a
                               ivm_c10/trigger.rs        retry policy needs a Time(Schedule)
                                                        filter; an ExecuteTrigger filter's
                                                        Some(authority) equals the action's
"""

import wire as W

PASTA_FP = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
GOLDILOCKS = 0xFFFFFFFF00000001
PROOF_MAGIC = b"IRHZK1\xa5\x5a"
EXACT12 = bytes.fromhex("5bcf366fb18d2e4361486c015da5b41a3fb00edf05611042ccc452120d176eb0")
CID_PREFIX = b"\x01\x71\x1f\x20"


def kaigi_scalar(data, start, end):
    return end - start == 32 and int.from_bytes(data[start:end], "little") < PASTA_FP


def goldilocks48(data, start, end):
    if end - start != 48:
        return False
    return all(int.from_bytes(data[start + 8 * i : start + 8 * i + 8], "little") < GOLDILOCKS for i in range(6))


def proof_magic(data, start, end):
    return bytes(data[start:end]) == PROOF_MAGIC


def exact12(data, start, end):
    return bytes(data[start:end]) == EXACT12


def manifest_root_cid(data, start, end):
    if end - start != 72:
        return False
    raw = bytes(data[start + 2 * i + 1] for i in range(36))
    if any(data[start + 2 * i] != 1 for i in range(36)):
        return False
    return raw[:4] == CID_PREFIX and any(raw[4:])


def chain_id(data, start, end):
    outer = W.field(data, start, end)
    if outer is None or outer[1] != end:
        return False
    inner = W.field(data, outer[0], outer[1])
    if inner is None or inner[1] != outer[1]:
        return False
    text = bytes(data[inner[0] : inner[1]])
    if not 1 <= len(text) <= 128:
        return False
    alnum = lambda c: chr(c).isascii() and chr(c).isalnum()
    return alnum(text[0]) and alnum(text[-1]) and all(alnum(c) or c in b"._:-" for c in text)


def fields(data, start, end, n):
    out, at = [], start
    for _ in range(n):
        f = W.field(data, at, end)
        if f is None:
            return None
        out.append(f)
        at = f[1]
    return out if at == end else None


def action(data, start, end):
    """The rule ActionCandidate::validate applies after the structural decode."""
    f = fields(data, start, end, 6)
    if f is None:
        return False
    authority, filt, retry = f[2], f[3], f[4]
    if filt[1] - filt[0] < 4:
        return False
    tag = int.from_bytes(data[filt[0] : filt[0] + 4], "little")
    if tag == 4:
        return False
    if retry[1] > retry[0] and data[retry[0]] == 1:
        # Time(TimeEventFilter(ExecutionTime::Schedule(_))): [2][len][len][1 ...]
        if tag != 2:
            return False
        body = W.field(data, filt[0] + 4, filt[1])
        inner = body and W.field(data, body[0], body[1])
        if not inner or inner[1] - inner[0] < 4:
            return False
        if int.from_bytes(data[inner[0] : inner[0] + 4], "little") != 1:
            return False
    if tag == 3:
        body = W.field(data, filt[0] + 4, filt[1])
        g = body and fields(data, body[0], body[1], 2)
        if not g:
            return False
        # Rust normalizes None to the action's authority and then refuses the
        # value as non-canonical; Some must name the action's authority.
        a = g[1]
        if a[1] == a[0] or data[a[0]] != 1:
            return False
        some = W.field(data, a[0] + 1, a[1])
        if not some or data[some[0] : some[1]] != data[authority[0] : authority[1]]:
            return False
    return True


PORTABLE = set(b"abcdefghijklmnopqrstuvwxyz0123456789-_/:.")
NOT_PORTABLE = (b"..", b"//", b":::", b"/:", b":/", b"/.", b"./", b":.", b".:")


def portable(text):
    """zk.rs open_verify_circuit_id_is_portable, with the 1..=256 byte bound."""
    if not 1 <= len(text) <= 256 or not all(c in PORTABLE for c in text):
        return False
    edge = set(b"abcdefghijklmnopqrstuvwxyz0123456789")
    return text[0] in edge and text[-1] in edge and not any(x in text for x in NOT_PORTABLE)


def string(data, span):
    f = W.field(data, span[0], span[1])
    return None if f is None or f[1] != span[1] else bytes(data[f[0] : f[1]])


def array32(data, span):
    """Option<[u8; 32]> with the generic element-framed array: None, or the 32 bytes."""
    if data[span[0]] == 0:
        return None
    inner = W.field(data, span[0] + 1, span[1])
    return bytes(data[inner[0] + 2 * i + 1] for i in range(32))


def blake2b_hash(raw):
    import hashlib

    h = bytearray(hashlib.blake2b(raw, digest_size=32).digest())
    h[31] |= 1
    return bytes(h)


def proof_attachment(data, start, end):
    """ProofAttachment::structural_error after the structural decode (proof.rs)."""
    f, at = [], start
    while at < end:
        span = W.field(data, at, end)
        f.append(span)
        at = span[1]
    backend = string(data, f[0])
    box = fields(data, f[1][0], f[1][1], 2)
    vk = fields(data, f[2][0], f[2][1], 2)
    if backend is None or box is None or vk is None:
        return False
    if string(data, box[0]) != backend or string(data, vk[0]) != backend:
        return False
    if not portable(backend) or not portable(string(data, vk[1]) or b""):
        return False
    count = int.from_bytes(data[box[1][0] : box[1][0] + 8], "little")
    if count == 0:
        return False
    proof = bytes(data[box[1][0] + 8 : box[1][1]])
    if len(f) > 3:
        c = array32(data, f[3])
        if c is not None and not any(c):
            return False
    if len(f) > 4:
        e = array32(data, f[4])
        if e is not None and (not any(e) or e != blake2b_hash(proof)):
            return False
    if len(f) > 5 and data[f[5][0]] == 1:
        lane = W.field(data, f[5][0] + 1, f[5][1])
        parts = fields(data, lane[0], lane[1], 2)
        witness = W.field(data, parts[1][0] + 4, parts[1][1])
        leaf_proof = fields(data, witness[0], witness[1], 2)
        mp = fields(data, leaf_proof[1][0], leaf_proof[1][1], 2)
        index = int.from_bytes(data[mp[0][0] : mp[0][0] + 4], "little")
        n = int.from_bytes(data[mp[1][0] : mp[1][0] + 8], "little")
        if n == 0 or n > 255:
            return False
        at = mp[1][0] + 8
        for _ in range(n):
            e = W.field(data, at, mp[1][1])
            if data[e[0]] != 1:
                return False
            at = e[1]
        if n < 32 and index >= 1 << n:
            return False
    return True


HASH_WIRE32 = bytes([2, 1, 0, 2, 32, 0, 32])


def hash_wire32(data, start, end):
    """define_hash32_newtype (governance/types.rs): the value is HashWire32 {version: u16,
    declared_len: u16, bytes: [u8; 32]} with version 1 and declared_len 32, whatever the
    schema's tuple([u8; 32]) says."""
    return end - start == 39 and data[start:start + 7] == HASH_WIRE32


# Algorithm tags ordered by Algorithm::as_static_str (iroha_crypto algorithm.rs):
# aigis-sig2-sm3, bls_normal, bls_small, ed25519, gost3410-2012-256-paramset-a..c,
# gost3410-2012-512-paramset-a..b, ml-dsa, ml-dsa-87, secp256k1, sm2.
ALGORITHM_RANK = {12: 0, 2: 1, 3: 2, 0: 3, 5: 4, 6: 5, 7: 6, 8: 7, 9: 8, 4: 9, 11: 10, 1: 11, 10: 12}


def member_key(data, span):
    """(rank, key bytes) of a MultisigMember's PublicKey field payload."""
    r = W.u64(data, span[0], span[1])
    raw = bytes(data[r[1] + 1 : span[1] : 2])
    return ALGORITHM_RANK.get(raw[0], 99), raw[1:]


def multisig_member(data, start, end):
    """canonical_decode::validate_member (account/controller): weight is not zero."""
    f = fields(data, start, end, 2)
    return f is not None and f[1][1] - f[1][0] == 2 and data[f[1][0]] | data[f[1][0] + 1] != 0


def multisig_policy(data, start, end):
    """canonical_decode::validate_policy (account/controller.rs from_serialized): version 1,
    1..=65535 members, threshold >= 1, members strictly ascending by (algorithm name, key
    bytes), and threshold <= the sum of the weights."""
    f = fields(data, start, end, 3)
    if f is None or f[0][1] - f[0][0] != 1 or data[f[0][0]] != 1:
        return False
    threshold = int.from_bytes(data[f[1][0] : f[1][1]], "little")
    r = W.u64(data, f[2][0], f[2][1])
    count, at = r
    if threshold == 0 or not 1 <= count <= 65535:
        return False
    total, previous = 0, None
    for _ in range(count):
        m = W.field(data, at, f[2][1])
        parts = fields(data, m[0], m[1], 2)
        key = member_key(data, parts[0])
        if previous is not None and previous >= key:
            return False
        previous = key
        total += int.from_bytes(data[parts[1][0] : parts[1][1]], "little")
        at = m[1]
    return threshold <= total


def sccp_bytes(limit):
    """impl_sccp_bounded_bytes (sccp/bounded_bytes.rs): struct {bytes: Vec<u8>} checked to
    hold 1..=limit bytes."""
    def check(data, start, end):
        f = fields(data, start, end, 1)
        if f is None:
            return False
        r = W.u64(data, f[0][0], f[0][1])
        return r is not None and 1 <= r[0] <= limit
    return check


SCCP_LIMITS = {"sccp_bytes_4k": 4096, "sccp_bytes_1m": 1 << 20, "sccp_bytes_8m": 8 << 20}


LEAVES = {
    "multisig_policy": lambda v, d, s, e, depth: multisig_policy(d, s, e),
    "multisig_member": lambda v, d, s, e, depth: multisig_member(d, s, e),
    **{name: (lambda f: lambda v, d, s, e, depth: f(d, s, e))(sccp_bytes(n)) for name, n in SCCP_LIMITS.items()},
    "hash_wire32": lambda v, d, s, e, depth: hash_wire32(d, s, e),
    "kaigi_scalar": lambda v, d, s, e, depth: kaigi_scalar(d, s, e),
    "goldilocks48": lambda v, d, s, e, depth: goldilocks48(d, s, e),
    "proof_magic": lambda v, d, s, e, depth: proof_magic(d, s, e),
    "exact12_commitment": lambda v, d, s, e, depth: exact12(d, s, e),
    "manifest_root_cid": lambda v, d, s, e, depth: manifest_root_cid(d, s, e),
    "chain_id": lambda v, d, s, e, depth: chain_id(d, s, e),
    "trigger_action": lambda v, d, s, e, depth: action(d, s, e),
    "proof_attachment": lambda v, d, s, e, depth: proof_attachment(d, s, e),
}


def enc(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def framed_bytes(raw):
    return b"".join(b"\x01" + bytes([b]) for b in raw)


def mutations(name, body, start, end):
    """(label, start, end, replacement) edits of one leaf payload."""
    out = []
    if name == "kaigi_scalar":
        for label, value in (
            ("scalar-zero", 0),
            ("scalar-modulus-1", PASTA_FP - 1),
            ("scalar-modulus", PASTA_FP),
            ("scalar-max", (1 << 256) - 1),
        ):
            out.append((label, start, end, value.to_bytes(32, "little")))
        out.append(("scalar-short", start, end, bytes(31)))
    elif name == "goldilocks48":
        for label, word in (("gl-zero", 0), ("gl-p-1", GOLDILOCKS - 1), ("gl-p", GOLDILOCKS), ("gl-max", (1 << 64) - 1)):
            out.append((label, start, end, word.to_bytes(8, "little") * 6))
        out.append(("gl-last-p", start, end, bytes(40) + GOLDILOCKS.to_bytes(8, "little")))
        out.append(("gl-short", start, end, bytes(47)))
    elif name == "proof_magic":
        out.append(("magic-exact", start, end, PROOF_MAGIC))
        out.append(("magic-flip", start, end, PROOF_MAGIC[:7] + b"\x5b"))
        out.append(("magic-long", start, end, PROOF_MAGIC + b"\x00"))
    elif name == "exact12_commitment":
        out.append(("exact12-exact", start, end, EXACT12))
        out.append(("exact12-flip", start, end, EXACT12[:31] + bytes([EXACT12[31] ^ 1])))
    elif name == "manifest_root_cid":
        digest = bytes(range(1, 33))
        out.append(("cid-valid", start, end, framed_bytes(CID_PREFIX + digest)))
        out.append(("cid-zero-digest", start, end, framed_bytes(CID_PREFIX + bytes(32))))
        for i, label in enumerate(("cid-version", "cid-codec", "cid-multihash", "cid-length")):
            bad = bytearray(CID_PREFIX)
            bad[i] ^= 2
            out.append((label, start, end, framed_bytes(bytes(bad) + digest)))
        out.append(("cid-raw", start, end, CID_PREFIX + digest + bytes(36)))
        wide = bytearray(framed_bytes(CID_PREFIX + digest))
        wide[10] = 2
        out.append(("cid-element-width", start, end, bytes(wide)))
    elif name == "chain_id":
        for label, text in (
            ("chain-valid", b"a.b_c:d-e9"),
            ("chain-128", b"a" * 128),
            ("chain-129", b"a" * 129),
            ("chain-empty", b""),
            ("chain-dot-end", b"abc."),
            ("chain-dash-start", b"-abc"),
            ("chain-space", b"a b"),
            ("chain-slash", b"a/b"),
            ("chain-utf8", "aéb".encode()),
        ):
            inner = enc(len(text)) + text
            out.append((label, start, end, enc(len(inner)) + inner))
        inner = enc(3) + b"abc"
        out.append(("chain-outer-long", start, end, enc(len(inner) + 1) + inner + b"\x00"))
    elif name == "hash_wire32":
        raw = bytes(range(32))
        for label, head in (
            ("hw32-valid", HASH_WIRE32),
            ("hw32-version-0", bytes([2, 0, 0, 2, 32, 0, 32])),
            ("hw32-version-2", bytes([2, 2, 0, 2, 32, 0, 32])),
            ("hw32-version-high", bytes([2, 1, 1, 2, 32, 0, 32])),
            ("hw32-declared-31", bytes([2, 1, 0, 2, 31, 0, 32])),
            ("hw32-declared-high", bytes([2, 1, 0, 2, 32, 1, 32])),
        ):
            out.append((label, start, end, head + raw))
        out.append(("hw32-short", start, end, bytes([2, 1, 0, 2, 32, 0, 31]) + raw[:31]))
        out.append(("hw32-long-u16", start, end, bytes([3, 1, 0, 0, 2, 32, 0, 32]) + raw))
        out.append(("hw32-trailing", start, end, HASH_WIRE32 + raw + b"\x00"))
        out.append(("hw32-bare", start, end, bytes([32]) + raw))
    elif name == "trigger_action":
        out.extend(action_mutations(body, start, end))
    return out


def frame(payload):
    return enc(len(payload)) + payload


def action_mutations(body, start, end):
    f = fields(body, start, end, 6)
    if f is None:
        return []
    parts = [bytes(body[a:b]) for a, b in f]
    authority = parts[2]

    def with_(filt=None, retry=None):
        p = list(parts)
        if filt is not None:
            p[3] = filt
        if retry is not None:
            p[4] = retry
        return b"".join(frame(x) for x in p)

    u32 = lambda n: n.to_bytes(4, "little")
    none = b"\x00"
    some = lambda x: b"\x01" + frame(x)
    retry = some(frame((3).to_bytes(4, "little")) + frame((1000).to_bytes(8, "little")))
    schedule = u32(1) + frame(frame((0).to_bytes(8, "little")) + frame(none))
    time_schedule = u32(2) + frame(frame(schedule))
    time_precommit = u32(2) + frame(frame(u32(0)))
    execute = lambda who: u32(3) + frame(frame(none) + frame(who))
    other = bytearray(authority)
    other[-1] ^= 1
    out = [
        ("action-retry-schedule", start, end, with_(time_schedule, retry)),
        ("action-retry-precommit", start, end, with_(time_precommit, retry)),
        ("action-precommit", start, end, with_(time_precommit, none)),
        ("action-retry-execute", start, end, with_(execute(none), retry)),
        ("action-execute-none", start, end, with_(execute(none), none)),
        ("action-execute-self", start, end, with_(execute(some(authority)), none)),
        ("action-execute-other", start, end, with_(execute(some(bytes(other))), none)),
        ("action-completed", start, end, with_(u32(4) + frame(frame(none) + frame(none)), none)),
    ]
    return out


def proof_mutations(body, start, end):
    """Rebuilt ProofAttachment values around each rule of structural_error."""
    f, at = [], start
    while at < end:
        span = W.field(body, at, end)
        if span is None:
            return []
        f.append(span)
        at = span[1]
    if len(f) < 3:
        return []
    backend = string(body, f[0])
    vk = fields(body, f[2][0], f[2][1], 2)
    box = fields(body, f[1][0], f[1][1], 2)
    if backend is None or vk is None or box is None:
        return []
    name = string(body, vk[1]) or b"vk"
    proof = bytes(body[box[1][0] + 8 : box[1][1]]) or b"\x01"
    text = lambda t: frame(t)
    some32 = lambda raw: b"\x01" + frame(framed_bytes(raw))

    def make(b=backend, pb=None, vb=None, n=name, p=proof, tail=()):
        pb = b if pb is None else pb
        vb = b if vb is None else vb
        pbox = frame(text(pb)) + frame(len(p).to_bytes(8, "little") + p)
        vkid = frame(text(vb)) + frame(text(n))
        return b"".join(frame(x) for x in (text(b), pbox, vkid) + tuple(tail))

    good = blake2b_hash(proof)
    bad = bytearray(good)
    bad[0] ^= 1
    none = b"\x00"
    lane = lambda index, path: b"\x01" + frame(
        frame(frame((0).to_bytes(2, "little")))
        + frame(u32le(0) + frame(frame(frame(bytes(31) + b"\x01")) + frame(
            frame(index.to_bytes(4, "little"))
            + frame(len(path).to_bytes(8, "little") + b"".join(frame(x) for x in path))
        )))
    )
    sib = b"\x01" + frame(bytes(31) + b"\x01")
    cases = [
        ("proof-base", make()),
        ("proof-backend-mismatch", make(pb=backend + b"x")),
        ("proof-vk-backend-mismatch", make(vb=backend + b"x")),
        ("proof-empty-bytes", make(p=b"")),
        ("proof-name-upper", make(n=b"Vk")),
        ("proof-name-dotdot", make(n=b"a..b")),
        ("proof-name-colons", make(n=b"a::b")),
        ("proof-name-triple-colon", make(n=b"a:::b")),
        ("proof-name-slash-dot", make(n=b"a/.b")),
        ("proof-name-edge", make(n=b"a-")),
        ("proof-name-257", make(n=b"a" * 257)),
        ("proof-name-256", make(n=b"a" * 256)),
        ("proof-commitment", make(tail=(some32(bytes(range(32))),))),
        ("proof-commitment-zero", make(tail=(some32(bytes(32)),))),
        ("proof-trailing-none", make(tail=(none,))),
        ("proof-envelope", make(tail=(none, some32(good)))),
        ("proof-envelope-wrong", make(tail=(none, some32(bytes(bad))))),
        ("proof-envelope-zero", make(tail=(none, some32(bytes(32))))),
        ("proof-envelope-trailing-none", make(tail=(none, some32(good), none))),
        ("proof-lane", make(tail=(none, none, lane(1, [sib])))),
        ("proof-lane-index", make(tail=(none, none, lane(2, [sib])))),
        ("proof-lane-empty", make(tail=(none, none, lane(0, [])))),
        ("proof-lane-none-sibling", make(tail=(none, none, lane(0, [none])))),
        ("proof-lane-deep", make(tail=(none, none, lane(5, [sib] * 3)))),
    ]
    return [(label, start, end, value) for label, value in cases]


def u32le(n):
    return n.to_bytes(4, "little")
