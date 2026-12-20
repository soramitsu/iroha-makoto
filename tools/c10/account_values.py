"""Current AccountId commitments passed through the standalone VALUE_ENCODE."""

from hashlib import blake2b, sha256
from struct import pack

from programs import HALT, INPUT, add, literal, load, store, syscall, table, tlv
from values import norito


ACCOUNT = "60e81473aed0a1276f1c5776d0f69c38"
SCHEMA = norito(bytes.fromhex("12010000000000000009050000000407000000"),
                "e2dd09d87565ab3ce3fdea1968812ed3", 2)
PREFIX = "value/account-"

# Rust fixtures/account/id_commitment_vectors.json, canonical_hex.
V1 = bytes.fromhex(
    "0401e8e885793cf8f8c9b48b2c06414ccadc8ca9490abe2fad797c796e0104e17753"
    "6156d6a62d923013882c2307bc486e10")
V5 = bytes.fromhex(
    "0c00b291ae61e5412a137f0f10381d4fb2e2c7c42357d7148425d204c390042ce0d4"
    "d67682b13a50d03649f1ff5a86b7cc92")
V7 = bytes.fromhex(
    "1400c43571be6a78de4d2fc273cc6718008f0d8d55896059944e7ee646c33ac42f2b"
    "05d98e4091debef1a984af56fb1dfed3")

# AccountId parsing is structural. Curve assignment and controller ownership
# are separate checks at ledger admission. In particular N10 can be encoded.
VALID = {
    "single": V1, "multisig": V5, "protocol": V7,
    "unassigned": b"\x04\x06" + V1[2:], "unknown": b"\x04\xff" + V1[2:],
    "zero-single": V1[:2] + bytes(48), "zero-multisig": V5[:2] + bytes(48),
    "zero-protocol": V7[:2] + bytes(48),
}


def fixed(commitment):
    return norito(pack("<Q", len(commitment)) + commitment, ACCOUNT)


def compact(data):
    n = len(data)
    assert n < 16384
    prefix = bytes([n]) if n < 128 else bytes([128 | (n & 127), n >> 7])
    return prefix + data


def invalid_frames():
    # Recompute the CRC and envelope digest on all semantic mutations.
    for label, data in (
        ("empty", b""), ("short", V1[:-1]), ("long", V1 + b"\0"),
        ("extension", b"\x05" + V1[1:]), ("normalization", b"\x06" + V1[1:]),
        ("version", b"\x24" + V1[1:]), ("class", b"\x1c" + V1[1:]),
        ("single-curve", b"\x04\0" + V1[2:]), ("multi-curve", b"\x0c\x01" + V5[2:]),
        ("protocol-curve", b"\x14\x01" + V7[2:]),
    ):
        yield label, fixed(data)

    # Retired AccountController::Single(PublicKey), using the V1 Ed25519 key.
    key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    vector = pack("<Q", 33) + b"".join(bytes([1, b]) for b in b"\0" + key)
    yield "retired-controller", norito(bytes(4) + compact(vector), ACCOUNT, 2)
    yield "bare", V1
    yield "missing-length", norito(V1, ACCOUNT)
    yield "truncated", norito(pack("<Q", 50) + V1[:-1], ACCOUNT)
    yield "compact", norito(compact(V1), ACCOUNT, 2)
    yield "compact-length", norito(compact(V1), ACCOUNT)
    yield "compact-flags", norito(pack("<Q", 50) + V1, ACCOUNT, 2)
    for label, index in (("magic", 0), ("schema", 6), ("size", 23), ("crc", 31), ("flags", 39)):
        frame = bytearray(fixed(V1))
        frame[index] ^= 1
        yield label, bytes(frame)


def account_values(case):
    def emit(label, data, *after, gas=100_000, tag=1, op=0x10050):
        prefix = table((0, tlv(SCHEMA, 9)), (0, tlv(data, tag)))
        # An owned one-word HEAP table points at the AccountId literal.
        case(PREFIX + label, syscall(0xf0), add(11, 10, 0), literal(13, 1), store(13, 11),
             literal(10), syscall(op), *after, HALT,
             regs={10: 8, 12: 1}, gas=gas, prefix=prefix)

    for label, commitment in VALID.items():
        data = fixed(commitment)
        emit(label, data)
        # Read the entire 275-byte Blob into r11 onward in two executions.
        for offset, words in ((0, 18), (144, 17)):
            emit(f"{label}-read-{offset}", data,
                 *(load(11 + i, 10, offset + 8 * i) for i in range(words)))
    # VALUE_TO_STRING refuses the AccountId schema before visiting the table.
    for label in ("single", "multisig", "protocol"):
        emit(label + "-text", fixed(VALID[label]), op=0x10053)
    for label, data in invalid_frames():
        emit(label, data)
    emit("tag", fixed(V1), tag=6)
    for gas in (13, 14, 17, 18, 368, 369, 603, 604, 605, 606):
        emit(f"gas-{gas}", fixed(V1), gas=gas)
    malformed = dict(invalid_frames())
    for label, cost in (("truncated", 368), ("single-curve", 369), ("retired-controller", 390)):
        for gas in (cost - 1, cost):
            emit(f"{label}-gas-{gas}", malformed[label], gas=gas)


def expected_blob(commitment):
    # Independent EntrypointReturnRecordV1 with one Pointer atom.
    digest = bytearray(blake2b(b"KOTODAMA_ENTRYPOINT_RETURN_SCHEMA_V1\0" + SCHEMA,
                               digest_size=32).digest())
    digest[-1] |= 1
    account = tlv(fixed(commitment), 1)
    atom = pack("<I", 2) + compact(pack("<Q", len(account)) + account)
    body = compact(digest) + compact(pack("<Q", 1) + compact(atom))
    label = b"iroha_data_model::smart_contract::entrypoint::EntrypointReturnRecordV1"
    schema_id = sha256(b"norito:v1:type-name\0" + label).hexdigest()[:32]
    return tlv(norito(body, schema_id, 2), 6)


def check_account_values(rows):
    def check(label, status, remaining):
        row = rows[PREFIX + label]
        if row[0] != status or row[2] != remaining or row[14] != (INPUT if not status else 32):
            raise SystemExit(f"unexpected AccountId {label} result {row}")
        return row

    for label, commitment in VALID.items():
        check(label, 0, 99_395)
        first = check(f"{label}-read-0", 0, 99_341)
        second = check(f"{label}-read-144", 0, 99_344)
        actual = pack("<35Q", *first[15:33], *second[15:32])
        if actual != expected_blob(commitment) + bytes(5):
            raise SystemExit(f"unexpected AccountId Blob for {label}")
    for label, data in invalid_frames():
        check(label, 15, 100_000 - 271 - len(data))
    for label in ("single", "multisig", "protocol"):
        check(label + "-text", 15, 99_891)
    check("tag", 14, 99_768)
    for gas in (13, 14, 17, 18, 368, 369, 603, 604):
        check(f"gas-{gas}", 2, gas - 13 if gas < 18 else 0)
    for gas in (605, 606):
        check(f"gas-{gas}", 0, gas - 605)
    for label, cost in (("truncated", 368), ("single-curve", 369), ("retired-controller", 390)):
        check(f"{label}-gas-{cost - 1}", 2, 0)
        check(f"{label}-gas-{cost}", 15, 0)
