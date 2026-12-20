"""Public C10 value calls run by standalone DefaultHost through ordinary SCALLs."""

from struct import pack

from programs import HALT, HEAP, MAX, SIGN, add, literal, load, syscall, table, tlv


def norito(body, schema, flags=0):
    """An uncompressed Norito frame with a CRC-64/XZ over the exact body."""
    crc = MAX
    for byte in body:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xC96C5795D7870F42 if crc & 1 else 0)
    return pack("<6s16sBQQB", b"NRT0", bytes.fromhex(schema), 0, len(body), crc ^ MAX, flags) + body


def number(tag, value, scale=0):
    schemas = {
        16: "e4769984c81ce0e8b678f2eb06274ee3",  # Quantity
        17: "07c039457363b9e1d36bbd31d93dec4a",  # Int
        18: "ba2ffed52e4d8ee16f17efefe1828524",  # Decimal
    }
    # Minimal signed little-endian bytes. The zero mantissa has an empty encoding.
    bits = (value if value >= 0 else ~value).bit_length()
    data = value.to_bytes((bits + 8) // 8, "little", signed=True) if value else b""
    body = pack("<I", len(data)) + data
    if tag != 17:
        body += bytes([scale])
    return tlv(norito(body, schemas[tag]), tag)


def read_result(words):
    # Expose the complete short result envelope through the batch register transcript.
    return tuple(load(17 + i, 10, 8 * i) for i in range(words))


def values(case):
    def emit(name, op, *inputs, setup=(), after=(), regs=None, gas=100_000):
        prefix = table(*((0, value) for value in inputs)) if inputs else b""
        args = (literal(10 + i, i) for i in range(len(inputs)))
        case("value/" + name, *args, *setup, syscall(op), *after, HALT,
             prefix=prefix, regs=regs, gas=gas)

    transport(emit)
    signatures(emit)
    codecs(emit)
    json_getters(emit)
    integers(emit)
    scaled(emit)


def transport(emit):
    wrap, unwrap, equal = 0x5d, 0x5e, 0x5f
    normalize, concat, utf8 = 0x10028, 0x10051, 0x10052
    abc = tlv(b"abc")
    norito_abc = tlv(b"abc", 9)
    publish = syscall(0xe0)
    for name, op in (("wrap", wrap), ("unwrap", unwrap), ("equal", equal),
                     ("normalize", normalize), ("concat", concat), ("utf8", utf8)):
        emit(name + "-null", op)
        emit(name + "-unallocated", op, regs={10: HEAP})
    emit("wrap-read", wrap, abc, after=read_result(11))
    emit("wrap-invalid-int", wrap, tlv(b"bad", 17))
    emit("wrap-unwrap", wrap, abc, after=(syscall(unwrap), *read_result(6)), regs={11: 6})
    emit("wrap-int-unwrap", wrap, number(17, -129),
         after=(syscall(unwrap), syscall(0x10102)))
    for selector in (0, 6, 9, 17, 0xffff, 0x10000):
        if selector:
            emit(f"unwrap-null-{selector}", unwrap, regs={11: selector})
        emit(f"unwrap-type-{selector}", unwrap, tlv(abc, 9), regs={11: selector})
    emit("unwrap-wrong-tag", unwrap, abc)
    emit("unwrap-truncated", unwrap, tlv(abc[:-1], 9))
    emit("unwrap-bad-digest", unwrap, tlv(abc[:-1] + bytes([abc[-1] ^ 1]), 9))
    emit("unwrap-trailing", unwrap, tlv(abc + b"!", 9))
    emit("unwrap-invalid-decimal", unwrap, tlv(tlv(b"bad", 18), 9))
    emit("equal-left-null", equal, abc, setup=(add(11, 10, 0), add(10, 0, 0)))
    emit("equal-right-null", equal, abc)
    emit("equal-aliased", equal, abc, setup=(add(11, 10, 0),))
    emit("equal-separate", equal, abc, abc)
    emit("equal-mixed-regions", equal, abc, abc, setup=(publish,))
    emit("equal-type", equal, abc, norito_abc)
    emit("equal-length", equal, abc, tlv(b"abcd"))
    emit("equal-payload", equal, abc, tlv(b"abd"))
    emit("normalize-blob", normalize, abc, after=read_result(6))
    emit("normalize-norito", normalize, norito_abc, after=read_result(6))
    emit("normalize-other-tag", normalize, tlv(b"abc", 4))
    emit("concat-empty", concat, tlv(b""), abc, after=read_result(6))
    emit("concat-read", concat, abc, tlv(b"def"), after=read_result(6))
    emit("concat-mixed-regions", concat, abc, tlv(b"def"), setup=(publish,), after=read_result(6))
    emit("concat-aliased", concat, abc, setup=(add(11, 10, 0),), after=read_result(6))
    emit("concat-wrong-tag", concat, abc, norito_abc)
    emit("concat-null-right", concat, abc)
    emit("utf8-wrong-tag", utf8, norito_abc)
    for name, payload in (("empty", b""), ("nul", b"a\0b"), ("unicode", "漢🌱".encode()),
                          ("overlong", b"\xc0\x80"), ("surrogate", b"\xed\xa0\x80"),
                          ("truncated", b"\xf0\x90\x80"), ("invalid", b"\xff")):
        emit("utf8-" + name, utf8, tlv(payload))
    emit("utf8-published", utf8, abc, setup=(publish,))
    # Exact gas includes one LDLIT per operand and the SCALL base price.
    for name, op, inputs, cost in (
        ("wrap", wrap, (abc,), 64), ("unwrap", unwrap, (tlv(abc, 9),), 64),
        ("equal", equal, (abc, abc), 29), ("normalize", normalize, (abc,), 25),
        ("concat", concat, (abc, abc), 51), ("utf8", utf8, (abc,), 41),
    ):
        for gas in (cost - 1, cost):
            emit(f"{name}-gas-{gas}", op, *inputs, gas=gas)


def signatures(emit):
    # RFC 8032 section 7.1, tests 1 and 2. The invalid case pairs the second
    # signature with the first message without changing any envelope bytes.
    key1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    key2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    first = (tlv(b""), tlv(sig1), tlv(key1))
    second = (tlv(b"r"), tlv(sig2), tlv(key2))
    emit("rfc8032-1", 0xfc, *first, regs={13: 1})
    emit("rfc8032-2", 0xfc, *second, regs={13: 1})
    emit("rfc8032-published", 0xfc, *second, regs={13: 1}, setup=(syscall(0xe0),))
    emit("signature-mismatch", 0xfc, first[0], *second[1:], regs={13: 1})
    emit("signature-unknown-scheme", 0xfc, *second, regs={13: 257})
    emit("signature-wrong-tag", 0xfc, tlv(b"r", 9), *second[1:], regs={13: 1})
    emit("signature-null-key", 0xfc, *second[:2], regs={13: 1})
    for gas in (168, 169):
        emit(f"signature-gas-{gas}", 0xfc, *second, regs={13: 1}, gas=gas)


def codecs(emit):
    # The standalone DefaultHost quotes these codecs but has no implementation.
    # Even a canonical payload must reach NotImplemented after the reservation.
    obj = norito(b"\x03\x02{}", "db404a728cd8c93f7e44a888133f6719", 2)
    name = norito(b"\x03abc", "b73a6bf4d29e5b67bc7360d7dc5ea5b9", 2)
    for label, op, payload, tag in (("json-encode", 0x57, obj, 4),
                                    ("json-decode", 0x58, obj, 9),
                                    ("name-decode", 0x5c, name, 9)):
        emit(label, op, tlv(payload, tag))
        emit(label + "-null", op)
        emit(label + "-wrong-tag", op, tlv(payload))
        reservation = 6 + 65552 + len(payload)
        emit(label + "-short-gas", op, tlv(payload, tag), gas=reservation - 1)
        emit(label + "-exact-gas", op, tlv(payload, tag), gas=reservation)
    emit("json-object", 0x81)
    emit("json-object-short-gas", 0x81, gas=65556)
    emit("json-object-exact-gas", 0x81, gas=65557)


def integers(emit):
    def integer(value):
        return number(17, value)

    ops = ("to-i64 to-u64 neg add sub mul div rem eq ne lt le gt ge wrap-neg wrap-add "
           "wrap-sub wrap-mul isqrt abs min max div-ceil gcd mean").split()
    for op, name in enumerate(ops, 0x10102):
        unary = op in (0x10102, 0x10103, 0x10104, 0x10110, 0x10114, 0x10115)
        left = 81 if op in (0x10103, 0x10114) else -37
        inputs = (integer(left),) if unary else (integer(left), integer(8))
        scalar = op <= 0x10103 or 0x1010a <= op <= 0x1010f
        emit("int-" + name, op, *inputs, after=() if scalar else read_result(11))
        emit("int-" + name + "-bad-operand", op, *inputs[:-1], tlv(b"123"))

    emit("int-signed-min", 0x10102, integer(-SIGN))
    emit("int-unsigned-max", 0x10103, integer(MAX))
    emit("int-narrow-status", 0x10102, integer(SIGN), regs={14: 1})
    emit("int-negative-status", 0x10103, integer(-1), regs={14: 1})
    emit("int-divide-zero", 0x10108, integer(7), integer(0))
    emit("int-divide-status", 0x10108, integer(7), integer(0), regs={14: 1})
    emit("int-overflow-status", 0x10105, integer((1 << 511) - 1), integer(1), regs={14: 1})
    emit("int-add-read", 0x10105, integer(-128), integer(-1), after=(syscall(0x10102),))
    emit("int-add-constructed", 0x10105, setup=(
        add(10, 0, -37), syscall(0x10100), add(9, 10, 0),
        add(10, 0, 8), syscall(0x10101), add(11, 10, 0), add(10, 9, 0),
    ), after=(syscall(0x10102),))
    for gas in (6, 7, 100, 400, 700, 902, 903):
        emit(f"int-add-gas-{gas}", 0x10105, integer(20), integer(8), gas=gas)


def scaled(emit):
    def decimal(value, scale=0):
        return number(18, value, scale)

    def quantity(value, scale=0):
        return number(16, value, scale)

    scale = number(17, 2)
    # Each row gives the nominal operand kinds and any extra ABI registers.
    # Exact division uses a terminating quotient. Rounded division uses 1/3.
    decimal_ops = (
        ("from-int", [number(17, -37)], {}),
        ("neg", [decimal(-37, 1)], {}),
        ("add", [decimal(199, 2), decimal(1, 2)], {}),
        ("sub", [decimal(-37, 1), decimal(2)], {}),
        ("mul", [decimal(-37, 1), decimal(25, 1)], {}),
        ("div-exact", [decimal(7), decimal(8)], {}),
        ("div-round", [decimal(1), decimal(3), scale], {13: 4}),
        *((op, [decimal(37, 1), decimal(2)], {}) for op in ("eq", "ne", "lt", "le", "gt", "ge")),
        ("to-int-exact", [decimal(-5)], {}),
        ("to-int-trunc", [decimal(-37, 1)], {}),
        ("to-int-round", [decimal(25, 1)], {13: 4}),
        ("mul-div-round", [decimal(3), decimal(5), decimal(7), scale], {14: 4}),
    )
    quantity_ops = (
        ("from-int", [number(17, 37)], {}),
        ("from-decimal", [decimal(37, 1)], {}),
        ("to-decimal", [quantity(37, 1)], {}),
        ("add", [quantity(37, 1), quantity(2)], {}),
        ("sub", [quantity(37, 1), quantity(2)], {}),
        ("mul", [quantity(37, 1), decimal(25, 1)], {}),
        ("div-exact", [quantity(7), decimal(8)], {}),
        ("div-round", [quantity(1), decimal(3), scale], {13: 4}),
        ("ratio-exact", [quantity(7), quantity(8)], {}),
        ("ratio-round", [quantity(1), quantity(3), scale], {13: 4}),
        *((op, [quantity(37, 1), quantity(2)], {}) for op in ("eq", "ne", "lt", "le", "gt", "ge")),
        ("mul-div-round", [quantity(3), decimal(5), decimal(7), scale], {14: 4}),
    )
    for kind, start, ops in (("decimal", 0x10120, decimal_ops), ("quantity", 0x10140, quantity_ops)):
        for op, (name, inputs, regs) in enumerate(ops, start):
            comparison = 0x10127 <= op <= 0x1012c or 0x1014a <= op <= 0x1014f
            emit(f"{kind}-{name}", op, *inputs, regs=regs,
                 after=() if comparison else read_result(11))
            emit(f"{kind}-{name}-bad-operand", op, *inputs[:-1], tlv(b"12"), regs=regs)

    # NumericFaultV1 tags in ABI order. Check the paid trap and, where
    # the controls themselves are valid, the recoverable status path.
    one = number(17, 1)
    faults = (
        (0x10105, (number(17, (1 << 511) - 1), one), {}),
        (0x10124, (decimal(1, 28), decimal(1, 1)), {}),
        (0x10108, (one, number(17, 0)), {}),
        (0x10125, (decimal(1), decimal(3)), {}),
        (0x10125, (decimal(1, 28), decimal(2)), {}),
        (0x10126, (decimal(1), decimal(3), number(17, 29)), {13: 4}),
        (0x1012d, (decimal(1, 1),), {}),
        (0x10140, (number(17, -1),), {}),
        (0x10144, (quantity(1), quantity(2)), {}),
        (0x10126, (decimal(1), decimal(3), scale), {13: 255}),
        (0x10105, (one, one), {14: 2}),
        (0x10105, (one, one), {12: 1}),
        (0x10114, (number(17, -1),), {}),
    )
    for tag, (op, operands, registers) in enumerate(faults, 1):
        emit(f"numeric-trap-{tag}", op, *operands, regs=registers)
        if tag not in (10, 11, 12):
            emit(f"numeric-recover-{tag}", op, *operands, regs={**registers, 14: 1})

    emit("decimal-divide-zero", 0x10125, decimal(2), decimal(0))
    emit("decimal-inexact-status", 0x10125, decimal(1), decimal(3), regs={14: 1})
    emit("decimal-scale-status", 0x10124, decimal(1, 28), decimal(1, 1), regs={14: 1})
    emit("quantity-divide-zero", 0x10146, quantity(2), decimal(0))
    emit("quantity-ratio-zero", 0x10148, quantity(2), quantity(0))
    emit("quantity-negative-status", 0x10140, number(17, -1), regs={14: 1})
    emit("quantity-underflow-status", 0x10144, quantity(2), quantity(3), regs={14: 1})
    for tag, op, label in ((18, 0x10122, "decimal"), (16, 0x10143, "quantity")):
        emit(label + "-add-short-gas", op, number(tag, 2), number(tag, 3), gas=700)
        emit(label + "-noncanonical", op, number(tag, 10, 1), number(tag, 2))


def json_getters(emit):
    def compact(data):
        size = len(data)
        assert size < 16384
        if size < 128:
            return bytes([size]) + data
        return bytes([128 | (size & 127), size >> 7]) + data

    def document(text):
        body = compact(compact(text.encode()))
        return tlv(norito(body, "db404a728cd8c93f7e44a888133f6719", 2), 4)

    key = tlv(norito(compact(b"a"), "b73a6bf4d29e5b67bc7360d7dc5ea5b9", 2), 3)
    # The public address is V1 from Rust fixtures/account/id_commitment_vectors.json.
    account = "soraQｺK1ｽevヰhﾄヰKｱCﾀpFﾊsｾW3mヱSPJﾚqｦﾖｾB2ﾉｿWeﾔﾊhpﾒfQqﾓｷScｺｽｶdﾜﾖｽﾇﾂYQFBX1"
    # Read both words of the compiler-owned Option<T>. Active pointer getters
    # also load the complete returned TLV while preserving the host registers.
    option = (load(5, 10), load(6, 10, 8))
    destinations = (*range(1, 5), *range(17, 31))
    result = tuple(load(reg, 6, i * 8) for i, reg in enumerate(destinations))
    for kind, op, value in (
        ("json", 0x79, '{"x":[1,2]}'),
        ("name", 0x7a, '"abc"'),
        ("account", 0x7b, f'"{account}"'),
        ("nft", 0x7c, '"fox$birds.red"'),
        ("blob", 0x7d, '"0xa5ff"'),
        ("asset", 0x80, '"6pEP9RjNoZ7beWkT3pLfKoM1dyfi"'),
        ("int", 0x10160, '"-123"'),
        ("decimal", 0x10161, '"-5.25"'),
        ("quantity", 0x10162, '"0.01"'),
        ("string", 0x10166, '"漢🌱"'),
        ("bool", 0x10167, 'true'),
    ):
        label = "json-get-" + kind
        obj = document('{"a":' + value + '}')
        after = option if kind == "bool" else option + result
        emit(label, op, obj, key, after=after, gas=2_000_000)
        emit(label + "-missing", op, document('{}'), key, after=option, gas=2_000_000)
        emit(label + "-bad-key", op, obj, tlv(b"a"), gas=2_000_000)
        bad = '[]' if kind == "json" else '{"a":null}'
        emit(label + "-invalid", op, document(bad), key, gas=2_000_000)
        # The option needs 16 heap bytes. A JSON subtree can consume a full
        # 1 MiB TLV. Other getter outputs are bounded by the INPUT region.
        reservation = 7 + 32 + len(obj) + len(key) - 2 * 39
        reservation += 1048537 if kind == "json" else 65536
        emit(label + "-short-gas", op, obj, key, gas=reservation - 1)
        emit(label + "-exact-gas", op, obj, key, gas=reservation)
    emit("json-get-false", 0x10167, document('{"a":false}'), key, after=option)
    emit("json-get-numeric-word", 0x10160, document('{"a":123}'), key)
    emit("json-get-quantity-negative", 0x10162, document('{"a":"-1"}'), key)
    emit("json-get-blob-uppercase", 0x7d, document('{"a":"0xAf"}'), key)
    emit("json-get-int-read", 0x10160, document('{"a":"-123"}'), key,
         after=(*option, add(10, 6, 0), add(11, 0, 0), syscall(0x10102)))

    # V5 and V7 cover the other two commitment classes. The V1 checksum is
    # independent of the chain discriminator, so check the prefix separately.
    multisig = "soraｶqQｺmJﾊVｼｸﾒxPwﾎmceｴｼ43ｹ1gWﾚdﾄXｦjｾizﾚﾉ2jﾀMzNFPﾓﾂBﾆkｶTXUseAUヱ694ABA"
    protocol = "sora2FAkNjｱｱﾏaﾒ1mA5ﾉﾁヰ4eGﾊwpﾚﾊEuﾉｼｷcﾉCkﾃｿﾈﾌvvRﾇtﾈﾐfﾐヱ3ﾛTS3ﾆｵV1ヰﾎHWDX8Q"
    for label, address in (("multisig", multisig), ("protocol", protocol)):
        emit("json-get-account-" + label, 0x7b, document('{"a":"' + address + '"}'),
             key, after=option + result)
    for label, address in (("network", "test" + account[4:]), ("checksum", account[:-1] + "2"),
                           ("leading-zero", "sora1" + account[4:]), ("truncated", account[:-1]),
                           ("retired", "sorauﾛ1NkﾍﾒRAﾌﾎzLsﾉaPg53ﾊﾐp6SﾏﾅﾏcgNJsﾇzkjﾃUｽAﾗMUUXV1")):
        emit("json-get-account-" + label, 0x7b, document('{"a":"' + address + '"}'), key)

    # Standalone setters stop at NotImplemented once the full quote succeeds.
    commitment = bytes.fromhex(
        "0401e8e885793cf8f8c9b48b2c06414ccadc8ca9490abe2fad797c796e0104e17753"
        "6156d6a62d923013882c2307bc486e10")
    account_id = tlv(norito(pack("<Q", 50) + commitment, "60e81473aed0a1276f1c5776d0f69c38"), 1)
    obj = document('{}')
    for label, op, inputs, regs, extra in (
        ("json-set-i64", 0x82, (obj, key), {12: 123}, 8),
        ("json-set-account", 0x83, (obj, key, account_id), {}, len(account_id) - 39),
    ):
        reservation = len(inputs) + 5 + 16 + len(obj) + len(key) - 2 * 39 + extra + 65536
        emit(label + "-null", op)
        emit(label + "-short-gas", op, *inputs, regs=regs, gas=reservation - 1)
        emit(label + "-exact-gas", op, *inputs, regs=regs, gas=reservation)
    emit("json-set-account-wrong-tag", 0x83, obj, key, tlv(b"x"))
