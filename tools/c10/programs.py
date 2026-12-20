"""Deterministic standalone C10 programs for the Rust and Makoto batch runners."""
from hashlib import blake2b
from struct import pack

# Compare these two complete fixed headers with ProgramMetadata on regeneration.
HEADERS = tuple(bytes.fromhex("49564d00010100000000000000000001" + digest) for digest in (
    "53704f53d8ca5eef21077f3f678b89dcd3d248a7ad25eb5e33514743dcd72ca5",
    "1f351d6530e7ae18c79f000a677539d081b365d9d733122b1283f89f657f8f47",
))
MAX = (1 << 64) - 1
SIGN = 1 << 63
HEAP, INPUT, OUTPUT, STACK = 0x100000, 0x200000, 0x210000, 0x300000
HALT = 0x49000000


def rr(op, dst, lhs, rhs):
    return op << 24 | dst << 19 | lhs << 14 | rhs << 9


def ri(op, dst, base, offset):
    return op << 24 | dst << 19 | base << 14 | (offset & 0x3fff)


def add(dst, base, imm):
    return ri(0x20, dst, base, imm)


def load(dst, base, offset=0):
    return ri(0x30, dst, base, offset)


def store(src, base, offset=0):
    return ri(0x31, src, base, offset)


def literal(dst, index=0, op=0x34):
    return op << 24 | dst << 19 | index


def jump(offset, op=0x4a):
    return op << 24 | (offset & 0xffffff)


def jal(dst, offset):
    return 0x46000000 | dst << 19 | (offset & 0x7ffff)


def syscall(number):
    return 0x60000000 | number


def tlv(payload, tag=6):
    digest = bytearray(blake2b(payload, digest_size=32).digest())
    digest[-1] |= 1
    return pack(">HBI", tag, 1, len(payload)) + payload + digest


def table(*entries):
    data = bytearray()
    descriptors = bytearray()
    for kind, value in entries:
        offset = 16 + 8 * len(entries) + len(data)
        descriptors += pack("<Q", kind << 56 | offset)
        data += value
    pad = -len(data) % 4
    return pack("<4sIII", b"LTLB", len(entries), pad, len(data)) + descriptors + data + bytes(pad)


def frame(profile, gas, cap, registers, image):
    regs = [0] * 32
    for index, value in registers.items():
        assert 0 < index < 31
        regs[index] = value & MAX
    return pack("<36Q", 35 * 8 + len(image), profile, gas, cap, *regs) + image


def programs(values_only=False, host_only=False):
    cases = {}

    def case(name, *words, regs=None, profile=0, gas=100, cap=0, zk=0, prefix=b"", image=None):
        if image is None:
            header = bytearray(HEADERS[profile])
            if zk:
                header[6:15] = pack("<BQ", 1, zk)
            image = header + prefix + pack(f"<{len(words)}I", *words)
        assert name not in cases, name
        cases[name] = frame(profile, gas, cap, regs or {}, image)

    if host_only:
        from host import host as additional_host
        additional_host(case)
        return cases
    if values_only:
        from account_values import account_values
        from values import values
        values(case)
        account_values(case)
        return cases
    admission(case)
    arithmetic(case)
    control(case)
    budgets(case)
    memory(case)
    literals(case)
    host(case)
    return cases


def host(case):
    def call(name, *words, value=0, gas=100_000, **kw):
        case("host/" + name, *words, HALT, regs={10: value}, gas=gas, **kw)

    alloc, grow, commit = map(syscall, (0xf0, 0xf5, 0xfe))
    length, publish, sha = map(syscall, (0x77, 0xe0, 0x96))
    for name, number in (("debug-print", 0), ("exit", 1), ("abort", 2), ("unknown", 0xffffff),
                         ("time", 0xa8), ("height", 0x10021), ("block-time", 0x10022)):
        call(name, syscall(number), add(20, 0, 777), value=123)
    for name, op in (("alloc", alloc), ("grow", grow)):
        for size in (0, 1, 8, 4096, 1 << 20, (1 << 20) + 1):
            call(f"{name}-{size}", op, value=size, gas=10_000_000)
        call(f"{name}-no-gas", op, value=512, gas=1)
    call("alloc-twice", alloc, add(20, 10, 0), add(10, 0, 9), alloc, value=1)
    call("alloc-store", alloc, add(5, 0, 86), store(5, 10), load(6, 10), value=8)
    call("grow-alloc", grow, add(20, 10, 0), add(10, 0, 7), alloc, value=4096)
    call("commit-empty", commit)
    call("commit-twice", store(10, 10), commit, commit, value=OUTPUT)
    call("commit-gap", store(10, 10, 8), commit, value=OUTPUT)
    for name, op, value, cost in (("alloc", alloc, 8, 7), ("commit", commit, 0, 21),
                                  ("exit", syscall(1), 123, 21), ("abort", syscall(2), 123, 21),
                                  ("int", syscall(0x10100), 1, 571)):
        for gas in (cost - 1, cost):
            call(f"{name}-budget-{gas}", op, value=value, gas=gas)
    for name, op in (("i64", syscall(0x10100)), ("u64", syscall(0x10101))):
        for number in (0, 1, 127, 128, SIGN - 1, SIGN, MAX):
            call(f"{name}-{number}", op, value=number)
        call(f"{name}-len", op, add(20, 10, 0), length, value=MAX)
        call(f"{name}-read", op, *(load(18 + i, 10, 8 * i) for i in range(12)), value=SIGN)
        call(f"{name}-no-gas", op, value=MAX, gas=1)
    for name, op in (("length", length), ("publish", publish), ("sha", sha)):
        call(f"{name}-null", op)
        call(f"{name}-heap", op, value=HEAP)
        call(f"{name}-bad", op, value=MAX)
        call(f"{name}-literal", literal(10), op, prefix=table((0, tlv(b"abc"))))
    hashes = {"sm3": 0x90, "sha256": 0x96, "sha3": 0x97, "blake2b": 0x98,
              "keccak": 0x99, "iroha": 0x9a}
    for size in (0, 3, 64, 129):
        blob = table((0, tlv(bytes(range(size)))))
        call(f"publish-length-{size}", literal(10), publish, add(19, 10, 0), length, prefix=blob)
        for name, number in hashes.items():
            call(f"{name}-read-{size}", literal(10), publish, syscall(number),
                 *(load(20 + i, 10, 8 * i) for i in range(9)), prefix=blob)
    for name, number in hashes.items():
        call(f"{name}-wrong-tag", literal(10), publish, syscall(number),
             prefix=table((0, tlv(b"abc", 9))))
    call("carrier-alloc", alloc, value=8, profile=1)
    call("carrier-publish", literal(10), publish, prefix=table((0, tlv(b"abc", 9))), profile=1)
    call("carrier-length", length, profile=1)


def admission(case):
    halt = pack("<I", HALT)
    for profile in (0, 1):
        header = HEADERS[profile]
        case(f"admit/{profile}-halt", HALT, profile=profile)
        case(f"admit/{profile}-wrong-policy", HALT, profile=profile,
             image=HEADERS[1 - profile] + halt)
        for label, offset, byte in (
            ("magic", 0, 0), ("major", 4, 2), ("minor", 5, 0), ("mode", 6, 2),
            ("zk-no-cycles", 6, 1), ("cycles-no-zk", 7, 2), ("abi", 15, 0),
            ("hash-first", 16, 0), ("hash-last", 47, 0),
        ):
            changed = bytearray(header + halt)
            changed[offset] = byte
            case(f"admit/{profile}-{label}", profile=profile, image=changed)
        for magic in (b"CNTR", b"DBG1", b"LTLB"):
            case(f"admit/{profile}-truncated-{magic.decode()}", HALT, prefix=magic, profile=profile)
    valid = HEADERS[0] + halt
    for cut in (0, 1, 4, 15, 16, 47, 48, 49, 50, 51):
        case(f"admit/truncated-{cut}", image=valid[:cut])
    for label, word in (
        ("unknown", 0xff000000), ("zero", 0), ("obsolete", 0x47000000),
        ("register3", rr(1, 3, 2, 1) | 1), ("register2", rr(0x0c, 3, 2, 1)),
        ("rotate", ri(0x25, 3, 2, 64)), ("literal", literal(2) | 0x10000),
        ("halt", HALT | 1), ("scall", syscall(0xffffff)),
    ):
        case(f"admit/invalid-{label}", word, HALT)
        case(f"admit/dead-{label}", HALT, word)
    case("admit/image-limit", image=HEADERS[0] + halt * (0x100000 // 4))


def arithmetic(case):
    names = (
        "add sub and or xor sll srl sra slt sltu cmov not neg seq sne mul mulh mulhu mulhsu "
        "div divu rem remu rotl rotr popcnt clz ctz isqrt min max addi andi ori xori cmovi "
        "rotli rotri abs div-ceil gcd mean"
    ).split()
    for op, name in enumerate(names, 1):
        unary = op in (0x0c, 0x0d, 0x1a, 0x1b, 0x1c, 0x1d, 0x27)
        immediate = 0x20 <= op <= 0x26
        rotate = op in (0x25, 0x26)
        pairs = [(81, 9), (0, 0), (-7, 3), (SIGN, MAX), (SIGN - 1, 1),
                 (MAX, MAX), (0x89abcdef01234567, 64), (SIGN, 1)]
        if immediate:
            pairs = [(1, 3), (0, 0), (-7, 63), (SIGN, 1), (MAX, 32)]
            if not rotate:
                pairs += [(SIGN, -8192), (MAX, -1), (SIGN - 1, 8191)]
        for index, (a, b) in enumerate(pairs):
            dst = 8 if index == 2 else 9 if index == 5 else 30
            word = ri(op, dst, 8, b) if immediate else rr(op, dst, 8, 0 if unary else 9)
            case(f"arith/{name}-{index}", word, HALT, regs={8: a, 9: b, 30: 0x1234})
    case("arith/discard-destination", add(0, 0, 42), add(1, 0, -1), HALT)
    case("arith/discard-trap", rr(0x14, 0, 1, 0), HALT, regs={1: 9})
    case("arith/discard-overflow", add(0, 1, 1), HALT, regs={1: SIGN - 1})
    case("arith/all-registers", *(add(i, i, 1) for i in range(1, 31)), HALT,
         regs={i: 1000 * i for i in range(1, 31)})
    case("arith/prior-state", add(1, 0, 9), rr(0x15, 2, 1, 0), add(1, 0, 1), HALT)


def control(case):
    for op, name in enumerate(("beq", "bne", "blt", "bge", "bltu", "bgeu"), 0x40):
        for index, (a, b) in enumerate(((3, 3), (-1, 1), (1, -1), (SIGN, SIGN - 1))):
            case(f"control/{name}-{index}", ri(op, 3, 4, 2), add(5, 0, 7), HALT,
                 regs={3: a, 4: b})
    case("control/branch-back", add(3, 3, -1), ri(0x41, 3, 0, -1), HALT, regs={3: 4})
    case("control/branch-self", ri(0x40, 3, 3, 0), HALT, gas=14)
    case("control/jump-forward", jump(2), add(7, 0, 77), HALT)
    case("control/jump-back", jump(2), HALT, jump(-1))
    case("control/link-zero", jal(0, 2), add(7, 0, 77), HALT)
    case("control/link-call", jal(8, 2), HALT, add(4, 0, 1), ri(0x48, 7, 8, 0))
    case("control/link-back", jump(2), HALT, jal(30, -1))
    case("control/short-link", jump(2, 0x4b), HALT, add(4, 0, 2), ri(0x48, 0, 1, 0))
    case("control/short-link-back", jump(2), HALT, jump(-1, 0x4b))
    case("control/short-link-loop", jump(0, 0x4b), HALT, gas=180)
    for target, offset in ((4, 4), (12, -4), (8, 3), (MAX, 9), (0, -4), (16, 0)):
        case(f"control/indirect-{target}-{offset}", ri(0x48, 6, 6, offset),
             add(7, 0, 1), HALT, regs={6: target})
    for op, name in ((jump, "jump"), (lambda n: jump(n, 0x4b), "short-link"),
                     (lambda n: jal(8, n), "link"), (lambda n: ri(0x40, 0, 0, n), "branch")):
        for delta in (-1, 2, 3):
            case(f"control/{name}-bounds-{delta}", op(delta), HALT)
    case("control/untaken-bounds", ri(0x41, 0, 0, -1), HALT)
    case("control/fallthrough", add(2, 0, 7))
    # Save the first return address in guest memory, call a leaf, then unwind.
    case("control/nested-stack", jump(2, 0x4b), HALT, add(31, 31, -16), store(1, 31),
         jump(4, 0x4b), load(1, 31), add(31, 31, 16), ri(0x48, 0, 1, 0),
         add(20, 0, 42), ri(0x48, 0, 1, 0))


def budgets(case):
    for gas in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 100, MAX):
        case(f"gas/arithmetic-{gas}", add(1, 0, 3), rr(0x10, 2, 1, 1),
             rr(0x14, 3, 2, 1), HALT, gas=gas)
    case("gas/free-halt", HALT, gas=0)
    case("gas/before-trap", rr(0x14, 3, 0, 0), HALT, gas=0)
    case("gas/non-zk-override", add(4, 0, 1), add(5, 4, 1), HALT, cap=1)
    for cycles in (1, 2, 3, 4, 8):
        case(f"cycles/fixed-{cycles}", add(4, 0, 1), add(5, 4, 1), HALT, zk=cycles)
        case(f"cycles/override-{cycles}", add(4, 0, 1), add(5, 4, 1), HALT, zk=3, cap=cycles)
    for gas in (0, 1, 3, 4, 5):
        case(f"cycles/pad-{gas}", HALT, zk=5, gas=gas)
    case("cycles/jump-loop", jump(0), HALT, zk=6)
    case("cycles/exhausted-first", jump(0), HALT, zk=6, gas=1)
    case("cycles/abort", syscall(2), add(12, 0, 1), HALT, zk=6)
    # The cycle limit is checked at instruction boundaries. These four operations
    # finish their write and charge even when the next boundary exceeds the cap.
    for name, op, cost in (("isqrt", 0x1d, 6), ("div-ceil", 0x28, 12),
                           ("gcd", 0x29, 12), ("mean", 0x2a, 3)):
        for cap in (1, cost, cost + 1):
            case(f"zk-cap/{name}-{cap}", rr(op, 6, 1, 0 if op == 0x1d else 2), HALT,
                 regs={1: 81, 2: 9}, zk=cap)


def memory(case):
    marker = 0xfedcba9876543210
    for label, address in (
        ("code", 0), ("past-code", 16), ("before-heap", HEAP - 8), ("heap", HEAP),
        ("heap-last", INPUT - 8), ("heap-unaligned", HEAP + 1), ("input", INPUT),
        ("input-last", OUTPUT - 8), ("output", OUTPUT), ("output-last", OUTPUT + 0x7ff8),
        ("output-end", OUTPUT + 0x8000), ("stack-start", STACK), ("stack-top", STACK + 65536),
        ("high", 1 << 32 | HEAP), ("max-aligned", MAX - 7), ("max", MAX),
    ):
        regs = {1: address, 2: marker}
        case("memory/load-" + label, load(3, 1), HALT, regs=regs)
        case("memory/store-" + label, store(2, 1), load(3, 1), HALT, regs=regs)
    for offset in (-8192, -8, 0, 1, 8, 8184):
        case(f"memory/displacement-{offset}", store(2, 1, offset), load(3, 1, offset), HALT,
             regs={1: HEAP + 8192, 2: marker})
    case("memory/overlap", store(2, 1), store(3, 1, 8), load(4, 1), store(3, 1),
         load(5, 1), load(6, 1, 8), HALT, regs={1: HEAP, 2: marker, 3: 55})
    case("memory/load-alias", store(2, 1), load(1, 1), HALT, regs={1: HEAP, 2: marker})
    case("memory/write-zero", store(0, 1), load(2, 1), HALT, regs={1: HEAP, 2: marker})
    case("memory/read-zero-fault", load(0, 1), HALT, regs={1: MAX})
    case("memory/wrap-to-zero", load(2, 1, 8), HALT, regs={1: MAX - 7})
    case("memory/output-rewrite", store(2, 1), store(3, 1), load(4, 1), HALT,
         regs={1: OUTPUT, 2: marker, 3: 55})
    case("memory/output-prefix", store(2, 1, 8), store(3, 1), load(4, 1), HALT,
         regs={1: OUTPUT, 2: marker, 3: 55})
    case("memory/stack-push", add(31, 31, -16), store(2, 31, 8),
         load(5, 31, 8), add(31, 31, 16), HALT, regs={2: marker})
    case("memory/stack-red-zone", store(2, 31, -8), HALT, regs={2: marker})
    case("memory/stack-above", load(1, 31), HALT)
    case("memory/stack-unaligned", add(31, 31, -8), store(2, 31), HALT, regs={2: marker})
    case("memory/stack-outside", add(31, 1, -16), store(2, 31), HALT, regs={1: STACK, 2: marker})
    for gas in (1, 2, 3, 5, 6, 16_383, 16_384, 16_385, 1_048_576):
        case(f"memory/stack-gas-{gas}", store(2, 31, -8), load(3, 31, -8),
             HALT, gas=gas, regs={2: marker})


def literals(case):
    one = table((1, pack("<Q", SIGN + 1)))
    blob = tlv(b"xy")
    pair = table((0, blob), (1, pack("<Q", MAX)))
    case("literal/i64", literal(5, op=0x35), HALT, prefix=one)
    case("literal/pointer", literal(6), HALT, prefix=table((0, blob)))
    case("literal/mixed", literal(5), literal(6, 1, 0x35), HALT, prefix=pair)
    case("literal/i64-wrong-kind", literal(5), HALT, prefix=one)
    case("literal/pointer-wrong-kind", literal(5, op=0x35), HALT, prefix=pair)
    case("literal/i64-missing", literal(5, op=0x35), HALT)
    case("literal/pointer-missing", literal(5), HALT)
    case("literal/outside", literal(5, 1, 0x35), HALT, prefix=one)
    case("literal/index-max", literal(5, 65535), HALT, prefix=pair)
    case("literal/missing-entry", literal(5), HALT, prefix=table())
    case("literal/bad-pad", HALT, prefix=pair[:-1] + b"\x01")
    case("literal/bad-descriptor", HALT, prefix=one[:23] + b"\x02" + one[24:])
    case("literal/bad-offset", HALT, prefix=one[:16] + b"\xff" + one[17:])
    case("literal/bad-checksum", literal(5), HALT, prefix=table((0, blob[:-1] + b"\x00")))
    case("literal/bad-size", literal(5), HALT, prefix=table((1, b"abc")))
    case("literal/read-word", literal(5, op=0x35), load(6, 0, 24), HALT, prefix=one)
    case("literal/jump-to-data", jump(-2), HALT, prefix=one)
