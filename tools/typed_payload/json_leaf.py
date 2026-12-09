"""Reference model of the Makoto canonical-JSON leaf (`payload_leaf::json`).

Rust admits one JSON document whose text equals Norito's canonical writer output:
no insignificant whitespace, object keys strictly ascending by decoded text, the
writer's escape set and integer spelling, at most 33 nested values and 1 MiB. The
Makoto leaf admits that language except non-integer numbers, which it refuses.
"""

MAX_BYTES = 1_048_576
MAX_DEPTH = 33
SHORT = {ord('"'): 0x22, ord("\\"): 0x5C, ord("n"): 0x0A, ord("r"): 0x0D, ord("t"): 0x09, ord("b"): 0x08, ord("f"): 0x0C}
HEX = b"0123456789abcdef"


def string(s: bytes, i: int):
    """Parse a canonical string at s[i] == '"'. Returns (decoded bytes, next) or None."""
    out = bytearray()
    i += 1
    while i < len(s):
        c = s[i]
        if c == 0x22:
            return bytes(out), i + 1
        if c < 0x20:
            return None
        if c != 0x5C:
            out.append(c)
            i += 1
            continue
        if i + 1 >= len(s):
            return None
        e = s[i + 1]
        if e in SHORT:
            out.append(SHORT[e])
            i += 2
            continue
        if e != ord("u") or i + 6 > len(s) or s[i + 2 : i + 4] != b"00":
            return None
        hi, lo = s[i + 4], s[i + 5]
        if hi not in HEX[:2] or lo not in HEX:
            return None
        value = HEX.index(hi) * 16 + HEX.index(lo)
        if value in (0x08, 0x09, 0x0A, 0x0C, 0x0D):
            return None
        out.append(value)
        i += 6
    return None


def number(s: bytes, i: int):
    j = i
    negative = s[j : j + 1] == b"-"
    if negative:
        j += 1
    start = j
    while j < len(s) and 0x30 <= s[j] <= 0x39:
        j += 1
    digits = s[start:j]
    if not digits or (len(digits) > 1 and digits[0] == 0x30):
        return None
    if j < len(s) and s[j] in b".eE":
        return None  # non-integer numbers are refused
    value = int(digits)
    if negative and (value == 0 or value > 2**63):
        return None
    if not negative and value >= 2**128:
        return None
    return j


def value(s: bytes, i: int, depth: int, limit: int = MAX_DEPTH):
    if depth > limit or i >= len(s):
        return None
    c = s[i]
    if c == ord("{"):
        i += 1
        if s[i : i + 1] == b"}":
            return i + 1
        previous = None
        while True:
            if s[i : i + 1] != b'"':
                return None
            k = string(s, i)
            if k is None or (previous is not None and k[0] <= previous):
                return None
            previous, i = k
            if s[i : i + 1] != b":":
                return None
            i = value(s, i + 1, depth + 1, limit)
            if i is None:
                return None
            if s[i : i + 1] == b"}":
                return i + 1
            if s[i : i + 1] != b",":
                return None
            i += 1
    if c == ord("["):
        i += 1
        if s[i : i + 1] == b"]":
            return i + 1
        while True:
            i = value(s, i, depth + 1, limit)
            if i is None:
                return None
            if s[i : i + 1] == b"]":
                return i + 1
            if s[i : i + 1] != b",":
                return None
            i += 1
    if c == ord('"'):
        r = string(s, i)
        return None if r is None else r[1]
    for literal in (b"null", b"true", b"false"):
        if s.startswith(literal, i):
            return i + len(literal)
    if c == ord("-") or 0x30 <= c <= 0x39:
        return number(s, i)
    return None


def canonical(s: bytes, limit: int = MAX_DEPTH) -> bool:
    if len(s) > MAX_BYTES:
        return False
    try:
        s.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return value(s, 0, 1, limit) == len(s)
