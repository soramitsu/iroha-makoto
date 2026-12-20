"""Reference model of the Makoto typed-payload validator.

The schema dump is compiled into wire nodes. `Validator.value` mirrors the
Makoto interpreter in `iroha_data_model::schema_walk` rule for rule, so the
corpus generator and the table can be checked in Python before the Makoto
build. The Makoto implementation is the product; this model is evidence
tooling and the source of the generated table.
"""

import hashlib
import struct

from schema import Schema, Shape

# Wire node kinds. The numbering is the Makoto table encoding.
RAW, NONZERO, BOOL, CHAR, STRING, BYTES, RECORD, ENUM, OPTION, RESULT = range(1, 11)
VEC, ARRAY, MAP, SET, LEAF, UNIT, BOX, REJECT, BOUNDED_BYTES, ALIAS, ENTRIES, CHECKED, TAIL = range(11, 24)

KIND_NAMES = {
    RAW: "raw", NONZERO: "nonzero", BOOL: "bool", CHAR: "char", STRING: "string",
    BYTES: "bytes", RECORD: "record", ENUM: "enum", OPTION: "option", RESULT: "result",
    VEC: "vec", ARRAY: "array", MAP: "map", SET: "set", LEAF: "leaf", UNIT: "unit",
    BOX: "box", REJECT: "reject", BOUNDED_BYTES: "bounded_bytes", ALIAS: "alias", ENTRIES: "entries",
    CHECKED: "checked", TAIL: "tail",
}

INT_WIDTH = {
    "u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4, "u64": 8, "i64": 8,
    "u128": 16, "i128": 16, "usize": 8, "isize": 8,
}

MAX_DEPTH = 32


def varint(data: bytes, at: int, end: int):
    """Canonical unsigned LEB128 within [at, end): (value, next) or None."""
    value = shift = 0
    for i in range(10):
        if at + i >= end:
            return None
        b = data[at + i]
        if i == 9 and b > 1:
            return None
        value |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            if i > 0 and b == 0:
                return None  # overlong
            return value, at + i + 1
    return None


def field(data: bytes, at: int, end: int):
    r = varint(data, at, end)
    if r is None:
        return None
    n, nxt = r
    if n > end - nxt:
        return None
    return nxt, nxt + n


def u64(data: bytes, at: int, end: int):
    if at + 8 > end:
        return None
    return struct.unpack_from("<Q", data, at)[0], at + 8


def valid_utf8(raw: bytes) -> bool:
    try:
        raw.decode("utf-8", errors="strict")
        return True
    except UnicodeDecodeError:
        return False


def _crc_table():
    poly = 0xC96C5795D7870F42
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ (poly if crc & 1 else 0)
        table.append(crc)
    return table


CRC_TABLE = _crc_table()


def crc64_xz(data: bytes) -> int:
    crc = 0xFFFFFFFFFFFFFFFF
    for b in data:
        crc = CRC_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def schema_hash(name: str) -> bytes:
    return hashlib.sha256(b"norito:v1:type-name\0" + name.encode()).digest()[:16]


WIRE_ID_BYTES = frozenset(
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-@/"
)
MAX_WIRE_ID = 192  # isi::envelope::MAX_INSTRUCTION_WIRE_ID_BYTES


def well_formed_wire_id(raw: bytes) -> bool:
    return 1 <= len(raw) <= MAX_WIRE_ID and all(b in WIRE_ID_BYTES for b in raw)


# Projection structs of hand-written IntoSchema impls that describe struct-like enum
# variants, whose fields follow the tag without a payload frame
# (query/error.rs CanonicalHistoryError).
INLINE_PAYLOADS = {
    "CanonicalHistorySnapshotHeightSchema",
    "CanonicalHistoryHeightHashSchema",
    "CanonicalHistoryHashMismatchSchema",
    "CanonicalHistoryHeightMismatchSchema",
}


class Table:
    """Nodes indexed by small integers; `ids` maps Rust type ids to nodes."""

    def __init__(self):
        self.nodes = []  # (kind, args...)
        self.names = []  # diagnostic label per node
        self.ids = {}

    def add(self, node, name):
        self.nodes.append(node)
        self.names.append(name)
        return len(self.nodes) - 1

    def reserve(self, name):
        self.nodes.append(None)
        self.names.append(name)
        return len(self.nodes) - 1


class Compiler:
    def __init__(self, schema: Schema, overrides, byte_fields=frozenset()):
        self.schema = schema
        self.byte_fields = byte_fields
        self.overrides = overrides  # callable(type_id, name, shape, compiler) -> node or None
        self.table = Table()
        self.unknown = set()

    def node(self, type_id: str, context: str = "value") -> int:
        """Return the node index of `type_id`; context 'raw-field' marks a literal [u8; N] field."""
        if context == "raw-field":
            entry = self.schema.types.get(type_id)
            if entry is not None and entry[1].kind == "array":
                elem, n = entry[1].args
                if elem == "u8":
                    key = ("rawfield", n)
                    if key not in self.table.ids:
                        self.table.ids[key] = self.table.add((RAW, n, 0), f"[u8; {n}] field")
                    return self.table.ids[key]
        if type_id in self.table.ids:
            return self.table.ids[type_id]
        index = self.table.reserve(type_id)
        self.table.ids[type_id] = index
        node = self.build(type_id)
        if node[0] == "ALIAS":
            node = (ALIAS, node[1])
        self.table.nodes[index] = node
        return index

    def field_context(self, owner: str, field: str) -> str:
        return "raw-field" if f"{owner}.{field}" in self.byte_fields else "value"

    def alias(self, type_id: str):
        """Reuse the node of `type_id` for a transparent wrapper."""
        return ("ALIAS", self.node(type_id))

    def plain(self, type_id: str) -> int:
        """The structural node of `type_id`, ignoring its override."""
        key = ("plain", type_id)
        if key not in self.table.ids:
            index = self.table.reserve(f"{type_id} (structure)")
            self.table.ids[key] = index
            name, shape = self.schema.types[type_id]
            self.table.nodes[index] = self.structural(type_id, name, shape)
        return self.table.ids[key]

    def build(self, type_id: str):
        entry = self.schema.types.get(type_id)
        if entry is None:
            # Primitive identifiers are not always listed.
            if type_id in INT_WIDTH:
                return (RAW, INT_WIDTH[type_id], int(type_id.startswith("i")))
            self.unknown.add(type_id)
            return (REJECT, f"unknown type {type_id}")
        name, shape = entry
        override = self.overrides(type_id, name, shape, self)
        if override is not None:
            return override
        return self.structural(type_id, name, shape)

    def structural(self, type_id: str, name: str, shape: Shape):
        k = shape.kind
        if k == "int":
            width = INT_WIDTH.get(type_id)
            if width is None:
                return (REJECT, f"int width {type_id}")
            return (RAW, width, int(type_id.startswith("i")))
        if k == "binary32":
            return (RAW, 4, 2)
        if k == "binary64":
            return (RAW, 8, 2)
        if k == "bool":
            return (BOOL,)
        if k == "string":
            return (STRING,)
        if k in ("struct", "tuple"):
            named = shape.items if k == "struct" else [(str(i), t) for i, t in enumerate(shape.items)]
            if not named:
                return (UNIT,)
            owner = type_id.split("<", 1)[0] if "::" not in type_id else type_id
            return (RECORD, [self.node(t, self.field_context(owner, f)) for f, t in named])
        if k == "enum":
            variants = []
            for _tag, disc, ty in shape.items:
                if ty is None:
                    variants.append((disc, None, False))
                    continue
                # A struct-like variant is described by a synthetic `Enum::Variant`
                # record whose fields follow the tag directly.
                # Hand-written schemas name such a record after its projection struct
                # (INLINE_PAYLOADS).
                inline = ("::" in ty or ty in INLINE_PAYLOADS) and self.schema.types.get(ty, ("", Shape("")))[1].kind == "struct"
                owner = f"{type_id.split('<', 1)[0]}::{_tag}"
                variants.append((disc, self.node(ty, self.field_context(owner, "0")), inline))
            return (ENUM, variants)
        if k == "option":
            return (OPTION, self.node(shape.args[0]))
        if k == "result":
            return (RESULT, self.node(shape.args[0]), self.node(shape.args[1]))
        if k == "vec":
            elem = shape.args[0]
            if elem == "u8" and type_id.startswith("Vec<"):
                return (BYTES,)
            if type_id.startswith("BTreeSet<"):
                return (SET, self.node(elem))
            return (VEC, self.node(elem))
        if k == "array":
            elem, n = shape.args
            return (ARRAY, self.node(elem), n)
        if k == "map":
            if not type_id.startswith(("BTreeMap<", "SortedMap<")):
                return (REJECT, f"unordered map {type_id}")
            return (MAP, self.node(shape.args[0]), self.node(shape.args[1]))
        return (REJECT, f"shape {k} of {type_id}")


class Validator:
    """Mirror of the Makoto interpreter."""

    def __init__(self, table: Table, instructions: dict, leaves: dict):
        self.t = table
        self.instructions = instructions  # wire id bytes -> (root node, schema hash, align)
        self.leaves = leaves  # leaf name -> callable(validator, data, start, end, depth) -> bool
        self.trace = None
        self.visits = None  # accepted (type, start, end), innermost first
        self.fields = None  # accepted length-delimited fields (prefix, start, end)

    def child(self, ty, data, at, end, depth):
        span = field(data, at, end)
        if span is None or not self.value(ty, data, span[0], span[1], depth - 1):
            return None
        if self.fields is not None:
            self.fields.append((at, span[0], span[1]))
        return span[1]

    def value(self, ty, data, start, end, depth=MAX_DEPTH) -> bool:
        ok = self._value(ty, data, start, end, depth)
        if not ok and self.trace is not None:
            self.trace.append((self.t.names[ty], start, end, depth))
        if ok and self.visits is not None:
            self.visits.append((ty, start, end, depth))
        return ok

    def _value(self, ty, data, start, end, depth) -> bool:
        if depth <= 0:
            return False
        node = self.t.nodes[ty]
        k = node[0]
        n = end - start
        if k == RAW:
            return n == node[1]
        if k == NONZERO:
            return n == node[1] and any(data[start:end])
        if k == BOOL:
            return n == 1 and data[start] <= 1
        if k == CHAR:
            if n != 4:
                return False
            c = struct.unpack_from("<I", data, start)[0]
            return c <= 0x10FFFF and not 0xD800 <= c <= 0xDFFF
        if k == UNIT:
            return n == 0
        if k == STRING:
            span = field(data, start, end)
            return span is not None and span[1] == end and valid_utf8(data[span[0] : span[1]])
        if k == BYTES:
            r = u64(data, start, end)
            return r is not None and r[0] == end - r[1]
        if k == BOUNDED_BYTES:
            r = u64(data, start, end)
            return r is not None and r[0] == end - r[1] and r[0] <= node[1]
        if k == RECORD:
            at = start
            for f in node[1]:
                at = self.child(f, data, at, end, depth)
                if at is None:
                    return False
            return at == end
        if k == ENUM:
            if n < 4:
                return False
            tag = struct.unpack_from("<I", data, start)[0]
            for disc, payload, inline in node[1]:
                if disc == tag:
                    if payload is None:
                        return n == 4
                    if inline:
                        return self.value(payload, data, start + 4, end, depth - 1)
                    return self.child(payload, data, start + 4, end, depth) == end
            return False
        if k == OPTION:
            if n < 1 or data[start] > 1:
                return False
            if data[start] == 0:
                return n == 1
            return self.child(node[1], data, start + 1, end, depth) == end
        if k == RESULT:
            if n < 1 or data[start] > 1:
                return False
            return self.child(node[1 + data[start]], data, start + 1, end, depth) == end
        if k == ENTRIES:
            # Vec<(K, V)> read into a BTreeMap: framed (key, value) tuples, keys ascending.
            r = u64(data, start, end)
            if r is None or r[0] > end - r[1]:
                return False
            count, at = r
            previous = None
            for _ in range(count):
                entry = field(data, at, end)
                if entry is None or depth <= 1:
                    return False
                key = field(data, entry[0], entry[1])
                if key is None or not self.value(node[1], data, key[0], key[1], depth - 2):
                    return False
                value = field(data, key[1], entry[1])
                if value is None or value[1] != entry[1] or not self.value(node[2], data, value[0], value[1], depth - 2):
                    return False
                if self.fields is not None:
                    self.fields.extend([(at, entry[0], entry[1]), (entry[0], key[0], key[1]), (key[1], value[0], value[1])])
                if previous is not None and self.order(node[1], data, previous, key, depth) >= 0:
                    return False
                previous = key
                at = entry[1]
            return at == end
        if k in (VEC, SET, ARRAY, MAP):
            if k == ARRAY:
                count, at = node[2], start
            else:
                r = u64(data, start, end)
                if r is None:
                    return False
                count, at = r
                if count > end - at:
                    return False
            previous = None
            for _ in range(count):
                key_start = at
                at = self.child(node[1], data, at, end, depth)
                if at is None:
                    return False
                if k in (SET, MAP):
                    key = field(data, key_start, end)
                    if previous is not None and self.order(node[1], data, previous, key, depth) >= 0:
                        return False
                    previous = key
                if k == MAP:
                    at = self.child(node[2], data, at, end, depth)
                    if at is None:
                        return False
            return at == end
        if k == ALIAS:
            return self._value(node[1], data, start, end, depth)
        if k == TAIL:
            # A record whose fields from `required` on are Options that a canonical
            # encoder omits after the last Some; then the semantic rule.
            fields, required = self.t.nodes[node[1]][1], node[3]
            at, i, last = start, 0, None
            while i < len(fields) and not (i >= required and at == end):
                span = field(data, at, end)
                at = self.child(fields[i], data, at, end, depth)
                if at is None:
                    return False
                last = span
                i += 1
            if at != end:
                return False
            if i > required and (last[1] == last[0] or data[last[0]] != 1):
                return False
            return self.leaves[node[2]](self, data, start, end, depth)
        if k == CHECKED:
            # Structure first, then the semantic rule of the Rust decoder.
            return self._value(node[1], data, start, end, depth) and self.leaves[node[2]](self, data, start, end, depth)
        if k == LEAF:
            return self.leaves[node[1]](self, data, start, end, depth)
        if k == BOX:
            return self.instruction(data, start, end, depth)
        return False

    def has_len(self, ty, data, start, end) -> bool:
        """Whether the canonical encoding of this value writes a compact length.

        A minor-0 frame declares COMPACT_LEN exactly when its payload does.
        """
        for _ in range(MAX_DEPTH):
            node = self.t.nodes[ty]
            k = node[0]
            if k in (ALIAS, CHECKED):
                ty = node[1]
                continue
            if k in (RECORD, STRING, BOX, RESULT, TAIL):
                return True
            if k == LEAF:
                return node[1] not in ("hash", "asset_definition_id", "account_commitment")
            if k == ENUM:
                tag = struct.unpack_from("<I", data, start)[0] if end - start >= 4 else None
                return any(d == tag and p is not None for d, p, _i in node[1])
            if k == OPTION:
                return end > start and data[start] == 1
            if k in (VEC, SET, MAP, ENTRIES):
                return end - start > 8
            if k == ARRAY:
                return node[2] > 0
            return False
        return False

    def order(self, ty, data, a, b, depth) -> int:
        """Compare two framed values of one type in Rust `Ord` order."""
        node = self.t.nodes[ty]
        k = node[0]
        if k == ALIAS:
            return self.order(node[1], data, a, b, depth)
        x, y = data[a[0] : a[1]], data[b[0] : b[1]]
        if k == LEAF and node[1] == "account_commitment":
            # The count prefixes are identical for all valid 50-byte IDs.
            return (x > y) - (x < y)
        if k == LEAF and node[1] == "json":
            x, y = x[field(x, 0, len(x))[0] :], y[field(y, 0, len(y))[0] :]
            k, node = STRING, (STRING,)
        if k == RAW:
            signed = node[2] == 1
            vx = int.from_bytes(x, "little", signed=signed)
            vy = int.from_bytes(y, "little", signed=signed)
            return (vx > vy) - (vx < vy)
        if k == STRING:
            sx = x[field(x, 0, len(x))[0] :]
            sy = y[field(y, 0, len(y))[0] :]
            return (sx > sy) - (sx < sy)
        if k == LEAF and node[1] in ORDER_AS_STRING:
            sx = x[field(x, 0, len(x))[0] :]
            sy = y[field(y, 0, len(y))[0] :]
            return (sx > sy) - (sx < sy)
        if k == RECORD:
            fx = fy = 0
            for f in node[1]:
                sa = field(x, fx, len(x))
                sb = field(y, fy, len(y))
                c = self.order(f, x[0:0] + data, (a[0] + sa[0], a[0] + sa[1]), (b[0] + sb[0], b[0] + sb[1]), depth)
                if c:
                    return c
                fx, fy = sa[1], sb[1]
            return 0
        if k == ENUM:
            tx = struct.unpack_from("<I", x, 0)[0]
            ty_ = struct.unpack_from("<I", y, 0)[0]
            if tx != ty_:
                return (tx > ty_) - (tx < ty_)
            for disc, payload, inline in node[1]:
                if disc == tx and payload is not None and inline:
                    return self.order(payload, data, (a[0] + 4, a[1]), (b[0] + 4, b[1]), depth)
                if disc == tx and payload is not None:
                    sa = field(x, 4, len(x))
                    sb = field(y, 4, len(y))
                    return self.order(payload, data, (a[0] + sa[0], a[0] + sa[1]), (b[0] + sb[0], b[0] + sb[1]), depth)
            return 0
        # Unsupported key type: byte order is not guaranteed to be Rust order.
        raise NotImplementedError(f"order of {self.t.names[ty]}")

    def instruction(self, data, start, end, depth) -> bool:
        name_field = field(data, start, end)
        if name_field is None:
            return False
        name = field(data, name_field[0], name_field[1])
        if name is None or name[1] != name_field[1]:
            return False
        wire = data[name[0] : name[1]]
        if not valid_utf8(wire) or not well_formed_wire_id(wire):
            return False
        carrier = field(data, name_field[1], end)
        if carrier is None or carrier[1] != end:
            return False
        r = u64(data, carrier[0], carrier[1])
        if r is None or r[0] != carrier[1] - r[1]:
            return False
        frame_start = r[1]
        entry = self.instructions.get(wire)
        if entry is None:
            return True  # opaque envelope
        root, hash16, align, tolerant = entry
        if tolerant:
            return True  # a refused frame stays an opaque envelope
        return self.frame(root, hash16, align, data, frame_start, end, depth)

    def frame(self, root, hash16, align, data, start, end, depth) -> bool:
        if end - start < 40:
            return False
        h = data[start : start + 40]
        if h[0:4] != b"NRT0" or h[4] != 0 or h[5] != 0 or h[6:22] != hash16 or h[22] != 0:
            return False
        if h[39] != (2 if self.has_len(root, data, start + (40 if align <= 8 else 48), end) else 0):
            return False
        offset = 40 if align <= 8 else {16: 48, 32: 64}.get(align, align)
        if end - start < offset or any(data[start + 40 : start + offset]):
            return False
        length = struct.unpack_from("<Q", h, 23)[0]
        if length != end - start - offset:
            return False
        if struct.unpack_from("<Q", h, 31)[0] != crc64_xz(data[start + offset : end]):
            return False
        return self.value(root, data, start + offset, end, depth - 1)


ORDER_AS_STRING = {"name"}
