"""Generate typed-payload candidates for the Rust oracle.

Every candidate is the bytes of one compact `TransactionPayload`. Accepted seeds put
each Rust fixture frame of a built-in instruction into `Executable::Instructions`; the
mutations then edit one wire element at a time and re-frame every enclosing length,
so a refusal comes from the element under test and not from a stale prefix or CRC.

Usage: python3 corpus.py <evidence-dir> <rust-tree> <candidates> <index.jsonl>
"""

import json
import struct
import sys
from pathlib import Path

import codec_leaf
import key_leaf
import contract_leaf
import generate
import model
import wire as W

PER_KIND = 3

PAYLOAD_FIELDS = (
    "domain",
    "authority",
    "creation_time_ms",
    "instructions",
    "time_to_live_ms",
    "nonce",
    "fee_payment",
    "metadata",
    "attachments",
)


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def fld(b: bytes) -> bytes:
    return varint(len(b)) + b


def u64(n: int) -> bytes:
    return struct.pack("<Q", n)


def u32(n: int) -> bytes:
    return struct.pack("<I", n)


def split_payload(data: bytes):
    out, at = [], 0
    while at < len(data):
        s = W.field(data, at, len(data))
        out.append(data[s[0] : s[1]])
        at = s[1]
    assert len(out) == len(PAYLOAD_FIELDS)
    return out


def payload(fields) -> bytes:
    return b"".join(fld(f) for f in fields)


def pair(wire_id: bytes, frame: bytes) -> bytes:
    return fld(fld(wire_id)) + fld(u64(len(frame)) + frame)


def instructions(pairs) -> bytes:
    return u32(0) + fld(u64(len(pairs)) + b"".join(fld(p) for p in pairs))


def header_offset(align: int) -> int:
    return 40 if align <= 8 else ((40 + align - 1) // align) * align


def frame(hash16: bytes, body: bytes, align: int, flags: int = 2) -> bytes:
    pad = header_offset(align) - 40
    head = (
        b"NRT0"
        + bytes([0, 0])
        + hash16
        + bytes([0])
        + u64(len(body))
        + u64(W.crc64_xz(body))
        + bytes([flags])
    )
    return head + bytes(pad) + body


def edit(data: bytes, fields, a: int, b: int, repl: bytes) -> bytes:
    """Replace data[a:b] and re-frame every field enclosing the edit."""
    out = bytearray(data[:a] + repl + data[b:])
    delta = len(repl) - (b - a)
    enclosing = [f for f in fields if f[1] <= a and b <= f[2] and not (a == b == f[2] and f[1] == f[2] == a and False)]
    for prefix, start, end in sorted(enclosing, key=lambda f: -f[0]):
        new = varint(end - start + delta)
        out[prefix:start] = new
        delta += len(new) - (start - prefix)
    return bytes(out)


GENERATED_MUTATION_BYTES = 4096
GENERATED_MAX_BYTES = 60000


class Corpus:
    def __init__(self, evidence: Path, rust: Path):
        self.sc, self.c, self.instr, self.roots = model.build(evidence, rust)
        self.v = W.Validator(self.c.table, self.instr, model.leaves())
        template = (evidence / "template.payload").read_bytes()
        self.fields = split_payload(template)
        self.items = []  # (payload bytes, record)
        self.seen = {}
        self.gen = generate.Generator(self.c.table, self.instr)

    def add(self, fields, **record):
        self.items.append((payload(fields), record))

    def with_executable(self, executable: bytes):
        f = list(self.fields)
        f[3] = executable
        return f

    def walk(self, ty, body):
        self.v.visits, self.v.fields = [], []
        ok = self.v.value(ty, body, 0, len(body), W.MAX_DEPTH)
        visits, fields = self.v.visits, self.v.fields
        self.v.visits = self.v.fields = None
        return ok, visits, fields

    def seed(self, entry, raw_frame, case):
        wire_id = entry["wire_id"].encode()
        root, hash16, align, tolerant = self.instr[wire_id]
        offset = header_offset(align)
        body = raw_frame[offset:]

        def emit(kind, new_body=None, new_frame=None, pair_bytes=None, **extra):
            if pair_bytes is None:
                if new_frame is None:
                    new_frame = frame(hash16, new_body, align)
                pair_bytes = pair(wire_id, new_frame)
            self.add(
                self.with_executable(instructions([pair_bytes])),
                wire=entry["wire_id"],
                case=case,
                mutation=kind,
                **extra,
            )

        emit("seed", new_frame=raw_frame)
        ok, visits, fields = self.walk(root, body)
        if not ok:
            return
        self.gen.harvest(body, visits)
        self.header_mutations(emit, raw_frame, hash16, body, align)
        self.pair_mutations(emit, wire_id, raw_frame)
        emit("trailing-byte", body + b"\x00")
        emit("truncated-last-byte", body[:-1])
        for index, (ty, start, end, depth) in enumerate(visits):
            self.depth = depth
            self.node_mutations(emit, body, fields, ty, start, end, index)

    def header_mutations(self, emit, raw, hash16, body, align):
        def patched(at, value):
            f = bytearray(raw)
            f[at] = value
            return bytes(f)

        for flags in (0x00, 0x01, 0x02, 0x03, 0x06, 0x0A, 0x80):
            if flags == raw[39]:
                continue
            emit("header-flags", new_frame=frame(hash16, body, align, flags), flags=flags)
        emit("header-magic", new_frame=patched(0, ord("X")))
        emit("header-major", new_frame=patched(4, 1))
        emit("header-minor", new_frame=patched(5, 1))
        emit("header-schema-hash", new_frame=patched(6, raw[6] ^ 1))
        emit("header-compression", new_frame=patched(22, 1))
        emit("header-crc", new_frame=patched(31, raw[31] ^ 1))
        emit("header-length", new_frame=raw[:23] + u64(len(body) + 1) + raw[31:])
        emit("frame-short", new_frame=raw[:39])
        if header_offset(align) > 40:
            emit("header-padding", new_frame=patched(40, 1))

    def pair_mutations(self, emit, wire_id, raw):
        emit("pair-unknown-wire-id", pair_bytes=pair(b"makoto.unknown.v1", raw))
        emit("pair-unknown-wire-id-garbage", pair_bytes=pair(b"makoto.unknown.v1", b"\x01\x02"))
        emit("pair-wire-id-space", pair_bytes=pair(b"makoto unknown", raw))
        emit("pair-wire-id-empty", pair_bytes=pair(b"", raw))
        emit("pair-wire-id-long", pair_bytes=pair(b"a" * 193, raw))
        emit("pair-wire-id-max", pair_bytes=pair(b"a" * 192, raw))
        emit("pair-wire-id-utf8", pair_bytes=pair(b"\xff", raw))
        p = pair(wire_id, raw)
        emit("pair-trailing", pair_bytes=p + b"\x00")
        name = fld(fld(wire_id))
        emit("pair-carrier-count", pair_bytes=name + fld(u64(len(raw) + 1) + raw))
        emit("pair-name-noncanonical", pair_bytes=bytes([0x80 | len(wire_id) + 1, 0]) + fld(wire_id) + fld(u64(len(raw)) + raw))

    def node_mutations(self, emit, body, fields, ty, start, end, index):
        node = self.c.table.nodes[ty]
        kind = node[0]
        name = self.c.table.names[ty]

        def put(label, a, b, repl):
            # Each element kind and edit is exercised a bounded number of times
            # across the corpus, so large frames do not dominate it.
            key = (name, label)
            if self.seen.get(key, 0) >= PER_KIND:
                return
            self.seen[key] = self.seen.get(key, 0) + 1
            emit(label, edit(body, fields, a, b, repl), node=name, at=start, depth=self.depth)

        # Every field prefix: shortest form is required.
        for prefix, s, e in fields:
            if s == start and e == end and s - prefix < 9:
                n = e - s
                long = bytes([(n & 0x7F) | 0x80]) + varint(n >> 7) if n >> 7 else bytes([n | 0x80, 0])
                if self.seen.get((name, "noncanonical-length"), 0) < PER_KIND:
                    self.seen[(name, "noncanonical-length")] = self.seen.get((name, "noncanonical-length"), 0) + 1
                    emit("noncanonical-length", body[:prefix] + long + body[s:], node=name, at=start)
                if e > s:
                    put("field-truncated", e - 1, e, b"")
        if kind == W.BOOL:
            put("bool-2", start, end, b"\x02")
        elif kind == W.NONZERO:
            put("nonzero-zero", start, end, bytes(end - start))
        elif kind == W.RAW and end - start <= 16:
            put("raw-max", start, end, b"\xff" * (end - start))
            if end - start > 1:
                put("raw-short", start, end, body[start : end - 1])
        elif kind == W.STRING:
            s = W.field(body, start, end)
            if s[1] > s[0]:
                put("string-invalid-utf8", s[0], s[0] + 1, b"\xff")
            put("string-space", s[0], s[1], fld(body[s[0] : s[1]] + b" ")[len(varint(s[1] - s[0] + 1)) :])
        elif kind == W.ENUM:
            tags = [d for d, _p, _i in node[1]]
            put("enum-unknown-tag", start, start + 4, u32(max(tags) + 1))
            put("enum-max-tag", start, start + 4, u32(0xFFFFFFFF))
            other = [d for d in tags if d != struct.unpack_from("<I", body, start)[0]]
            if other:
                put("enum-other-tag", start, start + 4, u32(other[0]))
        elif kind == W.OPTION:
            put("option-tag-2", start, start + 1, b"\x02")
            if body[start] == 1:
                put("option-none", start, end, b"\x00")
        elif kind in (W.VEC, W.MAP, W.SET, W.BYTES):
            count = struct.unpack_from("<Q", body, start)[0]
            put("count-plus-one", start, start + 8, u64(count + 1))
            if count:
                put("count-minus-one", start, start + 8, u64(count - 1))
            if kind in (W.MAP, W.SET) and count >= 1:
                self.order_mutations(put, body, start, end, node, count)
        elif kind == W.ENTRIES:
            count = struct.unpack_from("<Q", body, start)[0]
            put("count-plus-one", start, start + 8, u64(count + 1))
            entries, at = [], start + 8
            for _ in range(count):
                e = W.field(body, at, end)[1]
                entries.append(body[at:e])
                at = e
            if count:
                put("count-minus-one", start, start + 8, u64(count - 1))
                put("map-duplicate-first", start, end, u64(count + 1) + entries[0] + b"".join(entries))
            if count >= 2:
                put("map-swap-first", start, end, u64(count) + entries[1] + entries[0] + b"".join(entries[2:]))
            # One entry whose JSON value nests around the decode-budget boundary.
            for k in range(max(1, self.depth - 3), min(34, self.depth + 3)):
                text = b"[" * k + b"]" * k
                json = fld(fld(varint(len(text)) + text))
                entry = fld(fld(varint(1) + b"a") + json)
                put(f"entries-json-depth-{k - self.depth:+d}", start, end, u64(1) + entry)
        elif kind == W.LEAF:
            for label, a, b, repl in model.leaf_mutations(node[1], body, start, end):
                put(label, a, b, repl)
        elif kind == W.CHECKED and node[2] == "entrypoint_type":
            for label, a, b, repl in contract_leaf.entrypoint_mutations(start, end):
                put(label, a, b, repl)
        elif kind == W.CHECKED and node[2] == "trigger_action":
            for label, a, b, repl in codec_leaf.action_mutations(body, start, end):
                put(label, a, b, repl)
        elif kind == W.CHECKED and node[2] in ("multisig_policy", "multisig_member") or (
            kind == W.CHECKED and node[2].startswith("sccp_bytes")
        ):
            for label, a, b, repl in key_leaf.validated_mutations(node[2], start, end):
                put(label, a, b, repl)
        elif kind == W.TAIL and node[2] == "proof_attachment":
            for label, a, b, repl in codec_leaf.proof_mutations(body, start, end):
                put(label, a, b, repl)

    def order_mutations(self, put, body, start, end, node, count):
        entries, at = [], start + 8
        for _ in range(count):
            k = W.field(body, at, end)
            e = k[1]
            if node[0] == W.MAP:
                e = W.field(body, e, end)[1]
            entries.append(body[at:e])
            at = e
        put("map-duplicate-first", start, end, u64(count + 1) + entries[0] + b"".join(entries))
        if count >= 2:
            swapped = [entries[1], entries[0]] + entries[2:]
            put("map-swap-first", start, end, u64(count) + b"".join(swapped))

    def executable_cases(self):
        log = self.fields[3]
        ivm = u32(2) + fld(u64(4) + b"\x00\x01\x02\x03")
        self.add(self.with_executable(ivm), mutation="executable-ivm")
        self.add(self.with_executable(u32(2) + fld(u64(0))), mutation="executable-ivm-empty")
        self.add(self.with_executable(u32(5) + fld(b"")), mutation="executable-unknown-tag")
        self.add(self.with_executable(u32(0) + fld(u64(0))), mutation="executable-empty-instructions")
        self.add(self.with_executable(log + b"\x00"), mutation="executable-trailing")
        inner = W.field(log, 4, len(log))
        items = log[inner[0] + 8 : inner[1]]
        batch = u32(4) + fld(u64(1) + fld(u32(0) + items))
        self.add(self.with_executable(batch), mutation="executable-batch-instruction")
        self.add(self.with_executable(u32(4) + fld(u64(0))), mutation="executable-batch-empty")

    def transaction_cases(self):
        """Seeds and node mutations for the fields outside the executable."""
        uuid = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01])
        asset = b"".join(fld(bytes([b])) for b in uuid)
        quantity = fld(u32(1) + b"\x05") + fld(u32(0))
        limit = fld(u32(0)) + fld(asset) + fld(quantity)
        limits = u64(1) + fld(limit)
        cap = b"\x01" + fld(u64(7))
        authority = self.fields[1]
        program = fld(authority) + fld(varint(4) + b"prog")
        json = lambda t: fld(varint(len(t)) + t)
        seeds = [
            ("fee-authority-limit", 6, u32(0) + fld(fld(limits) + fld(cap))),
            ("fee-sponsor", 6, u32(1) + fld(fld(program) + fld(u64(3)) + fld(limits) + fld(b"\x00"))),
            ("metadata-entries", 7, u64(2) + fld(fld(varint(1) + b"a") + fld(json(b'{"k":[1,"x"]}')))
             + fld(fld(varint(1) + b"b") + fld(json(b"true")))),
            ("attachments-some", 8, b"\x01" + fld(u64(0))),
            ("fee-two-kinds", 6, u32(0) + fld(fld(u64(2) + fld(limit) + fld(fld(u32(1)) + fld(asset) + fld(quantity))) + fld(b"\x00"))),
            ("fee-kinds-descending", 6, u32(0) + fld(fld(u64(2) + fld(fld(u32(1)) + fld(asset) + fld(quantity)) + fld(limit)) + fld(b"\x00"))),
            ("fee-kinds-duplicate", 6, u32(0) + fld(fld(u64(2) + fld(limit) + fld(limit)) + fld(b"\x00"))),
            ("fee-sponsor-revision-0", 6, u32(1) + fld(fld(program) + fld(u64(0)) + fld(limits) + fld(b"\x00"))),
            ("fee-limit-zero", 6, u32(0) + fld(fld(u64(1) + fld(fld(u32(0)) + fld(asset) + fld(fld(u32(0)) + fld(u32(0))))) + fld(b"\x00"))),
            ("metadata-legacy-gas-limit", 7, u64(1) + fld(fld(varint(9) + b"gas_limit") + fld(json(b"1")))),
            ("metadata-legacy-fee-sponsor", 7, u64(1) + fld(fld(varint(11) + b"fee_sponsor") + fld(json(b"1")))),
            ("metadata-legacy-gas-asset-id", 7, u64(1) + fld(fld(varint(12) + b"gas_asset_id") + fld(json(b"1")))),
            ("metadata-gas", 7, u64(1) + fld(fld(varint(3) + b"gas") + fld(json(b"1")))),
        ]
        bodies = [("template", payload(self.fields))]
        for label, index, value in seeds:
            f = list(self.fields)
            f[index] = value
            self.add(f, wire="-", case="tx", mutation="seed-" + label)
            bodies.append((label, payload(f)))
        for label, body in bodies:
            ok, visits, fields = self.walk(self.roots["payload"], body)
            if not ok:
                continue
            executable = W.field(body, *[(s[0], len(body)) for s in [W.field(body, 0, len(body))]][0])
            skip = W.field(body, 0, len(body))
            at = skip[1]
            for _ in range(2):
                at = W.field(body, at, len(body))[1]
            exe = W.field(body, at, len(body))

            def emit(kind, new_body=None, **extra):
                self.items.append((new_body, dict(extra, wire="-", case="tx-" + label, mutation=kind)))

            for index, (ty, start, end, depth) in enumerate(visits):
                if exe[0] <= start and end <= exe[1]:
                    continue
                self.depth = depth
                self.node_mutations(emit, body, fields, ty, start, end, index)

    def fixture_cases(self, evidence: Path):
        """Seeds from transactions the node already executes (fixtures.py seeds):
        instruction frames are seeded like the Rust fixture frames; the contract
        call executable is mutated element by element inside the template payload."""
        data = (evidence / "fixture_frames.bin").read_bytes()
        at, frames = 0, []
        while at < len(data):
            (n,) = struct.unpack_from("<I", data, at)
            wire_id = data[at + 4 : at + 4 + n]
            at += 4 + n
            (m,) = struct.unpack_from("<I", data, at)
            frames.append((wire_id, data[at + 4 : at + 4 + m]))
            at += 4 + m
        by_wire = {e["wire_id"].encode(): e for e in self.sc.instructions}
        for case, (wire_id, raw) in enumerate(frames):
            self.seed(by_wire[wire_id], raw, f"fixture-{case}")
        data = (evidence / "fixture_executables.bin").read_bytes()
        (n,) = struct.unpack_from("<I", data, 0)
        executable = data[4 : 4 + n]
        self.add(self.with_executable(executable), wire="-", case="fixture-call", mutation="seed")
        ok, visits, fields = self.walk(self.roots["executable"], executable)
        if not ok:
            return

        def emit(kind, new_body=None, **extra):
            self.add(self.with_executable(new_body), **dict(extra, wire="-", case="fixture-call", mutation=kind))

        for index, (ty, start, end, depth) in enumerate(visits):
            self.depth = depth
            self.node_mutations(emit, executable, fields, ty, start, end, index)

    def generated_cases(self):
        """Schema-built values for every instruction and reachable enum variant."""
        entries = {e["wire_id"].encode(): e for e in self.sc.instructions}
        for wid, body, label in self.gen.cases():
            root, hash16, align, _tolerant = self.instr[wid]
            raw = frame(hash16, body, align)
            if len(body) > GENERATED_MAX_BYTES:
                # Beyond the differential checker's 64 KiB record buffer.
                continue
            if len(body) > GENERATED_MUTATION_BYTES:
                # Large values (wide fixed arrays) are decided as built, unmutated.
                pairs = [pair(wid, raw)]
                self.add(self.with_executable(instructions(pairs)), wire=wid.decode(),
                         case=f"generated {label}", mutation="seed")
                continue
            self.seed(entries[wid], raw, f"generated {label}")

    def write(self, candidates: Path, index: Path):
        with candidates.open("wb") as out, index.open("w") as idx:
            for data, record in self.items:
                out.write(u32(len(data)))
                out.write(data)
                idx.write(json.dumps(record) + "\n")


def main():
    evidence, rust = Path(sys.argv[1]), Path(sys.argv[2])
    c = Corpus(evidence, rust)
    fixtures = model.load_fixtures(rust)
    c.executable_cases()
    c.transaction_cases()
    c.fixture_cases(evidence)
    for entry in c.sc.instructions:
        for case, raw in enumerate(fixtures.get(entry["frame"], [])):
            c.seed(entry, raw, case)
    c.generated_cases()
    c.write(Path(sys.argv[3]), Path(sys.argv[4]))
    print(f"{len(c.items)} candidates")


if __name__ == "__main__":
    main()
