#!/usr/bin/env python3
"""Compare how the Rust exporter and Makoto peers reject tampered certified blocks.

One fault is written into one stored block of a copy of the capture's canonical Kura store.
The Rust `makoto_peer_checkpoint` example reads that store (`--store`); each Makoto peer reads
the `<height>.wire` files cut from the same store (as `tools/bench_replay.py` does). Both must
certify every height below the faulty one with the capture's receipts and reject at exactly
that height. The unmodified store is the control case: both must certify every height.

The faults keep the stored block a canonical frame (lengths and CRC64 checksums are
regenerated), so they reach the finality verifier rather than the framing layer, except where
the fault is the frame itself:

  manifest-signature-bit   one bit of the proposer's signature over the manifest statement
  row-signature-bit        one bit of one row signature
  row-hash-bit             one bit of one signed row hash
  rows-swapped             two row signatures exchanged (valid points, wrong statements)
  pair-forgery             row signatures s1 + d and s2 - d (their plain sum is unchanged)
  signature-identity       a row signature replaced by the compressed identity
  signature-outside-group  a row signature replaced by a curve point outside the subgroup
  table-truncated          the last row signature removed
  table-overlong           one extra row signature appended
  table-other-shape        a well-formed table for twice the row count
  frame-layout             the availability frame declares the compact layout
  payload-bit              one bit of the block payload (the proposal)
  availability-digest-bit  one bit of the consensus header's availability digest
  wrong-proposer           the consensus header names the next proposer seat
  payload-length-shape     the consensus header's payload length moved into another shape
  certificate-cancel       one row signature moved by +d and the commit certificate's signature by
                           -[r]d, where r is the weight a transcript without the certificate gives
                           that row (needs --epoch-checkpoints): a verifier that folds the
                           certificate into the availability product without covering it accepts

The three header faults change the consensus block hash, so the commit certificate rejects them
before availability is examined; they are kept because the verdicts must still agree.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_replay import native_receipts, rust_receipts, stored_block  # noqa: E402

# --- Norito framing -------------------------------------------------------------------------

CRC_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ (0xC96C5795D7870F42 if _c & 1 else 0)
    CRC_TABLE.append(_c)


def crc64(data):
    crc = 0xFFFFFFFFFFFFFFFF
    for byte in data:
        crc = CRC_TABLE[(crc ^ byte) & 255] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at


def put_varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def fields(data, at, end, count):
    out = []
    for _ in range(count):
        size, at = varint(data, at)
        out.append(bytes(data[at:at + size]))
        at += size
    if at != end:
        raise AssertionError("compact record has another extent")
    return out


def compact(*items):
    return b"".join(put_varint(len(item)) + item for item in items)


def byte_vector(data):
    size = struct.unpack("<Q", data[:8])[0]
    if size != len(data) - 8:
        raise AssertionError("byte vector has another extent")
    return data[8:]


def vector(data):
    return struct.pack("<Q", len(data)) + data


def reframe(frame, payload, flags=None):
    """Norito frame with the original magic, version, schema and compression."""
    last = frame[39:40] if flags is None else bytes([flags])
    return frame[:23] + struct.pack("<QQ", len(payload), crc64(payload)) + last + payload


class Block:
    """A stored certified block above genesis, split into the parts the faults change."""

    def __init__(self, wire):
        if wire[0] != 1 or wire[1:5] != b"NRT0":
            raise AssertionError("not a versioned Norito block")
        self.frame = wire[1:41]
        self.signatures, self.proposal, self.result, cert = fields(wire, 41, len(wire), 4)
        if cert[0] != 1:
            raise AssertionError("the block has no commit certificate")
        (inner,) = fields(cert, 1, len(cert), 1)
        header, qc, preimage, availability = fields(inner, 0, len(inner), 4)
        self.header = byte_vector(header)
        self.qc = byte_vector(qc)
        self.preimage = byte_vector(preimage)
        self.availability = byte_vector(availability)
        self.header_fields = fields(self.header, 40, len(self.header), 12)
        self.table = byte_vector(self.availability[40:])
        self.availability_flags = None
        if self.wire() != wire:
            raise AssertionError("the block does not round-trip")

    def count(self):
        return struct.unpack(">I", self.table[:4])[0]

    def signature_at(self, index):
        """Offset of signature `index` in the table; 0 is the manifest signature."""
        return 4 + 32 * self.count() + 96 * index

    def payload_len(self):
        return struct.unpack("<I", self.header_fields[8])[0]

    def wire(self):
        header = reframe(self.header, compact(*self.header_fields))
        availability = reframe(self.availability, vector(self.table), self.availability_flags)
        inner = compact(vector(header), vector(self.qc), vector(self.preimage), vector(availability))
        payload = compact(self.signatures, self.proposal, self.result, b"\x01" + compact(inner))
        return b"\x01" + reframe(self.frame, payload)


# --- BLS12-381 G2, only what the forgeries need ------------------------------------------------

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
B2 = (4, 4)


def f2_mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def f2_add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def f2_sub(a, b):
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def f2_inv(a):
    d = pow(a[0] * a[0] + a[1] * a[1], P - 2, P)
    return (a[0] * d % P, -a[1] * d % P)


def f2_sqrt(a):
    if a == (0, 0):
        return a
    norm = (a[0] * a[0] + a[1] * a[1]) % P
    s = pow(norm, (P + 1) // 4, P)
    if s * s % P != norm:
        return None
    for root in (s, P - s):
        delta = (a[0] + root) * pow(2, P - 2, P) % P
        x0 = pow(delta, (P + 1) // 4, P)
        if x0 == 0 or x0 * x0 % P != delta:
            continue
        candidate = (x0, a[1] * pow(2 * x0, P - 2, P) % P)
        if f2_mul(candidate, candidate) == a:
            return candidate
    if a[1] == 0:
        t = pow(-a[0] % P, (P + 1) // 4, P)
        if t * t % P == -a[0] % P:
            return (0, t)
    return None


def g2_add(p, q):
    """Affine addition; None is the identity."""
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if f2_add(p[1], q[1]) == (0, 0):
            return None
        slope = f2_mul(f2_mul((3, 0), f2_mul(p[0], p[0])), f2_inv(f2_add(p[1], p[1])))
    else:
        slope = f2_mul(f2_sub(q[1], p[1]), f2_inv(f2_sub(q[0], p[0])))
    x = f2_sub(f2_sub(f2_mul(slope, slope), p[0]), q[0])
    return (x, f2_sub(f2_mul(slope, f2_sub(p[0], x)), p[1]))


def g2_neg(p):
    return None if p is None else (p[0], (-p[1][0] % P, -p[1][1] % P))


def g2_mul(p, scalar):
    out = None
    while scalar:
        if scalar & 1:
            out = g2_add(out, p)
        p = g2_add(p, p)
        scalar >>= 1
    return out


def largest(y):
    return y[1] > (P - 1) // 2 if y[1] else y[0] > (P - 1) // 2


def g2_point(x, sign):
    y = f2_sqrt(f2_add(f2_mul(f2_mul(x, x), x), B2))
    if y is None:
        return None
    return (x, y if largest(y) == sign else (-y[0] % P, -y[1] % P))


def g2_decompress(data):
    if len(data) != 96 or data[0] & 0xC0 != 0x80:
        raise AssertionError("not a compressed non-identity G2 point")
    x = (int.from_bytes(data[48:], "big"), int.from_bytes(bytes([data[0] & 0x1F]) + data[1:48], "big"))
    point = g2_point(x, bool(data[0] & 0x20))
    if point is None or x[0] >= P or x[1] >= P:
        raise AssertionError("not a G2 curve point")
    return point


def g2_compress(point):
    out = bytearray(point[0][1].to_bytes(48, "big") + point[0][0].to_bytes(48, "big"))
    out[0] |= 0x80 | (0x20 if largest(point[1]) else 0)
    return bytes(out)


def outside_subgroup():
    """A compressed point of the twist that is not in the prime-order subgroup."""
    k = 1
    while True:
        point = g2_point((k, 0), False)
        if point is not None and g2_mul(point, R) is not None:
            return g2_compress(point)
        k += 1


# --- Faults ------------------------------------------------------------------------------------

def flip(data, at, bit=0):
    out = bytearray(data)
    out[at] ^= 1 << bit
    return bytes(out)


def replace(data, at, new):
    return data[:at] + new + data[at + len(new):]


def manifest_signature_bit(b):
    b.table = flip(b.table, b.signature_at(0) + 95)


def row_signature_bit(b):
    b.table = flip(b.table, b.signature_at(b.count()) + 47, 3)


def row_hash_bit(b):
    b.table = flip(b.table, 4 + 32 * (b.count() - 1) + 7, 5)


def rows_swapped(b):
    first, second = b.signature_at(1), b.signature_at(2)
    one, two = b.table[first:first + 96], b.table[second:second + 96]
    b.table = replace(replace(b.table, first, two), second, one)


def pair_forgery(b):
    """Two row signatures moved by +d and -d: each is wrong, their plain sum is the same."""
    first, second = b.signature_at(2), b.signature_at(b.count())
    one = g2_decompress(b.table[first:first + 96])
    two = g2_decompress(b.table[second:second + 96])
    delta = g2_decompress(b.table[b.signature_at(0):b.signature_at(0) + 96])
    moved, back = g2_add(one, delta), g2_add(two, g2_neg(delta))
    if moved is None or back is None or g2_add(moved, back) != g2_add(one, two):
        raise AssertionError("the forged pair does not keep the plain sum")
    b.table = replace(replace(b.table, first, g2_compress(moved)), second, g2_compress(back))
    if g2_decompress(b.table[first:first + 96]) != moved:
        raise AssertionError("the forged point does not round-trip")


def signature_identity(b):
    b.table = replace(b.table, b.signature_at(1), b"\xc0" + bytes(95))


OUTSIDE = []


def signature_outside_group(b):
    if not OUTSIDE:
        OUTSIDE.append(outside_subgroup())
    b.table = replace(b.table, b.signature_at(3), OUTSIDE[0])


def table_truncated(b):
    b.table = b.table[:-96]


def table_overlong(b):
    b.table = b.table + b.table[-96:]


def table_other_shape(b):
    count = b.count()
    hashes = b.table[4:4 + 32 * count]
    signatures = b.table[4 + 32 * count:]
    b.table = struct.pack(">I", 2 * count) + hashes + hashes + signatures + signatures[96:]


def frame_layout(b):
    b.availability_flags = 2


def payload_bit(b):
    b.proposal = flip(b.proposal, len(b.proposal) - 20, 2)


def availability_digest_bit(b):
    b.header_fields[7] = flip(b.header_fields[7], 32)


def wrong_proposer(b):
    seat = struct.unpack("<I", b.header_fields[9])[0]
    b.header_fields[9] = struct.pack("<I", seat ^ 1)


def payload_length_shape(b):
    b.header_fields[8] = struct.pack("<I", b.payload_len() + 4 * 262144)


# --- The certificate folded into the availability product --------------------------------------

EPOCHS = []  # (first height, last height, keys in seat order, layout) from --epoch-checkpoints


def load_epochs(paths):
    for path in paths:
        document = json.loads(Path(path).read_text())
        for epoch in document["epochs"]:
            first = epoch["first"] if document["height"] < epoch["first"] - 1 else document["height"]
            keys = [bytes.fromhex(entry["key"]) for entry in epoch["roster"]]
            EPOCHS.append((first, epoch["last"], keys, epoch["layout"]))


def epoch_at(height):
    for first, last, keys, layout in EPOCHS:
        if first <= height <= last:
            return keys, layout
    raise AssertionError(f"no roster for height {height}: pass --epoch-checkpoints")


def row_sizes(payload, layout):
    """RS16 row widths in index order (rs16::shape and chunk_range)."""
    k, m, maximum = layout["data_shards"], layout["parity_shards"], layout["chunk_size"]
    capacity = k * maximum
    stripes = 1 + (payload - 1) // capacity
    remaining = payload - (stripes - 1) * capacity
    terminal = 2 * (1 + (remaining - 1) // (2 * k))
    return [maximum if index // (k + m) < stripes - 1 else terminal for index in range(stripes * (k + m))]


def statement_digests(b, core):
    """SHA-256 of the manifest statement and of each row statement (da_manifest::statements)."""
    h = b.header_fields
    instance, epoch_field = h[0][1:], h[1]
    epoch, context = int.from_bytes(epoch_field[1:9], "little"), epoch_field[11:43]
    height, view = int.from_bytes(h[2], "little"), int.from_bytes(h[3], "little")
    content = h[7][1:]

    def statement(kind):
        return (b"sumeragi/availability/sign" + bytes([kind]) + instance + epoch.to_bytes(8, "big")
                + context + height.to_bytes(8, "big") + view.to_bytes(8, "big") + core + content)

    _, layout = epoch_at(height)
    sizes = row_sizes(b.payload_len(), layout)
    if len(sizes) != b.count():
        raise AssertionError("the table does not have the layout's row count")
    out = [hashlib.sha256(statement(0)).digest()]
    prefix = statement(1)
    for index, size in enumerate(sizes):
        commitment = b.table[4 + 32 * index:4 + 32 * index + 32]
        out.append(hashlib.sha256(prefix + struct.pack(">II", index, size) + commitment).digest())
    return out


def roster_commitment(keys):
    c = bytes(32)
    for key in keys:
        c = hashlib.sha256(c + key).digest()
    return c


def certificate_cancel(b):
    """Row signature s_j + d and certificate signature s_c - [r_j]d with r_j drawn from the rows only."""
    qc_fields = fields(b.qc, 40, len(b.qc), 9)
    core, signature = qc_fields[5][1:], qc_fields[8][1:]
    if len(core) != 32 or len(signature) != 96 or b.qc[-96:] != signature:
        raise AssertionError("unexpected commit certificate layout")
    height = int.from_bytes(b.header_fields[2], "little")
    keys, _ = epoch_at(height)
    seat = struct.unpack("<I", b.header_fields[9])[0]
    digests = statement_digests(b, core)
    count = b.count() + 1
    row = b.count()
    at = b.signature_at(row)
    delta = g2_decompress(b.table[b.signature_at(0):b.signature_at(0) + 96])
    moved = g2_add(g2_decompress(b.table[at:at + 96]), delta)
    b.table = replace(b.table, at, g2_compress(moved))
    transcript = (b"iroha/bls/certified-rows/v1" + roster_commitment(keys) + struct.pack(">III", len(keys), seat, count))
    for index in range(count):
        transcript += digests[index] + b.table[b.signature_at(index):b.signature_at(index) + 96]
    root = hashlib.sha256(transcript).digest()
    weight = int.from_bytes(hashlib.sha256(b"iroha/bls/certified-rows-weight/v1" + root + struct.pack(">I", row)).digest()[:16], "big")
    forged = g2_compress(g2_add(g2_decompress(signature), g2_neg(g2_mul(delta, weight))))
    b.qc = reframe(b.qc[:40], b.qc[40:-96] + forged)


CASES = {
    "manifest-signature-bit": manifest_signature_bit,
    "row-signature-bit": row_signature_bit,
    "row-hash-bit": row_hash_bit,
    "rows-swapped": rows_swapped,
    "pair-forgery": pair_forgery,
    "signature-identity": signature_identity,
    "signature-outside-group": signature_outside_group,
    "table-truncated": table_truncated,
    "table-overlong": table_overlong,
    "table-other-shape": table_other_shape,
    "frame-layout": frame_layout,
    "payload-bit": payload_bit,
    "availability-digest-bit": availability_digest_bit,
    "wrong-proposer": wrong_proposer,
    "payload-length-shape": payload_length_shape,
    "certificate-cancel": certificate_cancel,
}


# --- Stores and runs ---------------------------------------------------------------------------

def blocks(store, through):
    return [stored_block(store, height) for height in range(1, through + 1)]


def write_store(source, wires, directory):
    """A Kura store with the given blocks; the hash journal and the marker are unchanged."""
    directory.mkdir(mode=0o700)
    for name in ("blocks.count.norito", "blocks.hashes"):
        shutil.copy2(source / name, directory / name)
    index = bytearray()
    offset = 0
    for wire in wires:
        index += struct.pack("<QQ", offset, len(wire))
        offset += len(wire)
    for name, data in (("blocks.data", b"".join(wires)), ("blocks.index", bytes(index))):
        path = directory / name
        path.write_bytes(data)
        path.chmod(0o600)


def run(command):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=1800,
                          env={**os.environ, "PATH": ""})
    return done.returncode, done.stdout, done.stderr.strip()[-400:]


def rust_run(args, store, through, expected):
    code, out, err = run([args.rust, "--genesis", args.capture / "genesis.signed.nrt", "--genesis-hash",
                          args.genesis_hash, "--chain-id", args.chain, "--store", store,
                          "--receipts", through])
    certified = code == 0 and rust_receipts(out) == expected[:through - 1]
    return dict(exit=code, certified=certified, error=err)


def judge(args, expected, wires, case, height, work):
    """Both sides on one store. `height` is the faulty height, or None for the control."""
    directory = Path(tempfile.mkdtemp(prefix=f"{case}-{height}-", dir=work))
    try:
        store = directory / "canonical"
        write_store(args.capture / "canonical", wires, store)
        archive = directory / "wires"
        archive.mkdir()
        for at, wire in enumerate(wires[1:], start=2):
            (archive / f"{at}.wire").write_bytes(wire)
        through = len(wires)
        below = expected[:through - 1] if height is None else expected[:height - 2]
        rust = {}
        if height is None:
            rust["all"] = rust_run(args, store, through, expected)
            rust_ok = rust["all"]["certified"]
        else:
            rust["at"] = rust_run(args, store, height, expected)
            rust_ok = rust["at"]["exit"] != 0
            if height > 2:
                rust["below"] = rust_run(args, store, height - 1, expected)
                rust_ok = rust_ok and rust["below"]["certified"]
        peers = {}
        for name, peer in args.peer:
            code, out, err = run([peer, "replay-wire", args.capture / "checkpoint.json", archive, through])
            try:
                rows = native_receipts(out)
            except AssertionError as problem:
                rows = None
                err = str(problem)
            ok = rows == below and code == (0 if height is None else 19)
            peers[name] = dict(exit=code, certified_through=rows[-1][0] if rows else None,
                               receipts_match=rows == below, ok=ok, error=err)
        return dict(case=case, height=height, rust=rust, rust_ok=rust_ok, peers=peers,
                    sha256=hashlib.sha256(b"".join(wires)).hexdigest())
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def peer_arg(text):
    name, _, path = text.partition("=")
    if not name or not path:
        raise argparse.ArgumentTypeError("expected NAME=PATH")
    return name, Path(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--peer", action="append", type=peer_arg, required=True, metavar="NAME=PATH")
    parser.add_argument("--chain", required=True)
    parser.add_argument("--genesis-hash", required=True)
    parser.add_argument("--through", type=int, default=193)
    parser.add_argument("--heights", default="2,64,65,128,129,192,193",
                        help="faulty heights, comma separated")
    parser.add_argument("--cases", default=",".join(CASES), help="fault names, comma separated")
    parser.add_argument("--expect-accept", default="", metavar="PEER:CASE,...",
                        help="peers that must certify the faulty height of a case (to show that a "
                             "deliberately weakened build accepts a forgery)")
    parser.add_argument("--epoch-checkpoints", default="",
                        help="checkpoint JSON files whose rosters cover the faulty heights, comma "
                             "separated (certificate-cancel only)")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    heights = [int(h) for h in args.heights.split(",") if h]
    cases = [c for c in args.cases.split(",") if c]
    if any(c not in CASES for c in cases) or any(not 2 <= h <= args.through for h in heights):
        parser.error("unknown case or height outside the capture")
    weakened = {tuple(item.split(":")) for item in args.expect_accept.split(",") if item}
    load_epochs([args.capture / "checkpoint.json"]
                + [Path(item) for item in args.epoch_checkpoints.split(",") if item])
    evidence = json.loads((args.capture / "rust-kura-receipts.json").read_text())
    records = next(iter(evidence.values())) if isinstance(evidence, dict) else evidence
    expected = [(r["height"], r["core_hash"], r["result"]) for r in records if 1 < r["height"] <= args.through]
    original = blocks(args.capture / "canonical", args.through)
    for wire in original[1:]:
        Block(wire)
    jobs = [("unmodified", None, original)]
    for case in cases:
        for height in heights:
            block = Block(original[height - 1])
            CASES[case](block)
            changed = block.wire()
            if changed == original[height - 1]:
                raise AssertionError(f"{case} did not change height {height}")
            jobs.append((case, height, original[:height - 1] + [changed] + original[height:]))
    results = []
    with tempfile.TemporaryDirectory(prefix="tamper-replay-") as work:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = [pool.submit(judge, args, expected, wires, case, height, work)
                       for case, height, wires in jobs]
            for future in futures:
                row = future.result()
                results.append(row)
                verdicts = " ".join(f"{name}={'ok' if peer['ok'] else 'DIFFERS'}"
                                    for name, peer in row["peers"].items())
                print(f"{row['case']:<24} {row['height'] or 'all':>4} rust={'ok' if row['rust_ok'] else 'DIFFERS'} "
                      f"{verdicts}", flush=True)
    failures = []
    for row in results:
        if not row["rust_ok"]:
            failures.append(f"rust {row['case']} {row['height']}")
        for name, peer in row["peers"].items():
            if (name, row["case"]) in weakened:
                # A weakened build must show the fault it exists to demonstrate.
                if peer["exit"] != 0 or peer["certified_through"] != args.through:
                    failures.append(f"{name} did not accept {row['case']} {row['height']}")
            elif not peer["ok"]:
                failures.append(f"{name} {row['case']} {row['height']}")
    document = dict(capture=str(args.capture), rust=str(args.rust),
                    rust_sha256=hashlib.sha256(args.rust.read_bytes()).hexdigest(),
                    peers={name: dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                           for name, path in args.peer},
                    through=args.through, heights=heights, cases=cases,
                    expect_accept=sorted(":".join(item) for item in weakened),
                    failures=failures, results=results)
    if args.out:
        args.out.write_text(json.dumps(document, indent=2) + "\n")
    print(f"{len(results)} stores, {len(failures)} disagreements")
    for failure in failures:
        print("  " + failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
