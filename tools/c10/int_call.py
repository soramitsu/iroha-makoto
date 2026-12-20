"""Compare signed public Int calls in iroha3_peer with the pinned Rust C10 IVM."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import gzip
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack, unpack
import subprocess
import tempfile

from compare import FIELDS, HERE, REVISION, TITLE, compare, parse_row, record
from unit import Binding
from values import number

BINDINGS = (HERE.parents[1] / "libraries/ivm_artifact_admission/conformance/executable"
            / f"int-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"int_call-{REVISION[:10]}.txt.gz"
COLUMNS = FIELDS + ["result_count", "result_pointer"] + [f"limb{i}" for i in range(8)]
CRATES = ("ivm", "iroha_allocation", "iroha_crypto", "norito", "ivm_abi", "iroha_primitives")


@dataclass(frozen=True)
class Case:
    binding: Binding
    gas: int
    value: int
    status: int
    variant: int = 0
    cost: int | None = None
    result: int | None = None
    pointer: int = 0x200000

    def frame(self):
        # The Rust runner constructs the nominal argument record from the
        # signed descriptor, independently of the node's argument decoder.
        data = mantissa(self.value)
        return pack("<QBI", self.gas, self.variant, len(data)) + data + self.binding.raw


def mantissa(value):
    bits = (value if value >= 0 else ~value).bit_length()
    return value.to_bytes((bits + 8) // 8, "little", signed=True) if value else b""


def bindings(path, *, mixed=False, unit=False):
    accept, refuse = (b"\x0b", b"\x0c") if mixed else (b"\x07", b"\x08")
    if unit:
        accept, refuse = b"\x11", b"\x12"
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    source = BytesIO(data)

    def take(size):
        chunk = source.read(size)
        if len(chunk) != size:
            raise SystemExit("truncated Int admission stream")
        return chunk

    def field():
        return take(unpack("<I", take(4))[0])

    while (tag := take(1)) != b"\0":
        if tag not in (accept, refuse):
            raise SystemExit(f"unknown Int admission tag {tag!r}")
        start = source.tell()
        image, manifest = field(), field()
        signer, signature, registered = take(32), take(64), take(32)
        entry = field().decode()
        raw = data[start:source.tell()]
        if tag == accept:
            _, _, _, count, kind = unpack("<IIIIB", take(17))
            if unit:
                if not 1 <= count <= 16 or kind != 0:
                    raise SystemExit("unsupported Unit argument signature")
            elif mixed:
                if not 2 <= count <= 16 or kind not in (1, 2):
                    raise SystemExit("unsupported mixed signature")
            elif count != 1 or kind != 2:
                raise SystemExit("unsupported public Int signature")
        yield Binding(tag == accept, image, manifest, signer, signature, registered, entry, raw)
    if source.read(1):
        raise SystemExit("trailing data in signed Int cases")


def charges(value, schema_size=77):
    # Compact lengths cross 127 independently at three nested fields.
    def field(n):
        return n + (1 if n < 128 else 2)

    tlv = 83 + len(mantissa(value))
    atom = 4 + field(8 + tlv)
    record_size = 40 + 33 + field(8 + field(atom))
    # Admission reserves another record plus worst-case pointer alignment.
    # Actual preparation only debits the aligned envelope and one table slot.
    pre = 32 + record_size + schema_size + 8
    threshold = pre + record_size + 7
    charged = pre + ((tlv + 7) & ~7)
    # Validate the argument and returned pointer separately.
    cost = charged + 48 + 2 * (16 + tlv)
    return threshold, charged, cost


def programs(path):
    corpus = list(bindings(path))
    if [b.accepted for b in corpus] != [True] * 6 + [False] * 20:
        raise SystemExit("expected the signed Int identity admission corpus")
    cases = {}
    # Two malformed pointers trap NoritoInvalid. An unwritten result fails
    # the protected return integrity check before pointer validation.
    for i, binding in enumerate(corpus):
        status = 1 if not binding.accepted else [0, 0, 0, 14, 14, 5][i]
        cases[f"int/binding-{i}"] = Case(binding, 1_000_000, 1, status)

    def identity(label, value, gas=1_000_000, binding=0):
        threshold, _, cost = charges(value, 78 if binding == 2 else 77)
        status = 1 if gas < threshold else 2 if gas < cost else 0
        cases[f"int/{label}"] = Case(corpus[binding], gas, value, status,
                                     cost=cost if status == 0 else None)

    # The public amount parameter has one more byte than value. It is a
    # legal parameter even though that spelling is reserved as a type.
    for gas in (484, 485, 633, 634):
        identity(f"amount-{gas}", 1, gas, binding=2)
    for i, fault in ((3, 14), (4, 14), (5, 5)):
        for gas in (530, 531):
            cases[f"int/fault-{i}-{gas}"] = Case(corpus[i], gas, 1, 2 if gas < 531 else fault)

    # All 64 signed mantissa widths, including the two endpoints of Int.
    identity("zero", 0)
    for width in range(1, 65):
        sign = 1 << (8 * width - 1)
        identity(f"min-{width}", -sign)
        identity(f"max-{width}", sign - 1)
    for i, value in enumerate([-1, 1, 128, -129, 1 << 63, 1 << 64, -(1 << 64) - 1,
                               int.from_bytes(bytes(range(64)), "little")]):
        identity(f"other-{i}", value)
    # Gas boundaries through input materialization and protected result
    # validation. The pointer charge is atomic, so sample each side.
    for width in (0, 1, 6, 23, 32, 37, 64):
        value = (1 << (width * 8 - 1)) - 1 if width else 0
        gate, pre, total = charges(value)
        entry = pre + 20 + 99 + width
        tests = {0, pre, gate - 1, gate, entry - 1, entry, entry + 1,
                 total - 1, total, total + 1}
        if width == 1:
            tests.update(range(entry, total - 99))
        for gas in sorted(tests):
            identity(f"gas-{width}-{gas}", value, gas)
    for variant, label in enumerate((
        "wrong-schema", "bool", "no-atoms", "extra-atom", "crc", "truncated", "trailing",
        "wrong-pointer-kind", "version", "length", "digest", "inner-crc", "inner-schema",
        "inner-flags", "nonminimal-zero", "redundant-positive", "redundant-negative",
        "above-maximum", "below-minimum", "short-tlv", "trailing-tlv", "mantissa-length",
        "empty-pointer",
    ), 1):
        cases[f"int/record-{label}"] = Case(corpus[0], 1_000, 1, 1, variant)
    return cases


def rust_results(libraries, frames, adapter="int_call"):
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / adapter
        build = ["rustc", "--edition=2024", "-C", "strip=debuginfo", HERE / f"{adapter}.rs", "-o", oracle]
        for name, library in zip(CRATES, libraries):
            path = library.resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
        subprocess.run(build, check=True)
        output = subprocess.check_output([oracle], input=b"".join(frames.values()), timeout=240)
    lines = output.splitlines()
    if len(lines) != len(frames) or not output.endswith(b"\n"):
        raise SystemExit(f"Rust produced {len(lines)}/{len(frames)} Int decisions")
    records, rows = {}, {}
    for name, line in zip(frames, lines):
        payload, row = line.split(b" ", 1)
        records[name] = b"" if payload == b"-" else bytes.fromhex(payload.decode())
        rows[name] = parse_row(name, row, len(COLUMNS))
    return records, rows


def recorded(frames, fixture):
    # Each transcript input binds the signed admission and gas to the actual
    # canonical or malformed Norito bytes supplied to both implementations.
    records, rows = {}, {}
    with gzip.open(fixture) as source:
        if source.readline() != TITLE:
            raise SystemExit("wrong C10 Int fixture revision")
        for name, frame in frames.items():
            prefix = f"{name} {sha256(frame).hexdigest()}".encode()
            line = source.readline()
            if not line.startswith(prefix) or not line.endswith(b"\n"):
                raise SystemExit(f"recorded input differs at {name}")
            payload, row = line[len(prefix):-1].split(b" ", 1)
            records[name] = bytes.fromhex(payload.decode())
            rows[name] = parse_row(name, row, len(COLUMNS))
        if source.read(1):
            raise SystemExit("unexpected additional signed Int cases")
    return records, rows


def check_reference(cases, records, rows):
    for name, case in cases.items():
        row = rows[name]
        if row[0] != case.status or bool(records[name]) != case.binding.accepted:
            raise SystemExit(f"{name} expected status {case.status}, got {row}")
        if case.binding.accepted and not case.variant:
            if not records[name].endswith(number(17, case.value)):
                raise SystemExit(f"{name} unexpected Int payload")
        if row == (1,):
            continue
        value = case.value if case.result is None else case.result
        result = ((1, case.pointer, *unpack("<8Q", value.to_bytes(64, "little", signed=True)))
                  if case.status == 0 else (0,) * 10)
        if row[-10:] != result:
            raise SystemExit(f"{name} unexpected result {row[-10:]}")
        if case.cost is not None and row[2] != case.gas - case.cost:
            raise SystemExit(f"{name} unexpected gas charge {case.gas - row[2]}")


def replay(peer, cases, records, expected, controls):
    primary, renamed = controls

    def invoke(name, args, code):
        result = subprocess.run([peer, "run-c10-int", *args], capture_output=True, timeout=30)
        if result.returncode != code or (code and result.stdout):
            raise SystemExit(f"{name} expected exit {code}, got {result.returncode}, "
                             f"stdout={result.stdout[:200]!r}, stderr={result.stderr[:200]!r}")
        if code:
            return (1,)
        rows = result.stdout.splitlines()
        if len(rows) != 1 or not result.stdout.endswith(b"\n"):
            raise SystemExit(f"{name} expected one complete output row")
        return parse_row(name, rows[0], len(COLUMNS))

    def install(name):
        case = cases[name]
        b = case.binding
        (directory / "int.to").write_bytes(b.image)
        (directory / "int.manifest").write_bytes(b.manifest)
        (directory / "int.signature").write_bytes(b.signature)
        # A bad signature or selector fails before Rust can bind an argument
        # schema. Still provide a complete record to the peer in these cases.
        (directory / "int.record").write_bytes(records[name] or records[primary])
        return [directory, b.entry, str(case.gas), b.signer.hex(), b.registered.hex()]

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        actual = {name: invoke(name, install(name), 19 if expected[name] == (1,) else 0)
                  for name in cases}
        compare("Makoto Int", expected, actual, COLUMNS)
        args = install(primary)
        for suffix in ["to", "manifest", "signature", "record"]:
            path = directory / f"int.{suffix}"
            data = path.read_bytes()
            path.unlink()
            invoke(f"missing {suffix}", args, 12)
            path.write_bytes(data[:-1])
            invoke(f"truncated {suffix}", args, 19)
            path.write_bytes(data + b"\0")
            invoke(f"extra byte in {suffix}", args, 19)
            path.write_bytes(data)
        (directory / "int.record").write_bytes(records[renamed])
        invoke("wrong parameter name", args, 19)
        args = install(primary)
        invoke("missing argument", args[:-1], 64)
        invoke("extra argument", args + ["extra"], 64)
        for index, invalid in ((2, "-1"), (2, str(1 << 64)), (3, "zz" * 32), (4, "00")):
            changed = args.copy()
            changed[index] = invalid
            invoke(f"invalid argument {index}", changed, 64)


def run_suite(description, *, title, binding_path, fixture, build_cases, controls,
              adapter="int_call", check_cases=check_reference, replay_cases=replay, checks=19):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--peer", type=Path, help="path to iroha3_peer")
    parser.add_argument("--bindings", type=Path, default=binding_path)
    parser.add_argument("--write-fixture", action="store_true")
    for name in CRATES:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", type=Path)
    args = parser.parse_args()
    libraries = [getattr(args, f"{name}_rlib") for name in CRATES]
    if (args.write_fixture or any(libraries)) and not all(libraries):
        parser.error("supply all six rlibs from the same Rust build")
    if not args.peer and not all(libraries):
        parser.error("specify --peer or the Rust libraries")
    cases = build_cases(args.bindings)
    frames = {name: case.frame() for name, case in cases.items()}
    if args.write_fixture:
        records, expected = rust_results(libraries, frames, adapter)
    else:
        records, expected = recorded(frames, fixture)
        if all(libraries):
            generated, rust = rust_results(libraries, frames, adapter)
            if generated != records:
                raise SystemExit("Rust generated different public argument records")
            compare(f"Rust {title}", expected, rust, COLUMNS)
    check_cases(cases, records, expected)
    if args.peer:
        replay_cases(args.peer.resolve(strict=True), cases, records, expected, controls)
    if args.write_fixture:
        inputs = {name: sha256(frame).digest() + records[name] for name, frame in frames.items()}
        record(fixture, inputs, expected)
        if recorded(frames, fixture) != (records, expected):
            raise SystemExit("Int fixture round trip failed")
    totals = Counter(row[0] for row in expected.values())
    print(f"C10 {title} {REVISION[:10]} {len(cases)} cases, {totals[0]} completed, "
          f"{totals[1]} refused, {len(cases) - totals[0] - totals[1]} trapped"
          + (f", {checks} peer input checks" if args.peer else " (Rust IVM)"))


if __name__ == "__main__":
    run_suite(__doc__, title="Int", binding_path=BINDINGS, fixture=FIXTURE,
              build_cases=programs, controls=("int/binding-0", "int/binding-2"))
