"""Compare signed public Boolean calls in iroha3_peer with the pinned Rust C10 IVM."""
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

BINDINGS = (HERE.parents[1] / "libraries/ivm_artifact_admission/conformance/executable"
            / f"bool-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"bool_call-{REVISION[:10]}.txt.gz"
COLUMNS = FIELDS + ["result_count", "result_word"]
CRATES = ("ivm", "iroha_allocation", "iroha_crypto", "norito", "ivm_abi")


@dataclass(frozen=True)
class Case:
    binding: Binding
    gas: int
    variant: int     # 0 absent, 1 false, 2 true, 3..10 malformed records
    status: int
    result: int = 0

    def frame(self):
        return pack("<QB", self.gas, self.variant) + self.binding.raw


def bindings(path, *, multi=False):
    accept, refuse = (b"\x09", b"\x0a") if multi else (b"\5", b"\6")
    minimum, maximum = (2, 16) if multi else (0, 1)
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    source = BytesIO(data)

    def take(size):
        chunk = source.read(size)
        if len(chunk) != size:
            raise SystemExit("truncated Boolean admission stream")
        return chunk

    def field():
        return take(unpack("<I", take(4))[0])

    while (tag := take(1)) != b"\0":
        if tag not in (accept, refuse):
            raise SystemExit(f"unknown Boolean admission tag {tag!r}")
        start = source.tell()
        image, manifest = field(), field()
        signer, signature, registered = take(32), take(64), take(32)
        entry = field().decode()
        raw = data[start:source.tell()]
        count = 0
        if tag == accept:
            _, _, _, count, boolean = unpack("<IIIIB", take(17))
            if not minimum <= count <= maximum or boolean != 1:
                raise SystemExit("unsupported public Boolean signature")
        yield Binding(tag == accept, image, manifest, signer, signature, registered, entry, raw), count
    if source.read(1):
        raise SystemExit("trailing data in signed Boolean cases")


def programs(path):
    corpus = list(bindings(path))
    if (len(corpus) != 24 or [n for _, n in corpus[:7]] != [0, 0, 1, 0, 1, 1, 0]
            or [b.accepted for b, _ in corpus] != [True] * 7 + [False] * 17):
        raise SystemExit("expected the pinned public Boolean admission cases")
    cases = {}
    for i, (binding, count) in enumerate(corpus):
        status = 1 if not binding.accepted else 15 if i == 6 else 0
        value = int(status == 0 and i != 1)
        cases[f"bool/binding-{i}"] = Case(binding, 1_000, 2 if count else 0, status, value)
    for i, value in [(0, 1), (1, 0)]:
        # The no-argument compiler programs cost 36, including the protected return.
        for gas in [*range(38), 1_000_000]:
            status = 2 if gas < 36 else 0
            cases[f"bool/const-{value}-{gas}"] = Case(corpus[i][0], gas, 0, status,
                                                      value if status == 0 else 0)
    for i, name, threshold in [(2, "identity", 294), (4, "view", 294), (5, "renamed", 295)]:
        # Preparation reserves an extra record length. The actual charge for
        # 'flag' is 205. A longer source name changes both the bound and charge.
        for value in [0, 1]:
            for gas in [0, 204, 205, 252, 253, threshold - 1, threshold, threshold + 1, 1_000_000]:
                status = 1 if gas < threshold else 0
                cases[f"bool/{name}-{value}-{gas}"] = Case(corpus[i][0], gas, value + 1, status,
                                                           value if status == 0 else 0)
    for variant, label in enumerate(["schema-hash", "wrong-atom", "no-atoms", "extra-atom",
                                     "checksum", "truncated", "trailing", "noncanonical"], 3):
        cases[f"bool/record-{label}"] = Case(corpus[2][0], 1_000, variant, 1)
    return cases


def rust_results(libraries, frames, adapter="bool_call"):
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / adapter
        build = ["rustc", "--edition=2024", "-C", "strip=debuginfo", HERE / f"{adapter}.rs", "-o", oracle]
        for name, library in zip(CRATES, libraries):
            path = library.resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
        subprocess.run(build, check=True)
        output = subprocess.check_output([oracle], input=b"".join(frames.values()), timeout=240)
    lines = output.splitlines()
    if len(lines) != len(frames):
        raise SystemExit(f"Rust produced {len(lines)}/{len(frames)} Boolean decisions")
    records, rows = {}, {}
    for name, line in zip(frames, lines):
        payload, row = line.split(b" ", 1)
        records[name] = b"" if payload == b"-" else bytes.fromhex(payload.decode())
        rows[name] = parse_row(name, row, len(COLUMNS))
    return records, rows


def recorded(frames, fixture=FIXTURE):
    # Each transcript input binds the signed admission and gas to the actual
    # canonical or malformed Norito bytes supplied to both implementations.
    records, rows = {}, {}
    with gzip.open(fixture) as source:
        if source.readline() != TITLE:
            raise SystemExit("wrong C10 Boolean fixture revision")
        for name, frame in frames.items():
            prefix = f"{name} {sha256(frame).hexdigest()}".encode()
            line = source.readline()
            if not line.startswith(prefix) or not line.endswith(b"\n"):
                raise SystemExit(f"recorded input differs at {name}")
            payload, row = line[len(prefix):-1].split(b" ", 1)
            records[name] = bytes.fromhex(payload.decode())
            rows[name] = parse_row(name, row, len(COLUMNS))
        if source.read(1):
            raise SystemExit("unexpected additional signed Boolean cases")
    return records, rows


def check_reference(cases, records, rows):
    for name, case in cases.items():
        row = rows[name]
        if row[0] != case.status or bool(records[name]) != bool(case.variant):
            raise SystemExit(f"{name} expected status {case.status}, got {row}")
        if row != (1,) and row[-2:] != (int(case.status == 0), case.result):
            raise SystemExit(f"{name} unexpected result {row[-2:]}")
    for label, cost in [("const-1", 36), ("identity-1", 253), ("renamed-1", 254)]:
        row = rows[f"bool/{label}-1000000"]
        if row[2] != 1_000_000 - cost:
            raise SystemExit(f"{label} unexpected charge {1_000_000 - row[2]}")


CONTROLS = ("bool/identity-1-294", "bool/renamed-1-295", "bool/const-1-36")


def replay(peer, cases, records, expected, controls=CONTROLS, *, prefix="bool"):
    primary, renamed, other = controls

    def invoke(name, args, code):
        result = subprocess.run([peer, f"run-c10-{prefix}", *args], capture_output=True, timeout=30)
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
        (directory / f"{prefix}.to").write_bytes(b.image)
        (directory / f"{prefix}.manifest").write_bytes(b.manifest)
        (directory / f"{prefix}.signature").write_bytes(b.signature)
        path = directory / f"{prefix}.record"
        if records[name]:
            path.write_bytes(records[name])
        else:
            path.unlink(missing_ok=True)
        return [directory, b.entry, str(case.gas), b.signer.hex(), b.registered.hex()]

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        actual = {name: invoke(name, install(name), 19 if expected[name] == (1,) else 0)
                  for name in cases}
        compare(f"Makoto {prefix}", expected, actual, COLUMNS)
        args = install(primary)
        for suffix in ["to", "manifest", "signature", "record"]:
            path = directory / f"{prefix}.{suffix}"
            data = path.read_bytes()
            path.unlink()
            invoke(f"missing {suffix}", args, 12)
            path.write_bytes(data[:-1])
            invoke(f"truncated {suffix}", args, 19)
            path.write_bytes(data + b"\0")
            invoke(f"extra byte in {suffix}", args, 19)
            path.write_bytes(data)
        (directory / f"{prefix}.record").write_bytes(records[renamed])
        invoke("wrong parameter name", args, 19)
        args = install(other)
        (directory / f"{prefix}.record").write_bytes(records[primary])
        invoke("unexpected record", args, 19)
        args = install(other)
        invoke("missing argument", args[:-1], 64)
        invoke("extra argument", args + ["extra"], 64)
        for index, invalid in ((2, "-1"), (2, str(1 << 64)), (3, "zz" * 32), (4, "00")):
            changed = args.copy()
            changed[index] = invalid
            invoke(f"invalid argument {index}", changed, 64)


def run_suite(description, *, title, binding_path, fixture, adapter, build_cases, check_cases, controls):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--peer", type=Path, help="path to iroha3_peer (run-c10-bool)")
    parser.add_argument("--bindings", type=Path, default=binding_path)
    parser.add_argument("--write-fixture", action="store_true")
    for name in CRATES:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", type=Path)
    args = parser.parse_args()
    libraries = [getattr(args, f"{name}_rlib") for name in CRATES]
    if (args.write_fixture or any(libraries)) and not all(libraries):
        parser.error("supply all five rlibs from the same Rust build")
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
            compare("Rust Boolean", expected, rust, COLUMNS)
    check_cases(cases, records, expected)
    if args.peer:
        replay(args.peer.resolve(strict=True), cases, records, expected, controls)
    if args.write_fixture:
        inputs = {name: sha256(frame).digest() + records[name] for name, frame in frames.items()}
        record(fixture, inputs, expected)
        if recorded(frames, fixture) != (records, expected):
            raise SystemExit("Boolean fixture round trip failed")
    totals = Counter(row[0] for row in expected.values())
    print(f"C10 {title} {REVISION[:10]} {len(cases)} cases, {totals[0]} completed, "
          f"{totals[1]} refused, {len(cases) - totals[0] - totals[1]} trapped"
          + (", 20 peer input checks" if args.peer else " (Rust IVM)"))


def main():
    run_suite(__doc__, title="Bool", binding_path=BINDINGS, fixture=FIXTURE, adapter="bool_call",
              build_cases=programs, check_cases=check_reference, controls=CONTROLS)


if __name__ == "__main__":
    main()
