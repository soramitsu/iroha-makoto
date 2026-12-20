"""Replay signed Kotodama Unit calls with iroha3_peer and the pinned Rust IVM."""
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

from compare import FIELDS, HERE, REVISION, compare, parse_row, record, recorded_results

BINDINGS = (HERE.parents[1] / "libraries/ivm_artifact_admission/conformance/executable"
            / f"unit-{REVISION[:10]}.bin.gz")
FIXTURE = HERE / f"unit-{REVISION[:10]}.txt.gz"
COLUMNS = FIELDS + ["result_count", "result_word"]
CRATES = ("ivm", "iroha_allocation", "iroha_crypto", "norito")


@dataclass(frozen=True)
class Binding:
    accepted: bool
    image: bytes
    manifest: bytes
    signer: bytes
    signature: bytes
    registered: bytes
    entry: str
    raw: bytes

    def files(self):
        return {"unit.to": self.image, "unit.manifest": self.manifest,
                "unit.signature": self.signature}


def bindings(path):
    # Share the exact signed Kotodama artifacts and counterexamples used by
    # ivm_artifact_admission. Only their execution results live in this suite.
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    source = BytesIO(data)

    def take(size):
        chunk = source.read(size)
        if len(chunk) != size:
            raise SystemExit("truncated Unit bindings")
        return chunk

    def field():
        return take(unpack("<I", take(4))[0])

    while (tag := take(1)) != b"\0":
        if tag not in (b"\3", b"\4"):
            raise SystemExit(f"unexpected Unit binding tag {tag!r}")
        start = source.tell()
        image, manifest = field(), field()
        signer, signature, registered = take(32), take(64), take(32)
        entry = field().decode()
        raw = data[start:source.tell()]
        if tag == b"\3":
            take(12)  # instruction PC, selected PC and frame size from admission
        yield Binding(tag == b"\3", image, manifest, signer, signature, registered, entry, raw)
    if source.read(1):
        raise SystemExit("trailing bytes in Unit bindings")


def programs(path):
    cases = {}
    for i, binding in enumerate(bindings(path)):
        if i == 0:
            if not binding.accepted or binding.entry != "run":
                raise SystemExit("expected the signed Sample.run binding first")
            for gas in [*range(37), 10_000_000]:
                cases[f"unit/gas-{gas}"] = (binding, gas)
        cases[f"unit/binding-{i}-{binding.entry}"] = (binding, 100)
    return cases


def rust_results(libraries, frames):
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "unit"
        build = ["rustc", "--edition=2024", HERE / "unit.rs", "-o", oracle]
        for name, library in zip(CRATES, libraries):
            path = library.resolve(strict=True)
            build.extend(["-L", f"dependency={path.parent}", "--extern", f"{name}={path}"])
        subprocess.run(build, check=True)
        output = subprocess.check_output([oracle], input=b"".join(frames.values()), timeout=120)
    rows = output.splitlines()
    if len(rows) != len(frames):
        raise SystemExit(f"Rust produced {len(rows)}/{len(frames)} Unit results")
    return {name: parse_row(name, row, len(COLUMNS)) for name, row in zip(frames, rows)}


def check_reference(cases, rows):
    for name, (binding, gas) in cases.items():
        row = rows[name]
        if binding.accepted != (row != (1,)):
            raise SystemExit(f"{name} admission disagrees with the signed Rust corpus")
        if row == (1,):
            continue
        if name.startswith("unit/gas-") and row[0] != (2 if gas < 36 else 0):
            raise SystemExit(f"{name} unexpected metering result {row[0]}")
        if row[-2:] != (int(row[0] == 0), 0):
            raise SystemExit(f"{name} unexpected Unit result {row[-2:]}")
    if not {0, 1, 2, 4, 5, 15}.issubset(row[0] for row in rows.values()):
        raise SystemExit("missing Unit success, refusal, gas, memory, control-flow or decode outcome")


def replay(peer, cases, expected):
    def invoke(name, args, code=0):
        result = subprocess.run([peer, "run-c10-unit", *args], capture_output=True, timeout=30)
        if result.returncode != code or (code and result.stdout):
            raise SystemExit(f"{name} expected exit {code}, got {result.returncode}, "
                             f"stdout={result.stdout[:200]!r}, stderr={result.stderr[:200]!r}")
        if code:
            return (1,)
        rows = result.stdout.splitlines()
        if len(rows) != 1 or not result.stdout.endswith(b"\n"):
            raise SystemExit(f"{name} expected exactly one complete output row")
        return parse_row(name, rows[0], len(COLUMNS))

    def install(binding, gas):
        for filename, data in binding.files().items():
            (directory / filename).write_bytes(data)
        return [directory, binding.entry, str(gas), binding.signer.hex(), binding.registered.hex()]

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        actual = {}
        for name, (binding, gas) in cases.items():
            actual[name] = invoke(name, install(binding, gas), 0 if binding.accepted else 19)
        compare("Makoto Unit", expected, actual, COLUMNS)
        sample, gas = cases["unit/gas-36"]
        args = install(sample, gas)
        for filename, data in sample.files().items():
            path = directory / filename
            path.unlink()
            invoke(f"missing {filename}", args, 12)
            path.write_bytes(data[:-1])
            invoke(f"truncated {filename}", args, 19)
            path.write_bytes(data + b"\0")
            invoke(f"extra byte in {filename}", args, 19)
            path.write_bytes(data)
        invoke("missing argument", args[:-1], 64)
        invoke("extra argument", args + ["extra"], 64)
        for index, invalid in ((2, "-1"), (2, str(1 << 64)), (3, "zz" * 32), (4, "00")):
            changed = args.copy()
            changed[index] = invalid
            invoke(f"invalid argument {index}", changed, 64)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, help="path to iroha3_peer (run-c10-unit)")
    parser.add_argument("--bindings", type=Path, default=BINDINGS,
                        help="signed unit-*.bin.gz or raw Unit admission stream")
    parser.add_argument("--write-fixture", action="store_true",
                        help="regenerate the execution fixture using all four matching Rust rlibs")
    for name in CRATES:
        parser.add_argument(f"--{name.replace('_', '-')}-rlib", type=Path)
    args = parser.parse_args()
    libraries = [getattr(args, f"{name}_rlib") for name in CRATES]
    if (args.write_fixture or any(libraries)) and not all(libraries):
        parser.error("supply all four rlibs from the same Rust build")
    if not args.peer and not all(libraries):
        parser.error("specify --peer or the Rust libraries")
    cases = programs(args.bindings)
    frames = {name: pack("<Q", gas) + binding.raw for name, (binding, gas) in cases.items()}
    digests = {name: sha256(frame).digest() for name, frame in frames.items()}
    if args.write_fixture:
        expected = rust_results(libraries, frames)
    else:
        expected = recorded_results(FIXTURE, digests, len(COLUMNS))
        if all(libraries):
            compare("Rust Unit", expected, rust_results(libraries, frames), COLUMNS)
    check_reference(cases, expected)
    if args.peer:
        replay(args.peer.resolve(strict=True), cases, expected)
    if args.write_fixture:
        record(FIXTURE, digests, expected)
        if recorded_results(FIXTURE, digests, len(COLUMNS)) != expected:
            raise SystemExit("Unit fixture round trip failed")
    totals = Counter(row[0] for row in expected.values())
    print(f"C10 Unit {REVISION[:10]} {len(cases)} cases, {totals[0]} completed, "
          f"{totals[1]} refused, {len(cases) - totals[0] - totals[1]} trapped"
          + (", 15 peer input checks" if args.peer else " (Rust IVM)"))


if __name__ == "__main__":
    main()
