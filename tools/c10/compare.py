"""Compare standalone C10 programs against the pinned Rust IVM through iroha3_peer."""
import argparse
from collections import Counter
import gzip
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack, pack_into
import subprocess
import tempfile

from programs import HEADERS, MAX, programs, tlv

HERE = Path(__file__).resolve().parent
REVISION = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
TITLE = f"iroha-ivm-c10-execution-v1 {REVISION}\n".encode()
FIELDS = ["status", "pc", "gas", "cycles"] + [f"r{i}" for i in range(32)]


def parse_row(name, raw, width=len(FIELDS)):
    if raw == b"1":
        return (1,)
    fields = raw.split(b" ")
    if (len(fields) != width or
            any(not v.isdigit() or len(v) > 20 or int(v) > MAX for v in fields)):
        raise SystemExit(f"{name} malformed result {raw[:200]!r}")
    row = tuple(map(int, fields))
    if raw != format_row(row) or row[0] == 1:
        raise SystemExit(f"{name} noncanonical result {raw!r}")
    return row


def format_row(row):
    return " ".join(map(str, row)).encode()


def run_batch(command, cases):
    result = subprocess.run(command, input=b"".join(cases.values()), capture_output=True, timeout=240)
    rows = result.stdout.splitlines()
    if result.returncode or len(rows) != len(cases) or not result.stdout.endswith(b"\n"):
        raise SystemExit(f"{command[0]} returned {result.returncode} after {len(rows)}/{len(cases)}"
                         f" rows\n{result.stderr[-1500:].decode(errors='replace')}")
    return {name: parse_row(name, row) for name, row in zip(cases, rows)}


def rust_results(library, cases, host_only, check_deferrals):
    library = library.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "reference"
        subprocess.run(["rustc", "--edition=2024", "-L", f"dependency={library.parent}",
                        "--extern", f"ivm={library}", HERE / "reference.rs", "-o", oracle],
                       check=True)
        headers = subprocess.check_output([oracle, "--headers"]).splitlines()
        if headers != [h.hex().encode() for h in HEADERS]:
            raise SystemExit(f"Rust profile headers differ from {REVISION}")
        if host_only:
            from host import check_surface
            suites = []
            for suite in ("execution", "values"):
                corpus = programs(values_only=suite == "values")
                fixture = HERE / f"{suite}-{REVISION[:10]}.txt.gz"
                suites.append((corpus, recorded_results(fixture, corpus)))
            check_surface(subprocess.check_output([oracle, "--syscalls"]), suites)
        if check_deferrals:
            check_local_deferrals([oracle], rust=True)
        return run_batch([oracle], cases)


def check_reference(rows, values_only, host_only):
    # A refusal for every image, an unsupported runner or skipped instructions must
    # never become a valid replacement corpus, even during explicit regeneration.
    for name, row in rows.items():
        if row[0] > 34 or (len(row) > 1 and row[4] != 0):
            raise SystemExit(f"Unexpected reference result for {name} {row}")
    if host_only:
        for name, row in rows.items():
            if name.endswith("/null") and row == (1,):
                raise SystemExit(f"{name} unexpectedly refused during load")
        if rows["host/merkle/ff-32"][0] != 22 or rows["host/summary/length"][14] != 467:
            raise SystemExit("unexpected Rust register bound or execution summary")
        for mode in ("ccm", "gcm"):
            returned = rows[f"host/{mode}/round-trip"]
            if returned[0] != 0 or pack("<6Q", *returned[21:27]) != tlv(b"abc") + bytes(6):
                raise SystemExit(f"guest did not read back the {mode} round trip")
        return
    if values_only:
        for tag in range(1, 14):
            expected = 11 if tag == 3 else 22 + tag - (tag > 3)
            row = rows[f"value/numeric-trap-{tag}"]
            if row[0] != expected:
                raise SystemExit(f"numeric trap {tag} produced {row}")
            if tag not in (10, 11, 12):
                row = rows[f"value/numeric-recover-{tag}"]
                if row[0] != 0 or row[14:16] != (0, tag):
                    raise SystemExit(f"numeric status {tag} produced {row}")
        controls = (("rfc8032-2", 10, 1), ("signature-mismatch", 10, 0),
                    ("int-add-constructed", 10, (1 << 64) - 29),
                    ("quantity-underflow-status", 11, 9))
        for name, register, value in controls:
            row = rows[f"value/{name}"]
            if row[0] != 0 or row[4 + register] != value:
                raise SystemExit(f"{name} failed Rust result check for r{register}")
        concat = rows["value/concat-read"]
        if concat[0] != 0 or pack("<6Q", *concat[21:27]) != tlv(b"abcdef") + bytes(3):
            raise SystemExit("guest did not read back the concatenated Blob")
        if len({row[0] for row in rows.values()}) < 2:
            raise SystemExit("value calls require rejected programs")
        return
    samples = {
        "admit/0-halt": 0, "admit/1-halt": 0, "admit/0-wrong-policy": 1,
        "admit/1-wrong-policy": 1, "admit/image-limit": 0, "admit/dead-halt": 1,
        "gas/arithmetic-13": 2, "gas/arithmetic-14": 0, "cycles/fixed-2": 3,
        "memory/store-input": 4, "host/abort": 7, "control/fallthrough": 10,
        "arith/div-1": 11, "arith/div-3": 12, "host/alloc-1048577": 13,
        "host/sha-null": 14, "memory/store-max": 20,
    }
    for name, status in samples.items():
        if rows[name][0] != status:
            raise SystemExit(f"{name} expected Rust status {status}, got {rows[name][0]}")
    if rows["control/nested-stack"][4 + 20] != 42:
        raise SystemExit("nested call did not return the leaf result")
    digest = sha256(bytes(range(3))).digest()
    observed = pack("<9Q", *rows["host/sha256-read-3"][24:33])
    if observed != tlv(digest) + b"\0":
        raise SystemExit("guest did not read back the complete SHA-256 Blob")


def record(fixture, cases, rows):
    text = bytearray(TITLE)
    for name, frame in cases.items():
        text += name.encode() + b" " + frame.hex().encode() + b" " + format_row(rows[name]) + b"\n"
    # No host path or wall clock in the compressed transcript.
    buffer = BytesIO()
    with gzip.GzipFile(fileobj=buffer, filename="", mode="wb", mtime=0) as output:
        output.write(text)
    fixture.write_bytes(buffer.getvalue())


def recorded_results(fixture, cases, width=len(FIELDS)):
    rows = {}
    with gzip.open(fixture) as source:
        if source.readline() != TITLE:
            raise SystemExit("wrong C10 fixture revision or format")
        for name, frame in cases.items():
            prefix = name.encode() + b" " + frame.hex().encode() + b" "
            line = source.readline()
            if not line.startswith(prefix) or not line.endswith(b"\n"):
                raise SystemExit(f"recorded input differs at {name}")
            rows[name] = parse_row(name, line[len(prefix):-1], width)
        if source.read(1):
            raise SystemExit("unexpected extra C10 rows")
    return rows


def compare(label, expected, actual, fields=FIELDS):
    failures = []
    for name, row in actual.items():
        want = expected[name]
        if row != want:
            diff = [f"{field}={got} (expected {ref})"
                    for field, ref, got in zip(fields, want, row) if ref != got]
            failures.append(f"{name} " + ", ".join(diff[:6]))
    if failures:
        raise SystemExit(f"{label} disagrees on {len(failures)}/{len(actual)} cases\n"
                         + "\n".join(failures[:24]))


def check_local_deferrals(command, *, rust):
    """Pin Rust's guest verdicts separately from Makoto's local binding limits."""
    from programs import HALT, HEAP, INPUT, STACK, add, frame, literal, store, syscall, table
    from values import norito

    cases, expected = {}, {}
    gas = 100_000

    def sample(name, first, second, initial, setup, op, remaining, registers, verdict):
        prefix = table((0, first), (0, second))
        words = (*setup, syscall(op), HALT)
        image = HEADERS[0] + prefix + pack(f"<{len(words)}I", *words)
        cases[name] = frame(0, gas, 0, initial, image)
        # Neither a guest error nor a successful return is known locally. Leave
        # the SCALL, its base fee and the entire register file untouched.
        result = [255, len(prefix) + 4 * len(setup), remaining, len(setup)]
        regs = [0] * 32
        regs[31] = STACK + 4 * gas
        regs[10:10 + len(registers)] = registers
        if rust:
            result[:4] = verdict[:4]
            regs[10] = verdict[4]
        expected[name] = tuple(result + regs)

    # JSON_GET_NFT_ID requires IDNA. Rust returns an active Option for the
    # canonical A-label and traps DecodeError on the invalid one.
    key = tlv(norito(b"\x01a", "b73a6bf4d29e5b67bc7360d7dc5ea5b9", 2), 3)
    for label, verdict in (("xn--bcher-kva", (0, 240, 99782, 4, HEAP)),
                           ("xn--a", (15, 224, 34320, 2, 32))):
        text = ('{"a":"fox$' + label + '.red"}').encode()
        body = bytes([len(text) + 1, len(text)]) + text
        document = tlv(norito(body, "db404a728cd8c93f7e44a888133f6719", 2), 4)
        sample("NeedsIdna/" + label, document, key, {}, (literal(10), literal(11, 1)),
               0x7c, 99998, (32, 32 + len(document)), verdict)

    # VALUE_ENCODE reads one AccountId from an owned HEAP table. Rust publishes
    # the complete commitment used in values.py and rejects a truncated body.
    schema = bytes.fromhex("12010000000000000009050000000407000000")
    leaf = tlv(norito(schema, "e2dd09d87565ab3ce3fdea1968812ed3", 2), 9)
    commitment = bytes.fromhex(
        "0401e8e885793cf8f8c9b48b2c06414ccadc8ca9490abe2fad797c796e0104e17753"
        "6156d6a62d923013882c2307bc486e10")
    setup = (syscall(0xf0), add(11, 10, 0), literal(13, 1), store(13, 11), literal(10))
    for label, data, verdict in (("complete", commitment, (0, 296, 99395, 7, INPUT)),
                                 ("short", commitment[:-1], (15, 288, 99632, 5, 32))):
        body = pack("<Q", len(commitment)) + data
        account = tlv(norito(body, "60e81473aed0a1276f1c5776d0f69c38"), 1)
        sample("UnsupportedController/" + label, leaf, account, {10: 8, 12: 1}, setup,
               0x10050, 99987, (32, HEAP, 1, 32 + len(leaf)), verdict)

    compare("Rust" if rust else "Makoto", expected, run_batch(command, cases))


def check_framing(command, frame, result):
    # The batch format is local to the peer. Admission errors consume one frame.
    # Truncated frames leave complete preceding rows intact and emit no partial row.
    good = format_row(result) + b"\n"
    malformed = {
        "truncated length": frame[:7],
        "truncated body": frame[:-1],
        "undersized body": pack("<Q", 279) + bytes(279),
        "excess image": pack("<Q", 280 + 48 + 0x100000 + 1) + bytes(280 + 48 + 0x100000 + 1),
        "overflow length": pack("<Q", MAX),
    }
    samples = [("empty", b"", 0, b""), ("single", frame, 0, good),
               ("trailing fragment", frame + frame[:7], 19, good)]
    samples += [(name, data, 19, b"") for name, data in malformed.items()]
    for index in (1, 4, 35):  # profile, r0 and r31
        invalid = bytearray(frame)
        pack_into("<Q", invalid, index * 8, 2)
        samples.append((f"invalid field {index}", invalid + frame, 0, b"1\n" + good))
    for name, data, code, output in samples:
        result = subprocess.run(command, input=data, capture_output=True, timeout=30)
        if result.returncode != code or result.stdout != output:
            raise SystemExit(f"{name} expected exit {code}, {output!r}, got "
                             f"{result.returncode}, {result.stdout[:200]!r}")
    return len(samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, help="path to iroha3_peer (run-c10)")
    parser.add_argument("--ivm-rlib", type=Path, help=f"also run Rust from {REVISION}")
    parser.add_argument("--write-fixture", action="store_true",
                        help="record Rust results after checks, requires --ivm-rlib")
    parser.add_argument("--only", metavar="PREFIX", help="run cases with this name prefix")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--values", action="store_true", help="run the separate host value suite")
    group.add_argument("--host", action="store_true", help="run remaining standalone host calls")
    parser.add_argument("--dump-input", type=Path, help="save the selected run-c10 binary stream")
    args = parser.parse_args()
    if not (args.peer or args.ivm_rlib or args.dump_input):
        parser.error("specify --peer, --ivm-rlib or --dump-input")
    if args.write_fixture and (not args.ivm_rlib or args.only):
        parser.error("--write-fixture requires --ivm-rlib and the complete suite")
    suite = "host" if args.host else "values" if args.values else "execution"
    fixture = HERE / f"{suite}-{REVISION[:10]}.txt.gz"
    cases = programs(values_only=args.values, host_only=args.host)
    selected = {k: v for k, v in cases.items() if not args.only or k.startswith(args.only)}
    if not selected:
        parser.error("no matching cases")
    if args.dump_input:
        args.dump_input.write_bytes(b"".join(selected.values()))
    deferrals = args.values and not args.only
    if args.write_fixture:
        expected = rust_results(args.ivm_rlib, cases, args.host, deferrals)
    else:
        expected = recorded_results(fixture, cases)
        if args.ivm_rlib:
            compare("Rust", expected, rust_results(args.ivm_rlib, selected, args.host, deferrals))
    check_reference(expected, args.values, args.host)
    checks = []
    if args.ivm_rlib:
        checks.append("Rust IVM")
    if args.peer:
        command = [args.peer.resolve(strict=True), "run-c10"]
        compare("Makoto", expected, run_batch(command, selected))
        checks.append("Makoto peer")
        if deferrals:
            check_local_deferrals(command, rust=False)
        if not args.only and suite == "execution":
            name = "admit/0-halt"
            count = check_framing(command, cases[name], expected[name])
            checks.append(f"{count} framing checks")
    if deferrals and (args.ivm_rlib or args.peer):
        checks.append("4 local deferral checks")
    if args.write_fixture:
        record(fixture, cases, expected)
        if recorded_results(fixture, cases) != expected:
            raise SystemExit("fixture round trip failed")
        checks.append("recorded")
    totals = Counter(expected[k][0] for k in selected)
    print(f"C10 {suite} {REVISION[:10]} {len(selected)} cases, {totals[0]} completed, "
          f"{totals[1]} refused, {len(selected) - totals[0] - totals[1]} trapped"
          f" ({', '.join(checks) or 'recorded inputs'})")


if __name__ == "__main__":
    main()
