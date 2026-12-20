"""Regenerate the pinned Rust transaction schema and compare the current Makoto decoder.

The Rust model library must come from the selected Rust checkout with the default
features and transparent_api enabled. See README.md for the build and checks.
"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import byte_fields
import compare
import codec_leaf
import corpus
import model
import schema
import wire

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "fixtures"
OUT = FIXTURES / "typed_payload"


def check_pin(rust):
    pin = json.loads((FIXTURES / "rust-reference.json").read_text())
    for path, expected in pin["files"].items():
        if hashlib.sha256((rust / path).read_bytes()).hexdigest() != expected:
            raise ValueError(f"{path} differs from Rust {pin['revision']}")
    return pin["revision"]


def literal_fields(evidence, candidates):
    """Retain only literal byte fields owned by types in the schema closure."""
    owners = {name.split("::", 1)[0].split("<", 1)[0] for name in schema.load(evidence).types}
    return "".join(f"{key}\n" for key in sorted(candidates)
                   if key.split(".", 1)[0].split("::", 1)[0] in owners)


def build_oracle(rust, library, work):
    # Avoid adding an example to the Rust checkout. Resolve the same direct
    # dependencies as the model even if Cargo retained several builds.
    deps = library.parent
    fingerprints = deps.parent / ".fingerprint"
    metadata = json.loads((fingerprints / library.stem[3:] / "lib-iroha_data_model.json").read_text())
    flags = ["-L", f"dependency={deps}", "--extern", f"iroha_data_model={library}"]
    for _, name, _, digest in metadata["deps"]:
        if name not in {"hex", "iroha_crypto", "iroha_model_base", "iroha_schema", "iroha_version", "norito"}:
            continue
        stamp = digest.to_bytes(8, "little").hex()
        records = [record for record in fingerprints.glob(f"*/lib-{name}")
                   if record.read_text().strip() == stamp]
        if len(records) != 1:
            raise ValueError(f"Expected one {name} build matching {library}")
        flags.extend(["--extern", f"{name}={deps}/lib{records[0].parent.name}.rlib"])
    for path in sorted((deps.parent / "build").glob("*/out")):
        flags.extend(["-L", f"native={path}"])
    subprocess.run([sys.executable, HERE / "instruction_list.py", rust, work / "instructions.rs"],
                   check=True)
    shutil.copyfile(HERE / "reference/main.rs", work / "main.rs")
    oracle = work / "oracle"
    subprocess.run(["rustc", "--edition=2024", "--cfg", "makoto_authority_witness",
                    "-Cstrip=debuginfo", *flags, work / "main.rs", "-o", oracle], cwd=rust, check=True)
    return oracle


def payload_cases(rust, evidence):
    template = (evidence / "template.payload").read_bytes()
    fields = corpus.split_payload(template)
    old = corpus.split_payload((HERE / "evidence/template.payload").read_bytes())
    account = fields[1]
    yield "template", template
    for label, value in (
        ("embedded-controller", old[1]),
        ("wrong-count", corpus.u64(49) + account[8:]),
        ("truncated", corpus.u64(49) + account[8:-1]),
        ("extension", account[:8] + b"\x05" + account[9:]),
        ("reserved-class", account[:8] + b"\x1c" + account[9:]),
        ("missing-curve", account[:9] + b"\0" + account[10:]),
        ("unassigned-curve", account[:9] + b"\x06" + account[10:]),
        ("other-digest", account[:-1] + bytes([account[-1] ^ 1])),
    ):
        yield f"authority/{label}", corpus.payload([fields[0], value, *fields[2:]])
    # Every registered ID gets an empty carrier. Tolerant registrations keep
    # opaque envelopes, whereas strict ones must reject the missing frame.
    frames = model.load_fixtures(rust)
    for entry in schema.load(evidence).instructions:
        name = entry["wire_id"]
        for i, frame in enumerate([b"", *frames.get(entry["frame"], [])]):
            fields[3] = corpus.instructions([corpus.pair(name.encode(), frame)])
            label = f"fixture/{name}/{i - 1}" if i else f"empty/{name}"
            yield label, corpus.payload(fields)
            if name == "iroha.settlement" and i and frame[40:44] == corpus.u32(6):
                for case, modified in settlement_cases(frame):
                    body = corpus.u32(6) + corpus.fld(modified)
                    updated = corpus.frame(entry["hash"], body, entry["align"])
                    fields[3] = corpus.instructions([corpus.pair(name.encode(), updated)])
                    yield f"settlement/{case}", corpus.payload(fields)


def settlement_cases(frame):
    """Mutate the Atomic variant and rebuild all enclosing lengths and CRCs."""
    def split(data, n):
        return [data[a:b] for a, b in codec_leaf.fields(data, 0, len(data), n)]

    def legs(items):
        return corpus.fld(corpus.u64(len(items)) + corpus.payload(items))

    intent = split(frame[44:], 1)[0]
    network, business, movements, _, expiry, metadata = split(intent, 6)
    owner, reference = split(business, 2)
    vector = split(movements, 1)[0]
    first = split(vector[8:], int.from_bytes(vector[:8], "little"))[0]
    source, recipient, amount = split(first, 3)
    account, definition, _ = split(source, 3)
    if account != owner:
        raise ValueError("Expected a settlement fixture with a debit by its owner")
    zero = corpus.payload([bytes(4), bytes(4)])

    def bucket(space):
        scope = bytes(4) if space is None else corpus.u32(1) + corpus.fld(corpus.fld(corpus.u64(space)))
        return corpus.payload([owner, definition, scope])

    def move(space=None, payee=recipient, value=amount):
        return corpus.payload([bucket(space), payee, value])

    def escrow(i, space=None, value=amount):
        escrow_id = bytes([i]) + bytes(30) + b"\x01"
        return corpus.payload([bucket(space), escrow_id, recipient, value,
                               corpus.u64(0), corpus.u64(1), corpus.u64(0)])

    def make(m=(), e=(), identity=business):
        return corpus.payload([network, identity, legs(m), legs(e), expiry, metadata])

    yield "one", make([move()])
    yield "no-legs", make()
    yield "other-owner", make([move()], identity=corpus.payload([recipient, reference]))
    yield "self", make([move(payee=owner)])
    yield "zero", make([move(value=zero)])
    yield "duplicate", make([move(), move()])
    yield "global-first", make([move(), move(0)])
    yield "global-last", make([move(0), move()])
    yield "numeric-order", make([move(255), move(256)])
    yield "byte-order", make([move(256), move(255)])
    yield "escrow-only", make(e=[escrow(0)])
    yield "escrow-dataspace", make(e=[escrow(0, 1)])
    yield "escrow-zero", make(e=[escrow(0, value=zero)])
    yield "escrow-duplicate", make(e=[escrow(0), escrow(0)])
    yield "escrow-descending", make(e=[escrow(1), escrow(0)])
    yield "escrow-limit", make(e=[escrow(i) for i in range(16)])
    yield "escrow-excess", make(e=[escrow(i) for i in range(17)])
    yield "movement-limit", make([move(i) for i in range(255)], [escrow(0)])
    yield "movement-excess", make([move(i) for i in range(256)])


def envelope_cases(evidence):
    data = (evidence / "template.wire").read_bytes()
    signature = wire.field(data, 0, len(data))
    payload = wire.field(data, signature[1], len(data))
    bundle = wire.field(data, payload[1], len(data))
    witness = wire.field(data, bundle[1], len(data))
    if witness[1] != len(data):
        raise ValueError("Expected a four-field signed transaction")
    for label, offset in (("signature", signature[1] - 1), ("witness-key", witness[1] - 1),
                          ("witness-tag", witness[0])):
        yield label, data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]
    yield "no-witness", data[:bundle[1]]
    yield "truncated-witness", data[:-1]
    yield "trailing", data + b"\0"
    yield "historical", (HERE / "evidence/template.wire").read_bytes()


def records(items):
    return b"".join(corpus.u32(len(data)) + data for data in items)


def verdicts(oracle, work, cases, signed=False):
    inputs, outputs = work / "candidates", work / "verdicts"
    inputs.write_bytes(records(cases.values()))
    subprocess.run([oracle, "decide-signed" if signed else "decide", inputs, outputs], check=True)
    result = {}
    data, at = outputs.read_bytes(), 0
    for name in cases:
        status, length = struct.unpack_from("<BI", data, at)
        at += 5
        if status not in (0, 1, 2):
            raise ValueError(f"Rust panicked on {name}")
        result[name] = status, data[at:at + length]
        at += length
        at += 4 + struct.unpack_from("<I", data, at)[0]
    if at != len(data):
        raise ValueError("Wrong number of Rust verdicts")
    return result


def check_rows(label, expected, actual):
    if len(expected) != len(actual):
        raise ValueError(f"{label} returned {len(actual)} answers for {len(expected)} cases")
    for (name, want), got in zip(expected.items(), actual, strict=True):
        if got != str(int(want)):
            raise ValueError(f"{label} diverged on {name}, expected {int(want)}, got {got}")


def compare_cases(rust, work, oracle, evidence, checker):
    payloads = dict(payload_cases(rust, evidence))
    rows = verdicts(oracle, work, payloads)
    damage = dict(envelope_cases(evidence))
    rejected = verdicts(oracle, work, damage, signed=True)
    if any(code == 1 for code, _ in rejected.values()):
        raise ValueError("Rust accepted a damaged or historical envelope")
    if rows["template"] != (1, (evidence / "template.wire").read_bytes()):
        raise ValueError("Rust signer disagrees with the template")
    if rows["fixture/iroha.settlement/6"][0] != 1:
        raise ValueError("Expected a valid SettleAtomic fixture")
    for row in schema.load(evidence).instructions:
        key = "empty/" + row["wire_id"]
        if rows[key][0] != int(row["tolerant"]):
            raise ValueError(f"Rust registry mode differs from {key}")
    # Rust status 2 decoded successfully but failed authentication. Payload
    # mode checks only the decoded value. Both signed modes must refuse it.
    decoded = {name: code != 0 for name, (code, _) in rows.items()}
    check_rows("Python model", decoded, compare.model_verdicts(evidence, rust, payloads.values()))
    rows.update(rejected)
    admitted = {name: code == 1 for name, (code, _) in rows.items()}
    if checker:
        network = (evidence / "network.bare").read_bytes()
        envelopes = network + records(bare for _, bare in rows.values())
        for mode, batch, expected in ((4, records(payloads.values()), decoded),
                                      (5, envelopes, admitted), (6, envelopes, admitted)):
            result = subprocess.check_output([checker], input=bytes([mode]) + batch, timeout=900)
            check_rows(f"Makoto mode {mode}", expected, result.decode().splitlines())
            print(f"Makoto mode {mode} matched {len(expected)} expected outcomes.")
    labels = ["case\trust_status\tbare_signed_sha256"]
    for name, (status, bare) in rows.items():
        labels.append(f"{name}\t{status}\t{hashlib.sha256(bare).hexdigest()}")
    (evidence / "verdicts.tsv").write_text("\n".join(labels) + "\n")
    print(f"Rust admitted {sum(admitted.values())} of {len(rows)} envelopes.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--rust-model-lib", type=Path, required=True)
    parser.add_argument("--checker", type=Path, help="Also compare the three current Makoto paths")
    parser.add_argument("--check", action="store_true", help="Reject drift instead of writing")
    parser.add_argument("--scan-fields", action="store_true", help="Repeat Rust literal byte-field scan")
    args = parser.parse_args()
    rust = args.rust.resolve(strict=True)
    revision = check_pin(rust)
    with tempfile.TemporaryDirectory(prefix="typed-payload-") as temp:
        work = Path(temp)
        evidence = work / "evidence"
        oracle = build_oracle(rust, args.rust_model_lib.resolve(strict=True), work)
        for mode in ("schema", "template"):
            subprocess.run([oracle, mode, evidence], check=True)
        if args.scan_fields or not args.check:
            (evidence / "byte_fields.txt").write_text(literal_fields(evidence, byte_fields.scan(rust)))
        else:
            shutil.copyfile(OUT / "byte_fields.txt", evidence / "byte_fields.txt")
        compare_cases(rust, work, oracle, evidence, args.checker)
        for source in sorted(evidence.iterdir()):
            target = OUT / source.name
            if args.check:
                if not target.is_file() or source.read_bytes() != target.read_bytes():
                    raise ValueError(f"Regenerate {target} against Rust {revision}")
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
    print(f"Verified transaction fixtures for Rust {revision}.")


if __name__ == "__main__":
    main()
