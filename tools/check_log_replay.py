#!/usr/bin/env python3
"""Compare current supply projections with Rust native handlers and Nexus receipts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PEER = ROOT / "bins/iroha3_peer"


def compile_reference(core, output, source=ROOT / "tools/log_replay_vectors.rs", rust=ROOT.parent / "iroha"):
    deps = core.parent
    fingerprints = deps.parent / ".fingerprint"
    fingerprint = fingerprints / core.stem[3:] / "lib-iroha_core.json"
    command = ["rustc", "--edition=2024", "-L", f"dependency={deps}", "--extern", f"iroha_core={core}"]
    for _, name, _, digest in json.loads(fingerprint.read_text())["deps"]:
        if name in {"iroha_data_model", "iroha_crypto", "iroha_model_base", "iroha_sumeragi", "mv", "norito"}:
            stamp = digest.to_bytes(8, "little").hex()
            record = next(r for r in fingerprints.glob(f"*/lib-{name}") if r.read_text().strip() == stamp)
            command += ["--extern", f"{name}={deps}/lib{record.parent.name}.rlib"]
    for native in sorted((deps.parent / "build").glob("*/out")):
        command += ["-L", f"native={native}"]
    subprocess.run([*command, source, "-o", output],
                   cwd=rust, check=True)


FIXTURE = ROOT / "fixtures/current-supply.json"
COLUMNS = ("case", "code", "kind", "count", "gas", "closing", "network", "key", "asset",
           "proposal", "fee", "wrong_charge", "wrong_gas", "wrong_length", "wrong_payer")
CASES = {"log_only", "mint", "burn", "per_byte", "utf8", "all_logs", "mixed", "rollback",
         "reserved", "reserved_mixed", "includes_prefix", "zero_mint", "unprojected_type"}
UNSUPPORTED = {"reserved", "reserved_mixed", "unprojected_type"}


def generate(core, rust, directory):
    from check_native_finality import check_pin

    revision = check_pin(rust)
    reference = directory / "log-vectors"
    compile_reference(core, reference, rust=rust)
    output = subprocess.check_output([reference], text=True, cwd=directory, timeout=900)
    cases = []
    for line in output.splitlines():
        row = dict(zip(COLUMNS, line.split(), strict=True))
        for key in COLUMNS[1:6]:
            row[key] = int(row[key])
        cases.append(row)
    return {"rust_revision": revision, "cases": cases}


def compare(peer, evidence, directory):
    revision = json.loads((ROOT / "fixtures/rust-reference.json").read_text())["revision"]
    cases = evidence["cases"]
    if (evidence["rust_revision"] != revision or len(cases) != len(CASES)
            or {row["case"] for row in cases} != CASES):
        raise ValueError("incomplete supply comparison or different Rust reference")
    block, fee = directory / "proposal", directory / "receipt"
    for row in cases:
        name = row["case"]
        block.write_bytes(bytes.fromhex(row["proposal"]))
        per_byte = "1" if name == "per_byte" else "0"
        command = [peer, "supply-effects-current", block, fee, row["network"], row["key"],
                   row["asset"], "1000", "0", per_byte, "1", "1"]

        def check(label, args, code, output=""):
            result = subprocess.run(args, text=True, capture_output=True, timeout=60,
                                    cwd=directory, env={**os.environ, "PATH": ""})
            if result.returncode != code or result.stdout != output:
                raise AssertionError((name, label, code, output, result.returncode,
                                      result.stdout, result.stderr))

        fee.write_bytes(bytes.fromhex(row["fee"]))
        if name in UNSUPPORTED:
            if row["code"] != 255:
                raise AssertionError(f"missing projection boundary for {name}")
            check("outside projection", command, 19)
            continue
        expected = f"supply-effects 2 {row['code']} {row['kind']} {row['closing']}\n"
        check("Rust projection", command, 0, expected)
        for field in ("wrong_charge", "wrong_gas", "wrong_length", "wrong_payer"):
            fee.write_bytes(bytes.fromhex(row[field]))
            check(field, command, 19)
        fee.write_bytes(b"")
        check("missing charge", command, 19)
        if name == "log_only":
            fee.write_bytes(bytes.fromhex(row["fee"]))
            check("wrong owner", command[:5] + ["00" * 32] + command[6:], 18)
            check("wrong network", command[:4] + ["00" * 32] + command[5:], 19)
            check("wrong governed rate", command[:-1] + ["2"], 19)
            check("free schedule with receipt", command[:-2] + ["0", "0"], 19)
            fee.write_bytes(b"")
            check("free", command[:-2] + ["0", "0"], 0, "supply-effects 2 1 5 1000\n")
    print("Matched ten signed Rust supply projections and three exclusions. "
          "Refused 50 damaged or missing receipts and checked owner, network and fee policy.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--recorded", action="store_true")
    source.add_argument("--rust-core-lib", type=Path, help="libiroha_core-*.rlib with testing APIs")
    parser.add_argument("--peer", type=Path, default=PEER / "target/debug/iroha3_peer")
    parser.add_argument("--rust", type=Path, default=ROOT.parent / "iroha")
    parser.add_argument("--regenerate", action="store_true")
    args = parser.parse_args()
    if args.regenerate and args.recorded:
        parser.error("--regenerate requires --rust-core-lib")
    with tempfile.TemporaryDirectory(prefix="makoto-supply-") as temp:
        directory = Path(temp).resolve()
        evidence = (json.loads(FIXTURE.read_bytes()) if args.recorded else
                    generate(args.rust_core_lib.resolve(strict=True), args.rust.resolve(), directory))
        compare(args.peer.resolve(strict=True), evidence, directory)
        if args.regenerate:
            FIXTURE.write_text(json.dumps(evidence, indent=2) + "\n")
        elif not args.recorded and json.loads(FIXTURE.read_bytes()) != evidence:
            raise AssertionError("saved supply vectors differ from the Rust execution")


if __name__ == "__main__":
    main()
