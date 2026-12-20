#!/usr/bin/env python3
"""Compare peer Log balance replay with signed proposals and gas from the stock Rust core."""

import argparse
import json
import os
from pathlib import Path
import shutil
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
        if name in {"iroha_data_model", "iroha_crypto", "iroha_model_base", "mv", "norito"}:
            stamp = digest.to_bytes(8, "little").hex()
            record = next(r for r in fingerprints.glob(f"*/lib-{name}") if r.read_text().strip() == stamp)
            command += ["--extern", f"{name}={deps}/lib{record.parent.name}.rlib"]
    for native in sorted((deps.parent / "build").glob("*/out")):
        command += ["-L", f"native={native}"]
    subprocess.run([*command, source, "-o", output],
                   cwd=rust, check=True)


def literal(raw):
    return 'b"' + "".join(f"\\x{b:02x}" for b in bytes.fromhex(raw)) + '"'


def compare(core, kamotsu, root):
    reference = root / "log-vectors"
    compile_reference(core, reference)
    vectors = subprocess.check_output([reference], text=True).splitlines()
    if not vectors:
        raise ValueError("Rust did not emit any cases")

    src = root / "src"
    shutil.copytree(PEER / "src", src)
    manifest = (PEER / "Kamotsu.toml").read_text().replace("../../libraries", os.path.relpath(ROOT / "libraries", root))
    (root / "Kamotsu.toml").write_text(manifest)
    # The test driver exercises private replay state without adding a production entry point.
    with (src / "transfer_effects.mkt").open("a") as module:
        module.write("\n" + (PEER / "tests/log_replay.mkt").read_text())
    with (src / "transfer_effects.spec.mkt").open("a") as spec:
        spec.write("\npub fn check_log_case(wire: &[u8], receipt: &[u8], wrong_charge: &[u8], wrong_gas: &[u8], network: [u8; 32], signer: [u8; 32], id: [u8; 16], "
                   "code: u8, kind: u8, instructions: usize, gas: u64, closing: u64) -> bool;\n")
    main = src / "main.mkt"
    program = [line for line in main.read_text().splitlines() if line.startswith("mod ")]
    program.append("fn main() -> u8 uses io {")
    for i, vector in enumerate(vectors):
        name, code, kind, count, gas, balance, network, signer, asset, wire, fee, charge, metered = vector.split()
        program += [
            f"let wire{i} = {literal(wire)};",
            f"let fee{i} = {literal(fee)};",
            f"let charge{i} = {literal(charge)};",
            f"let metered{i} = {literal(metered)};",
            f"let ok{i} = transfer_effects::check_log_case(&wire{i}, &fee{i}, &charge{i}, &metered{i}, {literal(network)}, {literal(signer)}, "
            f"{literal(asset)}, {code}, {kind}, {count}, {gas}, {balance});",
            f'if !ok{i} {{ print_str("{name}"); println(); return 1; }}',
        ]
    main.write_text("\n".join([*program, "0", "}"]))
    subprocess.run([kamotsu, "--package", root, "build"], check=True)
    subprocess.run([root / "target/debug/iroha3_peer"], check=True)
    print(f"Matched {len(vectors)} Rust proposals for Log replay, gas, fees and balance outcomes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-core-lib", required=True, type=Path,
                        help="libiroha_core-*.rlib from the sibling Rust workspace")
    parser.add_argument("--kamotsu", type=Path, default=ROOT / ".toolchain/target-observer/release/kamotsu")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-log-replay-") as temp:
        compare(args.rust_core_lib.resolve(strict=True), args.kamotsu.resolve(strict=True), Path(temp).resolve())
