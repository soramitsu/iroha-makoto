"""Compare the candidate H2 Commit recovery gate with the stock Rust startup state machine."""
import argparse
import fcntl
import os
from pathlib import Path
import shutil
import json
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PEER = ROOT / "bins/iroha3_peer"


def build_reference(core, iroha, binary):
    # This repository's modeled ordinary admission already resolves exact rustc/Cargo
    # artifacts from the stock core fingerprint, including the active feature graph.
    sys.path.insert(0, str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission"))
    from compare import compile_reference
    compile_reference(core, iroha, binary, HERE / "reference.rs", extra=["iroha_allocation", "iroha_sumeragi"])


def build_driver(kamotsu, work):
    source = work / "src"
    source.mkdir()
    for name in ("commit_custody", "evidence_io"):
        for suffix in (".mkt", ".spec.mkt"):
            shutil.copy(PEER / "src" / (name + suffix), source)
    manifest = ['[package]', 'name = "commit_recovery"', 'version = "0.1.0"', 'edition = "2027"',
                '[toolchain]', 'makoto = "0.1.0"', '[capabilities]', 'io = true', '[dependencies]']
    for dep in ("iroha_sumeragi", "norito", "sha2", "blst", "iroha_crypto", "hex", "tempfile"):
        path = json.dumps(os.path.relpath(ROOT / "libraries" / dep, work))
        manifest.append(f"{dep} = {{ path = {path} }}")
    (work / "Kamotsu.toml").write_text("\n".join(manifest) + "\n")
    shutil.copy(HERE / "driver.mkt", source / "main.mkt")
    for suffix in (".mkt", ".spec.mkt"):
        shutil.copy(HERE / ("fixture.owner" + suffix), source / ("instruction_world" + suffix))
    subprocess.run([kamotsu, "--package", work, "build"], check=True)
    return work / "target/debug/commit_recovery"


def compare(driver, files):
    checks = 0
    def run(base, seat, mode, accepted):
        nonlocal checks
        expected = base / ("rust-vote.nrt" if accepted else "no-vote-expected")
        if accepted and not expected.is_file():
            raise ValueError("missing original Rust Commit")
        subprocess.run([driver, base / "records", files / "keys", files / "pops", base / "id",
                        expected, f"{seat}{mode}"], check=True)
        checks += 1

    for base in sorted(p for p in files.iterdir() if p.is_dir()):
        seat, case = base.name.split("-", 1)
        run(base, seat, "v", case == "locked")
        if case != "locked":
            continue
        # Reopening the identical committed state again must return the exact same vote.
        run(base, seat, "v", True)
        for mode in ("b", "r", "o", "h", "i"):
            run(base, seat, mode, False)
        records = base / "records"
        with (records / "signer.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run(base, seat, "v", False)
        originals = [records / "proposal.body", records / "store_id",
                     records / "validator.key", next(records.glob("*/*.record"))]
        for original in originals:
            saved = original.with_suffix(".unpublished")
            original.rename(saved)
            try:
                run(base, seat, "v", False)
                original.write_bytes(saved.read_bytes()[:-1])
                run(base, seat, "v", False)
                original.unlink()
            finally:
                saved.rename(original)
        run(base, seat, "v", True)
    print(f"{checks} stock recovery, admission, durable-file and restart checks passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-commit-recovery-") as temp:
        work = Path(temp).resolve()
        files = work / "oracle"
        files.mkdir()
        build_reference(args.core.resolve(), args.iroha.resolve(), work / "reference")
        subprocess.run([work / "reference", files], check=True)
        compare(build_driver(args.kamotsu.resolve(), work), files)


if __name__ == "__main__":
    main()
