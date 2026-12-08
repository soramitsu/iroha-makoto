"""Compare H2 first Prepare and Commit recovery with Rust's live, offline round state machine."""
import argparse
import crash_cuts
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


def build_driver(kamotsu, work, crash=False):
    source = work / "src"
    source.mkdir()
    for name in ("commit_custody", "custody_records", "evidence_io"):
        for suffix in (".mkt", ".spec.mkt"):
            shutil.copy(PEER / "src" / (name + suffix), source)
    # This focused H2 driver has no on-disk chain to walk. All later-height
    # requests refuse here and run instead through the normal full archive tests.
    signature = (PEER / "src/custody_history.spec.mkt").read_text()
    (source / "custody_history.spec.mkt").write_text(signature)
    (source / "custody_history.mkt").write_text(signature[:signature.rindex("uses io")].rstrip() + " { None }\n")
    # The view-zero vote suite has no authenticated fallback opening.
    shutil.copy(PEER / "src/timeout_authority.spec.mkt", source)
    (source / "timeout_authority.mkt").write_text("""
pub fn opening()->Option<Opening> {None}
pub fn context(owner:&Opening)->sumeragi::Context {owner.context}
pub fn roster(owner:&Opening)->qc_wire::AdmittedRoster {owner.roster}
pub fn active(owner:&Opening)->bool {false}
""")
    # Vote-only package: there is no application draft issuer. Keep the real
    # custody implementation type-checked without providing a signing capability.
    (source / "author_round.spec.mkt").write_text((
        "#[derive(Copy)]\npub struct Draft { context:sumeragi::Context, roster:qc_wire::AdmittedRoster }\n"
    ))
    (source / "author_round.mkt").write_text("""
pub fn context(d:&Draft)->sumeragi::Context {d.context}
pub fn roster(d:&Draft)->qc_wire::AdmittedRoster {d.roster}
pub fn leader(d:&Draft)->u32 {4294967295}
pub fn parent_leader(d:&Draft)->Option<u32> {None}
pub fn availability_rows(d:&Draft)->usize {0}
pub fn view(d:&Draft)->u64 {0}
pub fn first_timeout(d:&Draft)->Option<qc_wire::FirstTimeout> {None}
pub fn parent_commit(d:&Draft)->Option<qc_wire::Certificate> {None}
pub fn block_hash(d:&Draft)->[u8;32] {[0u8;32]}
pub fn body_sha256(d:&Draft)->[u8;32] {[0u8;32]}
pub fn fresh_at_signing(d:&Draft,ms:u64)->bool {false}
pub fn manifest_digest(d:&Draft,index:usize)->Option<[u8;32]> {None}
pub fn body_size(d:&Draft,out:&[u8])->Option<usize> {None}
""")
    if crash:
        crash_cuts.instrument(source / "commit_custody.mkt")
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

    for base in sorted(p for p in files.iterdir() if p.is_dir() and not p.name.startswith("prepare-")):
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


def first_prepare(driver, crashing_driver, reference, files):
    checks = 0
    def invocation(binary, base, mode, active, accepted):
        seat = base.name.split("-")[1]
        wanted = base / ("rust-vote.nrt" if accepted else "expect-no-vote")
        if accepted:
            assert wanted.is_file()
        return [binary, base / "records", files / "keys", files / "pops", base / "id",
                wanted, seat + mode, str(int(active)), base / "block-hash"]

    def check(base, mode, active, accepted, record):
        nonlocal checks
        subprocess.run(invocation(driver, base, mode, active, accepted), check=True)
        canonical = list((base / "records").glob("*/*.record"))
        if record is None:
            assert not canonical
        else:
            assert len(canonical) == 1
            assert canonical[0].read_bytes() == (base / f"{record}.record").read_bytes()
        checks += 1

    positive = None
    for base in sorted(files.glob("prepare-*")):
        active = (base / "reserved.record").is_file()
        accepted = (base / "rust-vote.nrt").is_file()
        fresh = base.name.endswith("fresh")
        check(base, "v" if fresh else "s", active, accepted,
              "signed" if accepted else "reserved" if active else "initial")
        if not accepted:
            continue
        positive = base
        records = base / "records"
        current = next(records.glob("*/*.record"))
        current.write_bytes((base / "initial.record").read_bytes())
        for mode in ("a", "o", "i", "h"):
            check(base, mode, True, False, "initial")
        with (records / "signer.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            check(base, "v", True, False, "initial")
        current.unlink()
        check(base, "v", True, False, None)
        current.write_bytes((base / "initial.record").read_bytes())
        check(base, "s", True, False, "reserved")
        for mode in ("b", "r", "s"):
            check(base, mode, True, False, "reserved")
        key = records / "validator.key"
        key.rename(records / "unavailable-key")
        check(base, "v", True, False, "reserved")
        (records / "unavailable-key").rename(key)
        check(base, "v", True, True, "signed")
        key.rename(records / "unavailable-key")
        # Retransmission of an authenticated durable share has no fresh-signer dependency.
        check(base, "s", True, True, "signed")
        (records / "unavailable-key").rename(key)
        for mode in ("b", "r"):
            check(base, mode, True, False, "signed")
    assert positive is not None
    cuts = crash_cuts.run(driver, crashing_driver, reference, positive, invocation)
    print(f"{checks} stock first-Prepare decisions and {cuts} process-death/restart comparisons passed.")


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
        driver = build_driver(args.kamotsu.resolve(), work)
        compare(driver, files)
        crash = work / "crash"
        crash.mkdir()
        instrumented = build_driver(args.kamotsu.resolve(), crash, crash=True)
        first_prepare(driver, instrumented, work / "reference", files)


if __name__ == "__main__":
    main()
