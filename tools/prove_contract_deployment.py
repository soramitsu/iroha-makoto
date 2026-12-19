"""Prove the peer's pure deployment and invocation modules without the native I/O entry points."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "bins/iroha3_peer/src"
PROOFS = ROOT / "tools/contract_deployment_proofs"
DEPENDENCIES = ("ivm", "iroha_core", "iroha_data_model", "iroha_crypto",
                "iroha_sumeragi", "norito", "blake3", "bech32")


def copy_helper(destination, module, function):
    # These two modules also reach peer I/O. Retain the exact declarations and
    # bodies of the pure functions called by deployment_wire, including imports.
    for extension in (".mkt", ".spec.mkt"):
        name = module + extension
        source = (SOURCE / name).read_text()
        start = source.index(f"pub fn {function}(")
        if extension == ".mkt":
            end = source.index("\n}", start) + 2
        else:
            end = source.index(";\n", start) + 1
        imports = ""
        if (module == "wire_archive" and extension == ".spec.mkt") or (
                module == "account_authority" and extension == ".mkt"):
            imports = "use payload::Span;\n"
        (destination / name).write_text(imports + source[start:end] + "\n")


def stage(package):
    destination = package / "src"
    destination.mkdir(parents=True)
    for module in ("deployment_wire", "contract_effects", "ledger_originals"):
        for extension in (".mkt", ".spec.mkt"):
            shutil.copyfile(SOURCE / (module + extension), destination / (module + extension))
    copy_helper(destination, "wire_archive", "copy_span")
    copy_helper(destination, "account_authority", "permission_row")
    # Keep the exact checkpoint type and its pure constructor. Archive
    # restore/save are the only Book operations that access the role file.
    roles = (SOURCE / "role_rows.spec.mkt").read_text()
    store = roles[roles.index("#[derive(Copy)]"):].split("\n}", 1)[0] + "\n}\n"
    constructor = (SOURCE / "role_rows.mkt").read_text().split("pub fn empty(", 1)[1]
    (destination / "role_rows.spec.mkt").write_text(store + "pub fn empty(fd: i64) -> Store;\n")
    (destination / "role_rows.mkt").write_text(
        "pub fn empty(" + constructor.split("\n}", 1)[0] + "\n}\n")
    for extension, following in ((".mkt", "pub fn copy("), (".spec.mkt", "/// Reclaim")):
        book = destination / ("ledger_originals" + extension)
        source = book.read_text()
        start = source.index("pub fn restore(")
        book.write_text(source[:start] + source[source.index(following, start):])
    manifest = """[package]
name = "direct_deployment"
version = "0.1.0"
edition = "2027"

[toolchain]
makoto = "0.1.0"

[library]
modules = ["deployment_wire", "contract_effects", "ledger_originals", "role_rows", "wire_archive", "account_authority"]

[dependencies]
"""
    for name in DEPENDENCIES:
        path = os.path.relpath(ROOT / "libraries" / name, package)
        manifest += f'{name} = {{ path = "{path}" }}\n'
    (package / "Kamotsu.toml").write_text(manifest)
    shutil.copytree(PROOFS, package / "proofs/deployment_wire")
    shutil.copytree(ROOT / "tools/contract_effects_proofs", package / "proofs/contract_effects")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path)
    # `kamotsu prove --item` elaborates every goal of the staged program,
    # including all library obligations (about 19,700 goals and 246 MB of Lean),
    # before it attempts the selected item. A prover that elaborates only the
    # selected items' goals can replay the stored proofs from this package.
    parser.add_argument("--stage", type=Path,
                        help="write the package to this new directory and stop")
    args = parser.parse_args()
    if args.stage:
        if args.stage.exists():
            parser.error(f"{args.stage} already exists")
        stage(args.stage.resolve())
        return
    if not args.kamotsu:
        parser.error("--kamotsu or --stage is required")
    with tempfile.TemporaryDirectory(prefix="direct-deployment-") as work:
        package = Path(work).resolve()
        stage(package)
        for module in ("deployment_wire", "contract_effects"):
            proofs = sorted((package / "proofs" / module).glob("*.proof"))
            if not proofs:
                parser.error(f"missing proofs for {module}")
            for proof in proofs:
                subprocess.run([args.kamotsu.resolve(), "--package", package, "prove",
                                "--item", f"{module}::{proof.stem}"], check=True)


if __name__ == "__main__":
    main()
