"""Compare the peer's actual millisecond rules with the Rust block worker and replay their proofs."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission"))
from compare import compile_reference


def check(peer_sources, kamotsu, iroha, core, work):
    src = work / "src"
    src.mkdir()
    for path in peer_sources.glob("round_time*.mkt"):
        shutil.copyfile(path, src / path.name)
    manifest = '[package]\nname = "round_time_check"\nversion = "0.1.0"\nedition = "2027"\n[toolchain]\nmakoto = "0.1.0"\n'
    (work / "Kamotsu.toml").write_text(manifest + '[library]\nmodules = ["round_time"]\n')
    subprocess.run([kamotsu, "--package", work, "prove"], check=True)
    reference = work / "reference"
    compile_reference(core, iroha, reference, HERE / "reference.rs", extra=["iroha_primitives"])
    oracle = subprocess.run([reference], check=True, capture_output=True, text=True)
    cases = [list(map(int, line.split())) for line in oracle.stdout.splitlines()]
    if len(cases) != 9 or sum(row[-1] for row in cases) != 5:
        raise AssertionError(f"incomplete clock comparison: {cases}")
    checks = []
    for i, (parent, block, cadence, observed, drift, expected) in enumerate(cases):
        checks.extend([f"let parent{i} = round_time::parent_elapsed({parent}, {block}, {cadence});",
                       f"let fresh{i} = round_time::fresh({block}, {observed}, {drift});",
                       f"if (parent{i} && fresh{i}) != {str(bool(expected)).lower()} {{ return 1; }}"])
    (work / "Kamotsu.toml").write_text(manifest)
    (src / "main.mkt").write_text("mod round_time;\nfn main() -> u8 {\n" + "\n".join(checks) + "\n0\n}\n")
    subprocess.run([kamotsu, "--package", work, "build"], check=True)
    subprocess.run([work / "target/debug/round_time_check"], env={**os.environ, "PATH": ""}, check=True)
    print("Nine clock and cadence cases agreed with the native Rust block worker.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, default=ROOT / ".toolchain/target-observer/release/kamotsu")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="round-time-") as directory:
        check(ROOT / "bins/iroha3_peer/src", args.kamotsu.resolve(), args.iroha.resolve(), args.core.resolve(),
              Path(directory).resolve())
