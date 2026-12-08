"""Generate stock physical first-round custody and phase votes from an existing certified H2."""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build = runpy.run_path(str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission/compare.py"))["compile_reference"]
    with tempfile.TemporaryDirectory(prefix="stock-first-round-") as temp:
        executable = Path(temp) / "certified"
        build(args.core.resolve(), args.iroha.resolve(), executable, HERE / "certified.rs",
              ["iroha_allocation", "iroha_sumeragi"])
        subprocess.run([executable, args.capture_dir.resolve(), args.output.resolve()], check=True)


if __name__ == "__main__":
    main()
