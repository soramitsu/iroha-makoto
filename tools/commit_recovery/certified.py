"""Generate stock physical first-round custody and phase votes from an existing certified H2."""
import argparse
import json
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
    parser.add_argument("--successor", action="append", default=[], type=Path,
                        help="supply each successive H3 and H4 execution capture in height order")
    args = parser.parse_args()
    build = runpy.run_path(str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission/compare.py"))["compile_reference"]
    with tempfile.TemporaryDirectory(prefix="stock-first-round-") as temp:
        executable = Path(temp) / "certified"
        build(args.core.resolve(), args.iroha.resolve(), executable, HERE / "certified.rs",
              ["iroha_allocation", "iroha_sumeragi"])
        command = [executable, args.capture_dir.resolve(), args.output.resolve()]
        for height, successor in enumerate(args.successor, 3):
            capture = successor.resolve()
            result = bytes.fromhex(json.loads((capture / "manifest.json").read_text())["result"])
            assert len(result) == 32
            path = Path(temp) / f"height-{height}.result"
            path.write_bytes(result)
            command.extend([capture, path])
        subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
