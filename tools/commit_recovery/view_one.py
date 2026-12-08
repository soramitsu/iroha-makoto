"""Drive physical stock H2 view-zero timeouts and the following fresh view-one proposal."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("iroha","core","capture","output"):
        parser.add_argument("--"+flag, type=Path, required=True)
    args = parser.parse_args()
    build = runpy.run_path(str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission/compare.py"))["compile_reference"]
    with tempfile.TemporaryDirectory(prefix="first-timeouts-") as tmp:
        binary = Path(tmp)/"reference"
        build(args.core.resolve(),args.iroha.resolve(),binary,HERE/"certified.rs",["iroha_sumeragi","iroha_allocation"])
        result = Path(tmp)/"result.bin"
        result.write_bytes(bytes.fromhex(json.loads((args.capture/"manifest.json").read_text())["result"]))
        subprocess.run([binary,"--view-one",args.capture.resolve(),args.output.resolve(),result],check=True)
