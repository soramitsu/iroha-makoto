"""Discharge the observer and voting certificate release conditions from the exact production module."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2] / "bins/iroha3_peer/src"
    with tempfile.TemporaryDirectory(prefix="makoto-round-service-") as tmp:
        package = Path(tmp)
        (package / "src").mkdir()
        (package / "Kamotsu.toml").write_text(
            '[package]\nname = "round_service_proof"\nversion = "0.1.0"\nedition = "2027"\n'
            '[toolchain]\nmakoto = "0.1.0"\n[library]\nmodules = ["round_service"]\n')
        for name in ("round_service.mkt", "round_service.spec.mkt"):
            shutil.copyfile(source / name, package / "src" / name)
        subprocess.run([args.kamotsu.resolve(), "--package", package, "prove"], check=True)
