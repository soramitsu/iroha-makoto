"""Run the native checks of the peer's file-backed direct permission store.

The reference interpreter has no files, so the peer's unit tests cannot open the
role file. This builds the peer with driver.mkt as its entry point (a checked
build) and runs it. The checks compare the store's World value hash with the
former 16,384-byte encoder for a small set, grow one set past 511 records and
16,384 bytes, hold a single 20 KiB record, and restore a saved snapshot. They
also mark 129 and then 1,000 accounts whose sets change, more than the block
overlay's former 128 accounts and one World update's 512 claims, apply the
deltas in pages, and require the World built directly from the closing sets.
Last, they list the net changes since a begin (as a detached State pages them),
replay them onto the opening sets, and rebuild every set from a full listing.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def build(kamotsu, work):
    peer = HERE.parents[1] / "bins/iroha3_peer"
    shutil.copy(peer / "Kamotsu.toml", work)
    shutil.copytree(peer / "src", work / "src")
    main = work / "src/main.mkt"
    modules = [line for line in main.read_text().splitlines() if line.startswith("mod ")]
    main.write_text("\n".join(modules) + "\n" + (HERE / "driver.mkt").read_text())
    subprocess.run([kamotsu, "--package", work, "build"], check=True)
    return work / "target/debug/iroha3_peer"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    args = parser.parse_args()
    # Keep the peer manifest's relative library paths valid.
    with tempfile.TemporaryDirectory(dir=HERE.parents[1] / "bins") as temp:
        status = subprocess.run([build(args.kamotsu, Path(temp))]).returncode
        assert status == 0, f"direct store check failed with {status}"
        print("Direct permission sets: compact-set hashes, growth past 511 records and 16 KiB, "
              "a 20 KiB record, checkpoints, snapshot restore and kind-1 rows of older States agree; "
              "129 and 1,000 changed accounts reach the expected World in pages; "
              "the paged net changes and a full listing reproduce every set.")
