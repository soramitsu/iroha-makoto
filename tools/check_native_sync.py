#!/usr/bin/env python3
"""Compare the stdio observer with Rust's sync requests, replies and original proposal bytes."""

import argparse
from io import BytesIO
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_log_replay import compile_reference
from check_native_finality import IROHA, OUT, TOOLS, check_pin, recorded

PEER = TOOLS.parent / "bins/iroha3_peer"
sys.path.insert(0, str(PEER))
import sync


class Exchange(sync.Saved):
    def __init__(self, requests, responses):
        super().__init__(BytesIO(responses))
        self.requests = BytesIO(requests)

    def send(self, request):
        if request != sync.read_frame(self.requests):
            raise AssertionError("observer request differs from Rust")


def compare(binary, directory, anchor, receipts):
    checkpoint = sync.Checkpoint(anchor)
    tip = checkpoint.tip
    for height, block, result in receipts[1:]:
        requests = (directory / f"{height}.requests").read_bytes()
        responses = (directory / f"{height}.responses").read_bytes()
        source = Exchange(requests, responses)
        end, transcript, body = sync.transfer(binary, checkpoint, tip, source)
        if source.requests.read() or transcript != responses:
            raise AssertionError(f"incomplete transcript at height {height}")
        if body != (directory / f"{height}.body").read_bytes():
            raise AssertionError(f"proposal differs from the Rust original at height {height}")
        if end != sync.Tip(height, bytes.fromhex(block), bytes.fromhex(result)):
            raise AssertionError(f"receipt differs from Rust at height {height}")

        # Even with a valid QC, an incomplete final row cannot advance the observer.
        partial = subprocess.run([binary], input=checkpoint.bootstrap(tip) + responses[:-1],
                                 capture_output=True, timeout=90)
        if partial.returncode != 2 or b"certified " in partial.stdout:
            raise AssertionError(f"incomplete exchange advanced the observer at height {height}")
        tip = end
    print(f"Rust and Makoto matched requests, proposals and receipts through height {tip.height}. "
          "All incomplete exchanges stopped before certification.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=PEER / "target/debug/iroha3_peer")
    parser.add_argument("--rust", type=Path, default=IROHA)
    parser.add_argument("--rust-core-lib", type=Path, help="recreate the exchange with Rust")
    parser.add_argument("--regenerate", action="store_true")
    args = parser.parse_args()
    if args.regenerate and not args.rust_core_lib:
        parser.error("--regenerate needs --rust-core-lib")
    anchor, _, receipts, _ = recorded()
    saved = OUT / "sync"
    if not args.rust_core_lib:
        compare(args.peer, saved, anchor, receipts)
        return

    rust = args.rust.resolve(strict=True)
    check_pin(rust)
    with tempfile.TemporaryDirectory(prefix="native-sync-") as tmp:
        work = Path(tmp)
        shutil.copyfile(TOOLS / "native_sync.rs", work / "native_sync.rs")
        shutil.copyfile(rust / "crates/iroha_core/examples/makoto_peer/original_rows.rs",
                        work / "original_rows.rs")
        export = work / "export"
        compile_reference(args.rust_core_lib.resolve(strict=True), export, work / "native_sync.rs", rust)
        generated = work / "records"
        generated.mkdir()
        subprocess.run([export, generated, *(OUT / f"{h}.wire" for h, _, _ in receipts[1:])],
                       check=True, timeout=180)
        compare(args.peer, generated, anchor, receipts)
        if args.regenerate:
            shutil.copytree(generated, saved, dirs_exist_ok=True)
        for record in generated.iterdir():
            if record.read_bytes() != (saved / record.name).read_bytes():
                raise AssertionError(f"{record.name} differs from the Rust capture")


if __name__ == "__main__":
    main()
