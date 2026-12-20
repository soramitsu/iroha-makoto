#!/usr/bin/env python3
"""Check the current shadow against a temporary Rust Kura publication and its saved markers."""

import argparse
from pathlib import Path
import shutil
import struct
import sys
import tempfile

from check_log_replay import compile_reference
from check_native_finality import IROHA, OUT, TOOLS, check_pin, damaged_transactions, recorded, run

SHADOW = TOOLS.parent / "bins/iroha3_shadow"
sys.path.insert(0, str(SHADOW))
from follow import ERRORS, observe, process  # noqa: E402


def observe_markers(binary, store, hashes, refusal=None, current=True):
    command = [binary, "--current"] if current else [binary]
    previous = (0, bytes(32))
    try:
        with process(command, hashes[1]) as child:
            for height, digest in hashes.items():
                marker = (store / f"marker-{height}.nrt").read_bytes()
                actual = observe(child, store, marker, previous)
                if actual != (height, digest):
                    raise AssertionError(f"Rust journal differs at H{height}")
                previous = actual
    except ValueError as exc:
        if refusal is None or str(exc) != ERRORS[6] or previous[0] + 1 != refusal:
            raise
        return
    if refusal is not None:
        raise AssertionError(f"shadow reported a tip at H{refusal}")


def compare(binary, store, hashes):
    # Read one durable publication at a time. Later, unpublished bytes are present.
    observe_markers(binary, store, hashes)
    observe_markers(binary, store, hashes, 1, current=False)
    path = store / "blocks.data"
    data = path.read_bytes()
    offset, size = struct.unpack_from("<QQ", (store / "blocks.index").read_bytes(), 2 * 16)
    wire = data[offset:offset + size]
    if wire != (OUT / "3.wire").read_bytes():
        raise AssertionError("Kura did not retain the original carrier")
    for name, broken in damaged_transactions(wire):
        if len(broken) != size:
            raise AssertionError(f"{name} changed the journal extent")
        path.write_bytes(data[:offset] + broken + data[offset + size:])
        observe_markers(binary, store, hashes, 3)
    path.write_bytes(data)
    print("Shadow matched all four Rust markers, refused the old profile and stopped before "
          "each of three invalid transactions.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, default=IROHA)
    parser.add_argument("--rust-core-lib", type=Path, help="publish from scratch with Rust BlockStore")
    parser.add_argument("--shadow", type=Path, default=SHADOW / "target/debug/iroha3_shadow")
    parser.add_argument("--regenerate", action="store_true", help="save compared Kura records")
    args = parser.parse_args()
    if args.regenerate and not args.rust_core_lib:
        parser.error("--regenerate needs --rust-core-lib")
    _, block_hashes, _, wires = recorded()
    hashes = {h: bytes.fromhex(digest) for h, digest in block_hashes.items()}
    saved = OUT / "kura"
    names = ["blocks.index", "blocks.hashes", *(f"marker-{h}.nrt" for h in hashes)]
    with tempfile.TemporaryDirectory(prefix="native-shadow-") as tmp:
        work = Path(tmp)
        store = work / "store"
        if args.rust_core_lib:
            rust = args.rust.resolve(strict=True)
            check_pin(rust)
            writer = work / "publish"
            compile_reference(args.rust_core_lib.resolve(strict=True), writer,
                              TOOLS / "native_shadow_store.rs", rust)
            lines = run([writer, OUT, store]).splitlines()
            if lines != [f"{h} {digest.hex()}" for h, digest in hashes.items()]:
                raise AssertionError("Rust Kura header hashes differ")
            if (store / "blocks.data").read_bytes() != b"".join(wires.values()):
                raise AssertionError("unexpected Kura data layout")
        else:
            store.mkdir()
            for name in names:
                shutil.copyfile(saved / name, store / name)
            (store / "blocks.data").write_bytes(b"".join(wires.values()))
        compare(args.shadow.resolve(strict=True), store, hashes)
        if args.regenerate:
            saved.mkdir(parents=True, exist_ok=True)
            for name in names:
                shutil.copyfile(store / name, saved / name)
        elif any((store / name).read_bytes() != (saved / name).read_bytes() for name in names):
            raise AssertionError("saved Kura records differ from Rust")


if __name__ == "__main__":
    main()
