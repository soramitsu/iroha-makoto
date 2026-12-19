#!/usr/bin/env python3
"""Match the public share reducer against makoto_epoch_execution --signed-genesis."""

import argparse
from itertools import combinations
from pathlib import Path
import shutil
import subprocess
import tempfile

from check import bootstrap, round_files


def compare(peer, capture, height, anchor, archive, work):
    at = capture / f"height-{height}"
    shares = sorted(at.glob("partial-*.nrt"))
    assert len(shares) == 4, "regenerate the Rust capture with public shares"
    pulse = (at / "pulse.nrt").read_bytes()

    def form(label, parts, valid):
        destination = work / f"{height}-{label}"
        destination.mkdir()
        run = subprocess.run(
            [peer, "form-pulse", *anchor, archive, str(height), destination, *parts],
            capture_output=True, timeout=300,
        )
        assert run.returncode == (0 if valid else 19), (label, run)
        if valid:
            assert (destination / "pulse.nrt").read_bytes() == pulse, label
        else:
            assert not list(destination.iterdir()), label
        return destination

    # The Rust exporter tries these same reverse-order pairs, including a
    # verified duplicate. A retry can succeed only with another distinct seat.
    for first, second in combinations(range(4), 2):
        form(f"pair-{first}-{second}", [shares[second], shares[first]], True)
    form("retry-with-quorum", [shares[1], shares[1], shares[0]], True)
    form("below-threshold", [shares[0]], False)
    form("duplicate-only", [shares[0], shares[0]], False)
    for name in ("wrong-index", "wrong-response"):
        form(name, [shares[2], at / f"{name}.nrt"], False)
    output = form("complete", shares, True)
    print(f"H{height} matched all six Rust pairs, verified retry and full set. "
          "Single, duplicate-only, wrong-index and altered-response sets refused.", flush=True)
    return output


def run(args, work):
    capture = args.capture.resolve()
    anchor, archive = bootstrap(args, work)
    for height in range(2, 20):
        at = capture / f"height-{height}"
        path = work / f"round-{height}"
        if height in (9, 19):
            formed = compare(args.peer, capture, height, anchor, archive, work)
            shutil.copyfile(at / "block.nrt", formed / "block.nrt")
            draft = work / f"draft-{height}"
            draft.mkdir()
            subprocess.run([args.peer, "draft-round", *anchor, archive, formed, draft],
                           check=True, timeout=300)
            for name in ("core-header.nrt", "result.bin"):
                assert (draft / name).read_bytes() == (at / name).read_bytes(), (height, name)
        if height == 2:
            for name in ("block.nrt", "proposal-message.nrt"):
                shutil.copyfile(at / name, anchor[0] / name)
            command = ["finalize-round", *anchor]
        else:
            round_files(at, path)
            command = ["finalize-next-round", *anchor, archive, path]
        subprocess.run([args.peer, *command, at / "commit-qc.nrt", archive],
                       check=True, capture_output=True, timeout=300)
        wire = f"{height}.wire"
        assert (archive / wire).read_bytes() == (at / wire).read_bytes(), height
    print("Both locally formed pulses yielded exact Rust draft headers and results. "
          "All 18 retained publications matched Rust.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="epoch-pulses-") as tmp:
        run(args, Path(tmp))


if __name__ == "__main__":
    main()
