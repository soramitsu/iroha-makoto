#!/usr/bin/env python3
"""Form stock Prepare and Commit certificates for an independently executed round."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from check_initial_round import bootstrap
from check_instruction_world import ROOT, require_refusal


def check(peer, fixtures, custody, work):
    inputs = work / "inputs"
    checkpoint = work / "checkpoint.json"
    case, _ = bootstrap(fixtures, inputs, checkpoint)
    for phase in ("prepare", "commit"):
        out = work / phase
        out.mkdir()
        path = out / f"{phase}-qc.nrt"
        def run(votes):
            return subprocess.run([peer, "form-round", inputs, checkpoint, case["opening_root"], phase, out, *votes],
                                  cwd=work, env={**os.environ, "PATH": ""}, capture_output=True,
                                  text=True, timeout=300)
        members = [custody / f"seat-{seat}/{phase}.nrt" for seat in (3, 1, 2)]
        other = "commit" if phase == "prepare" else "prepare"
        for label, votes in (("below quorum", members[:2]), ("duplicate", [*members[:2], members[0]]),
                             ("opposite phase", [*members[:2], custody / f"seat-2/{other}.nrt"])):
            require_refusal(run(votes), f"{phase} {label}")
            if path.exists():
                raise AssertionError(f"{phase} {label} published a certificate")
        formed = run([*members, members[1]])
        if formed.returncode or formed.stdout or path.read_bytes() != (custody / path.name).read_bytes():
            raise AssertionError(f"{phase}: formed certificate differs from Rust: {formed}")
    print("Both independently formed certificates matched Rust. Missing, repeated and wrong-phase shares could not form quorum.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--custody", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="round-votes-") as temp:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), args.custody.resolve(strict=True),
              Path(temp).resolve())
