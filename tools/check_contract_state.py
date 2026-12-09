#!/usr/bin/env python3
"""Compare the deployed scalar read receipt against certified stock Worker originals."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import Block, bank_fields
from check_initial_round import bootstrap
from check_instruction_world import INPUTS, run


def check(peer, fixture, work):
    checkpoint = work / "checkpoint.json"
    _, anchor = bootstrap(fixture, work / "inputs", checkpoint)
    # This epoch is taken from the stock genesis fixture before the deployment.
    anchor["epochs"] = [json.loads((fixture / "epoch.json").read_text())]
    checkpoint.write_text(json.dumps(anchor))
    for suffix in ("artifact.bare", "manifest.bare", "signing.nrt", "code.bare", "subject-binding.bare", "wire"):
        shutil.copyfile(fixture / f"2.{suffix}", work / f"2.{suffix}")
    for height in (3, 4):
        current = fixture / f"fresh-height-{height}"
        shutil.copyfile(current / f"{height}.wire", work / f"{height}.wire")
        shutil.copyfile(current / "opening.nrt", work / f"{height - 1}.world.nrt")
    applied = fixture / "fresh-height-3"
    gas = int((applied / "gas-0.txt").read_text())
    assert gas > 0
    expected = f"State 3 {gas} absent 0\n".encode()
    checks = 0

    def verify(height=3, accepted=True):
        nonlocal checks
        result = subprocess.run(
            [peer, "contract-state", checkpoint, work, str(height)],
            capture_output=True, timeout=90,
        )
        if accepted:
            assert result.returncode == 0 and result.stdout == expected, result
        else:
            assert result.returncode in (1, 18, 19) and not result.stdout, result
        checks += 1

    verify()
    # The original H4 execution failed at the second state call. Retain all its
    # predecessor row originals to isolate the refusal of the failed transaction.
    for suffix in ("artifact.bare", "manifest.bare", "signing.nrt", "code.bare", "subject-binding.bare"):
        shutil.copyfile(work / f"2.{suffix}", work / f"3.{suffix}")
    verify(4, False)
    for name in ("2.wire", "3.wire", "2.world.nrt", "2.artifact.bare",
                 "2.manifest.bare", "2.signing.nrt", "2.code.bare", "2.subject-binding.bare"):
        path = work / name
        original = path.read_bytes()
        path.unlink()
        verify(accepted=False)
        path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        verify(accepted=False)
        path.write_bytes(original)
    # The independently certified predecessor fixes absence. No loose value
    # preimage, including an authentic encoding of a present empty value, can alter it.
    (work / "2.state.bare").write_bytes(bytes(8))
    verify()
    print(f"{checks} certified state receipt checks passed, including {gas} stock Worker gas units.")


def proposal(peer, fixture, work, height):
    source = fixture / f"fresh-height-{height}"
    case = json.loads((source / "manifest.json").read_text())
    inputs = work / f"proposal-{height}"
    inputs.mkdir()
    for name in (*INPUTS, "parent.wire", "consensus-schedule.bare", "asset-incarnation.bare"):
        shutil.copyfile(source / name, inputs / name)
    for name in ("genesis.wire", "genesis-amx.bare"):
        shutil.copyfile(fixture / name, inputs / name)
    if height == 4:
        shutil.copyfile(fixture / "2.wire", inputs / "2.wire")
    originals = ("artifact.bare", "manifest.bare", "signing.nrt", "code.bare",
                 "owner-account.bare", "subject-binding.bare")
    for suffix in originals:
        shutil.copyfile(fixture / f"2.{suffix}", inputs / f"{height - 1}.{suffix}")
    output = work / f"result-{height}"
    output.mkdir()
    saved = output / "ordinary-state.nrt"

    def execute():
        return run(peer, inputs, case, output, mode="execute-block")

    def refused(reason):
        rejected = execute()
        assert rejected.returncode in (12, 18, 19) and not rejected.stdout, (reason, rejected)
        assert not saved.exists(), reason

    if height == 4:
        # Supply all the same deployed inputs. An unfunded length query cannot
        # be published as the successful read-only profile.
        refused("certified gas fault")
        print("Unfunded length call refused without publishing a successor.")
        return

    result = execute()
    assert result.returncode == 0, result
    fields = bank_fields(saved)
    expected = Block((source / f"{height}.wire").read_bytes()).preimage
    assert fields[9] == (source / "closing.nrt").read_bytes()
    assert fields[12] == (source / "executed.wire").read_bytes()
    assert fields[16] == expected
    printed = result.stdout.splitlines()[-1].split()
    assert printed[:3] == ["consensus-result", str(height), str(len(expected))]
    assert bytes(map(int, printed[3:])).hex() == case["result"]
    saved.unlink()
    for name in [*(f"2.{suffix}" for suffix in originals), "genesis.wire", "parent.wire",
                 "opening.nrt", "block.nrt"]:
        path = inputs / name
        original = path.read_bytes()
        path.unlink()
        refused(f"missing {name}")
        path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        refused(f"changed {name}")
        path.write_bytes(original)
    print("Exact World, executed wire and consensus preimage matched. "
          "Twenty missing or changed originals refused without publication.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("fixture", type=Path, help="makoto_certified_world_execution --contract-state")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        peer = args.peer.resolve()
        check(peer, args.fixture, Path(work))
        for height in (3, 4):
            proposal(peer, args.fixture, Path(work), height)


if __name__ == "__main__":
    main()
