#!/usr/bin/env python3
"""Compare the deployed scalar read receipt against certified stock Worker originals."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import Block, bank_fields
from tamper_replay import compact, reframe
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
        # Supply all the same deployed inputs. An unfunded contract call cannot
        # be published as the successful read-only profile.
        refused("certified gas fault")
        print("Unfunded contract call refused without publishing a successor.")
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


def deployment(peer, fixture, work, denied=False):
    # Only the signed genesis and proposal originals are supplied. Rust outputs
    # stay outside each input directory and serve solely as comparison oracles.
    inputs = work / "deployment"
    checkpoint = work / "genesis.json"
    case, _ = bootstrap(fixture, inputs, checkpoint)
    assert case["decisions"] == ([181] if denied else [1])
    assert case["event_count"] == (3 if denied else 7)
    assert int((fixture / "gas-0.txt").read_text()) == 576
    output = work / "registered"
    output.mkdir()

    def compare(result, source, height, state):
        assert result.returncode == 0, result
        actual = bank_fields(state)
        expected = Block((source / f"{height}.wire").read_bytes()).preimage
        assert actual[9] == (source / "closing.nrt").read_bytes(), "World"
        assert actual[12] == (source / "executed.wire").read_bytes(), "executed block"
        assert actual[16] == expected, "result preimage"
        lines = {parts[0]: parts[1:] for line in result.stdout.splitlines() if (parts := line.split())}
        digest = bytes(map(int, lines["consensus-result"][2:])).hex()
        assert digest == json.loads((source / "manifest.json").read_text())["result"]
        return bytes(map(int, lines["transaction-membership"][1:])).hex()

    first = run(peer, inputs, case, output, mode="execute-block")
    saved = output / "ordinary-state.nrt"
    parent = compare(first, fixture, 2, saved)
    # Check the real authenticated proposal envelope on the same initial inputs.
    command = [peer, "execute-round", inputs, checkpoint, case["opening_root"]]
    opened = subprocess.run(command, capture_output=True, text=True, timeout=300)
    assert opened.returncode == 0, opened
    assert opened.stdout.startswith(first.stdout), opened
    assert opened.stdout.splitlines()[-1].startswith("round-proposal 2 ")
    message = inputs / "proposal-message.nrt"
    shutil.copyfile(fixture / "fresh-proposal" / "bad-signature.nrt", message)
    rejected = subprocess.run(command, capture_output=True, text=True, timeout=300)
    assert rejected.returncode != 0 and not rejected.stdout, rejected
    if denied:
        print("Missing alias grant matched stock rejection, rollback, fees and complete publication.")
        return

    source = fixture / "fresh-height-3"
    follow = work / "successor"
    follow.mkdir()
    for name in ("block.nrt", "parent.wire"):
        shutil.copyfile(source / name, follow / name)
    successor = work / "called"
    successor.mkdir()
    case = json.loads((source / "manifest.json").read_text())

    def call(previous):
        return run(peer, follow, case, successor, mode="execute-block",
                   parent_state=previous, membership=parent)

    next_state = successor / "ordinary-state.nrt"
    compare(call(saved), source, 3, next_state)
    next_state.unlink()
    # Reframe altered retained originals to test their independent World checks.
    for suffix in ("code.bare", "manifest.bare", "subject-binding.bare", "owner-account.bare"):
        original = (fixture / f"2.{suffix}").read_bytes()
        fields = bank_fields(saved)
        assert fields[3].count(original) == 1, suffix
        changed = original[:-1] + bytes([original[-1] ^ 1])
        altered = output / "changed.nrt"
        fields[3] = fields[3].replace(original, changed)
        altered.write_bytes(reframe(saved.read_bytes(), compact(*fields)))
        rejected = call(altered)
        assert rejected.returncode in (12, 18, 19) and not rejected.stdout, (suffix, rejected)
        assert not next_state.exists(), suffix
    print("Deployment and restarted invocation matched complete stock Worlds, executed blocks "
          "and consensus preimages. Four altered retained originals were refused.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("fixture", type=Path, help="makoto_certified_world_execution --contract-state or --contract-pointer-state")
    parser.add_argument("--denied", type=Path, help="additional --contract-no-grant fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        peer = args.peer.resolve()
        deployment(peer, args.fixture.resolve(), Path(work))
        if args.denied:
            denied = Path(work) / "denied"
            denied.mkdir()
            deployment(peer, args.denied.resolve(), denied, True)
        check(peer, args.fixture.resolve(), Path(work))
        for height in (3, 4):
            proposal(peer, args.fixture.resolve(), Path(work), height)


if __name__ == "__main__":
    main()
