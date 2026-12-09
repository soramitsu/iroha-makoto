#!/usr/bin/env python3
"""Compare deployed typed records, enumeration, rollback and restart against certified stock Worker originals."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import Block, bank_fields
from tamper_replay import compact, fields as compact_fields, reframe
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
    if height == 4:
        assert case["decisions"] == [180]
        print("Certified out-of-gas fault matched stock gas, World, wire and result preimage.")
        return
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


def records(book):
    # The holdings prefix has an account key and two optional amounts per row.
    at = 18
    for _ in range(book[17]):
        at += 32
        at += 1 + book[at]
        at += 1 + book[at]
    while at < len(book):
        size = int.from_bytes(book[at + 33:at + 35], "little")
        end = at + 35 + size
        assert size and end <= len(book)
        yield book[at], book[at + 1:at + 33], book[at + 35:end], at, end
        at = end


def deployment(peer, fixture, work, denied=False, mutations=None):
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

    seeded = {bytes.fromhex(path.stem.split("-")[1]): path.read_bytes()
              for path in fixture.glob("1.state-*.bare")}
    for key, value in seeded.items():
        (inputs / f"1.state-{key.hex()}.bare").write_bytes(value)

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
    if seeded:
        # This stock fixture starts with extra storage outside the genesis
        # instructions. Only the explicit trusted World cut can open it.
        assert opened.returncode == 19 and not opened.stdout, opened
    else:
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

    expected_calls = mutations or [(1, None)]
    synchronized = None
    for height, (decision, gas) in enumerate(expected_calls, 3):
        source = fixture / f"fresh-height-{height}"
        case = json.loads((source / "manifest.json").read_text())
        assert case["decisions"] == [decision] and case["event_count"] == 3
        if gas is not None:
            assert int((source / "gas-0.txt").read_text()) == gas

        # Every invocation starts a new peer with just the proposal, the
        # certified parent wire and the local predecessor bank plus membership.
        follow = work / f"successor-{height}"
        follow.mkdir()
        for name in ("block.nrt", "parent.wire"):
            shutil.copyfile(source / name, follow / name)
        successor = work / f"called-{height}"
        successor.mkdir()
        next_state = successor / "ordinary-state.nrt"

        def call(previous):
            return run(peer, follow, case, successor, mode="execute-block",
                       parent_state=previous, membership=parent)

        def refuse(book, label, keys=None):
            fields = bank_fields(saved)
            fields[3] = book
            if keys is not None:
                fields[7] = keys
            altered = output / "changed.nrt"
            altered.write_bytes(reframe(saved.read_bytes(), compact(*fields)))
            rejected = call(altered)
            assert rejected.returncode in (12, 18, 19) and not rejected.stdout, (label, rejected)
            assert not list(successor.iterdir()), label

        opening = bank_fields(saved)
        assert opening[7] == (source / "contract-keys.bare").read_bytes()
        book = opening[3]
        if height == 3:
            for suffix in ("code.bare", "manifest.bare", "subject-binding.bare", "owner-account.bare"):
                original = (fixture / f"2.{suffix}").read_bytes()
                assert book.count(original) == 1, suffix
                changed = original[:-1] + bytes([original[-1] ^ 1])
                refuse(book.replace(original, changed), suffix)
        # Preserve valid Compact lengths and ordering while withholding a key.
        count = int.from_bytes(opening[7][:8], "little")
        if count:
            keys = compact_fields(opening[7], 8, len(opening[7]), count)
            stale_keys = (count - 1).to_bytes(8, "little") + compact(*keys[1:])
            refuse(book, "incomplete physical key vector", stale_keys)
        for kind, key, value, start, end in records(book):
            if kind != 5:
                continue
            refuse(book[:start] + book[end:], "missing scalar")
            # A loose file cannot silently repair an incomplete retained bank.
            loose = follow / f"{height - 1}.state-{key.hex()}.bare"
            loose.write_bytes(value)
            refuse(book[:start] + book[end:], "missing retained scalar with loose copy")
            loose.unlink()
            refuse(book[:end - 1] + bytes([value[-1] ^ 1]) + book[end:], "changed scalar")
            if height == 5 and not seeded and (fixture / "fresh-height-3/closing-state.bare").exists():
                # A canonical Boolean from an earlier World also fails.
                stale = (fixture / "fresh-height-3/closing-state.bare").read_bytes()
                assert stale != value and len(stale) == len(value)
                refuse(book[:end - len(value)] + stale + book[end:], "stale scalar")

        previous_membership = parent
        parent = compare(call(saved), source, height, next_state)
        if height == 3 and (source / "closing-keys.bare").exists():
            # Start from the signed parent and authenticated World instead of
            # the local deployment bank, then replay the next call from that cut.
            cold = work / "sync"
            cold.mkdir()
            for name in (*INPUTS, "parent.wire", "consensus-schedule.bare", "asset-incarnation.bare"):
                shutil.copyfile(source / name, cold / name)
            for name in ("genesis.wire", "genesis-amx.bare", "2.artifact.bare", "2.code.bare",
                         "2.manifest.bare", "2.owner-account.bare", "2.signing.nrt", "2.subject-binding.bare"):
                shutil.copyfile(fixture / name, cold / name)
            original_files = []
            for key, value in seeded.items():
                path = cold / f"2.state-{key.hex()}.bare"
                path.write_bytes(value)
                original_files.append(path)
            synced = work / "synced"
            synced.mkdir()
            for path in original_files:
                value = path.read_bytes()
                path.unlink()
                substitutions = [None, value[:-1] + bytes([value[-1] ^ 1])]
                # A genuine canonical sibling also fails the physical row claim.
                sibling = next((v for v in seeded.values() if v != value), None)
                if sibling is not None:
                    substitutions.append(sibling)
                for altered in substitutions:
                    if altered is not None:
                        path.write_bytes(altered)
                    rejected = run(peer, cold, case, synced, mode="execute-block")
                    assert rejected.returncode in (12, 18, 19) and not rejected.stdout, rejected
                    assert not list(synced.iterdir())
                path.write_bytes(value)
            synchronized = synced / "ordinary-state.nrt"
            result = run(peer, cold, case, synced, mode="execute-block")
            assert compare(result, source, height, synchronized) == parent
        elif height == 4 and synchronized:
            replay = work / "sync-replay"
            replay.mkdir()
            result = run(peer, follow, case, replay, mode="execute-block",
                         parent_state=synchronized, membership=previous_membership)
            assert compare(result, source, height, replay / "ordinary-state.nrt") == parent
        retained = [(key, value) for kind, key, value, _, _ in records(bank_fields(next_state)[3])
                    if kind == 5]
        original = source / "closing-state.bare"
        if original.exists():
            changes = json.loads((fixture / "fresh-height-3/manifest.json").read_text())["execution_changes"]
            key, = (row["key"] for row in changes if row["field"] == "world.smart_contract_state")
            assert retained == [(bytes.fromhex(key), original.read_bytes())]
        else:
            expected = dict(seeded)
            for row in case["execution_changes"]:
                if row["field"] == "world.smart_contract_state" and row["after"] is None:
                    expected.pop(bytes.fromhex(row["key"]))
            assert dict(retained) == expected
        following = fixture / f"fresh-height-{height + 1}/contract-keys.bare"
        expected_keys = following.read_bytes() if following.exists() else opening[7]
        closing_keys = source / "closing-keys.bare"
        if closing_keys.exists():
            expected_keys = closing_keys.read_bytes()
        assert bank_fields(next_state)[7] == expected_keys
        saved = next_state
        charged = int((source / "gas-0.txt").read_text())
        print(f"{fixture.name} H{height} decision {decision} gas {charged} matched World, "
              "executed wire, certified preimage and retained originals after restart.")


def check_physical_keys(kamotsu, fixtures, work):
    """Exercise insertion and its inverse using both canonical stock key vectors."""
    package = work / "keys"
    (package / "src").mkdir(parents=True)
    core = Path(__file__).resolve().parents[1] / "libraries/iroha_core"
    (package / "Kamotsu.toml").write_text(f'''[package]
name = "state_keys"
version = "0.1.0"
edition = "2027"
[toolchain]
makoto = "0.1.0"
[dependencies]
iroha_core = {{path = "{os.path.relpath(core, package.resolve())}"}}
''')

    def array(data):
        return "[" + ", ".join(f"{byte}u8" for byte in data) + "]"

    edits = set()
    for fixture in fixtures:
        first = fixture / "fresh-height-3"
        opening = (first / "contract-keys.bare").read_bytes()
        after = first / "closing-keys.bare"
        if not after.exists():
            after = fixture / "fresh-height-4/contract-keys.bare"
        closing = after.read_bytes()
        if opening == closing:
            continue
        path = (fixture / "state-path.bare").read_bytes()
        smaller, larger = sorted((opening, closing), key=len)
        edits.add((smaller, larger, path))
    assert edits
    checks = []
    for i, (opening, closing, path) in enumerate(sorted(edits)):
        checks.append(f'''fn edit_{i}() -> u8 {{
    let a = {array(opening)};
    let b = {array(closing)};
    let key = {array(path)};
    let mut added = [0u8; {len(closing)}];
    let mut removed = [0u8; {len(opening)}];
    let n = supply_custody::update_keys(&a, a.len(), &key, key.len(), true, &mut added);
    let m = supply_custody::update_keys(&b, b.len(), &key, key.len(), false, &mut removed);
    if n != Some(b.len()) || m != Some(a.len()) || added != b || removed != a {{ return 1; }}
    let duplicate = supply_custody::update_keys(&b, b.len(), &key, key.len(), true, &mut added);
    let missing = supply_custody::update_keys(&a, a.len(), &key, key.len(), false, &mut removed);
    let short = supply_custody::update_keys(&a, a.len(), &key, key.len(), true, &mut removed);
    if duplicate == None && missing == None && short == None {{ 0 }} else {{ 1 }}
}}
''')
    main = "".join(f"    if edit_{i}() != 0 {{ return 1; }}\n" for i in range(len(edits)))
    (package / "src/main.mkt").write_text("".join(checks) + "fn main() -> u8 {\n" + main + "    0\n}\n")
    subprocess.run([kamotsu, "--package", package, "build"], check=True)
    subprocess.run([package / "target/debug/state_keys"], check=True)
    print(f"Physical key insertion and deletion matched {len(edits)} distinct stock vector pairs. "
          "Duplicate, absent and undersized changes were refused.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("fixture", type=Path, help="makoto_certified_world_execution --contract-state or --contract-pointer-state")
    parser.add_argument("--denied", type=Path, help="additional --contract-no-grant fixture")
    parser.add_argument("--mutations", type=Path,
                        help="directory with write, clear and reserved certified fixture directories")
    parser.add_argument("--kamotsu", type=Path, help="also verify the inverse physical key edit")
    parser.add_argument("--output-limits", type=Path,
                        help="directory of certified short, exact and above output-limit captures")
    parser.add_argument("--typed", type=Path,
                        help="directory of makoto_certified_world_execution --contract-typed captures")
    args = parser.parse_args()
    if args.kamotsu and not (args.mutations or args.typed):
        parser.error("--kamotsu requires --mutations or --typed")
    with tempfile.TemporaryDirectory() as work:
        peer = args.peer.resolve()
        deployment(peer, args.fixture.resolve(), Path(work))
        if args.denied:
            denied = Path(work) / "denied"
            denied.mkdir()
            deployment(peer, args.denied.resolve(), denied, True)
        roots = []
        if args.typed:
            roots = sorted(path for path in args.typed.resolve().iterdir() if path.is_dir())
            if not roots:
                parser.error("--typed requires at least one certified capture")
            for fixture in roots:
                if not (fixture / "manifest.json").is_file():
                    parser.error(f"incomplete typed capture at {fixture}")
                target = Path(work) / f"typed-{fixture.name}"
                target.mkdir()
                calls = []
                for source in sorted(fixture.glob("fresh-height-*")):
                    decision, = json.loads((source / "manifest.json").read_text())["decisions"]
                    assert (source / "fault.bare").exists() == (decision != 1)
                    calls.append((decision, int((source / "gas-0.txt").read_text())))
                assert calls
                deployment(peer, fixture, target, mutations=calls)
        if args.mutations:
            roots.append(args.mutations / "write")
            cases = {
                "write": [(1, 632), (1, 632), (180, 162)],
                "clear": [(1, 702), (1, 702), (180, 162)],
                "reserved": [(182, 206)],
            }
            for name, calls in cases.items():
                target = Path(work) / name
                target.mkdir()
                deployment(peer, args.mutations.resolve() / name, target, mutations=calls)
        if args.output_limits:
            limits = {
                # The pinned Rust example labels a refused output reservation 190.
                "short": [(190, 314)],
                "exact": [(1, 632), (1, 632), (180, 162)],
                "above": [(1, 632), (1, 632), (180, 162)],
            }
            for name, calls in limits.items():
                target = Path(work) / f"output-{name}"
                target.mkdir()
                deployment(peer, args.output_limits.resolve() / name, target, mutations=calls)
        if args.kamotsu:
            check_physical_keys(args.kamotsu.resolve(), roots, Path(work))
        check(peer, args.fixture.resolve(), Path(work))
        for height in (3, 4):
            proposal(peer, args.fixture.resolve(), Path(work), height)


if __name__ == "__main__":
    main()
