#!/usr/bin/env python3
"""Compare deployed typed records, enumeration, rollback and restart against certified stock Worker originals."""

import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import Block, bank_fields
from tamper_replay import compact, fields as compact_fields, reframe
from check_initial_round import bootstrap
from check_instruction_world import INPUTS, run


# Frozen contract captures retain their original diagnostic labels. Current
# output-limit replays check decision 183 and the signed fault separately in
# check_current_state_write.py. The labels come from the contract fixture generator's
# Rust branch (contract-fault-fixtures; the frozen r6 captures record source
# b5d17959ab in artifacts/GENERATOR.txt), crates/iroha_core/examples:
# makoto_certified_world_execution.rs and makoto_world_support/
# contract_artifact.rs (decision), contract_typed.rs and contract_state.rs.
# The unified reference c108684daf prints only 1 and 180 to 182 for contracts.
# The peer decides with the registry codes (iroha_data_model decision_code).
# This table maps each label a contract capture can carry to the peer's code,
# or to None for a Rust outcome that has no Makoto code, which the peer must
# refuse locally. The ledger reuses 184 and 186 to 191 with other meanings, so
# these labels are only valid for contract captures. A label outside the table
# stops the check. The table shrinks to identities once the Rust examples print
# the registry's numbers.
RUST_CONTRACT_LABELS = {
    1: 1,  # applied
    180: 180,  # IvmFault OutOfGas: CALL_OUT_OF_GAS
    181: 181,  # missing alias grant at the third deployment instruction
    182: 182,  # IvmFault PermissionDenied: CALL_PERMISSION_DENIED
    183: 183,  # any other typed IvmFault: CALL_TRAPPED
    184: 183,  # HostOutputItemsExceeded, a typed IvmFault: CALL_TRAPPED
    186: 193,  # InvalidParameter(SmartContract) refusal: ARTIFACT_REFUSED
    # contract_artifact.rs labels every InvariantViolation 187; at a deployment's
    # first instruction the captures hold only the code cap: CODE_CAP_EXCEEDED.
    187: 194,
    188: None,  # contract_artifact.rs: any NotPermitted
    189: None,  # contract_artifact.rs: any other InstructionFailed
    190: None,  # historical output reservation, never a general ledger label
    191: None,  # contract_artifact.rs: any other rejection
}


class UnknownRustLabel(ValueError):
    pass


def peer_decision(label):
    """The peer's decision code for a Rust contract label (None: no Makoto code)."""
    if label not in RUST_CONTRACT_LABELS:
        raise UnknownRustLabel(f"Rust contract label {label} has no entry in RUST_CONTRACT_LABELS")
    return RUST_CONTRACT_LABELS[label]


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
        assert rejected.returncode in (12, 18, 19, 41) and not rejected.stdout, (reason, rejected)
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


def cold_case(fixture, source, seeded, work):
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
    return cold, synced, original_files


def deployment(peer, fixture, work, denied=None, mutations=None, refusal=None):
    # Only the signed genesis and proposal originals are supplied. Rust outputs
    # stay outside each input directory and serve solely as comparison oracles.
    inputs = work / "deployment"
    checkpoint = work / "genesis.json"
    case, _ = bootstrap(fixture, inputs, checkpoint)
    # A denied deployment is the missing alias grant (181) or Rust's artifact
    # verifier refusing entry hints that under-report a State call (Rust label
    # 186, the peer's ARTIFACT_REFUSED 193).
    assert case["decisions"] == [denied or 1]
    # Every label of every height must be one the translation table knows.
    for manifest in [fixture / "manifest.json", *sorted(fixture.glob("fresh-height-*/manifest.json"))]:
        for label in json.loads(manifest.read_text())["decisions"]:
            peer_decision(label)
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
    if refusal and refusal[0] == 2:
        assert first.returncode == refusal[1] and not first.stdout, first
        assert not list(output.iterdir())
        print(f"{fixture.name} H2 refused with exit {first.returncode} without publication.")
        return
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
    if denied == 181:
        print("Missing alias grant matched stock rejection, rollback, fees and complete publication.")
        return
    if denied:
        reason = (fixture / "2.refusal.txt").read_text()
        print(f"{fixture.name} artifact refusal matched stock rejection, rollback, fees and "
              f"complete publication: {reason}")
        return

    if mutations == []:
        # A deployment-only capture: the stock deployment is the whole oracle.
        print(f"{fixture.name} deployment matched stock World, executed wire, preimage and result.")
        return
    expected_calls = mutations or [(1, None)]
    synchronized = None
    for height, (decision, gas) in enumerate(expected_calls, 3):
        source = fixture / f"fresh-height-{height}"
        case = json.loads((source / "manifest.json").read_text())
        decisions = decision if isinstance(decision, list) else [decision]
        assert case["decisions"] == decisions and case["event_count"] == 1 + 2 * len(decisions)
        charged = [int((source / f"gas-{i}.txt").read_text()) for i in range(len(decisions))]
        if gas is not None:
            assert charged == (gas if isinstance(gas, list) else [gas])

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

        def refuse(book, label, keys=None, exit_codes=(41,)):
            fields = bank_fields(saved)
            fields[3] = book
            if keys is not None:
                fields[7] = keys
            altered = output / "changed.nrt"
            altered.write_bytes(reframe(saved.read_bytes(), compact(*fields)))
            rejected = call(altered)
            assert rejected.returncode in exit_codes and not rejected.stdout, (label, rejected)
            assert not list(successor.iterdir()), label

        if refusal and refusal[0] == height:
            rejected = call(saved)
            assert rejected.returncode == refusal[1] and not rejected.stdout, rejected
            assert not list(successor.iterdir())
            if height == 3 and (source / "closing-keys.bare").exists():
                cold, synced, originals = cold_case(fixture, source, seeded, work)
                result = run(peer, cold, case, synced, mode="execute-block")
                assert result.returncode == refusal[1] and not result.stdout, result
                assert not list(synced.iterdir())
                for path in ([] if refusal[1] == 40 else [cold / "2.code.bare", *originals]):
                    value = path.read_bytes()
                    path.unlink()
                    missing = run(peer, cold, case, synced, mode="execute-block")
                    assert missing.returncode == 41 and not missing.stdout, (path, missing)
                    assert not list(synced.iterdir())
                    path.write_bytes(value[:-1] + bytes([value[-1] ^ 1]))
                    changed = run(peer, cold, case, synced, mode="execute-block")
                    assert changed.returncode == 41 and not changed.stdout, (path, changed)
                    assert not list(synced.iterdir())
                    path.write_bytes(value)
            print(f"{fixture.name} H{height} refused with exit {rejected.returncode} without publication.")
            return

        opening = bank_fields(saved)
        assert opening[7] == (source / "contract-keys.bare").read_bytes()
        book = opening[3]
        if height == 3:
            for suffix in ("code.bare", "manifest.bare", "subject-binding.bare", "owner-account.bare"):
                original = (fixture / f"2.{suffix}").read_bytes()
                assert book.count(original) == 1, suffix
                changed = original[:-1] + bytes([original[-1] ^ 1])
                refuse(book.replace(original, changed), suffix, exit_codes=(41,))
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
                stale = (fixture / "fresh-height-3/closing-state.bare").read_bytes()
                if stale == value:
                    # After a paid failure at height four that World is still current.
                    before = json.loads((fixture / "fresh-height-4/manifest.json").read_text())
                    assert before["decisions"] != [1]
                else:
                    # A canonical record of the same size from an earlier World also fails.
                    assert len(stale) == len(value)
                    refuse(book[:end - len(value)] + stale + book[end:], "stale scalar")

        stock_rows = {
            bytes.fromhex(path.stem.removeprefix("closing-state-")): path.read_bytes()
            for path in source.glob("closing-state-*.bare")
        }
        opened_rows = {key: value for kind, key, value, _, _ in records(book) if kind == 5}
        for key, value in stock_rows.items():
            if key not in opened_rows:
                # A complete genuine value for an absent slot is still the
                # wrong pre-state. Keep the authenticated key vector the same.
                bogus = bytes((5,)) + key + len(value).to_bytes(2, "little") + value
                refuse(book + bogus, "retained original for proved absence")
        for kind, key, value, start, end in records(book):
            if kind == 5:
                sibling = next((v for other, v in opened_rows.items() if other != key and v != value), None)
                if sibling is not None:
                    refuse(book[:start + 33] + len(sibling).to_bytes(2, "little")
                           + sibling + book[end:], "canonical original from a sibling slot")

        previous_membership = parent
        parent = compare(call(saved), source, height, next_state)
        if height == 3 and (source / "closing-keys.bare").exists():
            # Start from the signed parent and authenticated World instead of
            # the local deployment bank, then replay the next call from that cut.
            cold, synced, original_files = cold_case(fixture, source, seeded, work)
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
                    assert rejected.returncode == 41 and not rejected.stdout, rejected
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
        scalar_original = source / "closing-state.bare"
        if scalar_original.exists():
            changes = json.loads((fixture / "fresh-height-3/manifest.json").read_text())["execution_changes"]
            key, = (row["key"] for row in changes if row["field"] == "world.smart_contract_state")
            assert retained == [(bytes.fromhex(key), scalar_original.read_bytes())]
        else:
            expected = opened_rows.copy()
            for row in case["execution_changes"]:
                if row["field"] != "world.smart_contract_state":
                    continue
                key = bytes.fromhex(row["key"])
                if row["after"] is None:
                    del expected[key]
                else:
                    expected[key] = stock_rows[key]
            assert dict(retained) == expected
            assert all(expected[key] == value for key, value in stock_rows.items())
        following = fixture / f"fresh-height-{height + 1}/contract-keys.bare"
        expected_keys = following.read_bytes() if following.exists() else opening[7]
        closing_keys = source / "closing-keys.bare"
        if closing_keys.exists():
            expected_keys = closing_keys.read_bytes()
        assert bank_fields(next_state)[7] == expected_keys
        saved = next_state
        amount = charged[0] if len(charged) == 1 else charged
        print(f"{fixture.name} H{height} decision {decision} gas {amount} matched World, "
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

    def keys(vector):
        return set(compact_fields(vector, 8, len(vector), int.from_bytes(vector[:8], "little")))

    def text(path):
        end = next(i + 1 for i, byte in enumerate(path) if byte < 128)
        return path[end:]

    def vector(paths):
        ordered = sorted(paths, key=text)
        return len(ordered).to_bytes(8, "little") + compact(*ordered)


    edits = set()
    for fixture in fixtures:
        for block in sorted(fixture.glob("fresh-height-*")):
            opening = (block / "contract-keys.bare").read_bytes()
            path = block / "closing-keys.bare"
            if not path.is_file():
                height = int(block.name.removeprefix("fresh-height-"))
                path = fixture / f"fresh-height-{height + 1}" / "contract-keys.bare"
            if not path.is_file():
                # The original legacy mutation export retained only successor openings.
                continue
            closing = path.read_bytes()
            if opening == closing:
                continue
            before, after = keys(opening), keys(closing)
            paths = before.copy()
            assert vector(paths) == opening and vector(after) == closing
            for path in sorted(before - after):
                larger = vector(paths)
                paths.remove(path)
                edits.add((vector(paths), larger, path))
            for path in sorted(after - before):
                smaller = vector(paths)
                paths.add(path)
                edits.add((smaller, vector(paths), path))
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


def general_state_corpus(root):
    """Require the stock multi-slot, admission and rollback boundary captures."""
    refused = {"slots-9": (2, 40), "large-open": (3, 42), "large-set": (3, 42),
               "malformed-open": (3, 43), "map-write": (2, 40)}
    required = {f"slots-{n}" for n in range(2, 9)}
    required.update(f"slots-{kind}" for kind in
                    ("int", "decimal", "quantity", "string", "bytes", "name", "unit"))
    required.update({"delete-2", "delete-8", "foreign", "cycle", "contract-abort",
                     "fee-read", "hints-gas", "narrow-hints", "argument", *refused})
    # These are stock charges per signed transaction, including the paid
    # middle failure and the first call after reopening the published H3.
    # A signed Batch is one transaction: batch-fail pays both of its calls,
    # publishes neither, and the next Batch starts from the opening values.
    anchors = {
        "items-1": [[483], [483]], "items-2": [[499], [675]], "items-3": [[499], [675]],
        "block-calls": [[499, 498, 675], [675]],
        "block-rollback": [[569, 252, 745], [745]],
        "batch-1": [[483]], "batch-2": [[1174]], "batch-fail": [[1000], [1174]],
        "argument": [[248], [248]],
    }
    for name in sorted(required | anchors.keys()):
        if not (root / name / "fresh-height-3" / "manifest.json").is_file():
            raise ValueError(f"missing certified general State capture {name}")
    for name, blocks in anchors.items():
        for height, expected in enumerate(blocks, 3):
            case = root / name / f"fresh-height-{height}"
            decisions = json.loads((case / "manifest.json").read_text())["decisions"]
            amounts = [int((case / f"gas-{index}.txt").read_text())
                       for index in range(len(decisions))]
            assert amounts == expected, (name, height, amounts, expected)
    return [(root / name, height, status) for name, (height, status) in refused.items()]


# Each capture: (decision, gas, fault kind and PC or None) per signed transaction from H3.
BOUNDARY = {
    # Output bytes: each SET reserves its stored record plus 131 bytes, a DEL 139.
    "bool-1": [(183, 315, "HostOutputBytesExceeded@44")],
    "bool-226": [(183, 315, "HostOutputBytesExceeded@44")],
    "unit-225": [(183, 314, "HostOutputBytesExceeded@44")],
    "unit-226": [(1, 633, None), (1, 720, None)],
    "string-268": [(183, 357, "HostOutputBytesExceeded@44")],
    "string-269": [(1, 719, None), (183, 490, "HostOutputBytesExceeded@44")],
    "bytes-271": [(183, 360, "HostOutputBytesExceeded@44")],
    "bytes-272": [(1, 725, None), (1, 856, None)],
    "int-314": [(1, 1718, None), (183, 578, "HostOutputBytesExceeded@44")],
    "decimal-314": [(183, 403, "HostOutputBytesExceeded@44")],
    "decimal-315": [(1, 1723, None), (183, 580, "HostOutputBytesExceeded@44")],
    "quantity-314": [(183, 403, "HostOutputBytesExceeded@44")],
    "quantity-315": [(1, 811, None), (183, 580, "HostOutputBytesExceeded@44")],
    "name-316": [(183, 405, "HostOutputBytesExceeded@44")],
    "name-317": [(1, 815, None), (1, 993, None)],
    "delonly-138": [(183, 79, "HostOutputBytesExceeded@4")],
    "delonly-139": [(1, 241, None)],
    "delfirst-226": [(183, 385, "HostOutputBytesExceeded@52")],
    "delfirst-227": [(1, 705, None), (1, 705, None)],
    "settwice-227": [(1, 794, None), (1, 882, None)],
    "clear-227": [(1, 851, None)],
    "string-settwice-271": [(183, 907, "HostOutputBytesExceeded@72")],
    "string-settwice-272": [(1, 923, None)],
    "items1-delfirst": [(1, 705, None), (1, 705, None)],
    "items1-settwice": [(1, 794, None)],
    # Gas one unit short of each funded fault, then exactly at it.
    "abort-gas": [(180, 624, "OutOfGas@64"), (183, 640, "AssertionFailed@68")],
    "cycle-gas": [(180, 472, "OutOfGas@52"), (183, 473, "ExceededMaxCycles@56")],
    "divide-gas": [(180, 619, "OutOfGas@64"), (183, 629, "AssertionFailed@64")],
    "badresult-gas": [(180, 628, "OutOfGas@80"), (183, 636, "DecodeError@80")],
    "noresult-gas": [(180, 624, "OutOfGas@72"), (183, 632, "AssertionFailed@72")],
    "mathaddr-gas": [(180, 1017, "OutOfGas@100"), (183, 1024, "PointerAbi(InvalidAddress)@100")],
    "bool-226-gas": [(180, 163, "OutOfGas@44"), (183, 315, "HostOutputBytesExceeded@44")],
    "delonly-138-gas": [
        (180, 0, "OutOfGas@Initialization"),
        (180, 9, "OutOfGas@0"),
        (180, 15, "OutOfGas@4"),
        (183, 79, "HostOutputBytesExceeded@4"),
    ],
    "string-269-gas": [
        (1, 719, None),
        (180, 293, "OutOfGas@44"),
        (183, 490, "HostOutputBytesExceeded@44"),
    ],
    "math-bad-scale-gas": [(180, 1488, "OutOfGas@100"), (183, 1492, "Numeric(InvalidScale)@100")],
    "math-exact-scale-gas": [
        (180, 3254, "OutOfGas@96"),
        (183, 3274, "Numeric(ExactDivisionScaleOverflow)@96"),
    ],
    "math-inexact-gas": [(180, 1222, "OutOfGas@92"), (183, 1274, "Numeric(InexactConversion)@92")],
    "math-mantissa-gas": [(180, 1722, "OutOfGas@96"), (183, 1766, "Numeric(MantissaOverflow)@96")],
    "math-mode-gas": [(180, 1327, "OutOfGas@100"), (183, 1331, "Numeric(InvalidFailureMode)@100")],
    "math-negative-quantity-gas": [
        (180, 1172, "OutOfGas@92"),
        (183, 1176, "Numeric(NegativeQuantity)@92"),
    ],
    "math-repeat-gas": [(180, 1414, "OutOfGas@96"), (183, 1434, "Numeric(RepeatingDecimal)@96")],
    "math-reserved-gas": [
        (180, 1327, "OutOfGas@100"),
        (183, 1331, "Numeric(ReservedRegisterNonZero)@100"),
    ],
    "math-root-gas": [(180, 1172, "OutOfGas@92"), (183, 1176, "Numeric(NegativeSquareRoot)@92")],
    "math-rounding-gas": [
        (180, 1489, "OutOfGas@104"),
        (183, 1493, "Numeric(InvalidRoundingMode)@104"),
    ],
    "math-scale-gas": [(180, 1418, "OutOfGas@96"), (183, 1438, "Numeric(ScaleOverflow)@96")],
    "math-underflow-gas": [
        (180, 1346, "OutOfGas@96"),
        (183, 1350, "Numeric(QuantityUnderflow)@96"),
    ],
    # Integer traps that end the guest with AssertionFailed.
    "arith-abs": [(183, 623, "AssertionFailed@76")],
    "arith-divceil": [(183, 631, "AssertionFailed@64")],
    "arith-divmin": [(183, 633, "AssertionFailed@80")],
    "arith-divu": [(183, 629, "AssertionFailed@64")],
    "arith-rem": [(183, 629, "AssertionFailed@64")],
    "arith-remmin": [(183, 633, "AssertionFailed@80")],
    "arith-remu": [(183, 629, "AssertionFailed@64")],
}


def boundary_corpus(root):
    """Require the certified output-byte, deletion, gas-boundary and arithmetic captures."""
    for name, expected in BOUNDARY.items():
        observed = []
        for source in sorted((root / name).glob("fresh-height-*")):
            decisions = json.loads((source / "manifest.json").read_text())["decisions"]
            assert len(decisions) == 1, (name, source)
            gas = int((source / "gas-0.txt").read_text())
            fault = source / "fault.txt"
            site = None
            if fault.exists():
                text = fault.read_text()
                kind = re.search(r"kind: (\w+(?:\(\w+(?:\(\w+\))?\))?)", text).group(1)
                found = re.search(r"position: (\w+)(?: \{ pc_offset: (\d+) \})?", text)
                site = f"{kind}@{found.group(2) or found.group(1)}"
            observed.append((decisions[0], gas, site))
        if observed != expected:
            raise ValueError(f"boundary capture {name}: {observed} != {expected}")
    return [root / name for name in sorted(BOUNDARY)]


def compare_typed(peer, fixture, work):
    target = work / f"typed-{fixture.name}"
    target.mkdir()
    calls = []
    for source in sorted(fixture.glob("fresh-height-*")):
        decisions = json.loads((source / "manifest.json").read_text())["decisions"]
        assert (source / "fault.bare").exists() == any(value != 1 for value in decisions)
        amounts = [int((source / f"gas-{i}.txt").read_text()) for i in range(len(decisions))]
        calls.append((decisions[0], amounts[0]) if len(decisions) == 1 else (decisions, amounts))
    assert calls
    deployment(peer, fixture, target, mutations=calls)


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
    parser.add_argument("--refusal", nargs=3, metavar=("FIXTURE", "HEIGHT", "EXIT"),
                        action="append", default=[], help="stock-accepted case the peer must refuse")
    parser.add_argument("--general-state", action="store_true",
                        help="require the multi-slot corpus under --typed and its exact refusal codes")
    parser.add_argument("--hints", type=Path,
                        help="directory with the empty, read-only and decoy entry-hint deployments"
                             " and optionally abort-tail")
    parser.add_argument("--boundary", type=Path,
                        help="directory of the certified byte, deletion, gas and arithmetic boundary captures")
    args = parser.parse_args()
    boundary = []
    if args.boundary:
        try:
            boundary = boundary_corpus(args.boundary.resolve())
        except ValueError as error:
            parser.error(str(error))
    if args.general_state:
        if not args.typed:
            parser.error("--general-state requires --typed")
        try:
            args.refusal.extend(general_state_corpus(args.typed.resolve()))
        except ValueError as error:
            parser.error(str(error))
    if args.kamotsu and not (args.mutations or args.typed or args.boundary):
        parser.error("--kamotsu requires --mutations, --typed or --boundary")
    with tempfile.TemporaryDirectory() as work:
        peer = args.peer.resolve()
        deployment(peer, args.fixture.resolve(), Path(work))
        if args.denied:
            denied = Path(work) / "denied"
            denied.mkdir()
            deployment(peer, args.denied.resolve(), denied, 181)
        roots = []
        if args.typed:
            refused = {Path(case).resolve() for case, _, _ in args.refusal}
            roots = sorted(path for path in args.typed.resolve().iterdir()
                           if path.is_dir() and path.resolve() not in refused)
            if not roots:
                parser.error("--typed requires at least one certified capture")
            for fixture in roots:
                if not (fixture / "manifest.json").is_file():
                    parser.error(f"incomplete typed capture at {fixture}")
                compare_typed(peer, fixture, Path(work))
        if args.hints:
            # Rust's artifact verifier refuses complete hints that under-report a
            # State call when the deployment executes. A state: hint naming no
            # declared state covers every State read, so decoy deploys and runs.
            for name in ("empty", "read-only"):
                target = Path(work) / f"hints-{name}"
                target.mkdir()
                deployment(peer, args.hints.resolve() / name, target, denied=186)
            target = Path(work) / "hints-decoy"
            target.mkdir()
            deployment(peer, args.hints.resolve() / "decoy", target,
                       mutations=[(1, 168), (180, 86)])
            # Rust's reachability stops at CONTRACT_ABORT: an uncovered SET after
            # it is unreachable and the deployment succeeds (abort-tail, optional).
            extra = args.hints.resolve() / "abort-tail"
            if extra.is_dir():
                target = Path(work) / "hints-abort-tail"
                target.mkdir()
                deployment(peer, extra, target, mutations=[])
        if args.boundary:
            for fixture in boundary:
                compare_typed(peer, fixture, Path(work))
            roots.extend(boundary)
        for case, height, code in args.refusal:
            fixture = Path(case).resolve()
            target = Path(work) / f"refused-{fixture.name}"
            target.mkdir()
            calls = [
                (json.loads((source / "manifest.json").read_text())["decisions"], None)
                for source in sorted(fixture.glob("fresh-height-*"))
            ]
            deployment(peer, fixture, target, mutations=calls, refusal=(int(height), int(code)))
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
