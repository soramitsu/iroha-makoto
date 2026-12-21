#!/usr/bin/env python3
"""Compare all seven signed public deployment and call outputs with Rust.

    python3 -B tools/check_current_outputs.py --recorded --peer PEER

To regenerate, build the isolated Rust example following the instructions in
tools/check_current_contract.py. Run this script with --oracle EXAMPLE --peer
PEER --regenerate. It runs --contract-state once per guest and --contract-no-grant
for the denied deployment. For existing exports, replace --oracle EXAMPLE with
--unit-fixtures DIR --bool-fixtures DIR --denied-fixtures DIR.

The signed proposals, deployment evidence and Worlds come from deployment.zip,
contract.zip, bool.zip and denied.zip. outputs.zip stores the original Rust
execution rows, wire blocks and headers. No output evidence is given to the
peer. The checker reconstructs the transaction commitments and execution
wires and checks parent links without validating consensus certificates.
"""

import argparse
from itertools import combinations
import json
import os
from pathlib import Path
import subprocess
import tempfile

import check_current_bool as boolean
import check_current_contract as calls
import check_current_denied as denied
import check_current_deployment as deployment
from check_current_world import damaged_transactions
from tamper_replay import compact, fields, reframe


BUNDLE = calls.BUNDLE.with_name("outputs.zip")
INCARNATION = "asset-incarnation.bare"
FEE_INCARNATION = "fee-asset-incarnation.bare"
ADDITIONAL_INCARNATION = "additional-asset-incarnation.bare"
ADDITIONAL_INPUTS = ("additional-opening.json", "additional-definition.bare")
HEIGHTS = {"unit": (2, 3, 4), "bool": (2, 3, 4), "denied": (2,)}
EVIDENCE = ("core-header.nrt", "execution.json", "input-0.bare", "receipt-0.bare",
            "output-0.bare", "executed.wire")
FILES = tuple(f"{guest}/{height}/{name}" for guest, heights in HEIGHTS.items()
              for height in heights for name in EVIDENCE)
ORIGIN = {**calls.ORIGIN, "denied_example": denied.ORIGIN["example"],
          "bool_revision": boolean.ORIGIN["binding_revision"],
          "proposals": ["deployment.zip", "contract.zip", "bool.zip", "denied.zip"]}


def recorded_cases():
    unit = calls.unpack(deployment.BUNDLE.read_bytes(), deployment.FILES)
    bools = boolean.unpack(boolean.BUNDLE.read_bytes())
    refused = calls.unpack(denied.BUNDLE.read_bytes(), denied.FILES, origin=denied.ORIGIN)
    return {
        "unit": {2: (deployment.verify(unit), unit),
                 **calls.captures(calls.unpack(calls.BUNDLE.read_bytes()))},
        "bool": {2: (deployment.verify(bools, **boolean.PROFILE), bools),
                 **calls.captures(bools, boolean.EXPECTED, **boolean.PROFILE)},
        "denied": {2: (denied.verify(refused), refused)},
    }


def load_rust(roots, cases):
    """Only accept fresh exports of the exact same signed proposals and Worlds."""
    originals = {}
    for guest, heights in HEIGHTS.items():
        for height in heights:
            path = roots[guest] if height == 2 else roots[guest] / f"fresh-height-{height}"
            _, files = cases[guest][height]
            for name in (*calls.PROPOSAL, *calls.REFERENCE, "applied.nrt"):
                expected = files["closing.nrt" if name == "applied.nrt" else name]
                if (path / name).read_bytes() != expected:
                    raise AssertionError(f"{guest}/{height}/{name} differs from the recorded transition")
            for name in EVIDENCE:
                originals[f"{guest}/{height}/{name}"] = (path / name).read_bytes()
    return originals


def u64(n):
    return n.to_bytes(8, "little")


def u32(n):
    return n.to_bytes(4, "little")


def core_hash(frame, wire, opening, height):
    """Sumeragi headers in this corpus have origin view zero and no control bytes."""
    meta = fields(frame, 40, len(frame), 12)
    epoch, context = fields(meta[1], 0, len(meta[1]), 2)
    digest = calls.iroha_hash(b"sumeragi/payload" + wire)
    if (frame[:4] != b"NRT0" or frame != reframe(frame, frame[40:])
            or meta[2:4] != [u64(height), u64(0)] or opening["parent_height"] != height - 1
            or meta[4] != compact(bytes.fromhex(opening["parent_hash"]))
            or meta[5] != compact(bytes.fromhex(opening["parent_result"]))
            or meta[6] != compact(digest) or meta[8] != u32(len(wire))
            or meta[10:] != [u64(0), u64(0)]
            or any(len(h) != 33 or h[0] != 32 for h in (meta[0], context, *meta[4:8]))):
        raise AssertionError("wrong Sumeragi parent, height or proposal commitment")
    preimage = (b"sumeragi/block" + meta[0][1:] + epoch[::-1] + context[1:] + meta[2][::-1]
                + meta[3][::-1] + b"".join(x[1:] for x in meta[4:8]) + meta[8][::-1]
                + meta[9][::-1] + u32(0) + u32(0))
    return calls.iroha_hash(preimage).hex()


def amount(n):
    # Minimal signed little-endian coefficient, followed by scale zero.
    coefficient = n.to_bytes((n.bit_length() + 8) // 8 if n else 0, "little", signed=True)
    return compact(u32(len(coefficient)) + coefficient, u32(0))


def definition_fields(files, name):
    raw = files[name]
    parts = fields(raw, 0, len(raw), 13)
    if len(parts[0]) != 32 or parts[0][::2] != b"\1" * 16:
        raise AssertionError(f"{name}: invalid compact asset identifier")
    return parts


def asset_ids(files):
    """Read the selected business asset and Nexus fee asset, which may coincide."""
    opening = json.loads(files["opening.json"])
    ids = tuple(definition_fields(files, name)[0] for name in ("definition.bare", "fee-definition.bare"))
    if ids[0][1::2].hex() != opening["definition"] or (
            ids[0] == ids[1] and files["definition.bare"] != files["fee-definition.bare"]):
        raise AssertionError("inconsistent selected and fee asset definitions")
    return ids


def is_deployment(height, files):
    return height == 2 or "permissions.bare" in files


def additional_inputs(label, height, files):
    """Only the routed two-asset guests select a third definition after deployment."""
    routed = not is_deployment(height, files) and label.startswith(("ledger-routes", "ledger-cross"))
    if any((name in files) != routed for name in ADDITIONAL_INPUTS):
        raise AssertionError(f"{label}: missing or unexpected additional asset inputs")
    return ADDITIONAL_INPUTS if routed else ()


def role_inputs(files):
    """Every height in a role-bearing history uses the same complete inventory."""
    return ("roles.bare",) if "roles.bare" in files else ()


def reader_inputs(files):
    """A foreign balance query opens the reader's grants by one-based account position."""
    return tuple(name for name in files if name.endswith(".reader-permissions.bare"))


def additional_asset(files, rows=None):
    """Bind the additional opening to the same parent and its own World definition."""
    if not any(name in files for name in ADDITIONAL_INPUTS):
        return None
    if not all(name in files for name in ADDITIONAL_INPUTS):
        raise AssertionError("incomplete additional asset inputs")
    opening = json.loads(files["opening.json"])
    additional = json.loads(files["additional-opening.json"])
    definition = definition_fields(files, "additional-definition.bare")
    asset = definition[0]
    scale = additional["max_scale"]
    accounts = additional["accounts"]
    balances = [row["balance"] for row in accounts if row["balance"] is not None]
    if (len({*asset_ids(files), asset}) != 3 or asset[1::2].hex() != additional["definition"]
            or any(additional[k] != opening[k] for k in ("parent_height", "parent_hash", "parent_result"))
            or type(scale) is not int or not 0 <= scale <= 28
            or (definition[4] == b"\0" and scale != 28)
            or definition[4] not in (b"\0", b"\1" + compact(u32(scale)))
            or [row["key"] for row in accounts] != [row["key"] for row in opening["accounts"]]
            or any(not isinstance(n, str) or not n.isascii() or not n.isdecimal() or n.startswith("0") for n in balances)
            or definition[11] != amount(sum(map(int, balances)))):
        raise AssertionError("inconsistent additional definition, custody or parent")
    if rows is None:
        rows = denied.world_rows(files["opening.nrt"])
    key = denied.value_hash(asset).hex()
    if rows.get(("world.asset_definitions", key)) != denied.value_hash(files["additional-definition.bare"]).hex():
        raise AssertionError("additional definition differs from the opening World")
    return asset


def receipt(manifest, fee_asset, signed, intent, gas, index=0, *, deploy=False):
    height = manifest["height"]
    body = fields(signed[1], 0, len(signed[1]), 9)
    # FeePaymentIntent::Authority contains one Nexus limit and an optional gas cap.
    # Parse the exact limit instead of searching for the ID in arbitrary bytes.
    authority, = fields(body[6], 4, len(body[6]), 1)
    limits, _ = fields(authority, 0, len(authority), 2)
    limit, = fields(limits, 8, len(limits), 1)
    kind, asset, _ = fields(limit, 0, len(limit), 3)
    if body[6][:4] != u32(0) or limits[:8] != u64(1) or kind != u32(0) or asset != fee_asset:
        raise AssertionError("unexpected payer or signed fee asset")
    count = 0
    if body[3][:4] == u32(0):
        instructions, = fields(body[3], 4, len(body[3]), 1)
        count = int.from_bytes(instructions[:8], "little")
        if not 1 <= count <= 14 or (deploy and count not in (3, 4, 6)):
            raise AssertionError("unexpected instruction count")
        items = fields(instructions, 8, len(instructions), count)
        if not deploy and (gas != 96 * count or any(
                fields(item, 0, len(item), 2)[0] != b"\x0biroha.grant" for item in items)):
            raise AssertionError("unexpected native grant batch or gas")
    fee = gas + count + 2
    if manifest["fees"][index] != str(fee):
        raise AssertionError("unexpected Rust fee")
    billed = len(signed[1]) + 40 + len(signed[3])
    schedule = compact(u64(billed), u64(count), u64(gas), amount(2), amount(0), amount(1), amount(1))
    return compact(b"\x02\0", intent, compact(u64(0)), compact(u32(0)), u64(height),
                   u32(0) + compact(body[1]), asset, b"\0", b"\0", amount(fee), u32(0), schedule)


def execution_row(verdict, fee, files, *, index=0, fault_pc=36, numeric_tag=None, fault_kind=None,
                  missing_holding=None):
    if (verdict == 144) != (missing_holding is not None):
        raise AssertionError("Find::Asset requires the exact missing holding")
    if fault_kind is not None and (verdict != 183 or numeric_tag is not None):
        raise AssertionError("inconsistent contract trap classification")
    if verdict == 1:
        decision = b"\0" + compact(u64(0))
    elif fault_kind == "control-flow":
        # Baseline ValidationFail has no C10 ControlFlowViolation tag.
        # Its admission projection carries only the original diagnostic.
        admission = u32(10) + compact(compact(b"protected control-flow violation"))
        decision = b"\1" + compact(u32(2) + compact(u32(1) + compact(admission)))
    elif verdict in (180, 182, 183):
        # The local outcome alone cannot identify a typed IVM failure.
        # The Rust diagnostic and the original output must agree on both
        # the fault kind (including any numeric tag) and executable offset.
        if fault_kind in ("invalid-address", "wrong-type"):
            reason = u32(11) + compact(u32(1 if fault_kind == "invalid-address" else 4))
        elif fault_kind is not None:
            reason = u32({"decode": 5, "assertion": 12, "cycle": 13,
                          "norito": 23, "output-items": 25, "output-bytes": 26}[fault_kind])
        elif verdict == 183:
            if numeric_tag is None or not 1 <= numeric_tag <= 13:
                raise AssertionError("missing or invalid NumericFaultV1 discriminant")
            reason = u32(10) + compact(u32(numeric_tag))
        else:
            if numeric_tag is not None:
                raise AssertionError("unexpected numeric detail on an untyped fault")
            # OutOfGas and PermissionDenied.
            reason = u32({180: 0, 182: 20}[verdict])
        _, code = fields(files["artifact.bare"], 0, len(files["artifact.bare"]), 2)
        site = compact(code, u32(1) + compact(u32(0)), u32(1) + compact(u64(fault_pc)))
        fault = u32(4) + compact(compact(reason, site))
        decision = b"\1" + compact(u32(2) + compact(fault))
    elif verdict == 0:
        # InstructionFailed(Math(NotEnoughQuantity)) after an authorized return.
        error = u32(2) + compact(u32(6) + compact(u32(1)))
        decision = b"\1" + compact(u32(2) + compact(error))
    elif verdict == 144:
        find = u32(0) + compact(compact(missing_holding))
        error = u32(2) + compact(u32(3) + compact(find))
        decision = b"\1" + compact(u32(2) + compact(error))
    elif verdict == 130:
        text = b"insufficient fee custody balance"
        error = u32(2) + compact(u32(10) + compact(compact(text)))
        decision = b"\1" + compact(u32(2) + compact(error))
    elif verdict in (137, 138, 142, 195, 196, 197, 198):
        text = {
            137: b"Can't mint an asset without owning its definition or an exact mint permission",
            138: b"authority cannot burn this resource",
            142: b"Can't transfer asset: source asset owner must sign the transaction",
            195: b"parameterized entrypoint requires an argument record",
            196: b"invalid contract argument record: instruction decode error",
            197: b"invalid contract argument record: out of gas",
            198: b"zero-parameter entrypoint must not carry an argument record",
        }[verdict]
        decision = b"\1" + compact(u32(2) + compact(u32(0) + compact(compact(text))))
    elif verdict == 181:
        text = b"authority is not permitted to manage contract alias `state_probe::universal`"
        error = u32(2) + compact(u32(10) + compact(compact(text)))
        decision = b"\1" + compact(u32(2) + compact(error))
    else:
        raise AssertionError(f"unexpected decision {verdict}")
    result = compact(decision, u64(0), b"\1" + compact(fee), u64(0))
    return u32(0) + compact(compact(u32(index), result, u64(0)))


def output_files(count):
    return (*EVIDENCE, *(f"{kind}-{i}.bare" for i in range(1, count)
                        for kind in ("input", "receipt", "output")))


def merkle_leaves(hashes):
    return [calls.iroha_hash(b"iroha:merkle:leaf:v1\0" + digest) for digest in hashes]


def merkle_root(hashes):
    """Promote an unpaired rightmost node without hashing it again."""
    nodes = merkle_leaves(hashes)
    while len(nodes) > 1:
        pairs = [calls.iroha_hash(b"iroha:merkle:internal:v1\0" + nodes[i] + nodes[i + 1])
                 for i in range(0, len(nodes) - 1, 2)]
        nodes = pairs + (nodes[-1:] if len(nodes) % 2 else [])
    return nodes[0]


def verify(manifest, files, evidence, *, fault_pc=36, numeric_tag=None, fault_kind=None,
           transcripts=u64(0), missing_holding=None, fault_item=None):
    """Reconstruct every receipt, output, both trees and the complete executed block."""
    raw = files["block.nrt"]
    block, proposal, header = calls.block_parts(raw)
    height = manifest["height"]
    opening = json.loads(files["opening.json"])
    _, fee_asset = asset_ids(files)
    additional_asset(files)
    tip = core_hash(evidence["core-header.nrt"], raw, opening, height)
    count = len(manifest["decisions"])
    if isinstance(fault_pc, tuple):
        if len(fault_pc) != count:
            raise AssertionError("fault sites do not cover the signed transactions")
        sites = fault_pc
    else:
        sites = (fault_pc,) * count
    if isinstance(missing_holding, tuple):
        if len(missing_holding) != count:
            raise AssertionError("missing holding details do not cover the signed transactions")
        missing = missing_holding
    else:
        missing = (missing_holding,) * count
    if block[2] != b"\0" or header[0] != u64(height) or len(manifest["fees"]) != count:
        raise AssertionError("unexpected height, result or fee count")
    intents, rows = [], []
    for i, (entry, signed) in enumerate(calls.signed_transactions(proposal, count)):
        intent = calls.iroha_hash(u32(0) + compact(signed[1]))
        fee = receipt(manifest, fee_asset, signed, intent, int(files[f"gas-{i}.txt"]), i,
                      deploy=is_deployment(height, files))
        # Only a typed rejection carries these details. Adjacent signed
        # transactions can succeed while this one rolls its writes back.
        verdict = manifest["decisions"][i]
        if verdict in (180, 182, 183) and sites[i] is None:
            raise AssertionError(f"transaction {i}: missing expected fault site")
        # The trap site belongs to the signed target, even when a different
        # deployment opened this block or the caller is returning to it.
        active = files
        if "1-artifact.bare" in files:
            executable = fields(signed[1], 0, len(signed[1]), 9)[3]
            items = [executable]
            if executable[:4] == u32(4):
                batch, = fields(executable, 4, len(executable), 1)
                size = int.from_bytes(batch[:8], "little")
                items = fields(batch, 8, len(batch), size)
                if verdict in (180, 182, 183) and (fault_item is None or not 0 <= fault_item < size):
                    raise AssertionError("missing batch fault item")
            artifacts = [files["artifact.bare"], files["1-artifact.bare"]]
            deployed = {fields(a, 0, len(a), 2)[1]: a for a in artifacts}
            for j, item in enumerate(items):
                call, = fields(item, 4, len(item), 1)
                code = fields(call, 0, len(call), 4)[1]
                if item[:4] != u32(1) or code not in deployed:
                    raise AssertionError(f"transaction {i}: unregistered target code")
                if len(items) == 1 or j == fault_item:
                    active = {**files, "artifact.bare": deployed[code]}
        output = execution_row(verdict, fee, active, index=i, fault_pc=sites[i], missing_holding=missing[i],
                               numeric_tag=numeric_tag if verdict == 183 else None,
                               fault_kind=fault_kind if verdict == 183 else None)
        if (entry != evidence[f"input-{i}.bare"] or fee != evidence[f"receipt-{i}.bare"]
                or output != evidence[f"output-{i}.bare"] or files.get(f"output-{i}.bare", output) != output):
            raise AssertionError(f"transaction {i}: signed input, receipt or execution row differs from Rust")
        intents.append(intent)
        rows.append(output)
    execution = json.loads(evidence["execution.json"])
    hashes = [calls.iroha_hash(row) for row in rows]
    for direction, digests in (("input", intents), ("output", hashes)):
        root = merkle_root(digests)
        if (execution[direction + "_hashes"] != [digest.hex() for digest in digests]
                or execution[direction + "_root"] != root.hex()
                or (direction == "input" and header[2] != b"\1" + compact(root))):
            raise AssertionError(f"wrong Rust {direction} commitment")
    tree = b"\1\1" + compact(u64(count) + compact(*merkle_leaves(hashes)))
    body = compact(u64(count) + compact(*rows), tree, u64(count), transcripts, u64(0),
                   compact(u64(0), u64(0)), u64(0))
    block[2] = b"\1" + compact(body)
    executed = raw[:1] + reframe(raw[1:], compact(*block))
    if (evidence["executed.wire"] != executed or execution["executed_wire_len"] != len(executed)
            or execution["executed_wire_hash"] != calls.iroha_hash(executed).hex()):
        raise AssertionError("executed Rust block does not extend the signed proposal")
    return tip, execution


def validate(cases, originals):
    rows = []
    for guest, heights in HEIGHTS.items():
        prior = None
        for height in heights:
            label = f"{guest}/{height}"
            manifest, files = cases[guest][height]
            evidence = {name: originals[f"{label}/{name}"] for name in EVIDENCE}
            tip, execution = verify(manifest, files, evidence)
            opening = json.loads(files["opening.json"])
            if prior and prior != (opening["parent_hash"], opening["parent_result"], files["opening.nrt"]):
                raise AssertionError(f"{label} does not extend its preceding Rust execution")
            prior = tip, manifest["result"], files["closing.nrt"]
            rows.append((label, manifest, files, evidence, execution))
    return rows


def line(kind, index, data, sized=True):
    prefix = [kind, str(index)]
    if sized:
        prefix.append(str(len(data)))
    return " ".join([*prefix, *map(str, data)])


def check(peer, work, label, manifest, files, evidence, execution, *, extra_inputs=None,
          result_lines=(), option_args=()):
    height = manifest["height"]
    deploy = is_deployment(height, files)
    names = deployment.INPUTS if deploy else calls.PROPOSAL
    if deploy and height > 2:
        names += ("contract-aliases.bare",)
    if not deploy and "closing-subject-permissions.bare" not in files:
        names += calls.DEPLOYMENT
    names += additional_inputs(label, height, files) + role_inputs(files)
    if not deploy:
        names += reader_inputs(files)
        names += tuple(name for name in ("state.bare", "subject-permissions.bare") if name in files)
        if "1-artifact.bare" in files:
            names += tuple("1-" + name for name in calls.DEPLOYMENT)
            if "1-subject-permissions.bare" in files:
                names += ("1-subject-permissions.bare",)
            if "1-state.bare" in files:
                names += ("1-state.bare",)
    mode = deployment.MODE if deploy else calls.MODE
    inputs, store = work / label / "inputs", work / label / "published"
    inputs.mkdir(parents=True)
    store.mkdir()
    for name in names:
        (inputs / name).write_bytes(files[name])
    for name, data in (extra_inputs or {}).items():
        (inputs / name).write_bytes(data)

    def run(output):
        options = option_args or ("--result" if result_lines else "--outputs",)
        command = [peer, mode, inputs, manifest["network_id"], manifest["opening_root"],
                   manifest["parent_iroha_hash"], str(height), output, *options]
        return subprocess.run(command, cwd=inputs, env={**os.environ, "PATH": ""},
                              capture_output=True, text=True, timeout=300)

    result = run(store)
    lines = result.stdout.splitlines()
    count = len(manifest["decisions"])
    expected = [
        *(line(tag, i, evidence[f"{kind}-{i}.bare"]) for i in range(count)
          for tag, kind in (("fee-receipt", "receipt"), ("execution-output", "output"))),
        line("input-root", height, bytes.fromhex(execution["input_root"]), False),
        line("output-root", height, bytes.fromhex(execution["output_root"]), False),
        line("executed-wire", height, evidence["executed.wire"]),
        *result_lines,
    ]
    offset = 2 * count + 2  # All gas rows, all decisions, World and event root.
    if result.returncode or len(lines) != offset + len(expected):
        raise AssertionError(f"{label}: exit {result.returncode}, {len(lines)} lines, {result.stderr!r}")
    result.stdout = "\n".join(lines[:offset]) + "\n"
    calls.compare(result, manifest, tuple(int(files[f"gas-{i}.txt"]) for i in range(count)))
    for actual, reference in zip(lines[offset:], expected, strict=True):
        if actual != reference:
            left, right = actual.split(), reference.split()
            at = next((i for i, pair in enumerate(zip(left, right)) if pair[0] != pair[1]),
                      min(len(left), len(right)))
            raise AssertionError(f"{label}: {right[0]} field {at} differs, "
                                 f"got {left[at:at+3]}, expected {right[at:at+3]}")
    world = store / "instruction-world.nrt"
    # The regular exclusive publication path also leaves an empty lock file.
    lock = store / ".evidence.lock"
    published = set(store.iterdir())
    expected = {world}
    state = calls.published_state(store, files)
    if state is not None:
        name = calls.paired_name(files)
        expected.add(store / name)
        calls.check_conflict(store, run, name)
    if (published not in (expected, expected | {lock}) or (lock in published and lock.read_bytes())
            or world.read_bytes() != files["closing.nrt"]):
        raise AssertionError(f"{label}: unexpected files or published World")
    before = world.stat()
    repeat = run(store)
    after = world.stat()
    if (repeat.returncode != 12 or repeat.stdout or before.st_ino != after.st_ino
            or before.st_mtime_ns != after.st_mtime_ns or set(store.iterdir()) != published
            or world.read_bytes() != files["closing.nrt"] or calls.published_state(store, files) != state):
        raise AssertionError(f"{label}: repeat publication leaked output or replaced the World")
    rejected = inputs.parent / "refused"
    rejected.mkdir()
    for field, damaged in damaged_transactions(files["block.nrt"]):
        (inputs / "block.nrt").write_bytes(damaged)
        result = run(rejected)
        if result.returncode != 19 or result.stdout or any(rejected.iterdir()):
            raise AssertionError(f"{label}: altered {field} produced outputs or exit {result.returncode}")
    (inputs / "block.nrt").write_bytes(files["block.nrt"])
    for name, data in (extra_inputs or {}).items():
        path = inputs / name
        path.unlink()
        missing = run(rejected)
        if missing.returncode != 12 or missing.stdout or any(rejected.iterdir()):
            raise AssertionError(f"{label}: missing {name} produced outputs or exit {missing.returncode}")
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 2]))
        altered = run(rejected)
        if altered.returncode != 19 or altered.stdout or any(rejected.iterdir()):
            raise AssertionError(f"{label}: altered {name} produced outputs or exit {altered.returncode}")
        path.write_bytes(data)
    # Swap every pair of authenticated originals, including the additional
    # business asset with both the primary and the fee asset.
    incarnations = (INCARNATION, FEE_INCARNATION, ADDITIONAL_INCARNATION)
    for first, second in combinations((n for n in incarnations if n in (extra_inputs or {})), 2):
        selected, other = extra_inputs[first], extra_inputs[second]
        if selected == other:
            raise AssertionError(f"{label}: expected two distinct asset incarnations")
        try:
            (inputs / first).write_bytes(other)
            (inputs / second).write_bytes(selected)
            swapped = run(rejected)
            if swapped.returncode != 19 or swapped.stdout or any(rejected.iterdir()):
                raise AssertionError(f"{label}: exchanged {first} and {second}, unexpected exit or output "
                                     f"({swapped.returncode})")
        finally:
            (inputs / first).write_bytes(selected)
            (inputs / second).write_bytes(other)


def parse_args(description=__doc__, *, certified=False):
    parser = argparse.ArgumentParser(description=description, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--peer", type=Path, default=calls.ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    if certified:
        parser.add_argument("--rust-verifier", type=Path,
                            help="Rust first_release_receipts.rs finality verifier for the certified histories")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--recorded", action="store_true", help="compare to the recorded Rust originals")
    source.add_argument("--oracle", type=Path, help="patched Rust makoto_certified_world_execution")
    source.add_argument("--unit-fixtures", type=Path, help="Unit --contract-state directory")
    parser.add_argument("--bool-fixtures", type=Path, help="Boolean --contract-state directory")
    parser.add_argument("--denied-fixtures", type=Path, help="Unit --contract-no-grant directory")
    parser.add_argument("--unit-bindings", type=Path, help="check or use this Unit admission corpus")
    parser.add_argument("--bool-bindings", type=Path, help="check or use this Boolean admission corpus")
    parser.add_argument("--regenerate", action="store_true", help="replace the archive after comparison")
    args = parser.parse_args()
    if not (bool(args.unit_fixtures) == bool(args.bool_fixtures) == bool(args.denied_fixtures)):
        parser.error("supply all three fixture directories together")
    if args.recorded and args.regenerate:
        parser.error("--regenerate requires a Rust export")
    return args


def export(args, work):
    if args.unit_fixtures:
        return {key: getattr(args, key + "_fixtures") for key in HEIGHTS}
    roots = {}
    for guest in HEIGHTS:
        folder = work / ("export-" + guest)
        folder.mkdir()
        options = argparse.Namespace(oracle=args.oracle, bindings=args.unit_bindings, fixtures=None)
        image = boolean.bool_image(args.bool_bindings or boolean.BINDINGS) if guest == "bool" else None
        mode = denied.MODE if guest == "denied" else "--contract-state"
        roots[guest] = calls.export(options, folder, mode=mode, bool_image=image)
    return roots


def unpack(data):
    return calls.unpack(data, FILES, origin=ORIGIN)


def checked_cases(args):
    cases = recorded_cases()
    if args.unit_bindings and calls.unit_image(args.unit_bindings) != cases["unit"][2][1]["unit.to"]:
        raise AssertionError("staged Unit binding differs from the recorded image")
    if args.bool_bindings and boolean.bool_image(args.bool_bindings) != cases["bool"][2][1]["bool.to"]:
        raise AssertionError("staged Boolean binding differs from the recorded image")
    return cases


def main():
    args = parse_args()
    peer = args.peer.resolve(strict=True)
    cases = checked_cases(args)
    with tempfile.TemporaryDirectory(prefix="makoto-current-outputs-") as tmp:
        work = Path(tmp)
        originals = unpack(BUNDLE.read_bytes()) if args.recorded else load_rust(export(args, work), cases)
        for row in validate(cases, originals):
            check(peer, work, *row)
        if args.regenerate:
            data = calls.pack(originals, FILES, origin=ORIGIN)
            if unpack(data) != originals:
                raise AssertionError("execution output archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and unpack(BUNDLE.read_bytes()) != originals:
            raise AssertionError("fresh execution rows differ from the saved Rust archive")
    print("Matched seven Rust receipts, execution rows, input and output roots, complete executed blocks "
          "and published Worlds. Refused 21 altered transactions and seven repeat publications.")


if __name__ == "__main__":
    main()
