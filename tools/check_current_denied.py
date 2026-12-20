#!/usr/bin/env python3
r"""Compare a first Unit deployment with no authority to manage the signed alias.

    python3 -B tools/check_current_denied.py --recorded --peer "$PEER"

To regenerate, build the same patched Rust example as described in
tools/check_current_contract.py. It loads the signed Unit image under
--contract-no-grant and omits the direct alias grant at genesis.

    python3 -B tools/check_current_denied.py --regenerate --peer "$PEER" \
        --oracle "$work/target/debug/examples/makoto_certified_world_execution"

Use --fixtures DIR for a prior --contract-no-grant export. The peer receives
the signed deployment, its original genesis, World and permission evidence.
The gas, rejection, event bytes and closing snapshot are comparison data only.
"""

import hashlib
import json
from pathlib import Path
import tempfile

import check_current_contract as calls
import check_current_deployment as deployment
from check_current_world import damaged_transactions
from check_instruction_world import changed_hash
from tamper_replay import byte_vector, compact, fields, reframe


BUNDLE = deployment.BUNDLE.with_name("denied.zip")
MODE = "--contract-no-grant"
ORIGIN = {**calls.ORIGIN, "example": f"makoto_certified_world_execution {MODE}"}
EXTRA = ("2.signing.nrt", "output-0.bare", "event-0.bare", "event-1.bare", "event-2.bare")
FILES = (*deployment.FILES, *EXTRA)


def load_rust(root, bindings=calls.UNIT):
    return {**deployment.load_rust(root, bindings), **{name: (root / name).read_bytes() for name in EXTRA}}


def value_hash(raw):
    return calls.iroha_hash(b"iroha:world-net-delta:value:bare-v1\0" + raw + len(raw).to_bytes(8, "little"))


def world_rows(snapshot):
    """Index each original World row, keeping the key and value digests separate."""
    _, rows = fields(snapshot, 40, len(snapshot), 2)
    result = {}
    for row in fields(rows, 8, len(rows), int.from_bytes(rows[:8], "little")):
        name, _, key, value = fields(row, 0, len(row), 4)
        label, = fields(name, 0, len(name), 1)
        if key != b"\0" and (len(key) != 34 or key[:2] != b"\x01\x20"):
            raise AssertionError("invalid World key")
        index = label.decode(), key[2:].hex() if key != b"\0" else None
        if index in result or len(value) != 32:
            raise AssertionError(f"duplicate or malformed World row {index}")
        result[index] = value.hex()
    return result


def ed25519_controller(public):
    """Canonical Single key record retained on first paid use."""
    if len(public) != 32:
        raise AssertionError("wrong Ed25519 public key length")
    signer = (33).to_bytes(8, "little") + compact(*(bytes([x]) for x in b"\0" + public))
    return bytes(4) + compact(signer)


def verify(files):
    manifest, _ = deployment.verify_parent(files)
    _, _, owner, _ = deployment.deployment_inputs(files, files["2.signing.nrt"])
    if (files["unit.ko"] != calls.SOURCE or hashlib.sha256(files["unit.to"]).hexdigest() != calls.IMAGE_HASH
            or files["gas-0.txt"] != b"719" or manifest["fees"] != ["724"]
            or manifest["decisions"] != [181] or manifest["applied_root"] != manifest["closing_root"]
            or manifest["publication_changes"]):
        raise AssertionError("unexpected Rust guest, deployment refusal or charge")
    reason = b"authority is not permitted to manage contract alias `state_probe::universal`"
    if files["output-0.bare"].count((10).to_bytes(4, "little") + compact(compact(reason))) != 1:
        raise AssertionError("expected the native alias authority invariant")
    # Only the direct fee burn (supply then payer debit) and final Time remain.
    leaves = [calls.iroha_hash(b"iroha:merkle:leaf:v1\0" + calls.iroha_hash(files[f"event-{i}.bare"]))
              for i in range(3)]
    parent = b"iroha:merkle:internal:v1\0"
    root = calls.iroha_hash(parent + calls.iroha_hash(parent + leaves[0] + leaves[1]) + leaves[2])
    if manifest["event_count"] != 3 or root.hex() != manifest["event_root"]:
        raise AssertionError("unexpected rejected deployment events")

    before = world_rows(files["opening.nrt"])
    after = world_rows(files["closing.nrt"])
    actor = value_hash(owner).hex()
    permissions = files["permissions.bare"]
    read = compact(compact(b"CanReadCertifiedOriginals"), compact(compact(b"null")))
    if (permissions != (1).to_bytes(8, "little") + compact(read)
            or before["world.account_permissions", actor] != value_hash(permissions).hex()
            or any(table == "world.account_roles" for table, _ in before)):
        raise AssertionError("expected the deployer's read permission and no role assignments")
    public = bytes.fromhex(json.loads(files["opening.json"])["accounts"][0]["key"])
    controller = ed25519_controller(public)
    changes = {row: (before.get(row), after.get(row)) for row in before.keys() | after.keys()
               if before.get(row) != after.get(row)}
    recorded = {(c["field"], c["key"]): (c["before"], c["after"]) for c in manifest["execution_changes"]}
    if (recorded != changes or len(changes) != 4 or len(manifest["execution_changes"]) != 4
            or {table for table, _ in changes} != {"world.account_controllers", "world.assets",
                                                   "world.asset_definitions", "world.consensus_schedule"}
            or changes["world.account_controllers", actor] != (None, value_hash(controller).hex())):
        raise AssertionError("unexpected World writes on deployment rollback")
    return manifest


def damaged_deployments(wire):
    """Change one signed instruction, preserving both its own and the outer frame checksums."""
    _, proposal, _ = calls.block_parts(wire)
    executable = calls.transaction_body(proposal)[3]
    sequence, = fields(executable, 4, len(executable), 1)
    instructions = fields(sequence, 8, len(sequence), 3)
    for index, label, count, field in (
        (0, "guest image", 2, 1), (1, "artifact ID", 2, 0), (1, "manifest signature", 2, 1),
        (2, "deployment nonce", 6, 0), (2, "contract address", 6, 1), (2, "alias", 6, 3),
    ):
        original = instructions[index]
        _, raw = fields(original, 0, len(original), 2)
        frame = byte_vector(raw)
        body = fields(frame, 40, len(frame), count)
        target = body[field]
        body[field] = target[:-1] + bytes([target[-1] ^ 1])
        updated = reframe(frame, compact(*body))
        if wire.count(frame) != 1 or len(frame) != len(updated):
            raise AssertionError("unexpected framed deployment extent")
        yield label, wire[:1] + reframe(wire[1:], wire[41:].replace(frame, updated))


def check(peer, files, work):
    manifest = verify(files)
    calls.compare_call(peer, work, deployment.MODE, manifest, files, deployment.INPUTS, 719)
    refuse = calls.refusal_checks(peer, work, {2: (manifest, files)}, deployment.MODE, 2)
    refuse("wrong height", height=3)
    refuse("instruction profile", mode="execute-instructions-current", expected=(18, 19))
    refuse("invocation profile", mode="execute-contract-current")
    for field in ("network_id", "opening_root", "parent_iroha_hash"):
        refuse(field, **{field: changed_hash(manifest[field])})
    for name in deployment.INPUTS:
        refuse(f"truncated {name}", changes={name: files[name][:-1]})
    for name in ("block.nrt", "permissions.bare", "parent.wire", "consensus-schedule.bare"):
        refuse(f"missing {name}", changes={name: None}, expected=(12,))
    for damage in (damaged_transactions, damaged_deployments):
        for label, damaged in damage(files["block.nrt"]):
            refuse(label, changes={"block.nrt": damaged})
    refuse("wrong genesis time", changes={"parent.wire": calls.altered_parent(files["parent.wire"], 7)})
    authorized = calls.unpack(deployment.BUNDLE.read_bytes(), deployment.FILES)["permissions.bare"]
    read = files["permissions.bare"][8:]
    for label, permissions in (
        ("substituted alias grant", authorized),
        ("extra unrelated grant", authorized.replace(b"state_probe", b"other_probe")),
        ("duplicate permission", (2).to_bytes(8, "little") + read + read),
        ("empty permissions", bytes(8)),
        ("trailing permission", files["permissions.bare"] + read),
    ):
        refuse(label, changes={"permissions.bare": permissions})
    print("Matched Rust alias refusal, 719 gas, 724 fee, retained controller, three events and closing World. "
          f"Refused {refuse.count} altered inputs and repeat publication.")


def main():
    args = calls.parse_args(__doc__)
    with tempfile.TemporaryDirectory(prefix="makoto-denied-") as tmp:
        work = Path(tmp)
        if args.recorded:
            files = calls.unpack(BUNDLE.read_bytes(), FILES, origin=ORIGIN)
            if args.bindings and calls.unit_image(args.bindings) != files["unit.to"]:
                raise AssertionError("staged Unit binding differs from the denied deployment")
        else:
            files = load_rust(calls.export(args, work, mode=MODE), args.bindings or calls.UNIT)
        check(args.peer.resolve(strict=True), files, work)
        if args.regenerate:
            data = calls.pack(files, FILES, origin=ORIGIN)
            if calls.unpack(data, FILES, origin=ORIGIN) != files:
                raise AssertionError("denied deployment archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and calls.unpack(BUNDLE.read_bytes(), FILES, origin=ORIGIN) != files:
            raise AssertionError("recorded denial differs from Rust")


if __name__ == "__main__":
    main()
