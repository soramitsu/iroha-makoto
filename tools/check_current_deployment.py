#!/usr/bin/env python3
"""Compare the height-2 Rust Unit deployment and its Makoto execution.

Use `python3 -B tools/check_current_deployment.py --recorded --peer PEER`.
Add --sequential to call the deployed guest at heights 3 and 4. Each call
consumes the previous Makoto publication. Rust opening snapshots are used
only to cross-check continuity at these two heights.
For a fresh Rust comparison, use the same patched single-process example and
Unit binding documented in tools/check_current_contract.py. Pass --oracle PATH
or --fixtures DIR, and add --regenerate to save the checked deployment archive.

The signed proposal contains the code, manifest and deployment instructions.
The only extra permission evidence comes from the genesis account_permissions
row whose key matches the signed authority. The peer receives no deployment
witness, Rust receipts, signing files, event leaves or closing snapshot.
"""

import hashlib
import json
from pathlib import Path
import tempfile

import check_current_contract as calls
from check_current_contract import (
    CODE_DOMAIN, IMAGE_HASH, PROPOSAL, REFERENCE, SOURCE, UNIT, altered_parent,
    application_hash, block_parts, compare_call, export, iroha_hash, pack, parse_args, refusal_checks,
    transaction_body, unit_image, unpack,
)
from check_current_world import damaged_transactions
from check_instruction_world import ROOT, changed_hash
from tamper_replay import byte_vector, compact, fields, reframe, vector


MODE = "execute-deployment-current"
BUNDLE = ROOT / "fixtures/current-world/deployment.zip"
INPUTS = (*PROPOSAL, "permissions.bare")
FILES = ("unit.ko", "unit.to", *INPUTS, *REFERENCE)


def opening_files(root):
    files = {name: (root / name).read_bytes() for name in (*PROPOSAL, *REFERENCE)}
    _, proposal, _ = block_parts(files["block.nrt"])
    actor = transaction_body(proposal)[1]
    permissions = root / "genesis-originals/account_permissions"
    matches = [p for p in permissions.glob("*.key") if p.read_bytes() == actor]
    if len(matches) != 1:
        raise AssertionError("expected one genesis permission set for the deploying authority")
    files["permissions.bare"] = matches[0].with_suffix(".bare").read_bytes()
    return files


def load_rust(root, bindings=UNIT):
    files = opening_files(root)
    files["unit.ko"] = SOURCE
    files["unit.to"] = unit_image(bindings)
    return files


def verify_parent(files):
    manifest = json.loads(files["manifest.json"])
    _, _, genesis = block_parts(files["parent.wire"])
    _, proposal, header = block_parts(files["block.nrt"])
    network = application_hash(genesis)
    body = transaction_body(proposal)
    if (genesis[0] != (1).to_bytes(8, "little") or genesis[1] != b"\0"
            or manifest["parent_iroha_hash"] != network.hex() or manifest["network_id"] != network.hex()
            or header[1] != b"\x01" + compact(network) or body[0] != bytes(4) + compact(network)
            or header[0] != (2).to_bytes(8, "little") or manifest["height"] != 2
            or genesis[7] != manifest["parent_time_ms"].to_bytes(8, "little")
            or header[7] != manifest["block_time_ms"].to_bytes(8, "little")
            or manifest["parent_time_ms"] >= manifest["block_time_ms"]):
        raise AssertionError("deployment does not extend the original genesis")
    return manifest, body


def verify(files, *, guest="unit", source=SOURCE, image_hash=IMAGE_HASH):
    manifest, body = verify_parent(files)
    image = files[f"{guest}.to"]
    artifact = compact(compact(bytes(8)), iroha_hash(CODE_DOMAIN + image))
    if (files.get(f"{guest}.ko") != source or hashlib.sha256(image).hexdigest() != image_hash
            or body[3].count(len(image).to_bytes(8, "little") + image) != 1
            or body[3].count(artifact) != 2 or files["permissions.bare"].count(b"state_probe") != 1):
        raise AssertionError("unexpected deployment, artifact ID or alias permission")
    # Three instructions, 719 gas and the two-unit base charge.
    if (files["gas-0.txt"] != b"719" or manifest["fees"] != ["724"] or manifest["decisions"] != [1]
            or manifest["applied_root"] != manifest["closing_root"] or manifest["event_count"] != 7
            or len(bytes.fromhex(manifest["event_root"])) != 32):
        raise AssertionError("unexpected Rust deployment decision, fee or event count")
    return manifest


def unpack_instruction(wire, kind, count):
    name, payload = fields(wire, 0, len(wire), 2)
    frame = byte_vector(payload)
    tag = b"iroha.instruction.v1::smart_contract_code::" + kind
    if name != compact(tag) or frame[:4] != b"NRT0" or reframe(frame, frame[40:]) != frame:
        raise AssertionError(f"wrong deployment instruction or frame for {kind!r}")
    return fields(frame, 40, len(frame), count)


def derive_binding(address, owner, code):
    # Universal deployment, direct ownership, active and retained hashes equal,
    # first revision. The protocol subject commits to the full contract address.
    domain = b"iroha:contract-subject:v1"
    encoded = (b"\x14" + len(domain).to_bytes(8, "big") + domain
               + (1).to_bytes(8, "big") + len(address).to_bytes(8, "big") + address)
    digest = hashlib.blake2b(encoded, digest_size=48, person=b"iroha:acct:id:v1").digest()
    subject = vector(b"\x14\0" + digest)
    origin = bytes(4) + compact(compact(owner))
    holder = bytes(4) + compact(owner)
    active = b"\x01" + compact(code)
    lifecycle = compact(b"\x01\0", origin, holder, b"\0", bytes(4), active, active,
                        (1).to_bytes(8, "little"), b"\0")
    return compact(subject, lifecycle)


def deployment_inputs(files, signing, *, guest="unit"):
    """Recover the code and manifest from the signed sequence, without deployment witnesses."""
    _, proposal, _ = block_parts(files["block.nrt"])
    body = transaction_body(proposal)
    owner, executable = body[1], body[3]
    sequence, = fields(executable, 4, len(executable), 1)
    if executable[:4] != bytes(4) or int.from_bytes(sequence[:8], "little") != 3:
        raise AssertionError("unexpected deployment instruction sequence")
    a, b, c = fields(sequence, 8, len(sequence), 3)
    artifact, code = unpack_instruction(a, b"RegisterSmartContractBytes", 2)
    key, manifest = unpack_instruction(b, b"RegisterSmartContractCode", 2)
    nonce, target, digest, alias, expiry, previous = unpack_instruction(c, b"CommitContractDeployment", 6)
    address, = fields(target, 0, len(target), 1)
    if (byte_vector(code) != files[f"{guest}.to"] or iroha_hash(CODE_DOMAIN + byte_vector(code)) != digest
            or artifact != compact(compact(bytes(8)), digest) or key != artifact or nonce != bytes(8)
            or len(address) != 60 or alias != compact(b"state_probe::universal")
            or expiry != b"\0" or previous != b"\0"):
        raise AssertionError("deployment artifact or contract address differs")
    parts = fields(manifest, 0, len(manifest), 15)
    provenance = parts[-1]
    proof, = fields(provenance, 1, len(provenance), 1)
    signer, signature = fields(proof, 0, len(proof), 2)
    public_key = bytes.fromhex(json.loads(files["opening.json"])["accounts"][0]["key"])
    encoded_signer = (33).to_bytes(8, "little") + compact(*(bytes([b]) for b in b"\0" + public_key))
    authority = hashlib.blake2b(b"\x04\0\x01\x20" + public_key, digest_size=48,
                                 person=b"iroha:acct:id:v1").digest()
    # The peer checks the Ed25519 signature over this exact reconstructed frame.
    if (provenance[:1] != b"\x01" or signer != encoded_signer or owner != vector(b"\x04\x01" + authority)
            or len(signature) != 136 or parts[1] != b"\x01" + compact(digest)
            or signing[:4] != b"NRT0" or signing != reframe(signing, compact(*parts[:-1]))):
        raise AssertionError("manifest provenance does not match the signed deployment")
    return target, digest, owner, {
        "artifact.bare": artifact, "code.bare": code, "manifest.bare": manifest,
        "signing.nrt": signing, "subject-binding.bare": derive_binding(address, owner, digest),
    }


def from_publication(directory, inputs, previous):
    """Carry the previous Makoto state original into the next writer call."""
    if "closing-state.bare" in previous:
        state = (directory / "state.bare").read_bytes()
        if state != inputs.get("state.bare"):
            raise AssertionError("published state differs from the next Rust opening")
        return {**inputs, "state.bare": state}
    return inputs


def signed_call(target, code, argument, batch_size=None):
    if batch_size is None:
        return (1).to_bytes(4, "little") + compact(compact(target, code, compact(b"run"), argument))
    # One signature covers every item, including any skipped after a fault.
    args = argument if isinstance(argument, tuple) else (argument,) * batch_size
    if len(args) != batch_size:
        raise AssertionError("wrong number of signed batch arguments")
    items = batch_size.to_bytes(8, "little") + compact(*(signed_call(target, code, arg) for arg in args))
    return (4).to_bytes(4, "little") + compact(items)


def follow(peer, work, files, cases, expected, arguments, *, guest="unit", batch_size=None):
    """Chain the published Worlds, checking application header ancestry before each call."""
    target, code, owner, derived = deployment_inputs(files, cases[3][1]["signing.nrt"], guest=guest)
    prior = json.loads(files["manifest.json"])
    previous = files
    for height in expected:
        manifest, originals = cases[height]
        _, published_proposal, prior_header = block_parts(previous["block.nrt"])
        _, carried, _ = block_parts(originals["parent.wire"])
        _, proposal, header = block_parts(originals["block.nrt"])
        parent_hash = application_hash(prior_header)
        bodies = calls.transaction_bodies(proposal, len(manifest["decisions"]))
        if (carried != published_proposal or manifest["network_id"] != prior["network_id"]
                or manifest["parent_iroha_hash"] != parent_hash.hex()
                or header[1] != b"\x01" + compact(parent_hash)
                or manifest["parent_time_ms"] != prior["block_time_ms"]
                or json.loads(originals["opening.json"])["parent_result"] != prior["result"]
                or manifest["opening_root"] != prior["closing_root"]):
            raise AssertionError(f"height {height} does not extend the exact previous proposal")
        for i, (body, argument) in enumerate(zip(bodies, calls.per_transaction(arguments[height]), strict=True)):
            if body[1] != owner or body[3] != signed_call(target, code, argument, batch_size):
                raise AssertionError(f"height {height}, transaction {i} does not invoke the signed deployment")
        if any(originals[name] != content for name, content in derived.items()):
            raise AssertionError(f"height {height} does not invoke the signed deployment")
        directory = work / f"published-{height - 1}"
        originals = from_publication(directory, originals, previous)
        opening = (directory / "instruction-world.nrt").read_bytes()
        if opening != originals["opening.nrt"]:
            raise AssertionError(f"height {height} published input differs from the Rust opening")
        inputs = {**originals, **derived, "opening.nrt": opening}
        names = (*PROPOSAL, *calls.DEPLOYMENT)
        if "state.bare" in inputs:
            names += ("state.bare",)
        compare_call(peer, work, calls.MODE, manifest, inputs, names, expected[height][0])
        prior, previous = manifest, originals
    count = sum(len(calls.per_transaction(gas)) for gas, _ in expected.values())
    if batch_size is not None:
        label = "batch" if count == 1 else "batches"
    else:
        label = "call" if count == 1 else "calls"
    print(f"Matched {count} linked {label} using the preceding Makoto publications.")


def check(peer, files, work, *, guest="unit", source=SOURCE, image_hash=IMAGE_HASH):
    manifest = verify(files, guest=guest, source=source, image_hash=image_hash)
    compare_call(peer, work, MODE, manifest, files, INPUTS, 719)
    refuse = refusal_checks(peer, work, {2: (manifest, files)}, MODE, 2)
    refuse("wrong height", height=3)
    refuse("instruction profile", mode="execute-instructions-current", expected=(18, 19))
    refuse("invocation profile", mode="execute-contract-current")
    for field in ("network_id", "opening_root", "parent_iroha_hash"):
        refuse(field, **{field: changed_hash(manifest[field])})
    for name in INPUTS:
        refuse(f"truncated {name}", changes={name: files[name][:-1]})
    for name in ("block.nrt", "permissions.bare", "parent.wire", "consensus-schedule.bare"):
        refuse(f"missing {name}", changes={name: None}, expected=(12,))
    for label, damaged in damaged_transactions(files["block.nrt"]):
        refuse(label, changes={"block.nrt": damaged})
    refuse("wrong genesis time", changes={"parent.wire": altered_parent(files["parent.wire"], 7)})
    permissions = files["permissions.bare"]
    refuse("foreign alias", changes={"permissions.bare": permissions.replace(b"state_probe", b"other_probe")})
    refuse("absent permission", changes={"permissions.bare": bytes(8)})
    parameters = files["parameters.bare"].replace(b'"per_byte_fee":"0"', b'"per_byte_fee":"1"')
    refuse("wrong fee rate", changes={"parameters.bare": parameters})
    print("Matched Rust deployment gas, verdict, complete World and seven-event commitment. "
          f"Refused {refuse.count} altered inputs and repeat publication.")


def main():
    args = parse_args(__doc__, deployment=True)
    with tempfile.TemporaryDirectory(prefix="makoto-deployment-") as tmp:
        work = Path(tmp)
        if args.recorded:
            files = unpack(BUNDLE.read_bytes(), FILES)
            if args.bindings and unit_image(args.bindings) != files["unit.to"]:
                raise AssertionError("staged Unit binding differs from the deployed image")
        else:
            fixtures = export(args, work)
            files = load_rust(fixtures, args.bindings or UNIT)
        peer = args.peer.resolve(strict=True)
        check(peer, files, work)
        if args.sequential:
            originals = (unpack(calls.BUNDLE.read_bytes()) if args.recorded
                         else calls.load_rust(fixtures, args.bindings or UNIT))
            follow(peer, work, files, calls.captures(originals), calls.EXPECTED, {3: b"\0", 4: b"\0"})
            if not args.recorded and unpack(calls.BUNDLE.read_bytes()) != originals:
                raise AssertionError("fresh call evidence differs from the saved Unit archive")
        if args.regenerate:
            data = pack(files, FILES)
            if unpack(data, FILES) != files:
                raise AssertionError("deployment archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and unpack(BUNDLE.read_bytes(), FILES) != files:
            raise AssertionError("recorded deployment evidence differs from Rust")


if __name__ == "__main__":
    main()
