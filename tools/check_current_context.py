#!/usr/bin/env python3
r"""Check signed C10 block-time and identity syscalls on a Boolean writer.

Build makoto_certified_world_execution from Iroha 2426856b9216 with
dev-tools. Run from the node root with EXAMPLE and PEER pointing to the
example and checked peer.

    for mode in block-clock block-identity block-identity-wrong
    do
        python3 -B tools/check_current_context.py --case "$mode" --peer "$PEER" \
            --oracle "$EXAMPLE" --regenerate || exit 1
    done

Use --recorded for offline replay, --fixtures DIR for existing Rust captures
and --rust-verifier PATH to check the certified histories independently.

All three guests attempt a SET before returning protected Unit. The clock
guest compares proposal height and both time syscalls with the signed
transaction schedule. The block header time is one millisecond later.
The identity guests use TLV_EQ on both authority syscalls, the contract
subject, address and entrypoint. Substituting the signer for the expected
subject makes the Unit word nonzero and rolls back the insertion.
"""

from struct import pack, unpack_from

import check_current_contract as calls
import check_current_deployment as deployment
import check_current_scalar as scalar
from check_current_state_write import scenario
from tamper_replay import compact, fields, reframe


REVISION = "2426856b92165c68d98d9168e6784a6a4a52ed5c"
ACCOUNT = bytes.fromhex("60e81473aed0a1276f1c5776d0f69c38")


def clock(cases, probe):
    # Before SET, presence predicts height 3 or 4. At height 5 the guest
    # still predicts 4, so returning a nonzero Unit must fail at PC 120.
    for h in probe.expected:
        manifest, inputs = cases[h]
        predicted = 3 + int("state.bare" in inputs)
        _, proposal, _ = calls.block_parts(inputs["block.nrt"])
        signed = calls.transaction_body(proposal)[2]
        predicted_time = 1001 + 2 * predicted
        valid = h == predicted and signed == scalar.u64(predicted_time)
        if (signed != scalar.u64(1001 + 2 * h) or manifest["block_time_ms"] != 1002 + 2 * h
                or manifest["decisions"] != [1 if valid else 183]):
            raise AssertionError(f"height {h}: clock schedule or protected return differs")


def identity(files, probe, target, owner, derived):
    address, = fields(target, 0, len(target), 1)
    binding = derived["subject-binding.bare"]
    subject, _ = fields(binding, 0, len(binding), 2)
    if subject == owner:
        raise AssertionError("contract subject equals signed authority")
    expected = owner if probe.typed_args == ("block-identity-wrong",) else subject

    def account(value):
        return reframe(b"NRT0\0\0" + ACCOUNT + b"\0", value, flags=0)

    # Recreate the four expected TLVs from the signed deployment. The
    # first three literals are the path and two possible state records.
    image = files[f"{probe.guest}.to"]
    table = image.index(b"LTLB")
    count, _, size = unpack_from("<III", image, table + 4)
    if count != 7:
        raise AssertionError("unexpected identity literal count")
    offsets = unpack_from("<7Q", image, table + 16) + (16 + count * 8 + size,)
    literals = ((1, account(owner)), (1, account(expected)), (6, address), (6, b"run"))
    for i, (tag, payload) in enumerate(literals, 3):
        wire = pack(">HBI", tag, 1, len(payload)) + payload + calls.iroha_hash(payload)
        if image[table + offsets[i]:table + offsets[i + 1]] != wire:
            raise AssertionError(f"identity literal {i} differs from the deployment")


def check_context(files, cases, probe, refuse):
    target, code, owner, derived = deployment.deployment_inputs(files, files["signing.nrt"], guest=probe.guest)
    if probe.typed_args == ("block-clock",):
        clock(cases, probe)
    else:
        identity(files, probe, target, owner, derived)

    def executable(selector):
        return scalar.u32(1) + compact(compact(target, code, compact(selector), b"\0"))

    for h in probe.expected:
        # Use an otherwise well-formed call with the timestamp of its
        # enclosing block, or an unrelated selector of identical length.
        wire = cases[h][1]["block.nrt"]
        block, proposal, header = calls.block_parts(wire)
        body = calls.transaction_body(proposal)
        if body[1] != owner or body[3] != executable(b"run"):
            raise AssertionError(f"height {h}: call identity differs from signed deployment")
        for label, index, replacement in (("block time as call time", 2, header[7]),
                                          ("selector", 3, executable(b"set"))):
            changed = compact(*body[:index], replacement, *body[index + 1:])
            original = compact(*body)
            if block[1].count(original) != 1 or len(original) != len(changed):
                raise AssertionError("cannot isolate the signed call")
            altered = block[1].replace(original, changed)
            candidate = wire[:1] + reframe(wire[1:], compact(block[0], altered, *block[2:]))
            refuse(label, source_height=h, changes={"block.nrt": candidate})


def guest(name, digest, *invocations):
    return scenario(name, image_hash=digest, typed_args=(name,), invocations=invocations,
                    exporter_revision=REVISION, check_context=check_context, fault_kind="decode")


SCENARIOS = {
    "block-clock": guest(
        "block-clock", "856bc3e3bc4d7ef28de7e6aacf45733df42bb93ecbaeb62622d0ec84335b89a4",
        scalar.Call("insert", 0, 200_000, 709, 1, True),
        scalar.Call("replace", 0, 200_000, 797, 1, False),
        scalar.Call("stale", 0, 200_000, 797, 183, False, fault_pc=120)),
    "block-identity": guest(
        "block-identity", "3c91461e5abf9ede8a6541a233d35a5f1d7a5f8676cf4b92687b3c49a69d5ad0",
        scalar.Call("insert", 0, 200_000, 1937, 1, True),
        scalar.Call("replace", 0, 200_000, 2025, 1, False)),
    "block-identity-wrong": guest(
        "block-identity-wrong", "c165a2405cca84ccda810d3dc45287d507cc2514b6e053aa4b351c70dabbc00f",
        scalar.Call("wrong-subject", 0, 200_000, 1937, 183, fault_pc=180)),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["block-clock"], scenarios=SCENARIOS)
