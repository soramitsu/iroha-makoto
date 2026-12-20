#!/usr/bin/env python3
r"""Check signed C10 clock, identity and balance syscalls on a Boolean writer.

Build makoto_certified_world_execution with dev-tools from Iroha
c1ae1d6d0615 for all five query budget boundaries, ca0cf479d48e
for the first two balance histories or 2426856b9216 for clock and
identity. Set EXAMPLE and PEER to the example and checked peer.

    for mode in block-clock block-identity block-identity-wrong balance-read balance-gas balance-meter
    do
        python3 -B tools/check_current_context.py --case "$mode" --peer "$PEER" \
            --oracle "$EXAMPLE" --regenerate || exit 1
    done

Use --recorded for offline replay, --fixtures DIR for existing Rust captures
and --rust-verifier PATH to check the certified histories independently.

Each guest attempts a SET before returning protected Unit. The clock
guest compares proposal height and both time syscalls with the signed
transaction schedule. The block header time is one millisecond later.
The identity guests use TLV_EQ on both authority syscalls, the contract
subject, address and entrypoint. Substituting the signer for the expected
subject makes the Unit word nonzero and rolls back the insertion.

The balance writer reads its own Global fee asset after a provisional SET.
The first call expects a holding of 999276 after deployment. Its fee lowers
the next opening balance. The next comparison fails at PC 100 and retains
the original true record. At a cap of 700 the query fails at PC 72 before
the first insertion can be published. Run balance-read first so that
both low-budget histories can use its certificate as a negative control.
The meter guest probes the 1000 and 1250 reservation thresholds and the
last gas unit below the complete query charge of 1670. Each signed budget
also includes the 626 gas consumed before the balance query.
"""

import json
from struct import pack, unpack_from

import check_current_contract as calls
import check_current_deployment as deployment
import check_current_scalar as scalar
from check_current_denied import value_hash, world_rows
from check_current_outputs import amount
from check_current_state_write import scenario
from tamper_replay import compact, fields, reframe


REVISION = "2426856b92165c68d98d9168e6784a6a4a52ed5c"
BALANCE_REVISION = "ca0cf479d48e47b80d10e54ff3d7109b4be74e19"
METER_REVISION = "c1ae1d6d06159928d14f98fe703b5a7d87b4fdbb"
ASSET = bytes.fromhex("844f4acd5a7d4f3009aa588ba08a320f")
QUANTITY = bytes.fromhex("e4769984c81ce0e8b678f2eb06274ee3")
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

    literals = ((1, frame(ACCOUNT, owner)), (1, frame(ACCOUNT, expected)), (6, address), (6, b"run"))
    check_literals(files[f"{probe.guest}.to"], literals)


def frame(schema, payload, flags=0):
    return reframe(b"NRT0\0\0" + schema + b"\0", payload, flags=flags)


def check_literals(image, literals):
    # The first three literals are the path and two possible state records.
    table = image.index(b"LTLB")
    count, _, size = unpack_from("<III", image, table + 4)
    if count != 3 + len(literals):
        raise AssertionError("unexpected context literal count")
    offsets = unpack_from(f"<{count}Q", image, table + 16) + (16 + count * 8 + size,)
    for i, (tag, payload) in enumerate(literals, 3):
        wire = pack(">HBI", tag, 1, len(payload)) + payload + calls.iroha_hash(payload)
        if image[table + offsets[i]:table + offsets[i + 1]] != wire:
            raise AssertionError(f"context literal {i} differs from the deployment")


def balance(files, cases, probe, owner, refuse):
    """Bind the queried holding and both sides of every fee burn to the World."""
    initial = 1_000_000
    opening_id = bytes.fromhex(json.loads(files["opening.json"])["definition"])
    asset = compact(*(bytes([v]) for v in opening_id))
    payer = value_hash(compact(owner, asset, scalar.u32(0))).hex()
    definition = value_hash(asset).hex()
    expected = initial - int(cases[2][0]["fees"][0])
    # QuantityValueV1 uses a fixed-width length and one scale byte.
    # The same amount in a World uses the compact ledger representation.
    coefficient = expected.to_bytes((expected.bit_length() + 8) // 8, "little")
    quantity = scalar.u32(len(coefficient)) + coefficient + b"\0"
    check_literals(files[f"{probe.guest}.to"], (
        (1, frame(ACCOUNT, owner)), (2, frame(ASSET, asset, flags=2)), (16, frame(QUANTITY, quantity)),
    ))
    holding = initial
    for h, (manifest, inputs) in cases.items():
        opening = json.loads(inputs["opening.json"])
        amounts = [str(holding), "1000"]
        raw = inputs["definition.bare"]
        parts = fields(raw, 0, len(raw), 13)
        if (opening["definition"] != opening_id.hex() or [a["balance"] for a in opening["accounts"]] != amounts
                or json.loads(inputs["fee-holdings.json"]) != amounts or inputs["fee-definition.bare"] != raw
                or parts[0] != asset or parts[11] != amount(holding + 1000)):
            raise AssertionError(f"height {h}: inconsistent opening fee asset")
        fee = int(manifest["fees"][0])
        # The query adds no explicit witness read. The complete Worlds
        # commit to both the queried holding and total supply.
        def supply(value):
            return compact(*parts[:11], amount(value + 1000), parts[12])

        changes = []
        before = world_rows(inputs["opening.nrt"])
        after = world_rows(inputs["closing.nrt"])
        for table, key, encode in (("world.asset_definitions", definition, supply), ("world.assets", payer, amount)):
            old = value_hash(encode(holding)).hex()
            new = value_hash(encode(holding - fee)).hex()
            if before.get((table, key)) != old or after.get((table, key)) != new:
                raise AssertionError(f"height {h}: {table} differs from the fee burn")
            changes.append({"field": table, "key": key, "before": old, "after": new})
        if [c for c in manifest["execution_changes"] if c["field"] in ("world.assets", "world.asset_definitions")] != changes:
            raise AssertionError(f"height {h}: unexpected balance or supply changes")
        if h > 2:
            decision = (1 if holding == expected else 183) if probe.typed_args == ("balance-read",) else 180
            if manifest["decisions"] != [decision]:
                raise AssertionError(f"height {h}: wrong balance comparison")
            # Keep the signed World fixed. On the second call the altered
            # amount would erase the first fee and invert the comparison.
            wrong = expected if holding != expected else holding - 1
            for label, value in (("missing", None), ("altered", str(wrong))):
                fees = json.dumps([value, "1000"], separators=(",", ":")).encode()
                refuse(f"{label} fee holding", source_height=h, changes={"fee-holdings.json": fees})
                opening["accounts"][0]["balance"] = value
                changes = {"fee-holdings.json": fees,
                           "opening.json": json.dumps(opening, separators=(",", ":")).encode()}
                refuse(f"{label} payer", source_height=h, changes=changes)
                if value is not None:
                    changed = supply(wrong)
                    refuse("altered payer and supply", source_height=h,
                           changes={**changes, "definition.bare": changed, "fee-definition.bare": changed})
        holding -= fee


def check_context(files, cases, probe, refuse):
    target, code, owner, derived = deployment.deployment_inputs(files, files["signing.nrt"], guest=probe.guest)
    if probe.typed_args == ("block-clock",):
        clock(cases, probe)
    elif probe.typed_args[0] in ("balance-read", "balance-gas", "balance-meter"):
        balance(files, cases, probe, owner, refuse)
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


def guest(name, digest, *invocations, revision=REVISION, sibling=None):
    return scenario(name, image_hash=digest, typed_args=(name,), invocations=invocations,
                    exporter_revision=revision, check_context=check_context, fault_kind="decode", single_call=sibling)


BALANCE = guest(
    "balance-read", "ccd28a04f7ade934427afb8226aaa39c5e4a08b10a97a022634c8f404dfa8670",
    scalar.Call("insert", 0, 200_000, 2432, 1, True),
    scalar.Call("changed", 0, 200_000, 2520, 183, True, fault_pc=100), revision=BALANCE_REVISION)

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
    "balance-read": BALANCE,
    "balance-gas": guest("balance-gas", BALANCE.image_hash,
                         scalar.Call("low-budget", 0, 700, 626, 180, fault_pc=72),
                         revision=BALANCE_REVISION, sibling=BALANCE),
    "balance-meter": guest(
        "balance-meter", BALANCE.image_hash,
        scalar.Call("below-reservation", 0, 1625, 626, 180, fault_pc=72),
        scalar.Call("reservation", 0, 1626, 1626, 180, fault_pc=72),
        scalar.Call("below-item", 0, 1875, 1875, 180, fault_pc=72),
        scalar.Call("item", 0, 1876, 1876, 180, fault_pc=72),
        scalar.Call("below-result", 0, 2295, 2295, 180, fault_pc=72),
        revision=METER_REVISION, sibling=BALANCE),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["block-clock"], scenarios=SCENARIOS)
