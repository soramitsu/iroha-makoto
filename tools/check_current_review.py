#!/usr/bin/env python3
r"""Compare signed Unit calls with reviewed Boolean arguments.

Build makoto_certified_world_execution with dev-tools at f97cf37652
for --contract-typed bool argument, edd45fa2f0ee for block-argument,
21e0223ace62 for block-argument-write, eda87e0c1bb1 for batch-argument-write
or c6a8ebabec6d for batch-argument-many.

    python3 -B tools/check_current_review.py --peer "$PEER" --regenerate --oracle "$EXAMPLE"
    for mode in block-argument block-argument-write batch-argument-write batch-argument-many
    do
        python3 -B tools/check_current_review.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded for offline replay or --fixtures DIR for an existing Rust
capture. Run the default history first to supply its signed certificate
as a control for block-argument. Standalone calls review the target address,
code hash, entrypoint and JSON payload matching their Boolean argument records.
Both records are valid inputs. A false approval writes a nonzero Unit result
and fails at RETURN. In block-argument this occurs at PC 20. The middle
transaction pays its own fee. The third transaction must read true again.

The block-argument-write entry also stages a Boolean balance. A false
approval fails at PC 56. The final call at height 4 must pay for its
failed replacement and preserve the true record published at height 3.

Run block-argument-write before batch-argument-write for a competing
signed height-3 carrier with the same deployment. An atomic batch has
no standalone review metadata. Its signed items carry separate argument
records and share a single gas limit. A false second approval at heights
3 and 5 rolls both writes back. Two true approvals at height 4 commit.

Run batch-argument-write first for a conflicting two-item certificate.
In batch-argument-many one transaction contains 129 calls. Height 3
executes all 129. At height 4 item two fails at PC 56. The untouched
suffix remains in the signed intent, while only two items incur gas.
"""

import json
from dataclasses import replace

import check_current_contract as calls
import check_current_deployment as deployment
import check_current_scalar as scalar
from check_current_outputs import u32, u64
from tamper_replay import compact, fields, reframe, vector


def record(value, variant=None):
    return scalar.record(scalar.schema([b"approved"], 3), [u32(1) + compact(bytes([value]))], variant)


def review(target, digest, value):
    address, = fields(target, 0, len(target), 1)
    rows = {
        "contract_address": address.decode("ascii"),
        "contract_code_hash": digest.hex(),
        "contract_entrypoint": "run",
        "contract_payload": {"approved": bool(value)},
    }
    return u64(len(rows)) + compact(*(
        compact(compact(name.encode()), compact(compact(json.dumps(item, separators=(",", ":")).encode())))
        for name, item in rows.items()
    ))


def refuse_reviews(files, cases, scenario, refuse):
    """Change one source at a time, preserving its original signature and all other sources."""
    target, code, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest=scenario.guest)
    for h, call in enumerate(scenario.invocations, 3):
        wire = cases[h][1]["block.nrt"]
        block, proposal, _ = calls.block_parts(wire)
        transactions = calls.signed_transactions(proposal, scenario.count(h))
        entries = [entry for entry, _ in transactions]
        for i, ((entry, signed), approved) in enumerate(zip(transactions, calls.per_transaction(call.value), strict=True)):
            body = fields(signed[1], 0, len(signed[1]), 9)
            opposite = b"\1" + compact(vector(record(not approved)))
            wrong = b"\1" + compact(vector(record(approved, "wrong-schema")))
            # Changing only the review or only the record leaves two valid
            # encodings with contradictory approval values.
            changes = (
                ("opposite review", 7, review(target, code, not approved)),
                ("missing review", 7, u64(0)),
                ("opposite record", 3, deployment.signed_call(target, code, opposite)),
                ("wrong schema", 3, deployment.signed_call(target, code, wrong)),
                ("missing record", 3, deployment.signed_call(target, code, b"\0")),
            )
            for label, field, value in changes:
                altered = compact(*body[:field], value, *body[field + 1:])
                envelope = compact(signed[0], altered, *signed[2:])
                rows = entries.copy()
                rows[i] = entry[:4] + compact(envelope)
                updated = compact(proposal[0], u64(len(rows)) + compact(*rows), *proposal[2:])
                candidate = wire[:1] + reframe(wire[1:], compact(block[0], updated, *block[2:]))
                refuse(f"{label} {i}", source_height=h, changes={"block.nrt": candidate})


def reviewed_writes(files, cases, scenario, refuse):
    """Bind the signed approval schema and both possible SET values to the deployment."""
    image = files[f"{scenario.guest}.to"]
    at = image.index(b"CNTR")
    size = int.from_bytes(image[at + 4:at + 8], "little")
    wire = image[at + 8:at + 8 + size]
    descriptor = fields(wire, 40, len(wire), 14)
    entries = descriptor[8]
    entry, = fields(entries, 8, len(entries), 1)
    data = fields(entry, 0, len(entry), 13)
    approved = u64(1) + compact(compact(compact(b"approved"), compact(b"bool")))
    hint = u64(1) + compact(compact(b"state:balance"))
    state = u64(1) + compact(compact(compact(b"balance"), u64(1) + b"\3"))
    if (descriptor[10] != state or entries[:8] != u64(1) or data[0] != compact(b"run") or data[2] != approved
            or data[3] != b"\1" + compact(scalar.schema([b"approved"], 3)[40:])
            or data[7:9] != [hint, hint]):
        raise AssertionError("unexpected reviewed writer parameters or access hints")
    literals = tuple(scalar.state_literal(image, i) for i in (1, 2))
    if literals != (scalar.balance_record(False), scalar.balance_record(True)):
        raise AssertionError("wrong reviewed writer Boolean literals")
    # Relative to the stateless review, four literal loads, two SCALLs
    # and SUB/MUL/ADD select and store the submitted Boolean. GET and
    # SET each charge the 40-byte frame and the encoded logical path.
    fixed = SCENARIO.invocations[0].gas + 4 + 2 * 5 + 1 + 3 + 1
    path_charge = 16 + 40 + len(compact(b"balance"))
    retained = None
    for h, call in enumerate(scenario.invocations, 3):
        manifest, inputs = cases[h]
        if retained != inputs.get("state.bare"):
            raise AssertionError(f"wrong reviewed opening at {h}")
        # Separate signatures publish independently. A batch publishes
        # only after its last item, with provisional GETs priced in order.
        groups = (call.value,) if scenario.batch_size else calls.per_transaction(call.value)
        for i, approval in enumerate(groups):
            staged = retained
            charge = 0
            decision = 1
            for flag in calls.per_transaction(approval):
                # Host payloads omit the eight-byte storage length.
                charge += fixed + 2 * path_charge + len(literals[flag]) - 8
                if staged is not None:
                    charge += len(staged) - 8
                staged = literals[flag]
                if not flag:
                    decision = 183
                    break
            if int(inputs[f"gas-{i}.txt"]) != charge or manifest["decisions"][i] != decision:
                raise AssertionError(f"wrong reviewed writer decision or gas at {h}/{i}")
            if decision == 1:
                retained = staged
        if retained != inputs.get("closing-state.bare"):
            raise AssertionError(f"wrong reviewed writer rollback at {h}")
    if scenario.batch_size is None:
        refuse_reviews(files, cases, scenario, refuse)
    else:
        refuse_batches(files, cases, scenario, refuse)


def refuse_batches(files, cases, scenario, refuse):
    """Reframe changed items with canonical lengths and the original batch signature."""
    target, code, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest=scenario.guest)
    for h, call in enumerate(scenario.invocations, 3):
        wire = cases[h][1]["block.nrt"]
        block, proposal, _ = calls.block_parts(wire)
        (entry, signed), = calls.signed_transactions(proposal, 1)
        body = fields(signed[1], 0, len(signed[1]), 9)

        def change(label, field, replacement):
            altered = compact(*body[:field], replacement, *body[field + 1:])
            envelope = compact(signed[0], altered, *signed[2:])
            rows = u64(1) + compact(entry[:4] + compact(envelope))
            updated = compact(proposal[0], rows, *proposal[2:])
            candidate = wire[:1] + reframe(wire[1:], compact(block[0], updated, *block[2:]))
            refuse(label, source_height=h, changes={"block.nrt": candidate})

        def executable(args):
            return deployment.signed_call(target, code, args, scenario.batch_size)

        arguments = tuple(b"\1" + compact(vector(record(flag))) for flag in call.value)
        # scalar.arguments checked every signed record, including the
        # skipped suffix. Target the first, second and final items here.
        positions = (0, 1, len(arguments) - 1) if len(arguments) > 2 else range(len(arguments))
        for i in positions:
            flag = call.value[i]
            for label, replacement in (("opposite", b"\1" + compact(vector(record(not flag)))),
                                       ("wrong schema", b"\1" + compact(vector(record(flag, "wrong-schema")))),
                                       ("missing", b"\0")):
                altered = arguments[:i] + (replacement,) + arguments[i + 1:]
                change(f"{label} batch argument {i}", 3, executable(altered))
        if len(arguments) > 2:
            # A valid outer record with an invalid Bool value in the final
            # slot must still fail, even after a paid trap on item two.
            invalid = b"\1" + compact(vector(record(2)))
            change("invalid final Boolean", 3, executable((*arguments[:-1], invalid)))
        if arguments != arguments[::-1]:
            change("reversed approvals", 3, executable(arguments[::-1]))
        change("standalone review in batch", 7, review(target, code, call.value[0]))
        change("short shared gas limit", 6, body[6][:-8] + u64(call.gas - 1))

        raw = cases[h][1]["parameters.bare"]
        policy = fields(raw, 0, len(raw), 6)
        if len(arguments) > 2:
            # The transaction's max_instructions bounds the items under
            # this signature separately from the number of block sources.
            tx = fields(policy[2], 0, len(policy[2]), 9)
            if tx[1] != u64(100_000):
                raise AssertionError(f"unexpected batch item limit at {h}")
            smaller = compact(tx[0], u64(len(arguments) - 1), *tx[2:])
            altered = compact(*policy[:2], smaller, *policy[3:])
            refuse("altered batch item limit", source_height=h, changes={"parameters.bare": altered})
        # Keep the signed batch intact but lower the authenticated output
        # limit to one byte below the Boolean SET reservation.
        limits = fields(policy[4], 0, len(policy[4]), 5)
        policy[4] = compact(*limits[:4], u64(226))
        refuse("altered batch output limit", source_height=h, changes={"parameters.bare": compact(*policy)})


SCENARIO = scalar.Scenario(
    guest="review", bundle=calls.BUNDLE.with_name("review.zip"), environment=None, source=None,
    image_hash="5ab592d18db70c31102caab7432d04e209d0abfecdff3a1862ccb1082e24d096",
    invocations=(scalar.Call("yes", 1, 200_000, 248, 1), scalar.Call("no", 0, 200_000, 248, 183)),
    minimum=0, denied={}, record=record, review=review, fault_pc=20, fault_kind="decode", typed_args=("argument",),
)


SCENARIOS = {
    "argument": SCENARIO,
    "block-argument": replace(
        SCENARIO, guest="review-block", bundle=calls.BUNDLE.with_name("review-block.zip"),
        invocations=(scalar.Call("approvals", (1, 0, 1), (200_000, 200_000, 199_999), (248, 248, 248), (1, 183, 1)),),
        typed_args=("block-argument",), exporter_revision="edd45fa2f0ee019e177554d7391fa4977292d58a",
        single_call=SCENARIO, check_context=refuse_reviews,
    ),
    "block-argument-write": replace(
        SCENARIO, guest="review-block-write", bundle=calls.BUNDLE.with_name("review-block-write.zip"),
        image_hash="0b7d8af03c62a5b2b1a0d78b6372a1ddb8b805b004e3bd6405420825a7a939ab",
        invocations=(
            scalar.Call("approvals", (1, 0, 1), (200_000, 200_000, 199_999), (483, 571, 571), (1, 183, 1), True),
            scalar.Call("rollback", 0, 200_000, 571, 183, True),
        ),
        typed_args=("block-argument-write",), exporter_revision="21e0223ace6283fcc80b3ce3283914ff999e740f",
        state_probe="block-argument-write", fault_pc=56, check_context=reviewed_writes,
    ),
}


SCENARIOS["batch-argument-write"] = replace(
    SCENARIOS["block-argument-write"], guest="review-batch-write",
    bundle=calls.BUNDLE.with_name("review-batch-write.zip"),
    invocations=(
        scalar.Call("rollback", (1, 0), 200_000, 483 + 571, 183),
        scalar.Call("insert", (1, 1), 200_000, 483 + 571, 1, True),
        scalar.Call("retain", (1, 0), 200_000, 571 + 571, 183, True),
    ),
    typed_args=("batch-argument-write",), exporter_revision="eda87e0c1bb12f0fb3b5723e874e130d28ebad57", review=None,
    state_probe="batch-argument-write", batch_size=2, single_call=SCENARIOS["block-argument-write"],
)


SCENARIOS["batch-argument-many"] = replace(
    SCENARIOS["batch-argument-write"], guest="review-batch-many",
    bundle=calls.BUNDLE.with_name("review-batch-many.zip"),
    invocations=(
        scalar.Call("insert", (1,) * 129, 200_000, 483 + 128 * 571, 1, True),
        scalar.Call("retain", (1, 0) + (1,) * 127, 200_000, 571 + 571, 183, True),
    ),
    typed_args=("batch-argument-many",), exporter_revision="c6a8ebabec6dab346df840e2d1f3980d408a310b",
    state_probe="batch-argument-many", batch_size=129, single_call=SCENARIOS["batch-argument-write"],
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, scenarios=SCENARIOS)
