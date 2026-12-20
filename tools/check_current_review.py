#!/usr/bin/env python3
r"""Compare signed Unit calls with reviewed Boolean arguments.

Build makoto_certified_world_execution with dev-tools at f97cf37652
for --contract-typed bool argument or edd45fa2f0ee for block-argument.

    python3 -B tools/check_current_review.py --peer "$PEER" --regenerate --oracle "$EXAMPLE"
    python3 -B tools/check_current_review.py --case block-argument --peer "$PEER" \
        --regenerate --oracle "$EXAMPLE"

Use --recorded for offline replay or --fixtures DIR for an existing Rust
capture. Run the default history first to supply its signed certificate
as a control for block-argument. Each signature reviews the target address,
code hash, entrypoint and JSON payload matching its Boolean argument record.
Both records are valid inputs. A false approval writes a nonzero Unit result
and fails at RETURN, PC 20. In block-argument the middle transaction fails
and pays its own fee. The third transaction must read true again.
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
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, scenarios=SCENARIOS)
