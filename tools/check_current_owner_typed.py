r"""Compare mixed-owner ledger batches whose entrypoints take different ordered arguments.

    python3 -B tools/check_current_owner_typed.py --case ledger-cross-owners-typed --recorded --peer PEER
    python3 -B tools/check_current_owner_typed.py --case ledger-cross-owners-typed --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

A takes (approved: Bool, n: Int) and B takes (n: Int, approved: Bool).
Reconstruct each argument record independently of the deployment. A paid
rejection retains the opening State for both writers and only burns the fee.
"""

import sys
from dataclasses import dataclass, replace
from pathlib import Path

import check_current_contract as calls
import check_current_outputs as outputs
import check_current_owner_batch as batch
import check_current_owners as owners
import check_current_scalar as scalar
import check_current_targets as targets
from check_current_outputs import u32, u64
from tamper_replay import byte_vector, compact, fields, vector

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from values import number

REVISION = "4c2ad88c143dddc154289dc5d0ef791d58e9bd26"
BASE = "ledger-cross-owners-typed"
IMAGE_HASHES = {
    targets.PROGRAM_A: "a4db1e2c675ea1da2d8a511b24c5affbc233626f44bb87b5ad06a4a53734a0aa",
    owners.DEBIT: "f3673a7d61b0fa933f4cf5c7d09c7ffd4fdce1c9d33d7019d88dab1995c0b2f4",
}
SMALL, WIDE = -2, 1 << 128
EXPECTED = SMALL, WIDE
FIRST_GAS = 2535
WIDE_MINIMUM = 567
FIELDS = ((b"approved", 3), (b"n", 0))
SCHEMAS = tuple(scalar.schema_fields(order) for order in (FIELDS, FIELDS[::-1]))


@dataclass(frozen=True)
class Argument:
    approved: bool
    n: int
    layout: int | None = None
    bool_for_int: bool = False

    def record(self, target, variant=None):
        if self.layout is not None:
            target = self.layout
        flag = u32(1) + compact(bytes([self.approved]))
        integer = u32(2) + compact(vector(number(17, self.n)))
        if variant == "wrong-atom":
            flag = u32(0) + compact(bytes([self.approved]))
        elif variant == "invalid-bool":
            flag = u32(1) + compact(b"\2")
        elif variant == "wrong-pointer":
            integer = u32(2) + compact(vector(number(18, self.n)))
        elif self.bool_for_int:
            integer = u32(1) + compact(b"\1")
        atoms = [flag, integer]
        if target:
            atoms.reverse()
        return scalar.record(SCHEMAS[target], atoms, variant)

    def encode(self, target, variant=None):
        return b"\1" + compact(vector(self.record(target, variant)))


@dataclass(frozen=True)
class TypedBatch(batch.Batch):
    values: tuple[Argument | None, ...] = ()
    item_gas: tuple[int, ...] = ()
    batched = True
    typed_targets = (0, 1)

    def argument(self, item):
        value = self.values[item]
        return b"\0" if value is None else value.encode(self.order[item])

    def preparation_error(self, item):
        target, value = self.order[item], self.values[item]
        if target not in self.typed_targets:
            return None if value is None else 198
        if value is None:
            return 195
        if value.layout not in (None, target) or value.bool_for_int:
            return 196
        # The budget is shared. The admission minimum includes work space
        # for the pointer even when its eventual charge is smaller.
        remaining = self.limits[0] - sum(self.item_gas[:item])
        minimum = WIDE_MINIMUM if value.n == WIDE else 533
        return 197 if remaining < minimum else None

    @property
    def stop(self):
        for i in range(len(self.order)):
            if self.preparation_error(i) is not None:
                if any(self.item_gas[i:]):
                    raise AssertionError("a preparation refusal must charge only preceding items")
                return i
        return self.fault_item

    @property
    def targets(self):
        # A failed preparation never opens the targets in its skipped suffix.
        stop = self.stop
        used = self.order if stop is None else self.order[:stop + 1]
        return tuple(dict.fromkeys(used))

    @property
    def grant_reads(self):
        return set(self.order[:self.stop]).intersection(self.ledger_targets)

    def closing_record(self, target, previous, slot=0):
        # The signed writers compare the full Int with different literals.
        # Each stores the equality of that comparison and the approved flag.
        if target not in self.typed_targets:
            return super().closing_record(target, previous, slot)
        if self.committed:
            for item, value in zip(self.order, self.values, strict=True):
                if item == target:
                    previous = scalar.balance_record(value.approved == (value.n == EXPECTED[item]))
        return previous


class History(batch.History):
    revision = REVISION
    image_hashes = IMAGE_HASHES

    @property
    def files(self):
        records = [targets.directory(h) + f"{i}.record" for h, tx in self.blocks.items()
                   for i, value in enumerate(tx.values) if value is not None]
        schemas = [targets.PREFIXES[t] + "schema.nrt" for t in self.calls.typed_targets]
        return (*super().files, *schemas, *records)


def transaction(costs, values, *, order=(0, 1), decision=1, limit=200000, pc=0, kind=TypedBatch):
    if len(costs) != len(order) or len(values) != len(order):
        raise AssertionError("each batch item needs its signed argument and charge")
    return kind((sum(costs),), (decision,), order, (limit,), pc, values, costs)


A = Argument(True, SMALL)
B = Argument(True, WIDE)
CHANGED = Argument(True, WIDE), Argument(False, WIDE)
NORMAL = transaction((FIRST_GAS, 2372), (A, B))
SCENARIOS = {case.guest: case for case in (
    History(BASE, NORMAL),
    History(BASE + "-payer", NORMAL, swapped=True),
    History(BASE + "-changed", transaction((2640, 2372), CHANGED)),
    History(BASE + "-reverse", transaction((2372, FIRST_GAS, 2363), (B, A, A), order=(1, 0, 1))),
    History(BASE + "-denied", replace(NORMAL, decisions=(138,))),
    History(BASE + "-gas", transaction((FIRST_GAS, 2017), (A, B), decision=180, limit=4600, pc=120)),
    History(BASE + "-reopen", NORMAL, following=transaction((2728, 1757), CHANGED, decision=180, limit=4600, pc=80)),
    History(BASE + "-first", transaction((FIRST_GAS,), (A,), order=(0,))),
    History(BASE + "-missing", transaction((0, 0), (None, B), decision=195)),
    History(BASE + "-schema", transaction((FIRST_GAS, 0), (A, replace(A, layout=0)), decision=196)),
    History(BASE + "-atom", transaction((FIRST_GAS, 0), (A, replace(B, bool_for_int=True)), decision=196)),
    History(BASE + "-prepare", transaction((FIRST_GAS, 0), (A, B), decision=197,
                                           limit=FIRST_GAS + WIDE_MINIMUM - 1)),
)}


def load_rust(root, case):
    files = batch.load_rust(root, case)
    for prefix in targets.PREFIXES:
        schema = prefix + "schema.nrt"
        if (root / schema).exists() != (schema in files):
            raise AssertionError(f"unexpected schema presence for {schema}")
    for h, tx in case.blocks.items():
        folder = root / targets.directory(h)
        present = {f"{i}.record" for i, value in enumerate(tx.values) if value is not None}
        if present != {p.name for p in folder.glob("*.record")}:
            raise AssertionError(f"H{h}: wrong set of signed argument originals")
    return files


def deployment_schema(files, index, *, parameterized, state_names, ledger, schema=targets.BOOLEAN, wildcard=False):
    prefix = targets.PREFIXES[index]
    image = byte_vector(files[prefix + "2.code.bare"])
    at = image.index(b"CNTR")
    size = int.from_bytes(image[at + 4:at + 8], "little")
    contract = image[at + 8:at + 8 + size]
    descriptor = fields(contract, 40, len(contract), 14)
    entries = descriptor[8]
    entry, = fields(entries, 8, len(entries), 1)
    data = fields(entry, 0, len(entry), 13)
    leaf = u64(1) + bytes([schema.tag])
    state = u64(len(state_names)) + compact(*(compact(compact(name), leaf) for name in state_names))
    if entries[:8] != u64(1) or data[0] != compact(b"run") or descriptor[10] != state:
        raise AssertionError(f"target {index}: wrong writer entrypoint or State declaration")
    read = u64(len(state_names)) + compact(*(compact(b"state:" + name) for name in state_names))
    write = u64(1) + compact(compact(b"*")) if ledger else read
    if wildcard:
        read = u64(1) + compact(compact(b"*"))
    if data[7:10] != [read, write, b"\1\1\1"]:
        raise AssertionError(f"target {index}: wrong signed State access hints")
    if not parameterized:
        if data[2:4] != [u64(0), b"\0"] or prefix + "schema.nrt" in files:
            raise AssertionError(f"target {index}: expected a parameterless entrypoint")
        n = len(state_names)
        literals = tuple(scalar.state_literal(image, i) for i in (n, n + 1))
        if literals != (schema.first, schema.second):
            raise AssertionError(f"target {index}: wrong insertion or replacement literal")
        return
    params = FIELDS[::-1] if index else FIELDS
    names = [compact(compact(name), compact(b"bool" if tag == 3 else b"int")) for name, tag in params]
    expected = SCHEMAS[index]
    if (files[prefix + "schema.nrt"] != expected or data[2] != u64(2) + compact(*names)
            or data[3] != b"\1" + compact(expected[40:])):
        raise AssertionError(f"target {index}: wrong typed schema or parameter order")
    literals = tuple(scalar.state_literal(image, i) for i in (1, 2))
    if (literals != (scalar.balance_record(False), scalar.balance_record(True))
            or image.count(number(17, EXPECTED[index])) != 1):
        raise AssertionError(f"target {index}: wrong signed State or comparison literal")


def substitute(executable, tx, index, replacement):
    batch_body, = fields(executable, 4, len(executable), 1)
    items = fields(batch_body, 8, len(batch_body), len(tx.order))
    call, = fields(items[index], 4, len(items[index]), 1)
    parts = fields(call, 0, len(call), 4)
    if parts[3] != tx.argument(index):
        raise AssertionError("unexpected original argument in typed negative control")
    items[index] = u32(1) + compact(compact(*parts[:3], replacement))
    return u32(4) + compact(u64(len(items)) + compact(*items))


def validate(files, case):
    for i in range(len(case.programs)):
        deployment_schema(files, i, parameterized=i in case.calls.typed_targets, schema=case.calls.state_types[i],
                          state_names=case.calls.state_names[i], ledger=i in case.calls.ledger_targets)
    for h, tx in case.blocks.items():
        for i, (target, value) in enumerate(zip(tx.order, tx.values, strict=True)):
            raw = files.get(targets.directory(h) + f"{i}.record")
            if raw != (value.record(target) if value is not None else None):
                raise AssertionError(f"H{h}/{i}: wrong signed Bool/Int original")
    cases, rows, evidence = batch.validate(files, case)
    # A malformed record, an unexpected record and an insufficient
    # preparation budget can all have the same fee and closing World.
    # Their signed execution rows still commit distinct diagnostics.
    for (label, manifest, inputs, raw, _), _ in rows:
        if manifest["decisions"] not in ([195], [196], [197], [198]):
            continue
        for other in (195, 196, 197, 198):
            if [other] == manifest["decisions"]:
                continue
            try:
                outputs.verify({**manifest, "decisions": [other]}, inputs, raw)
            except AssertionError as exc:
                if "execution row differs from Rust" not in str(exc):
                    raise
            else:
                raise AssertionError(f"{label}: accepted incorrect argument diagnostic {other}")
    return cases, rows, evidence


def altered_arguments(inputs, tx):
    """Change only one argument, rebuilding canonical lengths through the proposal."""
    wire = inputs["block.nrt"]
    _, proposal, _ = calls.block_parts(wire)
    body = calls.transaction_body(proposal)
    for i, target in enumerate(tx.order):
        val = Argument(True, EXPECTED[target])
        if tx.values[i] is not None:
            val = replace(tx.values[i], layout=None, bool_for_int=False)
        seen = {tx.argument(i)}
        for reason, replacement in (
                ("canonical", val.encode(target)),
                ("missing", b"\0"),
                ("wrong target", val.encode(1 - target)),
                ("opposite approval", replace(val, approved=not val.approved).encode(target)),
                ("other Int", replace(val, n=SMALL if val.n == WIDE else WIDE).encode(target)),
                *((bad, val.encode(target, bad)) for bad in ("wrong-schema", "wrong-atom", "invalid-bool",
                                                             "wrong-pointer"))):
            if replacement in seen:
                continue
            seen.add(replacement)
            altered = substitute(body[3], tx, i, replacement)
            yield f"{reason} argument on item {i}", batch.replace_executable(wire, 0, altered)


def check(peer, verifier, files, work, case):
    def damaged(inputs):
        yield from batch.damaged(inputs)
        _, _, header = calls.block_parts(inputs["block.nrt"])
        h = int.from_bytes(header[0], "little")
        yield from altered_arguments(inputs, case.blocks[h])

    owners.check(peer, verifier, files, work, case, validator=validate, damaged=damaged, swap_fees=(0, 1))


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=check, loader=lambda root, _program, case: load_rust(root, case))
