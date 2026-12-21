"""Common Rust evidence and peer checks for signed scalar and Unit deployments and calls."""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import check_current_certified as certified
import check_current_contract as calls
import check_current_deployment as deployment
import check_current_outputs as outputs
import check_current_result as result
from check_current_denied import value_hash, world_rows
from check_current_outputs import u32, u64
from tamper_replay import Block, byte_vector, compact, fields, reframe, vector


@dataclass(frozen=True)
class Call:
    name: str | tuple[str, ...]
    value: int | tuple[int, ...]
    # A typed batch carries one value per item under one signed limit.
    # Tuples of limits describe separate signed transactions at one height.
    # Closing values always describe the whole block.
    limit: int | tuple[int, ...]
    gas: int | tuple[int, ...]
    decision: int | tuple[int, ...]
    closing_balance: bool | None = None
    # Use a tuple when two sources fail at distinct sites. None in a
    # tuple marks a transaction without a fault.
    fault_pc: int | tuple[int | None, ...] | None = None
    closing_literal: int | None = None
    closing_group: bool = False

    @property
    def records(self):
        return tuple(f"{name}.record" for name in calls.per_transaction(self.name))

    @property
    def publishes_record(self):
        return self.closing_group or self.closing_balance is not None or self.closing_literal is not None


@dataclass(frozen=True)
class Scenario:
    guest: str
    bundle: Path
    environment: str | None
    source: bytes | None
    image_hash: str
    invocations: tuple[Call, ...]
    minimum: int
    denied: dict[str, str]
    record: Callable[[int, str | None], bytes] | None
    fault_pc: int = 36
    schema: bytes | None = None
    binding_index: int = 0
    numeric_tag: int | None = None
    fault_kind: str | None = None
    # A StateProbe reads or writes the contract-scoped balance key.
    # A populated opening requires its authenticated value in state.bare.
    state_probe: str | None = None
    typed_args: tuple[str, ...] = ()
    state_type: str = "bool"
    state_names: tuple[bytes, ...] = ()
    group_seed: tuple[bytes, ...] = ()
    # A signed Executable::Batch can contain repeated ContractCall items.
    # It still has a single gas cap, receipt and transaction decision.
    batch_size: int | None = None
    single_call: "Scenario | None" = None
    exporter_revision: str | None = None
    check_context: Callable | None = None
    # Reviewed records are carried in the signed executable. Metadata binds
    # the same value to a specific deployed address and code hash.
    review: Callable[[bytes, bytes, int], bytes] | None = None

    @property
    def deletes_group(self):
        return self.typed_args[:1] == ("multi-delete",)

    @property
    def range_reader(self):
        return self.state_probe is not None and self.state_probe.startswith("range-")

    @property
    def live_group(self):
        if self.deletes_group:
            return self.state_names[1::2]
        if self.typed_args == ("map-write",):
            return self.state_names[1:]  # Only the true key was written.
        return self.state_names

    @property
    def seeded_writer(self):
        return self.typed_args[:1] in (("remove",), ("remove-gas",))

    @property
    def heights(self):
        return range(2, 3 + len(self.invocations))

    @property
    def oracle_args(self):
        if self.typed_args:
            return ("--contract-typed", self.state_type, *self.typed_args)
        if self.state_probe in ("write", "clear", "reserved"):
            return (f"--contract-state-{self.state_probe}",)
        if self.state_probe in ("output-short", "output-exact", "output-above"):
            return (f"--contract-{self.state_probe}",)
        if self.state_probe == "present":
            return ("--contract-state", "bool", "present")
        return ("--contract-state",)

    @property
    def profile(self):
        return dict(guest=self.guest, source=self.source, image_hash=self.image_hash)

    @property
    def expected(self):
        return {h: (call.gas, call.decision) for h, call in enumerate(self.invocations, 3)}

    def count(self, height):
        return 1 if height == 2 else len(calls.per_transaction(self.invocations[height - 3].gas))

    def observations(self, height):
        count = self.count(height)
        return (*outputs.output_files(count), result.INCARNATION, "witness.nrt",
                *(name for i in range(count) for name in result.fast_files(i)))

    @property
    def origin(self):
        if self.source is None:
            origin = {"example_revision": calls.ORIGIN["example_revision"], "image": self.guest,
                      "example": " ".join(("makoto_certified_world_execution", *self.oracle_args)),
                      "chain": certified.CHAIN, "issuer": certified.ISSUER}
            if self.typed_args:
                origin["example_revision"] = "e89023becea760c13673c01597c671f0e653133e"
            if (self.state_names or self.state_type != "bool" or self.typed_args == ("no-result",)
                    or self.typed_args and self.typed_args[0].startswith("math-")):
                origin["example_revision"] = "07ff34887b687532ae64c630db077c4823a82166"
            if self.range_reader or self.typed_args in (("pointer",), ("argument",)) or (
                    self.state_names and (len(self.typed_args) == 1 or self.typed_args == ("multi-slots", "2"))):
                origin["example_revision"] = "f97cf37652abd98d451e055c7d511a0d0398dd47"
            if (self.batch_size is not None or self.typed_args == ("multi-slots", "16")
                    or any(self.count(h) > 1 for h in self.expected)):
                origin["example_revision"] = "9eee2b778e34f47ce60db730c8b54b89cbbad286"
            if self.typed_args in (("multi-large-open",), ("multi-large-set",)):
                origin["example_revision"] = "20cf7f37cf84a1252cc6403c632d307101bcd761"
            if self.exporter_revision is not None:
                origin["example_revision"] = self.exporter_revision
            if self.state_probe == "present":
                origin["driver_patch"] = "tools/current_state_seed.patch"
            if self.state_probe == "output-short":
                origin["driver_patch"] = "tools/current_writer.patch"
            return origin
        origin = {**calls.ORIGIN, "binding": self.guest, "binding_index": self.binding_index,
                  "chain": certified.CHAIN, "issuer": certified.ISSUER, "image": self.environment}
        origin["binding_revision"] = origin.pop("unit_revision")
        if self.exporter_revision is not None:
            # A deployed binding can also be driven by a native typed mode
            # of the Rust example, independently of the admission corpus.
            origin["example"] = " ".join(("makoto_certified_world_execution", *self.oracle_args))
            origin["example_revision"] = self.exporter_revision
            del origin["driver_patch"]
            if self.single_call is not None:
                origin["binding"] = self.single_call.guest
        return origin

    @property
    def files(self):
        # Store each full World and certified carrier once, after checking
        # the following Rust opening and parent are byte-for-byte identical.
        return (
            *((f"{self.guest}.ko",) if self.source is not None else ()),
            f"{self.guest}.to", *deployment.INPUTS, *calls.REFERENCE, *calls.DEPLOYMENT,
            *(f"fresh-height-{h}/{name}" for h in self.expected
              for name in (*calls.PROPOSAL, *calls.REFERENCE) if name != "opening.nrt"),
            *(f"fresh-height-{h}/gas-{i}.txt" for h in self.expected for i in range(1, self.count(h))),
            *(name for call in self.invocations
              if self.record is not None and self.review is None and self.batch_size is None
              for name in call.records),
            *(("state.bare",) if self.state_probe == "present" or self.seeded_writer or self.deletes_group or self.group_seed else ()),
            *(("schema.nrt",) if self.schema is not None else ()),
            *(f"fresh-height-3/{name}.{ext}" for name in self.denied for ext in ("nrt", "txt", "hash")),
            *(f"fresh-height-{h}/closing-state.bare" for h, call in enumerate(self.invocations, 3)
              if call.publishes_record),
            result.AMX, "genesis.wire", f"{self.heights[-1]}.wire",
            *(f"{self.guest}/{h}/{name}" for h in self.heights for name in self.observations(h)),
        )

    def unpack(self, data):
        return calls.unpack(data, self.files, origin=self.origin)


def schema(names, leaf):
    """Give every named parameter the same scalar type."""
    return schema_fields((name, leaf) for name in names)


def schema_fields(parameters):
    """Construct a nominal schema from (name, scalar type) pairs in declaration order."""
    header = bytes.fromhex("4e5254300000c87966a4103ad5d1ce81ead2de65b1ed00")
    fields = []
    for name, leaf in parameters:
        node = u32(5) + compact(u32(leaf))
        fields.append(compact(compact(name), compact(u64(1) + compact(node))))
    return reframe(header, compact(u64(len(fields)) + compact(*fields)), flags=2)


def record(schema_frame, atoms, variant):
    header = bytes.fromhex("4e525430000087eabd05a0dae4719e421ca815f3444900")
    digest = bytearray(calls.iroha_hash(b"KOTODAMA_ENTRYPOINT_ARGUMENT_SCHEMA_V1\0" + schema_frame))
    if variant == "wrong-schema":
        digest[0] ^= 1
    return reframe(header, compact(bytes(digest), u64(len(atoms)) + compact(*atoms)), flags=2)


def export(args, work, program, scenario):
    if args.fixtures:
        return args.fixtures
    folder = work / "rust"
    folder.mkdir()
    env = os.environ.copy()
    for key in ("C10_SIGNED_IMAGE", "C10_BOOL_IMAGE", "C10_INT_IMAGE", "C10_MATH_IMAGE"):
        env.pop(key, None)
    if scenario.environment is not None:
        source = work / f"{scenario.guest}.to"
        source.write_bytes(program)
        env[scenario.environment] = str(source)
    subprocess.run([args.oracle.resolve(strict=True), folder, *scenario.oracle_args],
                   check=True, env=env, timeout=1200)
    return folder


def load_rust(root, program, scenario):
    files = deployment.opening_files(root)
    for name in calls.DEPLOYMENT:
        files[name] = (root / f"2.{name}").read_bytes()
    if scenario.source is not None:
        files[f"{scenario.guest}.ko"] = scenario.source
    # A Rust-assembled guest has no external compiler binding. Its image
    # is pinned separately and verified against the signed deployment.
    files[f"{scenario.guest}.to"] = byte_vector(files["code.bare"]) if program is None else program
    for name in (result.AMX, "genesis.wire"):
        files[name] = (root / name).read_bytes()
    prior = None
    for h in scenario.heights:
        folder = root if h == 2 else root / f"fresh-height-{h}"
        if prior is not None:
            if ((prior / "closing.nrt").read_bytes() != (folder / "opening.nrt").read_bytes()
                    or (prior / f"{h - 1}.wire").read_bytes() != (folder / "parent.wire").read_bytes()
                    or (folder / "genesis.wire").read_bytes() != files["genesis.wire"]):
                raise AssertionError(f"discontinuous Rust history before height {h}")
        # Some Rust builds export the applied root from the next committed
        # header, others include the full post-publication snapshot as well.
        applied = folder / "applied.nrt"
        if applied.exists() and applied.read_bytes() != (folder / "closing.nrt").read_bytes():
            raise AssertionError(f"Rust publication changed the World at height {h}")
        for name in scenario.observations(h):
            files[f"{scenario.guest}/{h}/{name}"] = (folder / name).read_bytes()
        prior = folder
    tip = f"{scenario.heights[-1]}.wire"
    files[tip] = (prior / tip).read_bytes()
    if scenario.state_names:
        group_originals(root, files, scenario)
    if scenario.seeded_writer:
        key = value_hash(state_path(files, scenario, b"balance")).hex()
        files["state.bare"] = (root / f"1.state-{key}.bare").read_bytes()
    for name in scenario.files:
        if name not in files:
            files[name] = (root / name).read_bytes()
    # The optional dev-tools publication diff is diagnostic. Preserve the
    # authenticated applied root and all execution observations.
    for h in scenario.heights:
        name = "manifest.json" if h == 2 else f"fresh-height-{h}/manifest.json"
        manifest = json.loads(files[name])
        next_root = root / f"{h}.applied"
        if next_root.is_file():
            applied = next_root.read_text().strip()
            if applied != manifest["closing_root"] or applied != manifest.setdefault("applied_root", applied):
                raise AssertionError(f"next Rust header disagrees with the closing World at height {h}")
        if manifest.pop("publication_changes", []):
            raise AssertionError(f"unexpected post-execution change in {name}")
        files[name] = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    return files


def arguments(files, cases, scenario):
    if scenario.schema is not None and files["schema.nrt"] != scenario.schema:
        raise AssertionError("Rust schema differs from the declared parameters")
    if scenario.record is not None:
        target, code, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest=scenario.guest)
    args = {}
    for height, call in enumerate(scenario.invocations, 3):
        _, proposal, _ = calls.block_parts(cases[height][1]["block.nrt"])
        bodies = calls.transaction_bodies(proposal, scenario.count(height))
        values = calls.per_transaction(call.value) if scenario.record else (None,) * len(bodies)
        typed_batch = scenario.batch_size is not None and scenario.record is not None
        if typed_batch:
            values = (values,)  # A single signature, with the arguments embedded in its items.
        records = []
        for i, (body, limit, value) in enumerate(zip(bodies, calls.per_transaction(call.limit), values, strict=True)):
            metadata = scenario.review(target, code, value) if scenario.review else bytes(8)
            if body[7:] != [metadata, b"\0"] or not body[6].endswith(b"\1\x08" + u64(limit)):
                raise AssertionError(f"wrong signed {scenario.guest} metadata or gas limit at {height}/{i}")
            if scenario.record is None:
                records.append(b"\0")
                continue
            if typed_batch:
                argument = tuple(b"\1" + compact(vector(scenario.record(item, None))) for item in value)
            else:
                canonical = scenario.record(value, None)
                argument = b"\1" + compact(vector(canonical))
                if scenario.review is None and (len(call.records) != len(bodies) or files[call.records[i]] != canonical):
                    raise AssertionError(f"wrong Rust {scenario.guest} record at {height}/{i}")
            if body[3] != deployment.signed_call(target, code, argument, scenario.batch_size):
                raise AssertionError(f"wrong signed {scenario.guest} executable at {height}/{i}")
            records.append(argument)
        args[height] = records[0] if len(records) == 1 and not typed_batch else tuple(records)
    return args


def rejected(files, cases, scenario):
    """Require signed Rust siblings to change only the stated argument or budget."""
    target, code, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest=scenario.guest)
    _, baseline, header = calls.block_parts(cases[3][1]["block.nrt"])
    for name, digest in scenario.denied.items():
        prefix = f"fresh-height-3/{name}"
        wire, tx_hash, verdict = (files[f"{prefix}.{ext}"] for ext in ("nrt", "hash", "txt"))
        _, proposal, candidate = calls.block_parts(wire)
        expected = calls.transaction_body(baseline)
        if name == "short-cap":
            expected[6] = expected[6][:-8] + u64(scenario.minimum - 1)
            reason = "invalid contract argument record: out of gas"
        else:
            if name == "missing-record":
                args = b"\0"
                reason = "parameterized entrypoint requires an argument record"
            else:
                args = b"\1" + compact(vector(scenario.record(scenario.invocations[0].value, name)))
                reason = "invalid contract argument record: instruction decode error"
            expected[3] = u32(1) + compact(compact(target, code, compact(b"run"), args))
        outcome = f'Err(Baseline(Validation(NotPermitted("{reason}")))) receipt=None'
        if (hashlib.sha256(wire).hexdigest() != digest or verdict.decode().strip() != outcome
                or len(tx_hash) != 32 or proposal[7].count(tx_hash) != 1
                or calls.transaction_body(proposal) != expected
                or any(candidate[i] != header[i] for i in range(len(header)) if i not in (2, 10))):
            raise AssertionError(f"{name} does not match the signed Rust refusal")
        yield name, wire


def balance_record(value):
    # Canonical KRV1 with one Boolean atom and its nominal Bool schema hash.
    header = bytes.fromhex("4e52543000001874b9c5a52de43e37b44335a3c97d3b00")
    schema = bytes.fromhex("d3c36c4531f0c49490af39a681417518feaf1dfab186c2f447558af8ee94c515")
    payload = b"KRV1" + schema + b"\1\0\1" + bytes([value])
    return vector(reframe(header, vector(payload), flags=0))


def bytes_record(value):
    """Frame a single KRV1 Bytes atom with its canonical Blob envelope."""
    header = bytes.fromhex("4e52543000001874b9c5a52de43e37b44335a3c97d3b00")
    schema = bytes.fromhex("14d29de3b44bd455ecd8213a3bb51f0d3cbfce00f32c60eb81de626667c0aae5")
    blob = b"\0\6\1" + len(value).to_bytes(4, "big") + value + calls.iroha_hash(value)
    payload = b"KRV1" + schema + b"\1\0\2" + u32(len(blob)) + blob
    return vector(reframe(header, vector(payload), flags=0))


def state_path(files, scenario, name):
    target, _, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest=scenario.guest)
    address, = fields(target, 0, len(target), 1)
    return compact(b"sc/" + calls.iroha_hash(address).hex().encode() + b"/" + name)


def state_literal(image, index):
    """Return the KRV1 record from a Blob literal in the pinned deployment."""
    table = image.index(b"LTLB")
    count = int.from_bytes(image[table + 4:table + 8], "little")
    if not 0 < index < count:
        raise AssertionError("missing signed state literal")
    offset = table + 16 + index * 8
    start = table + int.from_bytes(image[offset:offset + 8], "little")
    if image[start:start + 3] != b"\x00\x09\x01":
        raise AssertionError("unexpected state literal type or version")
    size = int.from_bytes(image[start + 3:start + 7], "big")
    payload = image[start + 7:start + 7 + size]
    if len(payload) != size or not payload.startswith(b"NRT0"):
        raise AssertionError("invalid signed state literal")
    return vector(payload)


def group_originals(root, files, scenario):
    """Combine only the signed keys, in physical path order, for the local peer."""
    def collect(folder, prefix, names):
        keys = [value_hash(state_path(files, scenario, n)).hex() for n in sorted(names)]
        return b"".join((folder / f"{prefix}-{key}.bare").read_bytes() for key in keys)

    if scenario.deletes_group or scenario.group_seed:
        files["state.bare"] = collect(root, "1.state", scenario.state_names)
    for h, call in enumerate(scenario.invocations, 3):
        if call.publishes_record:
            folder = f"fresh-height-{h}"
            files[f"{folder}/closing-state.bare"] = collect(root / folder, "closing-state", scenario.live_group)


def group_inputs(files, cases, scenario):
    """Reconstruct the Rust group's KRV1 bytes and World claims independently."""
    mode, *arguments = scenario.typed_args
    limit = int(arguments[0]) if mode in ("items", "items-get", "batch-items") else 4096
    names = scenario.state_names
    table = "world.smart_contract_state"
    keys = {name: value_hash(state_path(files, scenario, name)).hex() for name in names}
    if len(set(keys.values())) != len(names):
        raise AssertionError("duplicate physical key in group")
    values = ({name: balance_record(i == 0) for i, name in enumerate(names)}
              if scenario.deletes_group else {})
    if scenario.group_seed:
        values = dict(zip(names, scenario.group_seed, strict=True))

    def packed():
        return b"".join(values[k] for k in sorted(values))

    def verify_world(wire):
        rows = world_rows(wire)
        expected = {}
        for name, key in keys.items():
            expected[key] = value_hash(values[name]).hex() if name in values else None
            if rows.get((table, key)) != expected[key]:
                raise AssertionError(f"wrong group state for {name!r}")
        return expected

    if values and files["state.bare"] != packed():
        raise AssertionError("wrong seeded group originals")
    for h, (manifest, inputs) in cases.items():
        policy = inputs["parameters.bare"]
        contracts = fields(policy, 0, len(policy), 6)[4]
        if fields(contracts, 0, len(contracts), 5)[3:] != [u64(limit), u64(8 << 20)]:
            raise AssertionError("wrong output limits for group")
        before = verify_world(inputs["opening.nrt"])
        if h > 2 and not scenario.range_reader:
            if values:
                inputs["state.bare"] = packed()
            call = scenario.invocations[h - 3]
            if 1 in calls.per_transaction(call.decision):
                if scenario.deletes_group:
                    values = {name: values[name] for name in scenario.live_group}
                elif call.closing_literal is not None:
                    literal = state_literal(files[f"{scenario.guest}.to"], call.closing_literal)
                    if mode == "multi-large-set" and literal != bytes_record(b"*" * 1024):
                        raise AssertionError("unexpected large insertion literal")
                    values = {name: literal for name in scenario.live_group}
                elif mode not in ("multi-fee-read", "multi-large-open"):
                    values = {name: balance_record(h == 3) for name in names}
            if values:
                original = files[f"fresh-height-{h}/closing-state.bare"]
                if original != packed():
                    raise AssertionError("wrong grouped publication")
                inputs["closing-state.bare"] = original
        after = verify_world(inputs["closing.nrt"])
        expected = [{"field": table, "key": k, "before": before[k], "after": after[k]}
                    for k in sorted(before) if before[k] != after[k]]
        if [c for c in manifest["execution_changes"] if c["field"] == table] != expected:
            raise AssertionError(f"unexpected grouped changes at height {h}")


def state_inputs(files, cases, scenario):
    if scenario.state_names:
        return group_inputs(files, cases, scenario)
    limits = {"output-short": 226, "output-exact": 227, "output-above": 228,
              "ledger-mixed-bytes": 1013, "ledger-transfer-bytes": 531, "ledger-pair-bytes": 836,
              "ledger-mint-bytes": 467, "ledger-burn-bytes": 467,
              "ledger-mint-pair-bytes": 708, "ledger-burn-pair-bytes": 708}
    key = b"pkdeploy_verified_lane_relay_shadow" if scenario.state_probe == "reserved" else b"balance"
    if scenario.typed_args == ("native",):
        key = b"multisig"
    location = "world.smart_contract_state", value_hash(state_path(files, scenario, key)).hex()
    value = files.get("state.bare")
    if (scenario.state_probe == "present" or scenario.seeded_writer) and value != balance_record(True):
        raise AssertionError("wrong Boolean state opening")
    for h, (manifest, inputs) in cases.items():
        policy = inputs["parameters.bare"]
        contracts = fields(policy, 0, len(policy), 6)[4]
        limit = fields(contracts, 0, len(contracts), 5)[4]
        if limit != u64(limits.get(scenario.state_probe, 8 << 20)):
            raise AssertionError(f"height {h} has the wrong contract output capacity")
        before = value_hash(value).hex() if value is not None else None
        if h > 2:
            if value is not None:
                inputs["state.bare"] = value
            call = scenario.invocations[h - 3]
            if call.publishes_record:
                closed = files[f"fresh-height-{h}/closing-state.bare"]
                expected = (balance_record(call.closing_balance) if call.closing_literal is None
                            else state_literal(files[f"{scenario.guest}.to"], call.closing_literal))
                if closed != expected:
                    raise AssertionError(f"height {h} has the wrong published {scenario.state_type} record")
                inputs["closing-state.bare"] = value = closed
            elif scenario.seeded_writer:
                # The Rust remove-gas driver checks the opening value after
                # every failure. Verify its hash against the closing World too.
                if manifest["decisions"] == [1]:
                    value = None
                else:
                    inputs["closing-state.bare"] = value
        after = value_hash(value).hex() if value is not None else None
        for name, expected in (("opening.nrt", before), ("closing.nrt", after)):
            if world_rows(inputs[name]).get(location) != expected:
                raise AssertionError(f"height {h} {name} differs from the expected balance entry")
        changes = [row for row in manifest["execution_changes"] if row["field"] == location[0]]
        expected = [] if before == after else [
            {"field": location[0], "key": location[1], "before": before, "after": after}
        ]
        if changes != expected:
            raise AssertionError(f"unexpected state effects at height {h}")


def state_refusals(files, scenario, cases, refuse, *, heights=None):
    balance = value_hash(state_path(files, scenario, b"balance"))
    sibling = value_hash(state_path(files, scenario, b"balance_extra"))
    for height in scenario.expected if heights is None else heights:
        if scenario.typed_args:
            inventory = cases[height][1]["contract-keys.bare"]
            count = int.from_bytes(inventory[:8], "little")
            names = fields(inventory, 8, len(inventory), count)
            if scenario.range_reader and scenario.group_seed:
                # Each map position and the lexical neighbour participate
                # in the authenticated range. None can be omitted.
                for name in scenario.state_names:
                    original = state_path(files, scenario, name)
                    if original not in names:
                        raise AssertionError("missing signed map key")
                    rows = [key for key in names if key != original]
                    refuse("missing map position", source_height=height,
                           changes={"contract-keys.bare": u64(len(rows)) + compact(*rows)})
            if scenario.seeded_writer:
                # Keep the exact balance, dropping only a lexical neighbour.
                near = state_path(files, scenario, b"balance_extra")
                if near not in names:
                    raise AssertionError("missing signed lexical neighbour")
                short = [key for key in names if key != near]
            else:
                short = names[:-1]
            for label, rows in (("incomplete", short), ("unordered", list(reversed(names))),
                                ("duplicate", [names[0], *names[:-1]])):
                altered = u64(len(rows)) + compact(*rows)
                refuse(f"{label} physical inventory", source_height=height,
                       changes={"contract-keys.bare": altered})
        correct = cases[height][1].get("state.bare")
        if correct is None:
            continue
        wrong = balance_record(correct != balance_record(True))
        for label, replacement in (("wrong", wrong), ("missing", None), ("truncated", correct[:-1]),
                                   ("trailing byte", correct + b"\0")):
            refuse(f"{label} balance", source_height=height, changes={"state.bare": replacement},
                   expected=(12,) if replacement is None else (19,))
        if scenario.state_names:
            if scenario.typed_args == ("map-write",):
                # Moving the value to the other legal map index must fail.
                opening = cases[height][1]["opening.nrt"]
                off, on = (value_hash(state_path(files, scenario, n)) for n in scenario.state_names)
                if opening[40:].count(on) != 1 or off in opening[40:]:
                    raise AssertionError("unexpected map key inventory")
                altered = reframe(opening, opening[40:].replace(on, off))
                refuse("swapped map key", source_height=height, changes={"opening.nrt": altered})
                refuse("extra map original", source_height=height, changes={"state.bare": correct * 2})
            # More than one row can have the same value hash. Change just
            # the last original and retain the signed World and other rows.
            refuse("altered last original", source_height=height,
                   changes={"state.bare": correct[:-1] + bytes([correct[-1] ^ 1])})
            continue
        opening = cases[height][1]["opening.nrt"]
        # Keep the supplied root fixed. The sibling key sorts in the same
        # position. The alternate value is a complete, valid Boolean record.
        for label, old, new in (("sibling key", balance, sibling),
                                ("wrong value hash", value_hash(correct), value_hash(wrong))):
            if opening[40:].count(old) != 1:
                raise AssertionError(f"cannot isolate {label} in the opening")
            changed = reframe(opening, opening[40:].replace(old, new))
            refuse(label, source_height=height, changes={"opening.nrt": changed})


def damaged_batch(wire, count, *, transaction=0, signed_count=1):
    """Alter the signed count or last selector, keeping all outer lengths and CRC valid."""
    block, proposal, _ = calls.block_parts(wire)
    executable = calls.transaction_bodies(proposal, signed_count)[transaction][3]
    items, = fields(executable, 4, len(executable), 1)
    rows = fields(items, 8, len(items), count)
    if (executable[:4] != u32(4) or items[:8] != u64(count)
            or rows[-1].count(compact(b"run")) != 1 or block[1].count(executable) != 1):
        raise AssertionError("cannot isolate the signed batch")
    other = rows[-1].replace(compact(b"run"), compact(b"set"))
    for label, changed in (("wrong batch count", u64(count - 1) + items[8:]),
                           ("altered last call", u64(count) + compact(*rows[:-1], other))):
        altered = block[1].replace(executable, u32(4) + compact(changed))
        yield label, wire[:1] + reframe(wire[1:], compact(block[0], altered, *block[2:]))


def check_block_evidence(row, evidence, pc, tag, fault_kind):
    """Ensure a valid neighbouring observation cannot stand in for a paid rejection."""
    label, manifest, inputs, raw, _ = row

    def require_difference(kind, verify, *args, **options):
        try:
            verify(*args, **options)
        except AssertionError:
            return
        raise AssertionError(f"{label} accepted {kind}")

    decisions = [1] * len(manifest["decisions"])
    if decisions != manifest["decisions"]:
        require_difference("missing paid rejection", outputs.verify, {**manifest, "decisions": decisions},
                           inputs, raw, fault_pc=pc)
    count = len(decisions)
    for i in range(count):
        j = (i + 1) % count
        for kind in ("input", "receipt", "output"):
            key = f"{kind}-{i}.bare"
            changed = {**raw, key: raw[f"{kind}-{j}.bare"]}
            require_difference(key, outputs.verify, manifest, inputs, changed,
                               fault_pc=pc, numeric_tag=tag, fault_kind=fault_kind)
        for name, other in zip(result.fast_files(i), result.fast_files(j), strict=True):
            changed = {**evidence, f"{label}/{name}": evidence[f"{label}/{other}"]}
            require_difference(name, result.controls, row, changed)


def validate(files, scenario):
    # Store each complete World once. Fresh import verifies the exact chain
    # before discarding the duplicate opening bytes.
    originals = dict(files)
    for h in scenario.expected:
        previous = "" if h == 3 else f"fresh-height-{h - 1}/"
        originals[f"fresh-height-{h}/opening.nrt"] = files[f"{previous}closing.nrt"]
    cases = {2: (deployment.verify(originals, **scenario.profile), originals),
             **calls.captures(originals, scenario.expected, batch_size=scenario.batch_size, **scenario.profile)}
    if scenario.state_probe is not None:
        state_inputs(files, cases, scenario)
    rows = []
    previous = None
    evidence = dict(files)
    for h in scenario.heights:
        label = f"{scenario.guest}/{h}"
        manifest, inputs = cases[h]
        raw = {name: files[f"{label}/{name}"] for name in outputs.output_files(scenario.count(h))}
        decisions = manifest["decisions"]
        tag = scenario.numeric_tag if 183 in decisions else None
        kind = scenario.fault_kind if 183 in decisions else None
        site = scenario.invocations[h - 3].fault_pc if h > 2 else None
        pc = scenario.fault_pc if site is None else site
        tip, execution = outputs.verify(manifest, inputs, raw, fault_pc=pc,
                                        numeric_tag=tag, fault_kind=kind)
        if any(d in (180, 182, 183) for d in decisions):
            # Independently reconstruct a different rejection with the same
            # input, charge and signature. A control-flow diagnostic has no PC.
            changes = []
            if kind != "control-flow":
                # Change one source at a time. A later trap must not
                # hide an earlier source's fault in the same block.
                sites = pc if isinstance(pc, tuple) else (pc,) * len(decisions)
                for i, decision in enumerate(decisions):
                    if decision in (180, 182, 183):
                        altered = sites[:i] + (sites[i] ^ 4,) + sites[i + 1:]
                        changes.append((manifest, altered, tag, kind))
            untyped = [180 if d in (182, 183) else d for d in decisions]
            if untyped != decisions:
                changes.append(({**manifest, "decisions": untyped}, pc, None, None))
            if tag is not None:
                changes.extend(((manifest, pc, None, None), (manifest, pc, 2 if tag == 1 else 1, None)))
            if kind is not None:
                other = "decode" if kind == "assertion" else "assertion"
                changes.extend(((manifest, pc, None, other), (manifest, pc, 1, None)))
            for candidate, offset, numeric, reason in changes:
                try:
                    outputs.verify(candidate, inputs, raw, fault_pc=offset,
                                   numeric_tag=numeric, fault_kind=reason)
                except AssertionError:
                    continue
                raise AssertionError(f"{label} accepted an altered rejection")
        opening = json.loads(inputs["opening.json"])
        if previous and previous != (opening["parent_hash"], opening["parent_result"]):
            raise AssertionError(f"wrong certified predecessor at height {h}")
        previous = tip, manifest["result"]
        wire = files[f"{h}.wire"] if h == scenario.heights[-1] else cases[h + 1][1]["parent.wire"]
        evidence[f"{label}/preimage.bin"] = Block(wire).preimage
        row = label, manifest, inputs, raw, execution
        result.controls(row, evidence)
        if scenario.count(h) > 1:
            check_block_evidence(row, evidence, pc, tag, kind)
        rows.append(row)
    return cases, rows, evidence


def check(peer, verifier, files, work, scenario):
    cases, rows, evidence = validate(files, scenario)
    args = arguments(files, cases, scenario)
    negatives = list(rejected(files, cases, scenario))
    # Exercise the ordinary execution command without any finality carrier.
    deployment.check(peer, files, work, **scenario.profile)
    deployment.follow(peer, work, files, cases, scenario.expected, args,
                      guest=scenario.guest, batch_size=scenario.batch_size)
    refuse = calls.call_refusals(peer, {h: cases[h] for h in scenario.expected}, work)
    for name, wire in negatives:
        refuse(name, changes={"block.nrt": wire})
    if scenario.check_context is not None:
        scenario.check_context(files, cases, scenario, refuse)
    if scenario.state_probe is not None:
        state_refusals(files, scenario, cases, refuse)
    if scenario.batch_size is not None:
        for h in scenario.expected:
            for name in ("contract-keys.bare", "parameters.bare"):
                refuse(f"missing {name}", source_height=h, changes={name: None}, expected=(12,))
            for label, wire in damaged_batch(cases[h][1]["block.nrt"], scenario.batch_size):
                refuse(label, source_height=h, changes={"block.nrt": wire})

    # Independently verify the carrier chain and obtain each preceding
    # checkpoint via observer replay. Another valid history supplies a
    # real, signed wrong-proposal control.
    tip = f"{scenario.heights[-1]}.wire"
    saved = {"unit/genesis.wire": files["genesis.wire"], f"{scenario.guest}/{tip}": files[tip]}
    histories = certified.certified_history(peer, verifier, work / "chain", scenario.guest,
                                            {scenario.guest: cases}, saved, files, evidence, heights=scenario.heights)
    unit = calls.unpack(calls.BUNDLE.read_bytes())
    alternate = certified.unpack(certified.BUNDLE.read_bytes())
    previous = None
    for row in rows:
        label, manifest, inputs, raw, execution = row
        h = manifest["height"]
        if previous is not None:
            opening = previous.read_bytes()
            if opening != inputs["opening.nrt"]:
                raise AssertionError(f"{label} does not extend the certified Makoto publication")
            extended = deployment.from_publication(previous.parent, inputs, rows[h - 3][2])
            row = label, manifest, {**extended, "opening.nrt": opening}, raw, execution
        if scenario.count(h) > 1:
            # Check indexed publication in both standalone modes as well
            # as with the current certificate and its trusted predecessor.
            outputs.check(peer, work / "outputs", *row)
            extra, lines = result.controls(row, evidence)
            outputs.check(peer, work / "result", *row, extra_inputs=extra, result_lines=lines)
        if h == 3 and scenario.single_call is not None:
            # A valid QC with the same parent, image and output limits
            # must never authorize another signed proposal.
            single = scenario.single_call
            sibling = single.unpack(single.bundle.read_bytes())
            if sibling["fresh-height-3/parent.wire"] != inputs["parent.wire"]:
                raise AssertionError("signed proposals do not share the same deployment")
            other = sibling["fresh-height-4/parent.wire"]
        elif h > 5:
            # A signed predecessor has a valid certificate for a different
            # proposal. The long scan-gas history extends past the controls.
            other = cases[h][1]["parent.wire"]
        elif h == 5:
            # The Unit history ends at four. Use a fifth block signed
            # for a different C10 proposal as this negative control.
            from check_current_state_write import SCENARIOS as writers
            guest = writers["clear" if scenario.state_probe == "write" else "write"]
            other = guest.unpack(guest.bundle.read_bytes())[f"{h}.wire"]
        else:
            other = alternate["unit/4.wire"] if h == 4 else unit[f"fresh-height-{h + 1}/parent.wire"]
        certified.check(peer, work, row, evidence, histories, other_wire=other)
        previous = work / label / "published/instruction-world.nrt"
    detail = f" including {len(negatives)} signed Rust siblings" if negatives else ""
    print(f"Matched {scenario.guest} through height {scenario.heights[-1]}, "
          f"including signed carriers, complete Worlds, receipts and results. "
          f"Refused {refuse.count} altered calls{detail}.")


def run(description, scenario, binding_path=None, image=None, *, scenarios=None, checker=check, loader=load_rust):
    parser = argparse.ArgumentParser(description=description, formatter_class=argparse.RawDescriptionHelpFormatter)
    if scenarios:
        parser.add_argument("--case", choices=tuple(scenarios), default=next(iter(scenarios)),
                            help="signed history to compare (default %(default)s)")
    parser.add_argument("--peer", type=Path, default=calls.ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--rust-verifier", type=Path, help="first_release_receipts Rust verifier")
    if image is not None:
        parser.add_argument("--bindings", type=Path, default=binding_path, help="signed admission corpus")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--recorded", action="store_true", help="use the recorded signed Rust export")
    source.add_argument("--fixtures", type=Path, help="fresh Rust export directory")
    source.add_argument("--oracle", type=Path, help="Rust makoto_certified_world_execution executable")
    parser.add_argument("--regenerate", action="store_true", help="record a successful fresh comparison")
    args = parser.parse_args()
    if scenarios:
        scenario = scenarios[args.case]
    if args.recorded and args.regenerate:
        parser.error("--regenerate requires --fixtures or --oracle")
    program = image(args.bindings) if image is not None else None
    peer = args.peer.resolve(strict=True)
    verifier = args.rust_verifier.resolve(strict=True) if args.rust_verifier else None
    with tempfile.TemporaryDirectory(prefix=f"makoto-current-{scenario.guest}-") as tmp:
        work = Path(tmp)
        if args.recorded:
            files = scenario.unpack(scenario.bundle.read_bytes())
            if program is not None and files[f"{scenario.guest}.to"] != program:
                raise AssertionError("signed binding differs from the deployed image")
        else:
            files = loader(export(args, work, program, scenario), program, scenario)
        checker(peer, verifier, files, work, scenario)
        if args.regenerate:
            data = calls.pack(files, scenario.files, origin=scenario.origin)
            if scenario.unpack(data) != files:
                raise AssertionError("archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=scenario.bundle.parent) as staging:
                target = Path(staging) / scenario.bundle.name
                target.write_bytes(data)
                target.replace(scenario.bundle)
        elif not args.recorded and scenario.unpack(scenario.bundle.read_bytes()) != files:
            raise AssertionError("recorded contract evidence differs from Rust")
