"""Generate or check the ordinary validator's instruction and trigger coverage."""

import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PEER = ROOT / "bins/iroha3_peer/src"
MODEL = ROOT / "libraries/iroha_data_model/src"
CORE = ROOT / "libraries/iroha_core/src"
OUTPUT = ROOT / "docs/INSTRUCTIONS.md"
REFERENCE = ROOT / "fixtures/rust-reference.json"
LEGACY = ROOT / "tools/typed_payload/evidence/instructions.tsv"
CURRENT = ROOT / "fixtures/typed_payload/instructions.tsv"
RUST_MODEL = Path("crates/iroha_data_model/src")
RESOURCE_ORACLE = Path("crates/iroha_core/examples/makoto_world_support/separate_assets.rs")
RESOURCE_COMMIT = "84f03f342b74cefaa728178964aa3274a98acd2a"
RESOURCE_SHA256 = "43a009a8fae609a62b050477797286943e23cc15993bf376a54db1237e07507b"


def check_reference(rust):
    """Check only the Rust sources read here, including the trigger definitions."""
    reference = json.loads(REFERENCE.read_text())
    model_files = (
        "isi/registry/wire_ids.rs", "events/mod.rs", "events/data/filters.rs",
        "events/pipeline.rs", "events/time.rs", "ivm_c10/events.rs",
    )
    for path in [RESOURCE_ORACLE, *(RUST_MODEL / name for name in model_files)]:
        digest = hashlib.sha256((rust / path).read_bytes()).hexdigest()
        if reference["files"][path.as_posix()] != digest:
            raise ValueError(f"{path} differs from Rust {reference['revision']}")
    return reference["revision"]


def registry(model):
    source = (model / "isi/registry/wire_ids.rs").read_text()
    body = source.split("const ALL: &[BuiltInWireId] = &[", 1)[1].split("\n];", 1)[0]
    entries = {}
    for line in body.splitlines():
        line = line.partition("//")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r'(?:built_in|governance)_wire_id!\((.+?) => "([^"]+)"([^)]*)\),', line)
        if not match or match[2] in entries:
            raise ValueError(f"Unknown or duplicate registry entry {line}")
        entries[match[2]] = (match[1], "tolerant" if "tolerant" in match[3] else "strict")
    if not entries:
        raise ValueError("Empty instruction registry")
    return entries


def variants(path, name):
    source = path.read_text().split(f"pub enum {name} {{", 1)[1]
    body = re.split(r"(?m)^ *}", source, maxsplit=1)[0]
    result = []
    for line in body.splitlines():
        if not line.strip() or line.strip().startswith(("//", "#")):
            continue
        match = re.fullmatch(r"\s*(\w+)(?:\(.*\))?,", line)
        if not match:
            raise ValueError(f"Check {name} variant {line}")
        result.append(match[1])
    if not result or len(result) != len(set(result)):
        raise ValueError(f"Empty or duplicate variants in {name}")
    return result


def check_trigger_admission():
    """Tie the dispatch status to the empty-table claims in ordinary execution."""
    source = (PEER / "ledger_writes.mkt").read_text()
    body = source.split("fn ordinary_accounts(", 1)[1].split("\n}", 1)[0]
    bindings = dict(re.findall(r'let (\w+) = b"([^"]+)";', body))
    empty = {
        bindings[var]
        for var in re.findall(r"world_snapshot::table_count\(&mut claims, \d+, &(\w+), 0\)", body)
    }
    required = {
        "triggers.data", "triggers.time", "triggers.pipeline", "triggers.by_call",
        "triggers.contracts", "world.c10_triggers",
    }
    if not required <= empty or "|| !ordinary_accounts(" not in source:
        raise ValueError("Review trigger execution coverage after the admission change")


def check_admission():
    # A table disconnected from admission cannot count as a decoder path.
    required = {
        PEER / "cut_wire.mkt": ["round_block::current_header("],
        PEER / "round_block.mkt": ["block_wire::begin_current(", "block_wire::finish_typed("],
        MODEL / "block_wire.mkt": ["block_entries::typed(", "block_entries::typed_current("],
        MODEL / "block_entries.mkt": ["schema_table::payload(", "schema_current::payload("],
        MODEL / "transaction.mkt": ["schema_table::payload(", "schema_current::payload("],
    }
    for path, calls in required.items():
        source = path.read_text()
        for call in calls:
            if call not in source:
                raise ValueError(f"Missing admission call {call} in {path}")


def typed_ids(module, evidence):
    """Verify the generated six-word directory and return its Rust labels and modes."""
    source = (MODEL / module).read_text()

    def array(name):
        literal = source.split(f"const {name}:", 1)[1].split("= [", 1)[1].split("];", 1)[0]
        return [int(x.strip(), 0) for x in literal.split(",") if x.strip()]

    words, data = array("WORDS"), bytes(array("BYTES"))
    size, start, count = words[:3]
    if size != len(words) or start + 6 * count != size:
        raise ValueError("Unexpected typed instruction directory")
    # Check every row of each table against its own evidence, in binary-search order.
    expected = {}
    labels = {}
    for line in evidence.read_text().splitlines():
        wire, mode, _, _, digest, label, align = line.split("\t")
        if wire in expected or mode not in ("strict", "tolerant"):
            raise ValueError(f"Invalid typed instruction evidence for {wire}")
        expected[wire] = (int(align), digest, int(mode == "tolerant"))
        labels[wire] = (label, mode)
    names = []
    for i in range(start, size, 6):
        offset, length, node, align, hash_at, tolerant = words[i:i + 6]
        if offset + length > len(data) or hash_at + 16 > len(data) or not 8 <= node < start:
            raise ValueError("Invalid typed instruction directory offset")
        wire = data[offset:offset + length].decode()
        if expected.get(wire) != (align, data[hash_at:hash_at + 16].hex(), tolerant):
            raise ValueError(f"Directory differs from typed instruction evidence for {wire}")
        names.append(wire)
    if names != sorted(expected):
        raise ValueError("Missing, duplicate or out-of-order typed instruction")
    return labels


def check_resources(checker, rust, historical):
    # Ordered H2-H15 labels from the historical Rust --resources generator.
    resource_cases = (
        "domain-reserved", "domain-permission", "domain-rollback", "domain-delete",
        "domain-gone", "account-absent", "account-create", "account-permission",
        "account-rollback", "account-delete", "account-recreate",
        "funded-rollback", "funded-delete", "funded-recreate",
    )
    profiles = [
        stmt.value for stmt in ast.parse(checker.read_text()).body
        if isinstance(stmt, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "PROFILES" for target in stmt.targets
        )
    ]
    if len(profiles) != 1 or not isinstance(profiles[0], ast.Dict):
        raise ValueError("Missing separate-asset profiles")
    cases = [ast.literal_eval(value) for key, value in zip(profiles[0].keys, profiles[0].values)
             if isinstance(key, ast.Constant) and key.value == "resources"]
    if cases != [resource_cases]:
        raise ValueError("Changed domain or account lifecycle comparison cases")
    current = (rust / RESOURCE_ORACLE).read_text()
    if '"--resources"' in current or any(f'"{case}"' in current for case in resource_cases):
        raise ValueError("Review the restored Rust resource cases before claiming coverage")
    if historical is not None:
        source = (historical / RESOURCE_ORACLE).read_bytes()
        if hashlib.sha256(source).hexdigest() != RESOURCE_SHA256:
            raise ValueError(f"Expected lifecycle generator from Rust {RESOURCE_COMMIT}")
        labels = re.findall(r'publish\(\s*chain,\s*"([^"]+)"', source.decode())
        if tuple(label for label in labels if label in resource_cases) != resource_cases:
            raise ValueError("Historical Rust lifecycle cases differ from the comparison")


def compared(entries, rust, historical=None):
    # Join each supported subset to its decoder, execution call and comparison.
    # Wire IDs come from length-prefixed literals in the decoders. A new such
    # literal must have an explicit disposition, even if it is genesis-only.
    effects = PEER / "transfer_effects.mkt"
    assets = "check_separate_assets.py"
    accounts = "check_account_execution.py"
    check_resources(ROOT / "tools" / assets, rust, historical)
    routes = [
        ("iroha.consensus.threshold-key-lifecycle.apply.v1", MODEL / "beacon_dkg.mkt",
         CORE / "ordinary_results.mkt", "beacon_dkg::lifecycle", "epoch_execution/check.py",
         "Initial threshold key installation"),
        ("iroha.register", MODEL / "account_registration.mkt", effects, "account_changes::register", accounts, "Account creation"),
        ("iroha.register", CORE / "resource_lifecycle.mkt", effects, "account_changes::resource",
         assets, "Initial domain reservation and account creation with metadata"),
        ("iroha.unregister", CORE / "resource_lifecycle.mkt", effects, "account_changes::resource",
         assets, "Initial domain and account removal, including funded accounts"),
        ("iroha.register", CORE / "grant_history.mkt", effects, "account_changes::lifecycle", assets, "Role"),
        ("iroha.unregister", CORE / "grant_history.mkt", effects, "account_changes::lifecycle", assets, "Role"),
        ("iroha.transfer", MODEL / "transfer_input.mkt", effects, "asset_balance::transfer", assets, "Global numeric assets"),
        ("iroha.mint", MODEL / "asset_amount_isi.mkt", effects, "asset_amount_isi::decode", assets, "Numeric assets"),
        ("iroha.burn", MODEL / "asset_amount_isi.mkt", effects, "asset_amount_isi::decode", assets, "Numeric assets"),
        ("iroha.log", MODEL / "asset_amount_isi.mkt", effects, "asset_amount_isi::ordinary_log_gas", "check_log_replay.py", "Ordinary logs"),
    ]
    for wire in ("iroha.set_key_value", "iroha.remove_key_value"):
        routes.append((wire, MODEL / "account_metadata.mkt", effects, "account_changes::set_value", accounts, "Account metadata"))
    for wire in ("iroha.grant", "iroha.revoke"):
        routes.append((wire, CORE / "grant_history.mkt", effects, "grant_history::grant", assets, "Selected permissions and role membership"))
    for name in ("RegisterSmartContractBytes", "RegisterSmartContractCode", "CommitContractDeployment"):
        wire = "iroha.instruction.v1::smart_contract_code::" + name
        routes.append((wire, MODEL / "transfer_input.mkt", PEER / "contract_context.mkt",
                       "transfer_input::deployment", "check_contract_state.py", "Ordered three-instruction deployment"))

    found = {}
    prefix = re.compile(r'b"\\x([0-9a-fA-F]{2})([a-zA-Z_][\w.:/-]*)"')
    for directory in (MODEL, CORE, PEER):
        for path in directory.glob("*.mkt"):
            if path.name.endswith(".spec.mkt"):
                continue
            # Exclude test fixture literals from decoder evidence.
            source = re.sub(r"(?ms)^#\[test\].*?^}", "", path.read_text())
            for size, wire in prefix.findall(source):
                if len(wire) == int(size, 16) and wire in entries:
                    found.setdefault(wire, set()).add(path)
    result = {}
    for wire, decoder, dispatch, call, checker, scope in routes:
        if decoder not in found.get(wire, ()) or call + "(" not in dispatch.read_text():
            raise ValueError(f"Missing decoder or dispatch for {wire} ({scope})")
        if not (ROOT / "tools" / checker).is_file():
            raise ValueError(f"Missing comparison {checker}")
        result.setdefault(wire, []).append(f"[{scope}](../tools/{checker})")
    outstanding = found.keys() - result.keys() - {"iroha.set_parameter", "iroha.instruction.v1::zk::VerifyProof"}
    if outstanding:
        raise ValueError(f"Classify additional decoders {sorted(outstanding)}")
    return result


def render(rust, historical=None):
    revision = check_reference(rust)
    model = rust / RUST_MODEL
    entries = registry(model)
    executed = compared(entries, rust, historical)
    check_admission()
    current = typed_ids("schema_current.mkt", CURRENT)
    legacy = typed_ids("schema_table.mkt", LEGACY)
    if current != entries:
        raise ValueError(f"Rust and current decoder differ {sorted(entries.items() ^ current.items())}")
    if legacy.keys() - entries.keys() or executed.keys() - legacy.keys():
        raise ValueError("Review historical registration and execution coverage")
    modes = Counter(mode for _, mode in entries.values())
    events = model / "events"
    check_trigger_admission()
    kinds = variants(events / "mod.rs", "TriggeringEventType")
    filters = {
        "Data": variants(events / "data/filters.rs", "DataEventFilter"),
        "Pipeline": variants(events / "pipeline.rs", "PipelineEventFilterBox"),
        "Time": variants(events / "time.rs", "ExecutionTime"),
        "ExecuteTrigger": ["By call"],
    }
    if set(kinds) != filters.keys():
        raise ValueError("Review trigger dispatch and filters")
    c10 = model / "ivm_c10/events.rs"
    expected = set(kinds) | {"TriggerCompleted"}
    if (set(variants(events / "mod.rs", "EventFilterBox")) != expected
            or set(variants(c10, "EventFilterBoxC10V1")) != expected
            or variants(c10, "PipelineEventFilterBoxC10V1") != filters["Pipeline"]):
        raise ValueError("Review baseline and C10 trigger filters")
    rows = []
    counts = Counter()
    for wire, (label, _) in sorted(entries.items()):
        target = label.split("::")[-1]
        status = "Earlier comparison" if wire in executed else "Decoded only" if wire in legacy else "Missing"
        counts[status] += 1
        evidence = ", ".join(executed.get(wire, []))
        rows.append(f"| `{wire}` | `{target}` | {status} | {evidence} |")
    lines = [
        "# Ordinary validator instruction coverage", "",
        "Regenerate with `python3 tools/instruction_inventory.py RUST_TREE` at the pinned revision. "
        "Append `--check` to verify this file against both checkouts.", "",
        f"[Rust `{revision[:10]}`](../fixtures/rust-reference.json) registers "
        f"{len(entries)} instruction wire IDs. Current whole-block replay (`wire_profile=2`) "
        f"has [entries](../fixtures/typed_payload/instructions.tsv) for all {len(current)}. "
        f"{modes['strict']} registrations require a typed frame. The other {modes['tolerant']} "
        "allow an opaque carrier. The [differential check](../tools/typed_payload/README.md) "
        "tests decoding and authentication. It establishes no ordinary execution result.", "",
        "The [current supply projection](../tools/check_log_replay.py) independently executes "
        "signed Log, Mint and Burn batches for one Ed25519 issuer holding the full Global "
        "supply. It checks the Nexus fee receipt and computes rollback and fee burn. "
        "The operator supplies the opening values.", "",
        "The [current World comparison](../tools/check_current_world.py) checks 11 signed Global "
        "batches of Log, Mint, Burn and Transfer at height 2. It authenticates the original rows, "
        "compares the entire closing snapshot and verifies the instruction and fee event root. "
        "It covers shared and separate fee assets, rollback and zero mint. It excludes scheduling, "
        "delegation and mints that close an issuance budget.", "",
        f"The [historical decoder](../tools/typed_payload/evidence/instructions.tsv) has "
        f"{len(legacy)} entries. The table below reports historical coverage for the ordinary "
        f"validator. {counts['Earlier comparison']} IDs have earlier execution comparisons, "
        f"{counts['Decoded only']} have decoder entries alone and {counts['Missing']} are "
        "missing from the historical table. Earlier comparisons cover selected cases, "
        "including committed rejections. Other variants can stop publication.", "",
        f"Rust `{revision[:10]}` lacks the `--resources` generator for account and domain "
        "lifecycle cases. To check the archived case labels as well, append "
        f"`--historical-resources PATH` with a Rust checkout at `{RESOURCE_COMMIT}`.", "",
        "Genesis construction, historical receipt verification and contract host "
        "calls have separate entry points. In particular the peer can read genesis "
        "parameters and verify historical proof receipts.", "",
        "## Trigger dispatch", "",
        "Rust keys its trigger registry by `TriggeringEventType`. Baseline and C10 "
        "share the kinds below. Both expose `TriggerCompleted` as an additional event "
        "filter. The ordinary peer requires empty trigger tables before executing "
        "a block. The table reports dispatch separately from decoding a registration "
        "instruction. [Admission checks](../bins/iroha3_peer/src/ledger_writes.mkt)", "",
        "| Registry kind | Filters or timing | Execution |", "| --- | --- | --- |",
        *[f"| {kind} | {', '.join(filters[kind])} | Refused |" for kind in kinds],
        "", "## Instructions", "",
        "| Wire ID | Rust type | Historical status | Historical scope |", "| --- | --- | --- | --- |",
        *rows, "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--historical-resources", type=Path, metavar="PATH",
                        help=f"Also verify the earlier lifecycle generator at {RESOURCE_COMMIT}")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = render(args.rust, args.historical_resources)
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != text:
            raise SystemExit("Regenerate docs/INSTRUCTIONS.md")
    else:
        OUTPUT.write_text(text)
    print(text.splitlines()[4])


if __name__ == "__main__":
    main()
