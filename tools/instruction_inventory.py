"""Generate or check the ordinary validator's instruction and trigger coverage."""

import argparse
from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PEER = ROOT / "bins/iroha3_peer/src"
MODEL = ROOT / "libraries/iroha_data_model/src"
CORE = ROOT / "libraries/iroha_core/src"
OUTPUT = ROOT / "docs/INSTRUCTIONS.md"


def registry(model):
    source = (model / "isi/registry/wire_ids.rs").read_text()
    body = source.split("const ALL: &[BuiltInWireId] = &[", 1)[1].split("\n];", 1)[0]
    entries = {}
    for line in body.splitlines():
        line = line.partition("//")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r'(?:built_in|governance)_wire_id!\((.+?) => "([^"]+)"[^)]*\),', line)
        if not match or match[2] in entries:
            raise ValueError(f"Unknown or duplicate registry entry {line}")
        entries[match[2]] = match[1].split("::")[-1]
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


def typed_ids():
    # Read the actual six-word directory emitted by typed_payload/table.py.
    # A table that is present but disconnected from block admission counts for nothing.
    if "block_wire::finish_typed(" not in (PEER / "round_block.mkt").read_text():
        return set()
    source = (MODEL / "schema_table.mkt").read_text()

    def array(name):
        literal = source.split(f"const {name}:", 1)[1].split("= [", 1)[1].split("];", 1)[0]
        return [int(x.strip(), 0) for x in literal.split(",") if x.strip()]

    words, data = array("WORDS"), bytes(array("BYTES"))
    size, start, count = words[:3]
    if size != len(words) or start + 6 * count != size:
        raise ValueError("Unexpected typed instruction directory")
    names = set()
    for i in range(start, size, 6):
        offset, length = words[i:i + 2]
        names.add(data[offset:offset + length].decode())
    if len(names) != count:
        raise ValueError("Duplicate typed instruction")
    return names


def compared(entries, rust):
    # Join each supported subset to its decoder, execution call and comparison.
    # Wire IDs come from length-prefixed literals in the decoders. A new such
    # literal must have an explicit disposition, even if it is genesis-only.
    effects = PEER / "transfer_effects.mkt"
    assets = "check_separate_assets.py"
    accounts = "check_account_execution.py"
    resource_cases = {
        "domain-reserved", "domain-permission", "domain-rollback", "domain-delete",
        "domain-gone", "account-absent", "account-create", "account-permission",
        "account-rollback", "account-delete", "account-recreate",
        "funded-rollback", "funded-delete", "funded-recreate",
    }
    resource_oracle = (
        rust / "crates/iroha_core/examples/makoto_world_support/separate_assets.rs"
    ).read_text()
    resource_checker = (ROOT / "tools" / assets).read_text()
    if not all(f'"{case}"' in resource_checker and f'"{case}"' in resource_oracle
               for case in resource_cases):
        raise ValueError("Missing certified domain or account lifecycle cases")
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


def render(rust):
    model = rust / "crates/iroha_data_model/src"
    entries = registry(model)
    executed = compared(entries, rust)
    typed = typed_ids()
    if typed and typed != entries.keys():
        raise ValueError(f"Rust and active decoder differ {sorted(typed ^ entries.keys())}")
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
    for wire, target in sorted(entries.items()):
        status = "Executes" if wire in executed else "Decoded only" if wire in typed else "Refused"
        counts[status] += 1
        evidence = ", ".join(executed.get(wire, []))
        rows.append(f"| `{wire}` | `{target}` | {status} | {evidence} |")
    lines = [
        "# Ordinary validator instruction coverage", "",
        "Regenerate with `python3 tools/instruction_inventory.py RUST_TREE`. "
        "Append `--check` to verify this file against both checkouts.", "",
        f"Rust registers {len(entries)} instruction wire IDs. "
        f"Makoto executes compared cases for {counts['Executes']}, decodes only "
        f"{counts['Decoded only']} and refuses {counts['Refused']}.", "",
        "Each row reports the most advanced supported path. Follow the comparison "
        "for the exact transaction shapes, permissions and rejection cases. Other "
        "variants of the same box can still stop publication. Decoded only means "
        "the active block decoder has a typed entry and ordinary execution stops. "
        "Refused means this path lacks even that coverage. A Rust rejection that "
        "Makoto reproduces in a committed result counts as execution.", "",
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
        "| Wire ID | Rust type | Status | Compared scope |", "| --- | --- | --- | --- |",
        *rows, "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = render(args.rust)
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != text:
            raise SystemExit("Regenerate docs/INSTRUCTIONS.md")
    else:
        OUTPUT.write_text(text)
    print(text.splitlines()[4])


if __name__ == "__main__":
    main()
