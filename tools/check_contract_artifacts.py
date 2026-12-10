"""Classify each --contract-artifact capture against the Makoto peer.

usage: python3 tools/check_contract_artifacts.py PEER ARTIFACTS WORK [KIND ...]

ARTIFACTS holds Rust captures made with --contract-artifact KIND or a hint
kind. Prints, per capture and height, matched, the field that differs, the
local refusal exit, or TRAP (exit 101, a signal or a named obligation).
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_contract_state as ccs  # noqa: E402
from check_certified_world import Block, bank_fields  # noqa: E402
from check_instruction_world import run  # noqa: E402

OBLIGATION = re.compile(r"#s\S*(bounds|overflow|div_zero|shift)")


def trap(result):
    return (result.returncode == 101 or result.returncode < 0
            or OBLIGATION.search(result.stderr) is not None or "panicked" in result.stderr)


def outcomes(stdout):
    return [int(line.split()[2]) for line in stdout.splitlines() if line.startswith("outcome ")]


def compare(result, source, height, state):
    """Compare a published peer state with Rust's certified originals; return mismatched fields."""
    fields = bank_fields(state)
    expected = Block((source / f"{height}.wire").read_bytes()).preimage
    mismatched = []
    if fields[9] != (source / "closing.nrt").read_bytes():
        mismatched.append("9 World")
    if fields[12] != (source / "executed.wire").read_bytes():
        mismatched.append("12 executed wire")
    if fields[16] != expected:
        mismatched.append("16 result preimage")
    lines = {parts[0]: parts[1:] for line in result.stdout.splitlines() if (parts := line.split())}
    membership = None
    if "consensus-result" in lines:
        digest = bytes(map(int, lines["consensus-result"][2:])).hex()
        if digest != json.loads((source / "manifest.json").read_text())["result"]:
            mismatched.append("consensus-result digest")
    if "transaction-membership" in lines:
        membership = bytes(map(int, lines["transaction-membership"][1:])).hex()
    return mismatched, membership


def verdict(result, case, source, height, state):
    # Rust's labels are translated to the peer's registry codes; an unknown
    # label raises before any verdict is recorded.
    expected = [ccs.peer_decision(label) for label in case["decisions"]]
    row = {"exit": result.returncode, "peer_outcomes": outcomes(result.stdout),
           "rust_decisions": case["decisions"], "peer_expected": expected,
           "stderr": result.stderr[-400:]}
    if trap(result):
        row["verdict"] = f"TRAP exit {result.returncode}"
        return row, None
    if result.returncode != 0:
        row["verdict"] = f"local refusal exit {result.returncode}"
        return row, None
    mismatched, membership = compare(result, source, height, state)
    if row["peer_outcomes"] and row["peer_outcomes"] != expected:
        mismatched.append("decision code")
    row["verdict"] = "matched" if not mismatched else "mismatch: " + ", ".join(mismatched)
    return row, membership


def classify(peer, fixture, work):
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    inputs = work / "deployment"
    case, _ = ccs.bootstrap(fixture, inputs, work / "genesis.json")
    output = work / "registered"
    output.mkdir()
    first = run(peer, inputs, case, output, mode="execute-block")
    (work / "h2.stdout").write_text(first.stdout)
    (work / "h2.stderr").write_text(first.stderr)
    saved = output / "ordinary-state.nrt"
    h2, membership = verdict(first, case, fixture, 2, saved)
    report = {"kind": fixture.name, "h2": h2}
    source = fixture / "fresh-height-3"
    if not source.exists() or first.returncode != 0 or membership is None:
        return report
    # Every successor run starts a new peer with the proposal, the certified
    # parent wire and the local predecessor bank plus membership.
    follow = work / "successor-3"
    follow.mkdir()
    for name in ("block.nrt", "parent.wire"):
        shutil.copyfile(source / name, follow / name)
    called = work / "called-3"
    called.mkdir()
    case3 = json.loads((source / "manifest.json").read_text())
    second = run(peer, follow, case3, called, mode="execute-block",
                 parent_state=saved, membership=membership)
    (work / "h3.stdout").write_text(second.stdout)
    (work / "h3.stderr").write_text(second.stderr)
    report["h3"], _ = verdict(second, case3, source, 3, called / "ordinary-state.nrt")
    return report


def main():
    peer, root, work = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    kinds = sys.argv[4:] or sorted(p.name for p in root.iterdir()
                                   if p.is_dir() and (p / "manifest.json").exists())
    reports = []
    for kind in kinds:
        try:
            report = classify(peer, root / kind, work / kind)
        except ccs.UnknownRustLabel:
            raise  # an untranslated Rust label stops the whole classification
        except Exception as error:  # a classifier failure is reported, not hidden
            report = {"kind": kind, "error": f"{type(error).__name__}: {error}"}
        reports.append(report)
        h2 = report.get("h2", {})
        h3 = report.get("h3", {})
        # peer outcomes, then the expected codes translated from Rust's labels
        print(kind, "|", h2.get("verdict", report.get("error")), h2.get("peer_outcomes"),
              h2.get("peer_expected"), "|", h3.get("verdict", "-"), h3.get("peer_outcomes", ""),
              h3.get("peer_expected", ""), flush=True)
    (work / "classification.json").write_text(json.dumps(reports, indent=1))
    traps = [r for r in reports if any(str(r.get(h, {}).get("verdict", "")).startswith("TRAP")
                                       for h in ("h2", "h3"))]
    for r in traps:
        print("TRAP", r["kind"], json.dumps(r, indent=1))
    print("traps", len(traps))


if __name__ == "__main__":
    main()
