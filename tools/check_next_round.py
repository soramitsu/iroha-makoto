#!/usr/bin/env python3
"""Compare fresh successors against stock Rust and the peer's full retained commit chain."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_certified_world import MEMBERSHIP, bank_fields
from check_initial_round import bootstrap
from check_instruction_world import ROOT, changed_hash, run as execute
from tamper_replay import Block, compact, reframe


def check(peer, fixtures, custody, archive, originals, work, fourth=None):
    inputs = work / "genesis-input"
    checkpoint = work / "checkpoint.json"
    case, _ = bootstrap(fixtures, inputs, checkpoint)
    committed = work / "committed"
    committed.mkdir()
    # Feed the normal peer three original H2 Commit votes, then publish its own
    # executed wire and local State through the same entry point used in production.
    formed = work / "formed"
    formed.mkdir()
    env = {**os.environ, "PATH": ""}
    votes = [custody / f"seat-{seat}/commit.nrt" for seat in (3, 1, 2)]
    subprocess.run([peer, "form-round", inputs, checkpoint, case["opening_root"], "commit", formed, *votes],
                   env=env, cwd=work, check=True, capture_output=True, timeout=300)
    certificate = formed / "commit-qc.nrt"
    assert certificate.read_bytes() == (custody / "commit-qc.nrt").read_bytes()
    subprocess.run([peer, "finalize-round", inputs, checkpoint, case["opening_root"], certificate, committed],
                   env=env, cwd=work, check=True, capture_output=True, timeout=300)
    digest = (custody / "result.bin").read_bytes().hex()
    assert digest == case["result"]
    state = committed / f"{digest}.state"
    published = committed / "2.wire"
    assert published.read_bytes() == archive.read_bytes()
    def present(next_input, root=case["opening_root"], expected=False, height=None):
        result = subprocess.run(
            [peer, "open-next-round", inputs, checkpoint, root, committed, next_input, *([] if height is None else [str(height)])],
            env={**os.environ, "PATH": ""}, capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == (0 if expected else 19), (next_input, result.returncode, result.stdout, result.stderr)
        if expected:
            descriptor, block = result.stdout.strip().splitlines()
            assert descriptor == (next_input.parent / "round.txt").read_text().strip()
            expected_hash = (next_input.parent / "block-hash").read_bytes()
            assert block.split()[0] == "block" and bytes(map(int, block.split()[1:])) == expected_hash
        else:
            assert not result.stdout

    rows = (originals / "expected.tsv").read_text().splitlines()
    for line in rows:
        name, verdict = line.split("\t")
        present(originals / name, expected=verdict == "1")
    valid = originals / "valid"
    present(valid, changed_hash(case["opening_root"]))
    # This archive shares the same application result, but its availability author
    # was deliberately supplied by the old Rust harness instead of the elected H2 leader.
    shutil.copyfile(fixtures / "2.wire", published)
    present(valid)
    shutil.copyfile(archive, published)
    raw = state.read_bytes()
    fields = bank_fields(state)
    for index in (2, 6, 8, 9, 12, 16):
        changed = bytearray(fields[index])
        changed[len(changed) // 2] ^= 1
        members = list(fields)
        members[index] = bytes(changed)
        state.write_bytes(reframe(raw[:40], compact(*members)))
        present(valid)
    state.write_bytes(raw)
    present(valid, expected=True)
    print(f"{len(rows)} stock H3 envelopes, 8 archive/genesis/state controls and a final read-only retry matched.")
    if fourth is None:
        return
    third_application, fourth_application, fourth_originals = fourth
    third_case = json.loads((third_application / "manifest.json").read_text())
    intermediate = work / "local-height-three"
    intermediate.mkdir()
    execution = execute(peer, third_application, third_case, intermediate, mode="execute-block",
                        parent_state=state, membership=MEMBERSHIP[2])
    assert execution.returncode == 0, (execution.returncode, execution.stderr, execution.stdout)
    generated = intermediate / "ordinary-state.nrt"
    body = bank_fields(generated)
    third_wire = fourth_application / "parent.wire"
    assert body[9] == (third_application / "closing.nrt").read_bytes()
    assert body[12] == (third_application / "executed.wire").read_bytes()
    assert body[16] == Block(third_wire.read_bytes()).preimage
    third_store = committed / f"{third_case['result']}.state"
    generated.rename(third_store)
    third_marker = committed / "3.wire"
    shutil.copyfile(third_wire, third_marker)
    final = fourth_originals / "valid"
    stock = fourth_application / "fresh-proposal/message.nrt"
    assert stock.read_bytes() == (final / "proposal-message.nrt").read_bytes()
    for line in (fourth_originals / "expected.tsv").read_text().splitlines():
        name, verdict = line.split("\t")
        present(fourth_originals / name, expected=verdict == "1")
    present(final, expected=True, height=4)
    present(final, height=3)
    present(final, height=5)
    for required in (published, state, third_marker, third_store):
        hidden = required.with_suffix(".pending")
        required.rename(hidden)
        try:
            present(final)
        finally:
            hidden.rename(required)
    # H3 alone cannot authorize a rewritten or omitted H2 state.
    second = bank_fields(state)
    second[16] = bytes([second[16][0] ^ 1]) + second[16][1:]
    state.write_bytes(reframe(raw[:40], compact(*second)))
    present(final)
    state.write_bytes(raw)
    present(final, expected=True)
    print("13 stock H4 envelopes, seven height/archive controls and the recovered replay matched.")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--fixtures", type=Path, required=True, help="stock certified-world example including fresh H2 and height-3/")
    parser.add_argument("--successor", type=Path, required=True,
                        help="stock H3 application payload and schedule generated from the elected H2 parent")
    parser.add_argument("--custody", type=Path, required=True, help="stock H2 vote-custody exporter with the elected proposer")
    parser.add_argument("--archive", type=Path, required=True, help="stock published certified.wire for that H2 custody")
    parser.add_argument("--core", type=Path, required=True, help="stock iroha_core rlib built with iroha-core-tests")
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--fourth", type=Path, help="stock H4 worker output on the genuine H3 parent")
    parser.add_argument("--third-custody", type=Path, help="stock H3 vote custody on that parent")
    args = parser.parse_args()
    if bool(args.fourth) != bool(args.third_custody):
        parser.error("--fourth and --third-custody are required together")
    sys.path.insert(0, str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission"))
    from compare import compile_reference
    with tempfile.TemporaryDirectory(prefix="next-round-") as folder:
        work = Path(folder)
        reference = work / "reference"
        compile_reference(args.core.resolve(), args.iroha.resolve(), reference,
                          ROOT / "tools/next_round/reference.rs", ("iroha_allocation", "iroha_sumeragi"))
        originals = work / "originals"
        subprocess.run([reference, args.fixtures.resolve(), args.successor.resolve(), args.custody.resolve(), originals], check=True)
        fourth = None
        if args.fourth:
            fourth_originals = work / "fourth-originals"
            subprocess.run([reference, args.fixtures.resolve(), args.fourth.resolve(),
                            args.third_custody.resolve(), fourth_originals], check=True)
            fourth = (args.successor.resolve(), args.fourth.resolve(), fourth_originals)
        check(args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve(),
              args.archive.resolve(), originals, work, fourth)


if __name__ == "__main__":
    main()
