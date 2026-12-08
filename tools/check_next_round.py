#!/usr/bin/env python3
"""Check fresh H3 proposals against a local H2 execution and an independently certified H2 archive."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_certified_world import bank_fields
from check_initial_round import bootstrap
from check_instruction_world import ROOT, changed_hash
from tamper_replay import compact, reframe


def check(peer, fixtures, custody, archive, originals, work):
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
    expected_hash = (originals / "block-hash").read_bytes()
    round_info = (originals / "round.txt").read_text().strip()

    def present(next_input, root=case["opening_root"], expected=False):
        result = subprocess.run(
            [peer, "open-next-round", inputs, checkpoint, root, committed, next_input],
            env={**os.environ, "PATH": ""}, capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == (0 if expected else 19), (next_input, result.returncode, result.stdout, result.stderr)
        if expected:
            descriptor, block = result.stdout.strip().splitlines()
            assert descriptor == round_info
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
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission"))
    from compare import compile_reference
    with tempfile.TemporaryDirectory(prefix="next-round-") as folder:
        work = Path(folder)
        reference = work / "reference"
        compile_reference(args.core.resolve(), args.iroha.resolve(), reference,
                          ROOT / "tools/next_round/reference.rs", ("iroha_allocation", "iroha_sumeragi"))
        originals = work / "originals"
        subprocess.run([reference, args.fixtures.resolve(), args.successor.resolve(), args.custody.resolve(), originals], check=True)
        check(args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve(),
              args.archive.resolve(), originals, work)


if __name__ == "__main__":
    main()
