#!/usr/bin/env python3
"""Re-execute the four stock CertifiedTestChain account-registration cuts."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from check_certified_world import bank_fields, transfer_map
from check_instruction_world import INPUTS, changed_hash, require_refusal, run, verify_output
from tamper_replay import Block

# Stock iroha_allocation::MerkleMap via the transaction_history conformance
# reference in --capture-dir mode, fed the same genesis and executed cuts.
CASES = (
    ("register", [1], "5287df42f2cf170decb4330c0fb94d11428f92f9f3c11507afbf64fdb8a62931"),
    ("repeat-and-create", [131, 1], "ab8b200fc962ed5e51be52c025fc26c8bd16c37b6add9db84f0cd366cc9f47e3"),
    ("atomic-rollback", [131, 1], "65cdd8a3f7b90bc64bd456c86bc5daa07cf13e13e29047f5eb6a2860b16ec307"),
    ("reserved-metadata", [132], "05e57ba804e55aa17228a4ee8bee2c8048b757d46a2331e37ad3ff06b675b859"),
)


def check(peer, fixtures, work):
    previous = membership = None
    for height, (name, decisions, expected_membership) in enumerate(CASES, 2):
        native = fixtures / name
        case = json.loads((native / "manifest.json").read_bytes())
        assert case["height"] == height and case["decisions"] == decisions
        assert case["closing_root"] == case["applied_root"]
        inputs = work / f"inputs-{height}"
        inputs.mkdir()
        originals = ("block.nrt", "parent.wire") if previous else (
            *INPUTS, "parent.wire", "consensus-schedule.bare", "genesis-amx.bare",
            "asset-incarnation.bare",
        )
        for filename in originals:
            shutil.copyfile(native / filename, inputs / filename)

        store = work / f"state-{height}"
        store.mkdir()
        failed = run(peer, inputs, case, store, "execute-block", previous, membership,
                     opening_root=changed_hash(case["opening_root"]))
        require_refusal(failed, f"{name} wrong predecessor")
        assert not any(store.iterdir())

        accepted = run(peer, inputs, case, store, "execute-block", previous, membership)
        state = store / "ordinary-state.nrt"
        preimage = Block((native / f"{height}.wire").read_bytes()).preimage
        verify_output(accepted, case, stage="scheduled-world", events=True,
                      membership=expected_membership,
                      execution=json.loads((native / "execution.json").read_bytes()),
                      transcripts=transfer_map(native), preimage_size=len(preimage))
        fields = bank_fields(state)
        assert fields[2].hex() == case["closing_root"]
        assert fields[8] == (native / "closing-consensus-schedule.bare").read_bytes()
        assert fields[9] == (native / "applied.nrt").read_bytes() == (native / "closing.nrt").read_bytes()
        assert fields[12] == (native / "executed.wire").read_bytes()
        assert fields[16] == preimage
        previous, membership = state, expected_membership
        print(f"H{height} {name} matched the stock World, events, executed block and result")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True,
                        help="output of Rust makoto_certified_world_execution DEST --accounts")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iroha-register-account-") as folder:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), Path(folder).resolve())


if __name__ == "__main__":
    main()
