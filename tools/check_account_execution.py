#!/usr/bin/env python3
"""Compare account registration, metadata and permissions across certified restarts."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from check_certified_world import bank_fields, transfer_map
from check_instruction_world import INPUTS, changed_hash, require_refusal, run, verify_output
from tamper_replay import Block, compact, reframe

# Stock iroha_allocation::MerkleMap via the transaction_history conformance
# reference in --capture-dir mode, fed the same genesis and executed cuts.
CASES = (
    ("register", [1], "5287df42f2cf170decb4330c0fb94d11428f92f9f3c11507afbf64fdb8a62931"),
    ("repeat-and-create", [131, 1], "ab8b200fc962ed5e51be52c025fc26c8bd16c37b6add9db84f0cd366cc9f47e3"),
    ("atomic-rollback", [131, 1], "65cdd8a3f7b90bc64bd456c86bc5daa07cf13e13e29047f5eb6a2860b16ec307"),
    ("reserved-metadata", [132], "05e57ba804e55aa17228a4ee8bee2c8048b757d46a2331e37ad3ff06b675b859"),
)

METADATA_CASES = (
    ("first-key", [1], "6496996da503743b8fd933b356a2a2e0380c86ab7ab19b25d1b0d970eab2910b"),
    ("replace-and-deny", [1, 133], "0d1ad28eaa4d2dfa20fc26649ce9a9dcc9b4e317c998c3061f7b1c9af663bd61"),
    ("rollback-and-insert", [133, 1], "fb2e504c0bbbbf778e0a915d62edd7c30a41b8aef406421564bf81737d482bfd"),
    ("reserved", [134], "d92c85b5db25314c62135eddd2f01a4cdcc4bc7a20b4e78e942aa7d1f7071793"),
)

DELEGATED_CASES = (
    ("delegated", [1], "50cac0499a4590b3f4b5ad3ea1139c806857ff65808395c7bd1fb7cea723d6b3"),
    ("delegated-replace", [1], "7582bbd04018edab9b743d860a8912306f1781349d9253b56de9b2328bb6134d"),
)

REMOVAL_CASES = (
    ("seed", [1, 1], "d04832e53bde368402e2aa623158fe88878ef368a59d847433d7492ce5974bdf"),
    ("delegated-and-denied", [1, 135], "11d7366d6405e705f1a1d266afe5b59dbd6e01fdf2b32f8acb27edae99d3c1a5"),
    ("rollback-and-remove", [136, 1], "1eebd14c836f433399c3bd768a74d2743afabab108e9d1a8c042feec0ca0971b"),
    ("missing-and-reserved", [136, 134], "090e2a90fec0d245dfc693cac0748dbf1006250fb9121928fca116e1c5a0d83b"),
    ("set-remove", [1], "d51c975ee7ba13cd4c7b50231eeb2684f25f25ad320fc817ced57bf071186f41"),
)


def check(peer, fixtures, work, cases=CASES):
    previous = membership = None
    for height, (name, decisions, expected_membership) in enumerate(cases, 2):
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

        if cases is not CASES and height == 3:
            marker = b"rank" if cases in (DELEGATED_CASES, REMOVAL_CASES) else b"level"
            grant = b"CanModifyAccountMetadata" if cases in (DELEGATED_CASES, REMOVAL_CASES) else b"CanReadCertifiedOriginals"
            controls = [("account details", marker), ("permission set", grant)]
            if cases is REMOVAL_CASES:
                controls.append(("removed JSON", b"delegated"))
            for label, marker in controls:
                retained = bank_fields(previous)
                holdings = bytearray(retained[3])
                start = holdings.index(marker)
                holdings[start] ^= 2
                retained[3] = bytes(holdings)
                altered = work / (label.replace(" ", "-") + ".state")
                altered.write_bytes(reframe(previous.read_bytes(), compact(*retained)))
                invalid = run(peer, inputs, case, store, "execute-block", altered, membership)
                require_refusal(invalid, f"{name} changed predecessor {label}")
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
        if cases is not CASES:
            accounts = json.loads((native / "opening.json").read_bytes())["accounts"]
            subjects = (0, 1) if cases is REMOVAL_CASES else (1,) if cases is DELEGATED_CASES else (0,)
            for subject in subjects:
                current = (native / f"account-after-{subject}.bare").read_bytes()
                key = bytes.fromhex(accounts[subject]["key"])
                assert b"\0" + key + len(current).to_bytes(2, "little") + current in fields[3]
        assert fields[12] == (native / "executed.wire").read_bytes()
        assert fields[16] == preimage
        previous, membership = state, expected_membership
        print(f"H{height} {name} matched the stock World, events, executed block and result")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True,
                        help="output of the Rust makoto_certified_world_execution account suite")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--account-metadata", dest="cases", action="store_const", const=METADATA_CASES,
                       help="compare the --account-metadata stock corpus")
    modes.add_argument("--metadata-grant", dest="cases", action="store_const", const=DELEGATED_CASES,
                       help="compare the --metadata-grant stock corpus")
    modes.add_argument("--remove-metadata", dest="cases", action="store_const", const=REMOVAL_CASES,
                       help="compare the --remove-metadata stock corpus")
    parser.set_defaults(cases=CASES)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iroha-account-execution-") as folder:
        check(args.peer.resolve(strict=True), args.fixtures.resolve(strict=True), Path(folder).resolve(), args.cases)


if __name__ == "__main__":
    main()
