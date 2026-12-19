#!/usr/bin/env python3
"""Execute consecutive proposals against a certified Rust chain and compare the materialized World."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from tamper_replay import Block, compact, fields as compact_fields, reframe, varint
from check_instruction_world import INPUTS, ROOT, require_refusal, run, verify_output


# Independently projected by stock MerkleMap from the certified blocks and retained
# genesis. Reproduce with iroha_data_model/conformance/transaction_history/compare.py.
MEMBERSHIP = {
    2: "8f553281a61fddae6cd5df66b28ef10c15a5475b99017e5da9898fb715886877",
    3: "624862682080e5508dfe17af8985096da483594e5dd4ecefa3dcfc2bf1047d0d",
    4: "2cd1060f2316496a117c1e1811ec22fbba2e7cca8c1491761513294a9149ac75",
    5: "2a99af6d7d6b357f6b445c265e03217e20bf313deade2129fa0622422cd6afd5",
    6: "70a4aafe0ceb09b3b9c97b6fce4b29e32d78d70002568d8c50ed9b8ed9ac1ec7",
}


def bank_fields(path):
    data = path.read_bytes()
    if len(data) < 40 or data[:4] != b"NRT0":
        raise AssertionError("invalid state frame")
    # A paged State appends the local World root and detached row count.
    at = 40
    for _ in range(17):
        size, at = varint(data, at)
        at += size
    items = compact_fields(data, 40, len(data), 17 if at == len(data) else 18)
    if len(items) == 18:
        assert len(items[-1]) == 40
    return items


def transfer_map(directory):
    wire = (directory / "executed.wire").read_bytes()
    result = compact_fields(wire, 41, len(wire), 4)[2]
    size, start = varint(result, 1)
    if result[0] != 1 or start + size != len(result):
        raise AssertionError("missing or truncated executed BlockResult")
    rows = compact_fields(result, start, len(result), 7)[3]
    digest = bytearray(hashlib.blake2b(rows, digest_size=32).digest())
    digest[-1] |= 1
    return len(rows), digest


def check(peer, fixtures, work):
    snapshot = None
    root = None
    parent_state = None
    for height, directory in ((2, fixtures), (3, fixtures / "height-3"), (4, fixtures / "height-4")):
        case = json.loads((directory / "manifest.json").read_bytes())
        if case["height"] != height or case["closing_root"] != case["applied_root"]:
            raise AssertionError("unexpected certified cut or post-publication change")
        if root is not None and case["opening_root"] != root:
            raise AssertionError("discontinuous certified World roots")
        inputs = work / f"inputs-{height}"
        inputs.mkdir()
        for filename in (*INPUTS, "consensus-schedule.bare"):
            source = snapshot if filename == "opening.nrt" and snapshot else directory / filename
            shutil.copyfile(source, inputs / filename)
        store = work / f"output-{height}"
        store.mkdir()
        result = run(peer, inputs, case, store, mode="execute-scheduled")
        verify_output(result, case, stage="scheduled-world")
        snapshot = store / "scheduled-world.nrt"
        world = snapshot.read_bytes()
        if world != (directory / "closing.nrt").read_bytes() or world != (directory / "applied.nrt").read_bytes():
            raise AssertionError(f"height {height}: certified or independently reconstructed Rust World differs")
        root = case["closing_root"]
        print(f"height {height}: {root}, decisions {case['decisions']}", flush=True)

        block_input = work / f"block-input-{height}"
        block_input.mkdir()
        # After bootstrap, the peer receives only the new proposal, the authenticated
        # parent header carrier and its *own* previously published execution state.
        bootstrap = () if parent_state else (*INPUTS, "consensus-schedule.bare", "genesis-amx.bare",
                                             "asset-incarnation.bare")
        for filename in {*bootstrap, "block.nrt", "parent.wire"}:
            shutil.copyfile(directory / filename, block_input / filename)
        block_store = work / f"block-store-{height}"
        block_store.mkdir()
        block = run(peer, block_input, case, block_store, mode="execute-block", parent_state=parent_state,
                    membership=MEMBERSHIP.get(height - 1))
        execution = json.loads((directory / "execution.json").read_bytes())
        preimage = Block((directory / f"{height}.wire").read_bytes()).preimage
        verify_output(block, case, stage="scheduled-world", events=True, membership=MEMBERSHIP[height],
                      execution=execution, transcripts=transfer_map(directory), preimage_size=len(preimage))
        saved = block_store / "ordinary-state.nrt"
        fields = bank_fields(saved)
        if fields[2].hex() != root or fields[8] != (directory / "closing-consensus-schedule.bare").read_bytes() or fields[9] != world:
            raise AssertionError("saved World or typed schedule differs from Rust")
        if fields[12] != (directory / "executed.wire").read_bytes():
            raise AssertionError(f"height {height}: complete locally executed wire differs from Rust")
        if fields[13] != (fixtures / "genesis-amx.bare").read_bytes():
            raise AssertionError("local archive lost its original signed Nexus/AMX opening")
        if fields[14] != fields[15] or b"\x20" + fields[14] != (directory / "asset-incarnation.bare").read_bytes():
            raise AssertionError("retained ordinary asset incidence differs from the predecessor World")
        if fields[16] != preimage:
            raise AssertionError(f"height {height}: complete execution result preimage differs from Rust")
        if height == 2:
            for name in ("genesis-amx.bare", "asset-incarnation.bare"):
                original = (block_input / name).read_bytes()
                altered = bytearray(original)
                altered[-1] ^= 2
                (block_input / name).write_bytes(altered)
                invalid = run(peer, block_input, case, mode="execute-block")
                require_refusal(invalid, f"altered bootstrap {name}")
                (block_input / name).write_bytes(original)
            following = fixtures / "height-3"
            for index, filename in ((4, "definition.bare"), (5, "fee-definition.bare"),
                                    (6, "parameters.bare"), (7, "contract-keys.bare")):
                if fields[index] != (following / filename).read_bytes():
                    raise AssertionError(f"independently retained {filename} differs from Rust")
        if parent_state:
            altered_fields = bank_fields(parent_state)
            modified = bytearray(altered_fields[16])
            modified[-1] ^= 1
            altered_fields[16] = bytes(modified)
            altered_state = work / "altered-result-preimage.nrt"
            altered_state.write_bytes(reframe(parent_state.read_bytes(), compact(*altered_fields)))
            mismatch = run(peer, block_input, case, block_store, mode="execute-block", parent_state=altered_state,
                           membership=MEMBERSHIP[height - 1])
            require_refusal(mismatch, "changed previous result preimage")
            candidate = bank_fields(parent_state)
            altered = bytearray(candidate[13])
            altered[-1] ^= 2
            candidate[13] = bytes(altered)
            changed_bank = work / "altered-lane-state.nrt"
            changed_bank.write_bytes(reframe(parent_state.read_bytes(), compact(*candidate)))
            wrong = run(peer, block_input, case, block_store, mode="execute-block", parent_state=changed_bank,
                        membership=MEMBERSHIP[height - 1])
            require_refusal(wrong, "substituted local lane configuration")
            # Change only the pre-certificate execution archive, preserving both CRCs.
            prior_fields = bank_fields(parent_state)
            stored = prior_fields[12]
            encoded = compact_fields(stored, 41, len(stored), 4)
            altered = bytearray(encoded[2])
            altered[-1] ^= 1
            encoded[2] = bytes(altered)
            prior_fields[12] = stored[:1] + reframe(stored[1:], compact(*encoded))
            altered_bank = work / "altered-executed-state.nrt"
            altered_bank.write_bytes(reframe(parent_state.read_bytes(), compact(*prior_fields)))
            changed = run(peer, block_input, case, block_store, mode="execute-block", parent_state=altered_bank,
                          membership=MEMBERSHIP[height - 1])
            require_refusal(changed, "changed prior executed result")
            wrong = run(peer, block_input, case, block_store, mode="execute-block", parent_state=parent_state,
                        membership="00" * 32)
            require_refusal(wrong, "incorrect parent membership commitment")
            # Preserve the Norito CRC and a well-formed type while changing an authenticated
            # holding. The World and history inputs must reject this even with valid framing.
            prior = parent_state.read_bytes()
            changed = bank_fields(parent_state)
            # 16-byte definition ID, scale, count, 32-byte first account key, then its two balances.
            amounts = bytearray(changed[3])
            length = amounts[50]
            if not length or amounts[51 + length] != length:
                raise AssertionError("expected two initialized shared-currency quantities")
            amounts[56] ^= 1
            amounts[57 + length] ^= 1
            changed[3] = bytes(amounts)
            altered = work / "altered-state.nrt"
            altered.write_bytes(reframe(prior, compact(*changed)))
            bad = run(peer, block_input, case, block_store, mode="execute-block", parent_state=altered,
                      membership=MEMBERSHIP[height - 1])
            require_refusal(bad, "altered local holdings")
        if fields[10][:8] != height.to_bytes(8, "little") or len(fields[11]) != int.from_bytes(fields[10][16:24], "little"):
            raise AssertionError("published membership extent disagrees with the cursor")
        parent_state = saved

        # Both the computed rollover and its predecessor singleton must agree with the trusted cut.
        schedule = inputs / "consensus-schedule.bare"
        original = schedule.read_bytes()
        schedule.write_bytes((directory / "closing-consensus-schedule.bare").read_bytes())
        require_refusal(run(peer, inputs, case, mode="execute-scheduled"), "successor schedule supplied as parent")
        tampered = bytearray(original)
        tampered[-1] ^= 1
        schedule.write_bytes(tampered)
        require_refusal(run(peer, inputs, case, mode="execute-scheduled"), "altered original schedule")
    print("World, transaction membership, events, executed wire, witness roots and complete consensus results match Rust across three certified heights.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--oracle", type=Path, help="compiled Rust example makoto_certified_world_execution")
    source.add_argument("--fixtures", type=Path, help="directory produced by that example")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="certified-world-") as tmp:
        work = Path(tmp).resolve()
        fixtures = args.fixtures
        if args.oracle:
            fixtures = work / "rust"
            subprocess.run([args.oracle.resolve(strict=True), fixtures], check=True, timeout=300)
        check(args.peer.resolve(strict=True), fixtures.resolve(strict=True), work)
