"""Compare ordinary execution with independently registered business and fee currencies."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import bank_fields
from check_initial_round import bootstrap
from check_instruction_world import require_refusal
from tamper_replay import Block, compact, reframe


def check(peer, fixtures, work):
    genesis, checkpoint = work / "genesis", work / "checkpoint.json"
    first, _ = bootstrap(fixtures / "transfer", genesis, checkpoint)
    archive = work / "committed"
    archive.mkdir()
    anchor = (genesis, checkpoint, first["opening_root"])

    def run(*args):
        return subprocess.run([peer, *args], env={**os.environ, "PATH": ""}, cwd=work,
                              timeout=300, capture_output=True, text=True)

    for height, name in enumerate(("transfer", "reject-and-transfer", "fee-only"), 2):
        case = fixtures / name
        expected = json.loads((case / "manifest.json").read_bytes())
        wire = (case / f"{height}.wire").read_bytes()
        app = work / f"proposal-{height}"
        app.mkdir()
        draft = work / f"draft-{height}"
        draft.mkdir()
        shutil.copyfile(case / "fresh-proposal/payload.nrt", app / "block.nrt")
        shutil.copyfile(case / "fresh-proposal/message.nrt", app / "proposal-message.nrt")

        if height == 2:
            for fee, business in (("fee-definition.bare", "definition.bare"),
                                  ("fee-asset-incarnation.bare", "asset-incarnation.bare")):
                fee_file = genesis / fee
                original = fee_file.read_bytes()
                substituted = (genesis / business).read_bytes()
                assert original != substituted
                fee_file.write_bytes(substituted)
                require_refusal(run("draft-round", *anchor, archive, app, draft), f"substituted {fee}")
                fee_file.write_bytes(original)
                assert not list(draft.iterdir())
        elif height == 3:
            corrupted = work / "substituted-state"
            shutil.copytree(archive, corrupted)
            parent = next(corrupted.glob("*.state"))
            parts = list(bank_fields(parent))
            assert parts[14] != parts[15]
            parts[15] = parts[14]
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, corrupted, app, draft), "substituted retained fee incarnation")
            assert not list(draft.iterdir())

        qualified = run("draft-round", *anchor, archive, app, draft)
        assert qualified.returncode == 0, (height, qualified.returncode, qualified.stderr)
        assert (draft / "result.bin").read_bytes().hex() == expected["result"]
        assert (draft / "core-header.nrt").read_bytes() == (case / "core-header.nrt").read_bytes()
        qc = work / f"{height}.qc"
        qc.write_bytes(Block(wire).qc)
        commit = (("finalize-round", *anchor, qc, archive) if height == 2 else
                  ("finalize-next-round", *anchor, archive, app, qc, archive))
        finalized = run(*commit)
        assert finalized.returncode == 0, (height, finalized.returncode, finalized.stderr)
        assert (archive / f"{height}.wire").read_bytes() == wire
        state = bank_fields(archive / (expected["result"] + ".state"))
        assert state[9] == (case / "closing.nrt").read_bytes()
        assert b"\x20" + state[14] == (case / "asset-incarnation.bare").read_bytes()
        assert b"\x20" + state[15] == (case / "fee-asset-incarnation.bare").read_bytes()
        print(f"H{height} {name}: complete World, R {expected['result']} and {len(wire)} Kura bytes agree.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="separate-assets-") as tmp:
        check(args.peer.resolve(), args.fixtures.resolve(), Path(tmp))
