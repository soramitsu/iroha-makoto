"""Compare ordinary execution with independently registered business and fee currencies."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import bank_fields
from check_genesis_ledger import DERIVED
from check_initial_round import bootstrap
from check_instruction_world import require_refusal
from tamper_replay import Block, compact, reframe


def check(peer, fixtures, work, supply, shared=False, grants=False, batches=False, mixed=False,
          permissions=False, former_permissions=None, delegation=False, ordered=False):
    names = (("mint-receiver", "burn-payer", "close-payer", "reopen-payer", "reject-burn")
             if supply else ("transfer", "reject-and-transfer", "fee-only"))
    if shared:
        names = ("mint-receiver", "burn-payer", "rollback-burn", "mint-payer", "settle-payer")
    if grants:
        names = ("mint-receiver", "mint-payer", "burn-receiver", "burn-payer")
    if batches:
        names = ("mint-burn-recreate", "rollback-after-credit", "two-originals")
    if mixed:
        names = ("ordered-transfers", "rollback-transfers", "two-transfer-sets")
    if permissions:
        names = ("grant", "duplicate", "revoke", "missing", "rollback-grant", "foreign-grant", "foreign-revoke")
    if delegation:
        names = ("grant-and-use", "revoke-and-deny", "reciprocal-grants", "partial-revoke")
    if ordered:
        names = ("mixed-grant-use", "mixed-revoke-rollback", "mixed-transfer-rollback")
    account_only = permissions or delegation
    genesis, checkpoint = work / "genesis", work / "checkpoint.json"
    first, _ = bootstrap(fixtures / names[0], genesis, checkpoint)
    if account_only or ordered:
        for name in DERIVED:
            (genesis / name).unlink(missing_ok=True)
    archive = work / "committed"
    archive.mkdir()
    anchor = (genesis, checkpoint, first["opening_root"])

    def run(*args):
        return subprocess.run([peer, *args], env={**os.environ, "PATH": ""}, cwd=work,
                              timeout=300, capture_output=True, text=True)

    for height, name in enumerate(names, 2):
        case = fixtures / name
        expected = json.loads((case / "manifest.json").read_bytes())
        wire = (case / f"{height}.wire").read_bytes()
        app = work / f"proposal-{height}"
        app.mkdir()
        draft = work / f"draft-{height}"
        draft.mkdir()
        shutil.copyfile(case / "fresh-proposal/payload.nrt", app / "block.nrt")
        shutil.copyfile(case / "fresh-proposal/message.nrt", app / "proposal-message.nrt")

        if height == 2 and not shared and not account_only and not ordered:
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
            if shared or account_only:
                assert parts[14] == parts[15]
                parts[15] = bytes([parts[15][0] ^ 1]) + parts[15][1:]
            else:
                assert parts[14] != parts[15]
                parts[15] = parts[14]
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, corrupted, app, draft), "substituted retained fee incarnation")
            assert not list(draft.iterdir())
            if grants or account_only or ordered:
                original = next(archive.glob("*.state"))
                parts = list(bank_fields(original))
                book = bytearray(parts[3])
                marker = (b"CanModifyAccountMetadata" if account_only or ordered else
                          b"CanMintAsset" if b"CanMintAsset" in book else b"CanReadCertifiedOriginals")
                at = book.index(marker)
                book[at] ^= 1
                parts[3] = bytes(book)
                parent.write_bytes(reframe(original.read_bytes(), compact(*parts)))
                require_refusal(run("draft-round", *anchor, corrupted, app, draft), "altered direct grant")
                assert not list(draft.iterdir())

        qualified = run("draft-round", *anchor, archive, app, draft)
        assert qualified.returncode == 0, (height, qualified.returncode, qualified.stderr)
        result = (draft / "result.bin").read_bytes().hex()
        assert result == expected["result"], (height, result, expected["result"])
        assert (draft / "core-header.nrt").read_bytes() == (case / "core-header.nrt").read_bytes()
        qc = work / f"{height}.qc"
        qc.write_bytes(Block(wire).qc)
        commit = (("finalize-round", *anchor, qc, archive) if height == 2 else
                  ("finalize-next-round", *anchor, archive, app, qc, archive))
        if former_permissions and height <= 4:
            former = (former_permissions / name / f"{height}.wire").read_bytes()
            if height < 4:
                assert former == wire
            else:
                assert Block(former).proposal == Block(wire).proposal and former != wire
                retained = {p.name: p.read_bytes() for p in archive.iterdir() if p.is_file()}
                qc.write_bytes(Block(former).qc)
                require_refusal(run(*commit), "certificate for a retained empty permission row")
                assert retained == {p.name: p.read_bytes() for p in archive.iterdir() if p.is_file()}
                qc.write_bytes(Block(wire).qc)
        finalized = run(*commit)
        assert finalized.returncode == 0, (height, finalized.returncode, finalized.stderr)
        assert (archive / f"{height}.wire").read_bytes() == wire
        state = bank_fields(archive / (expected["result"] + ".state"))
        assert state[9] == (case / "closing.nrt").read_bytes()
        business_inc = "fee-asset-incarnation.bare" if account_only else "asset-incarnation.bare"
        assert b"\x20" + state[14] == (case / business_inc).read_bytes()
        fee_inc = "asset-incarnation.bare" if shared else "fee-asset-incarnation.bare"
        assert b"\x20" + state[15] == (case / fee_inc).read_bytes()
        print(f"H{height} {name}: complete World, R {expected['result']} and {len(wire)} Kura bytes agree.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--supply", action="store_true", help="Compare ordinary mint and burn blocks")
    parser.add_argument("--shared", action="store_true", help="Use the fee currency for mint and burn")
    parser.add_argument("--grants", action="store_true", help="Compare direct supply authorization")
    parser.add_argument("--batches", action="store_true", help="Compare ordered supply batches and rollback")
    parser.add_argument("--mixed", action="store_true", help="Compare interleaved transfer, mint and burn")
    parser.add_argument("--permissions", action="store_true", help="Compare sparse direct permission changes")
    parser.add_argument("--former-permissions", type=Path, help="Compare certificates from before the Rust sparse-row fix")
    parser.add_argument("--delegation", action="store_true", help="Compare permission use by two independently signing accounts")
    parser.add_argument("--ordered", action="store_true", help="Compare transfers, permissions, metadata and logs in a single transaction")
    args = parser.parse_args()
    if args.former_permissions and not args.permissions:
        parser.error("--former-permissions requires --permissions")
    with tempfile.TemporaryDirectory(prefix="separate-assets-") as tmp:
        check(args.peer.resolve(), args.fixtures.resolve(), Path(tmp), args.supply, args.shared, args.grants,
              args.batches, args.mixed, args.permissions, args.former_permissions, args.delegation, args.ordered)
