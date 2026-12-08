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


PROFILES = {
    "transfer": ("transfer", "reject-and-transfer", "fee-only"),
    "supply": ("mint-receiver", "burn-payer", "close-payer", "reopen-payer", "reject-burn"),
    "shared": ("mint-receiver", "burn-payer", "rollback-burn", "mint-payer", "settle-payer"),
    "grants": ("mint-receiver", "mint-payer", "burn-receiver", "burn-payer"),
    "batches": ("mint-burn-recreate", "rollback-after-credit", "two-originals"),
    "mixed": ("ordered-transfers", "rollback-transfers", "two-transfer-sets"),
    "permissions": ("grant", "duplicate", "revoke", "missing", "rollback-grant", "foreign-grant", "foreign-revoke"),
    "delegation": ("grant-and-use", "revoke-and-deny", "reciprocal-grants", "partial-revoke"),
    "ordered": ("mixed-grant-use", "mixed-revoke-rollback", "mixed-transfer-rollback"),
    "identity_transfers": ("self-partial", "self-exact", "self-overdraw", "self-missing", "self-zero"),
    "mint_budget": ("remaining-budget", "budget-fee-rollback", "budget-rollback", "last-issuance", "closed-issuance"),
    "multi_currency": ("two-currency", "cross-currency-rollback", "three-currency", "three-currency-rollback",
                       "cross-currency-fee-rollback", "cross-currency-supply"),
    "transfer_delegation": ("no-transfer-grant", "exact-transfer-grant", "replace-transfer-grant",
                            "definition-transfer-grant", "other-transfer-grant",
                            "foreign-transfer-grants", "standalone-transfer-grant"),
    "rotation": ("fee-transfer", "secondary-transfer", "return-to-fees", "third-transfer",
                 "resume-secondary", "resume-third"),
}


def check(peer, fixtures, work, profile, former_permissions=None):
    names = PROFILES[profile]
    account_only = profile in ("permissions", "delegation")
    cold = account_only or profile in ("ordered", "rotation", "transfer_delegation", "multi_currency", "identity_transfers", "mint_budget")
    genesis, checkpoint = work / "genesis", work / "checkpoint.json"
    first, _ = bootstrap(fixtures / names[0], genesis, checkpoint)
    if cold:
        for name in (*DERIVED, "opening.nrt", "consensus-schedule.bare"):
            (genesis / name).unlink(missing_ok=True)
    archive = work / "committed"
    archive.mkdir()
    anchor = (genesis, checkpoint, "genesis" if cold else first["opening_root"])

    def run(*args):
        return subprocess.run([peer, *args], env={**os.environ, "PATH": ""}, cwd=work,
                              timeout=300, capture_output=True, text=True)

    previous_result = None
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

        if height == 2 and not cold and profile != "shared":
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
            if account_only or profile in ("shared", "rotation"):
                assert parts[14] == parts[15]
                parts[15] = bytes([parts[15][0] ^ 1]) + parts[15][1:]
            else:
                assert parts[14] != parts[15]
                parts[15] = parts[14]
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, corrupted, app, draft), "substituted retained fee incarnation")
            assert not list(draft.iterdir())
            if account_only or profile in ("grants", "ordered"):
                original = next(archive.glob("*.state"))
                parts = list(bank_fields(original))
                book = bytearray(parts[3])
                marker = (b"CanModifyAccountMetadata" if profile != "grants" else
                          b"CanMintAsset" if b"CanMintAsset" in book else b"CanReadCertifiedOriginals")
                at = book.index(marker)
                book[at] ^= 1
                parts[3] = bytes(book)
                parent.write_bytes(reframe(original.read_bytes(), compact(*parts)))
                require_refusal(run("draft-round", *anchor, corrupted, app, draft), "altered direct grant")
                assert not list(draft.iterdir())

        if profile == "transfer_delegation" and height in (4, 5):
            altered = work / f"altered-transfer-grant-{height}"
            shutil.copytree(archive, altered)
            original = archive / (previous_result + ".state")
            fields = list(bank_fields(original))
            token = b"CanTransferAssetWithDefinition" if height == 5 else b"CanTransferAsset"
            book = bytearray(fields[3])
            at = book.index(token)
            book[at] ^= 1
            fields[3] = bytes(book)
            (altered / original.name).write_bytes(reframe(original.read_bytes(), compact(*fields)))
            require_refusal(run("draft-round", *anchor, altered, app, draft), "altered transfer grant")
            assert not list(draft.iterdir())

        if ((profile == "rotation" and height in (3, 5, 6, 7)) or
                (profile == "multi_currency" and height >= 4)):
            # A fresh process must authenticate even an inactive currency retained several blocks ago.
            altered = work / f"currency-substitution-{height}"
            shutil.copytree(archive, altered)
            original = archive / (previous_result + ".state")
            fields = list(bank_fields(original))
            record = fields[3]
            currency = ((fixtures / "third-definition-id.bin").read_bytes() if profile == "multi_currency" else
                        bytes.fromhex(json.loads((case / "opening.json").read_text())["definition"]))
            prefix = bytes([2]) + currency + bytes(16)
            assert record.count(prefix) == 1
            entry = record.index(prefix)
            payload = entry + 35
            n = int.from_bytes(record[entry + 33:payload], "little")
            definition_size = int.from_bytes(record[payload:payload + 2], "little")
            assert 34 + definition_size < n
            for label, offset in (("incarnation", payload + 2), ("definition", payload + 34),
                                  ("holding", payload + n - 1)):
                changed = bytearray(record)
                changed[offset] ^= 1
                fields[3] = bytes(changed)
                (altered / original.name).write_bytes(reframe(original.read_bytes(), compact(*fields)))
                require_refusal(run("draft-round", *anchor, altered, app, draft), f"altered currency {label}")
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
        previous_result = expected["result"]
        state = bank_fields(archive / (previous_result + ".state"))
        assert state[9] == (case / "closing.nrt").read_bytes()
        business_inc = "fee-asset-incarnation.bare" if account_only else "asset-incarnation.bare"
        assert b"\x20" + state[14] == (case / business_inc).read_bytes()
        fee_inc = "fee-asset-incarnation.bare" if (case / "fee-asset-incarnation.bare").is_file() else "asset-incarnation.bare"
        assert b"\x20" + state[15] == (case / fee_inc).read_bytes()
        print(f"H{height} {name}: complete World, R {expected['result']} and {len(wire)} Kura bytes agree.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--supply", action="store_true", help="Compare ordinary mint and burn blocks")
    parser.add_argument("--shared", dest="profile", action="store_const", const="shared", help="Use the fee currency for mint and burn")
    parser.add_argument("--grants", dest="profile", action="store_const", const="grants", help="Compare direct supply authorization")
    parser.add_argument("--batches", dest="profile", action="store_const", const="batches", help="Compare ordered supply batches and rollback")
    parser.add_argument("--mixed", dest="profile", action="store_const", const="mixed", help="Compare interleaved transfer, mint and burn")
    parser.add_argument("--permissions", dest="profile", action="store_const", const="permissions", help="Compare sparse direct permission changes")
    parser.add_argument("--former-permissions", type=Path, help="Compare certificates from before the Rust sparse-row fix")
    parser.add_argument("--delegation", dest="profile", action="store_const", const="delegation", help="Compare permission use by two independently signing accounts")
    parser.add_argument("--ordered", dest="profile", action="store_const", const="ordered", help="Compare transfers, permissions, metadata and logs in a single transaction")
    parser.add_argument("--identity-transfers", dest="profile", action="store_const", const="identity_transfers", help="Compare both transfer journal legs when they share one holding")
    parser.add_argument("--mint-budget", dest="profile", action="store_const", const="mint_budget", help="Compare finite issuance and its rollback through exhaustion")
    parser.add_argument("--multi-currency", dest="profile", action="store_const", const="multi_currency", help="Compare signed batches spanning multiple Global asset definitions")
    parser.add_argument("--transfer-delegation", dest="profile", action="store_const", const="transfer_delegation", help="Compare owner and delegated source transfers across revocation")
    parser.add_argument("--rotation", dest="profile", action="store_const", const="rotation", help="Compare alternating transfer currencies across committed blocks")
    args = parser.parse_args()
    profile = args.profile or ("supply" if args.supply else "transfer")
    if args.former_permissions and profile != "permissions":
        parser.error("--former-permissions requires --permissions")
    with tempfile.TemporaryDirectory(prefix="separate-assets-") as tmp:
        check(args.peer.resolve(), args.fixtures.resolve(), Path(tmp), profile, args.former_permissions)
