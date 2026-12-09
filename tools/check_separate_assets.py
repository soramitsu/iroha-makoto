"""Compare ordinary execution with independently registered business and fee currencies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import bank_fields
from check_genesis_ledger import DERIVED
from check_initial_round import bootstrap
from tamper_replay import Block, compact, fields, reframe, varint


def require_refusal(result, description, code=19):
    assert result.returncode == code and not result.stdout, (
        description, result.returncode, result.stdout, result.stderr)


LIMIT_BLOCKS = ("limit-opening", "limit-below", "limit-above")
PROFILES = {
    "role_amendments": ("amend-opening", "amend-nonmember", "amend-raw", "amend-survivors",
                        "amend-special", "amend-invalid"),
    "role_entry_limit": LIMIT_BLOCKS,
    "role_book_limit": LIMIT_BLOCKS,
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
    "role_lifecycle": ("role-create", "role-create-errors", "role-delete-rollback", "role-recreate",
                       "role-delete", "role-inherited-manager", "role-remove-manager", "role-missing-owner",
                       "role-quantity-seeds", "role-last-member", "role-delete-unassigned"),
    "ledger_roles": ("role-scope", "role-overlap", "role-survives", "role-rollback",
                     "role-withdraw", "role-refusals", "role-restore", "role-self-withdraw", "role-net-zero",
                     "role-issuer-grant", "role-issuer-revoke", "role-amend", "role-amend-rollback",
                     "role-restamp", "role-strip", "role-amend-net-zero"),
    "supply_delegation": ("supply-owner", "supply-exact", "supply-regrant", "supply-wide",
                          "supply-revoke-rollback", "supply-final"),
    "mint_budget": ("remaining-budget", "budget-fee-rollback", "budget-rollback", "last-issuance", "closed-issuance"),
    "multi_currency": ("two-currency", "cross-currency-rollback", "three-currency", "three-currency-rollback",
                       "cross-currency-fee-rollback", "cross-currency-supply"),
    "transfer_delegation": ("no-transfer-grant", "exact-transfer-grant", "replace-transfer-grant",
                            "definition-transfer-grant", "other-transfer-grant",
                            "foreign-transfer-grants", "standalone-transfer-grant"),
    "rotation": ("fee-transfer", "secondary-transfer", "return-to-fees", "third-transfer",
                 "resume-secondary", "resume-third"),
}


def book_start(book):
    # Skip the active definition, scale, and each key's two length-prefixed balances.
    at = 18
    for _ in range(book[17]):
        at += 32
        for _ in range(2):
            at += 1 + book[at]
    return at


def book_records(book, kind):
    at = book_start(book)
    while at < len(book):
        start = at
        at += 35 + int.from_bytes(book[start + 33:start + 35], "little")
        assert start + 35 < at <= len(book)
        if book[start] == kind:
            yield start, at


def role_records(book):
    return book_records(book, 3)


def substitute_caller_epoch(book, start, end):
    size, pos = varint(book, start + 35)
    role, permissions, epochs = fields(book, pos, pos + size, 3)
    count = int.from_bytes(epochs[:8], "little")
    stamps = fields(epochs, 8, len(epochs), 2 * count)
    index, = [i + 1 for i in range(0, len(stamps), 2) if b"CanModifyAccountMetadata" in stamps[i]]
    assert stamps[index] == (2).to_bytes(8, "little") and pos + size <= end
    stamps[index] = (77).to_bytes(8, "little")
    changed = compact(role, permissions, epochs[:8] + compact(*stamps))
    assert len(changed) == size
    return book[:pos] + changed + book[pos + size:]


def marked(data):
    digest = hashlib.blake2b(data, digest_size=32).digest()
    return digest[:-1] + bytes([digest[-1] | 1])


def role_projection(original):
    role, permissions, epochs = fields(original, 0, len(original), 3)
    tokens = fields(permissions, 8, len(permissions), int.from_bytes(permissions[:8], "little"))
    stamps = fields(epochs, 8, len(epochs), 2 * int.from_bytes(epochs[:8], "little"))
    assert len(set(tokens)) == len(tokens)
    assert stamps[::2] == [token for token in tokens if token in stamps[::2]]
    assert all(len(epoch) == 8 and any(epoch) for epoch in stamps[1::2])
    by_token = dict(zip(stamps[::2], stamps[1::2]))
    return role, [(token, by_token.get(token, bytes(8))) for token in tokens]


def permission_digest(tuples):
    if not tuples:
        return bytes(32)
    return marked(b"fastpq:v1:permission-table:blake2b-256" +
                  len(tuples).to_bytes(8, "little") + b"".join(sorted(tuples)))


def check_permission_root(book, case, height, profile):
    """Independently open the role projection in every stock FASTPQ statement."""
    tuples = []
    observed = {}
    for start, end in role_records(book):
        n, pos = varint(book, start + 35)
        assert pos + n <= end
        role, entries = role_projection(book[pos:pos + n])
        world_key = marked(b"iroha:world-net-delta:value:bare-v1\0" + role + len(role).to_bytes(8, "little"))
        assert world_key == book[start + 1:start + 33] and world_key != marked(role)
        name, = fields(role, 0, len(role), 1)
        width, offset = varint(name, 0)
        assert offset + width == len(name)
        name = name[offset:].decode()
        assert name not in observed and (end - pos - n) % 32 == 0
        observed[name] = (len(entries), (end - pos - n) // 32)
        for token, epoch in entries:
            if profile == "role_amendments":
                reissued = b"CanModifyAccountMetadata" in token or b'"extra"' in token
                expected = 6 if b"CanManageSmartContractCode" in token else (5 if height >= 5 and reissued else 4)
            elif profile in ("role_entry_limit", "role_book_limit"):
                expected = 3
            elif profile == "role_lifecycle":
                # Initial discards the proposed epoch 77, canonicalizes the
                # transfer and coalesces it with the other typed seed.
                assert b'"extra"' not in token
                expected = {"managers": 1, "editors": 2 if height < 5 else 5, "treasury": 10}[name]
            else:
                amended = name == "operators" and b"CanModifyAccountMetadata" in token
                if amended:
                    assert height in (13, 14, 15)
                expected = (15 if height == 15 else 13) if amended else 1
            assert epoch == expected.to_bytes(8, "little")
            tuples.append(marked(role) + marked(token) + epoch)
    if profile == "role_amendments":
        assert observed == {"alpha": (5 if height >= 6 else 4 if height >= 4 else 0, 1), "bravo": (0, 1), "gamma": (0, 1)}
    elif profile in ("role_entry_limit", "role_book_limit"):
        assert len(tuples) == (0 if height == 2 else (7 if profile == "role_entry_limit" else 15))
    elif profile == "role_lifecycle":
        expected_roles = {}
        if height <= 5:
            expected_roles["editors"] = (2, 2)
        if height in (5, 6):
            expected_roles["empty"] = (0, 1)
        if height <= 7:
            expected_roles["managers"] = (1, 1)
        if height in (10, 11):
            expected_roles["treasury"] = (6, int(height == 10))
        assert observed == expected_roles, (height, observed)
    else:
        assert len(tuples) == (4 if 13 <= height <= 15 else 3)
    root = permission_digest(tuples)
    decisions = json.loads((case / "manifest.json").read_bytes())["decisions"]
    statements = {case / f"fastpq-statement-{i}.nrt" for i in range(len(decisions))}
    assert statements and statements == set(case.glob("fastpq-statement-*.nrt"))
    for statement in statements:
        frame = statement.read_bytes()
        assert list(fields(frame, 40, len(frame), 12))[-2] == root


def check_limit(profile, book, case):
    (start, end), = [(a, b) for a, b in role_records(book) if b"alpha" in book[a:b]]
    size, pos = varint(book, start + 35)
    original = (case / "alpha.bare").read_bytes()
    entry = len(compact(original)) + end - pos - size
    # The holdings prefix precedes the Book and is outside its capacity.
    used = len(book) - book_start(book)
    prior = end - start - 35
    total = used + entry - prior
    assert prior <= 16384 and used <= 32768
    assert (entry > 16384, total > 32768) == (profile == "role_entry_limit", profile == "role_book_limit")
    print(f"Role entry {prior} -> {entry} bytes, Book {used} -> {total} bytes.", flush=True)


def check(peer, fixtures, work, profile, former_permissions=None):
    names = PROFILES[profile]
    account_only = profile in ("permissions", "delegation")
    roles = profile == "ledger_roles" or profile.startswith("role_")
    cold = account_only or roles or profile in ("ordered", "rotation", "transfer_delegation", "multi_currency", "identity_transfers", "mint_budget", "supply_delegation")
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

    if roles:
        opening = work / "derived-genesis"
        opening.mkdir()
        case = fixtures / names[0]
        built = run("genesis-world", case / "genesis.wire", first["network_id"], opening)
        built.check_returncode()
        assert bytes(map(int, built.stdout.split()[1:])).hex() == first["opening_root"]
        assert (opening / "opening.nrt").read_bytes() == (case / "opening.nrt").read_bytes()

    former_editors = None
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
            if profile == "ledger_roles":
                original = next(archive.glob("*.state"))
                parts = list(bank_fields(original))
                book = parts[3]
                roles = {}
                for start, end in role_records(book):
                    role_name = "issuers" if b"issuers" in book[start + 35:end] else "operators"
                    roles[role_name] = (start, end)
                assert set(roles) == {"issuers", "operators"}
                a, b = roles["issuers"]
                c, d = roles["operators"]
                assert d - c > 99 and book[d - 64:d - 32] < book[d - 32:d]
                # Keep the outer archive valid. One duplicate cannot authenticate
                # the missing membership, even though the supplied count is right.
                def flip(i):
                    return book[:i] + bytes([book[i] ^ 1]) + book[i + 1:]
                for label, changed in (
                    ("role key", flip(a + 1)),
                    ("role permission", flip(book.index(b"CanMintAssetWithDefinition", a, b))),
                    ("grant epoch", flip(b - 40)),
                    ("member", flip(b - 1)),
                    ("duplicate member", book[:d - 32] + book[d - 64:d - 32] + book[d:]),
                    ("missing role", book[:a] + book[b:]),
                    ("missing member", book[:c + 33] + (d - c - 67).to_bytes(2, "little")
                     + book[c + 35:d - 32] + book[d:]),
                ):
                    parts[3] = changed
                    parent.write_bytes(reframe(original.read_bytes(), compact(*parts)))
                    require_refusal(run("draft-round", *anchor, corrupted, app, draft), label)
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

        if profile == "role_lifecycle" and height in (3, 6, 7, 8, 12):
            altered = work / f"role-substitution-{height}"
            shutil.copytree(archive, altered)
            original = archive / (previous_result + ".state")
            parts = list(bank_fields(original))
            book = parts[3]
            records = list(role_records(book))
            changes = []
            if height == 3:
                (start, end), = [(a, b) for a, b in records if b"editors" in book[a:b]]
                former_editors = book[start:end]
                changes.append(("caller epoch", substitute_caller_epoch(book, start, end)))
                changes.append(("member order", book[:end - 64] + book[end - 32:end]
                                + book[end - 64:end - 32] + book[end:]))
            elif height == 6:
                assert former_editors is not None
                (start, end), = [(a, b) for a, b in records if b"editors" in book[a:b]]
                changes.append(("previous incarnation", book[:start] + former_editors + book[end:]))
                (start, end), = [(a, b) for a, b in records if b"empty" in book[a:b]]
                changes.append(("omitted empty role", book[:start] + book[end:]))
            elif height == 7:
                changes.append(("resurrected assignments", book + former_editors))
            elif height == 8:
                (start, end), = records
                # Move the intact manager role to the other registered account.
                members = (former_editors[-64:-32], former_editors[-32:])
                other, = [member for member in members if member != book[end - 32:end]]
                changes.append(("inherited management", book[:end - 32] + other + book[end:]))
            else:
                (start, end), = records
                changes.append(("omitted unassigned role", book[:start] + book[end:]))
            for label, changed in changes:
                assert changed != book
                parts[3] = changed
                (altered / original.name).write_bytes(reframe(original.read_bytes(), compact(*parts)))
                require_refusal(run("draft-round", *anchor, altered, app, draft), label)
                assert not list(draft.iterdir())
                print(f"H{height} refused {label} before publication.", flush=True)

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

        if profile == "ledger_roles" and height == 16:
            # H15 revoked and reissued the operators metadata grant. A fresh process
            # must refuse the H13 stamp that the identical token carried before.
            altered = work / "former-grant-epoch"
            shutil.copytree(archive, altered)
            original = archive / (previous_result + ".state")
            parts = list(bank_fields(original))
            book = parts[3]
            start, end = next((s, e) for s, e in role_records(book) if b"operators" in book[s + 35:e])
            current, former = (15).to_bytes(8, "little"), (13).to_bytes(8, "little")
            assert book.count(current, start, end) == 1 and book.count(former, start, end) == 0
            at = book.index(current, book.rindex(b"CanModifyAccountMetadata", start, end), end)
            clean = work / "reframed-control"
            clean.mkdir()
            (altered / original.name).write_bytes(reframe(original.read_bytes(), compact(*parts)))
            control = run("draft-round", *anchor, altered, app, clean)
            assert control.returncode == 0, (control.returncode, control.stderr)
            assert (clean / "result.bin").read_bytes().hex() == expected["result"]
            print("H16 accepted the reframed original at epoch 15.", flush=True)
            parts[3] = book[:at] + former + book[at + 8:]
            (altered / original.name).write_bytes(reframe(original.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, altered, app, draft), "former grant epoch")
            print("H16 refused epoch 13 with exit 19.", flush=True)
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

        if name == "amend-survivors":
            # Only the amendment needs this inactive definition. Substitute
            # the signer for its actual owner, preserving all record lengths.
            altered = work / "parked-owner"
            shutil.copytree(archive, altered)
            parent = altered / (previous_result + ".state")
            parts = list(bank_fields(parent))
            book = parts[3]
            (start, end), = book_records(book, 2)
            signer = bytes.fromhex(json.loads((case / "opening.json").read_text())["accounts"][0]["key"])
            key = b"".join(bytes((1, byte)) for byte in signer)
            prefix = b"\x21" + bytes(7) + b"\x01\x00"
            at = book.index(prefix, start + 35, end) + len(prefix)
            assert at + len(key) <= end and book[at:at + len(key):2] == bytes([1]) * 32
            assert book[at:at + len(key)] != key
            parts[3] = book[:at] + key + book[at + len(key):]
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, altered, app, draft), "parked definition owner", 18)
            assert not list(draft.iterdir())
            print("H5 refused the substituted parked owner with exit 18.", flush=True)

        if name in ("limit-above", "amend-invalid"):
            # The stock block commits. A local capacity or normalization refusal
            # must leave both the draft and the finalized archive untouched.
            if name == "limit-above":
                check_limit(profile, bank_fields(archive / (previous_result + ".state"))[3], case)
            retained = {p.name: p.read_bytes() for p in archive.iterdir() if p.is_file()}
            require_refusal(run("draft-round", *anchor, archive, app, draft), name, 18)
            assert not list(draft.iterdir())
            qc = work / f"{height}.qc"
            qc.write_bytes(Block(wire).qc)
            require_refusal(run("finalize-next-round", *anchor, archive, app, qc, archive), name, 18)
            assert retained == {p.name: p.read_bytes() for p in archive.iterdir() if p.is_file()}
            print(f"H{height} {name} refused before publication. Rust committed {expected['result']}.")
            return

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
        if roles:
            check_permission_root(state[3], case, height, profile)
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
    parser.add_argument("--supply-delegation", dest="profile", action="store_const", const="supply_delegation", help="Compare mint and burn delegation by owners and exact token holders")
    parser.add_argument("--role-amendments", dest="profile", action="store_const", const="role_amendments")
    parser.add_argument("--role-entry-limit", dest="profile", action="store_const", const="role_entry_limit")
    parser.add_argument("--role-book-limit", dest="profile", action="store_const", const="role_book_limit")
    parser.add_argument("--role-lifecycle", dest="profile", action="store_const", const="role_lifecycle", help="Compare role creation, removal, re-registration, seed normalization and rollback")
    parser.add_argument("--ledger-roles", dest="profile", action="store_const", const="ledger_roles", help="Compare direct grants, membership, role amendments, final epochs and rollback")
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
