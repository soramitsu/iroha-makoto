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


LIMIT_BLOCKS = ("limit-opening", "limit-below", "limit-above", "limit-restart")
PROFILES = {
    "resources": ("domain-reserved", "domain-permission", "domain-rollback", "domain-delete",
                  "domain-gone", "account-absent", "account-create", "account-permission",
                  "account-rollback", "account-delete", "account-recreate", "funded-rollback", "funded-delete", "funded-recreate"),
    "direct_scale": ("direct-many", "direct-large", "direct-revoke", "wide-register", "wide-grant",
                     "wide-block", "direct-holders", "direct-remove", "direct-empty", "text-payloads",
                     "text-upgrade"),
    "role_scale": ("scale-open", "scale-bytes", "scale-slots", "scale-over", "scale-recreate",
                   *(f"scale-{i:02}" for i in range(40)), "scale-delete", "scale-restart"),
    # The verifier-owned bound-edge chains differ in their later cases (verify-replace or
    # verify-escape at H4, verify-orphan or verify-rejoin at H11), so the cases are read
    # from the fixtures, ordered by the height in each manifest (fixture_cases).
    "role_verify": (),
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
        if book[start] == 6:
            at += 65
        elif book[start] in (3, 9):
            # Role rows and direct permission sets carry a four-byte length.
            at += 37 + int.from_bytes(book[start + 33:start + 37], "little")
        else:
            at += 35 + int.from_bytes(book[start + 33:start + 35], "little")
        assert start + 35 < at <= len(book)
        if book[start] == kind:
            yield start, at


def role_records(book):
    return book_records(book, 3)


def assignments(book):
    rows = {}
    for start, end in book_records(book, 6):
        key = book[start + 1:start + 33]
        rows.setdefault(key, []).append((start, end))
    return rows


def substitute_caller_epoch(book, start, end):
    size, pos = end - start - 37, start + 37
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


def world_value(original):
    return marked(b"iroha:world-net-delta:value:bare-v1\0" + original +
                  len(original).to_bytes(8, "little"))


def role_pages(parent):
    pages = []
    while (page := parent.with_name(f"{len(pages)+1}{parent.stem}.roles")).exists():
        pages.append(page)
    return pages


def retained_roles(parent, height):
    live = {}
    states = sorted((int.from_bytes(bank_fields(p)[1], "little"), p)
                    for p in parent.parent.glob("*.state"))
    for h, path in states:
        if h > height:
            break
        parts = bank_fields(path)
        if len(parts) == 17:
            assert not live
            continue
        pages = role_pages(path)
        assert pages
        previous = b""
        for index, page in enumerate(pages):
            data = page.read_bytes()
            assert data[0] == int(index + 1 < len(pages))
            pos = 1
            while pos < len(data):
                tag = data[pos]
                assert tag in (3, 6, 7, 8)
                width = 33 if tag in (3, 7) else 65
                key = data[pos + 1:pos + width]
                assert key > previous
                previous = key
                end = pos + width
                if tag == 3:
                    end += 4 + int.from_bytes(data[end:end + 4], "little")
                assert end <= len(data)
                if tag in (7, 8):
                    del live[key]
                else:
                    assert live.get(key) != data[pos:end]
                    live[key] = data[pos:end]
                pos = end
        assert len(live) == int.from_bytes(parts[17][32:], "little")
    return b"".join(live[key] for key in sorted(live))


def complete_state(parent, parts):
    """Rebuild the exact stock World independently from detached typed records."""
    if len(parts) == 17:
        return parts
    assert not list(role_records(parts[3])) and not assignments(parts[3])
    book = parts[3] + retained_roles(parent, int.from_bytes(parts[1], "little"))
    world = parts[9]
    schema, sequence = fields(world, 40, len(world), 2)
    rows = fields(sequence, 8, len(sequence), int.from_bytes(sequence[:8], "little"))
    initial = len(rows)
    members = assignments(book)
    for start, end in role_records(book):
        original = book[start + 37:end]
        role, _, _ = fields(original, 0, len(original), 3)
        key = world_value(role)
        assert key == book[start + 1:start + 33]
        rows.append(compact(compact(b"world.roles"), bytes(4), b"\x01\x20" + key,
                            world_value(original)))
        for a, b in members.pop(key, []):
            controller = b"\0" + book[a + 33:b]
            public = len(controller).to_bytes(8, "little") + b"".join(
                b"\x01" + bytes([byte]) for byte in controller)
            account = bytes(4) + compact(public)
            position = world_value(compact(account, role))
            rows.append(compact(compact(b"world.account_roles"), bytes(4),
                                b"\x01\x20" + position, world_value(b"")))
    assert not members and len(rows) - initial == int.from_bytes(parts[17][32:], "little")

    def order(row):
        name, _, key, _ = fields(row, 0, len(row), 4)
        _, pos = varint(name, 0)
        return name[pos:], key

    rows.sort(key=order)
    parts = list(parts)
    parts[3] = book
    parts[9] = reframe(world, compact(schema, len(rows).to_bytes(8, "little") + compact(*rows)))
    return parts


def role_projection(original):
    role, permissions, epochs = fields(original, 0, len(original), 3)
    tokens = fields(permissions, 8, len(permissions), int.from_bytes(permissions[:8], "little"))
    stamps = fields(epochs, 8, len(epochs), 2 * int.from_bytes(epochs[:8], "little"))
    assert len(set(tokens)) == len(tokens)
    assert stamps[::2] == [token for token in tokens if token in stamps[::2]]
    assert all(len(epoch) == 8 and any(epoch) for epoch in stamps[1::2])
    by_token = dict(zip(stamps[::2], stamps[1::2]))
    return role, [(token, by_token.get(token, bytes(8))) for token in tokens]


def permission_units(token):
    """Count the two UTF-8 originals independently of the peer's size arithmetic."""
    name, payload = fields(token, 0, len(token), 2)
    spelling, = fields(name, 0, len(name), 1)
    json, = fields(payload, 0, len(payload), 1)
    stored, = fields(json, 0, len(json), 1)
    return 64 + 2 * (len(spelling) + len(stored))


def permission_digest(tuples):
    if not tuples:
        return bytes(32)
    return marked(b"fastpq:v1:permission-table:blake2b-256" +
                  len(tuples).to_bytes(8, "little") + b"".join(sorted(tuples)))


def check_permission_root(book, case, height, profile):
    """Independently open the role projection in every stock FASTPQ statement."""
    tuples = []
    observed = {}
    members = assignments(book)
    for start, end in role_records(book):
        n, pos = end - start - 37, start + 37
        assert pos + n <= end
        role, entries = role_projection(book[pos:pos + n])
        world_key = marked(b"iroha:world-net-delta:value:bare-v1\0" + role + len(role).to_bytes(8, "little"))
        assert world_key == book[start + 1:start + 33] and world_key != marked(role)
        name, = fields(role, 0, len(role), 1)
        width, offset = varint(name, 0)
        assert offset + width == len(name)
        name = name[offset:].decode()
        assert name not in observed
        charge = sum(permission_units(token) for token, _ in entries)
        assert charge <= 65536
        if profile == "role_scale" and name == "alpha" and height >= 3:
            assert charge == 65536
        if profile == "role_verify":
            full = {"wide": 3, "rep": 4, "split": 5}
            if name in full and height >= full[name]:
                assert charge == 65536, (name, height, charge)
            if name == "dom":
                assert (charge == 65536) == (height >= 16), (height, charge)
        observed[name] = (len(entries), len(members.pop(world_key, [])))
        for token, epoch in entries:
            if profile == "role_verify":
                # Epochs are compared through the World and result roots.
                tuples.append(marked(role) + marked(token) + epoch)
                continue
            if profile in ("resources", "direct_scale"):
                expected = 1
            elif profile == "role_scale":
                expected = (3 if height < 6 else 6) if name == "alpha" else 7 + int(name.split("_")[1])
            elif profile == "role_amendments":
                reissued = b"CanModifyAccountMetadata" in token or b'"extra"' in token
                expected = 6 if b"CanManageSmartContractCode" in token else (5 if height >= 5 and reissued else 4)
            elif profile in ("role_entry_limit", "role_book_limit"):
                expected = 4 if b'"extra":"9' in token else 3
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
    assert not members
    if profile == "direct_scale":
        # No removal in this chain names a cleanup seed.
        assert observed == {"cleanup": (4, 1), "guest": (0, 1)}, observed
    elif profile == "resources":
        assert observed == {"cleanup": (1 + int(height < 5) + 2 * int(height < 11), 1),
                            "guest": (0, 1 + int(8 <= height < 11))}, observed
    elif profile == "role_scale":
        from collections import Counter
        census = Counter(book[a + 33:b] for a, b in book_records(book, 6))
        assert max(census.values()) <= 64
        if height in (4, 5):
            assert max(census.values()) == 64
        assert not {"rolled_back", "duplicate_rollback", "excess"}.intersection(observed)
        groups = min(40, max(0, height - 6))
        teams = [counts for name, counts in observed.items() if name.startswith("team_")]
        assert len(teams) == 50 * groups
        assert sum(count for _, count in teams) == 125 * groups - (2 if height >= 47 else 0)
        if height == 46:
            assert sum(v == 5 for v in census.values()) == 1000
        assert observed["alpha"] == (int(height >= 3), 2 if height == 5 else 1)
    elif profile == "role_verify":
        from collections import Counter
        census = Counter(book[a + 33:b] for a, b in book_records(book, 6))
        assert max(census.values()) <= 64
        assert (max(census.values()) == 64) == (height >= 7), (height, census.most_common(2))
        assert not {"rolled_back", "excess"}.intersection(observed)
        assert ("late" in observed) == (height >= 8)
        if height >= 6:
            assert observed["seeded"] == (1, 1)
        if height >= 9:
            assert observed["solo"] == (0, {9: 1, 10: 0}.get(height, 2)), (height, observed["solo"])
        if 9 <= height <= 11:
            assert observed["pair"] == (0, 2 if height == 9 else 1)
        if height >= 13:
            assert observed["pair"] == (0, 1)
    elif profile == "role_amendments":
        assert observed == {"alpha": (5 if height >= 6 else 4 if height >= 4 else 0, 1), "bravo": (0, 1), "gamma": (0, 1)}
    elif profile in ("role_entry_limit", "role_book_limit"):
        assert len(tuples) == (0 if height == 2 else (7 if profile == "role_entry_limit" else 15) + int(height >= 4))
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
    # Reconstruct the old packed lengths to show both former cutoff crossings.
    members = assignments(book)
    def packed(a, b):
        return len(compact(book[a + 37:b])) + 32 * len(members.get(book[a + 1:a + 33], []))
    prior = packed(start, end)
    entry = len(compact((case / "alpha.bare").read_bytes())) + 32
    used = sum(35 + packed(a, b) for a, b in role_records(book))
    used += sum(b - a for kind in (0, 1, 2, 4, 5) for a, b in book_records(book, kind))
    # A direct set was a row with a two-byte length before it moved to the role file.
    used += sum(b - a - 2 for a, b in book_records(book, 9))
    total = used + entry - prior
    assert prior <= 16384 and used <= 32768
    assert (entry > 16384, total > 32768) == (profile == "role_entry_limit", profile == "role_book_limit")
    print(f"Role entry {prior} -> {entry} bytes, Book {used} -> {total} bytes.", flush=True)


def check_direct_rows(book, name):
    """Show the peer's direct sets crossing the former 16,384-byte and 511-record limits."""
    rows = []
    for start, end in book_records(book, 9):
        count = int.from_bytes(book[start + 37:start + 45], "little")
        records = fields(book, start + 45, end, count)
        assert len(records) == count
        rows.append((count, end - start - 37, max(len(r) for r in records), records))
    largest = max(rows, key=lambda r: r[1])
    print(f"{name}: {len(rows)} direct sets, largest {largest[0]} records in {largest[1]} bytes.", flush=True)
    transfers = max(sum(b"CanTransferAsset" in r for r in row[3]) for row in rows)
    expected = {"direct-many": 150, "direct-large": 150, "direct-revoke": 50, "wide-register": 50,
                "wide-grant": 50, "wide-block": 50, "direct-holders": 50, "direct-remove": 50,
                "direct-empty": 2, "text-payloads": 2}[name]
    assert transfers == expected, (name, transfers)
    # Sets holding exactly one or two transfer tokens: the 1,000 accounts one block registers,
    # 129 granted in one transaction and all 1,000 in one block, past 128 accounts and 512 claims.
    wide = sorted(sum(b"CanTransferAsset" in r for r in row[3]) for row in rows
                  if 0 < sum(b"CanTransferAsset" in r for r in row[3]) <= 2)
    if name in ("direct-many", "direct-large", "direct-revoke", "wide-register"):
        expected_wide = []
    elif name == "wide-grant":
        expected_wide = [1] * 129
    else:
        expected_wide = [1] * 871 + [2] * 129
    assert wide == expected_wide, (name, len(wide))
    if name in ("direct-many", "direct-large"):
        assert largest[1] > 16384
    if name == "direct-large":
        assert max(row[2] for row in rows) > 16384
    holders = sum(any(b"CanMintAssetToAccount" in r for r in row[3]) for row in rows)
    assert holders == (1041 if name == "direct-holders" else 0), (name, holders)


def fixture_cases(fixtures):
    """Case directories of a certified chain, ordered by their manifest heights from H2."""
    cases = sorted((json.loads((d / "manifest.json").read_text())["height"], d.name)
                   for d in fixtures.iterdir() if d.is_dir() and (d / "manifest.json").is_file())
    assert [h for h, _ in cases] == list(range(2, 2 + len(cases))), cases
    return tuple(name for _, name in cases)


def check(peer, fixtures, work, profile, former_permissions=None):
    names = fixture_cases(fixtures) if profile == "role_verify" else PROFILES[profile]
    account_only = profile in ("permissions", "delegation")
    roles = profile in ("ledger_roles", "resources", "direct_scale") or profile.startswith("role_")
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
        # Scale checks deliberately reopen the entire certified prefix in a
        # fresh process, including every changed role page on a shared disk.
        return subprocess.run([peer, *args], env={**os.environ, "PATH": ""}, cwd=work,
                              timeout=1800 if profile == "role_scale" else 300,
                              capture_output=True, text=True)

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
                members = assignments(book)
                (issuer, issuer_end), = members[book[a + 1:a + 33]]
                (first_member, middle), (second, last) = members[book[c + 1:c + 33]]
                assert middle == second and book[first_member:middle] < book[second:last]
                # Keep the outer archive valid. One duplicate cannot authenticate
                # the missing membership, even though the supplied count is right.
                def flip(i):
                    return book[:i] + bytes([book[i] ^ 1]) + book[i + 1:]
                for label, changed in (
                    ("role key", flip(a + 1)),
                    ("role permission", flip(book.index(b"CanMintAssetWithDefinition", a, b))),
                    ("grant epoch", flip(b - 8)),
                    ("member", flip(issuer_end - 1)),
                    ("duplicate member", book[:second] + book[first_member:middle] + book[last:]),
                    ("missing role", book[:a] + book[b:]),
                    ("missing member", book[:second] + book[last:]),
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
                (a, b), (c, d) = assignments(book)[book[start + 1:start + 33]]
                former_members = book[a:d]
                changes.append(("member order", book[:a] + book[c:d] + book[a:b] + book[d:]))
            elif height == 6:
                assert former_editors is not None
                (start, end), = [(a, b) for a, b in records if b"editors" in book[a:b]]
                changes.append(("previous incarnation", book[:start] + former_editors + book[end:]))
                (start, end), = [(a, b) for a, b in records if b"empty" in book[a:b]]
                changes.append(("omitted empty role", book[:start] + book[end:]))
            elif height == 7:
                changes.append(("resurrected assignments", book + former_members))
            elif height == 8:
                (start, end), = records
                # Move the intact manager role to the other registered account.
                (_, end), = assignments(book)[book[start + 1:start + 33]]
                members = (former_members[33:65], former_members[-32:])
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

        if name == "limit-above":
            check_limit(profile, bank_fields(archive / (previous_result + ".state"))[3], case)
        if name == "scale-over":
            altered = work / "altered-pages"
            shutil.copytree(archive, altered)
            parent = altered / (previous_result + ".state")
            pages = role_pages(parent)
            assert len(pages) >= 2
            last = pages[-1]
            original = last.read_bytes()
            last.unlink()
            require_refusal(run("draft-round", *anchor, altered, app, draft), "missing role page")
            last.write_bytes(original + original[1:])
            require_refusal(run("draft-round", *anchor, altered, app, draft), "repeated role page")
            last.write_bytes(original)
            parts = bank_fields(parent)
            parts[-1] = parts[-1][:32] + bytes(8)
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, altered, app, draft), "false role count")
            assert not list(draft.iterdir())
            print("H5 refused missing and repeated page data and a false row count with exit 19.")

        if name in ("limit-restart", "amend-invalid", "scale-20", "scale-restart", "verify-restart"):
            altered = work / f"altered-original-{height}"
            shutil.copytree(archive, altered)
            parent = altered / (previous_result + ".state")
            parts = list(bank_fields(parent))
            book = complete_state(parent, parts)[3]
            start, end = next((a, b) for a, b in role_records(book) if b'"extra"' in book[a:b])
            clean = work / f"control-{height}"
            clean.mkdir()
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            control = run("draft-round", *anchor, altered, app, clean)
            assert control.returncode == 0, (control.returncode, control.stderr)
            assert (clean / "result.bin").read_bytes().hex() == expected["result"]
            # Change both copies of a raw token while preserving its weight and epoch.
            before = book[start:end]
            marker = b'"extra":"'
            at = before.rindex(marker) + len(marker)
            key = before[at:before.index(b'"', at)]
            raw = marker + key + b'"'
            assert before.count(raw) == 2 and key[-1:] < b'z'
            changed = before.replace(raw, marker + key[:-1] + b'z"')
            assert changed != before and len(changed) == len(before)
            if len(parts) == 18:
                page, = [p for p in altered.glob("*.roles") if before in p.read_bytes()]
                page.write_bytes(page.read_bytes().replace(before, changed))
            else:
                parts[3] = book[:start] + changed + book[end:]
                parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            retained = {p.name: p.read_bytes() for p in altered.iterdir() if p.is_file()}
            require_refusal(run("draft-round", *anchor, altered, app, draft), "altered raw token")
            assert not list(draft.iterdir())
            qc = work / f"altered-{height}.qc"
            qc.write_bytes(Block(wire).qc)
            require_refusal(run("finalize-next-round", *anchor, altered, app, qc, altered), "altered raw token")
            assert retained == {p.name: p.read_bytes() for p in altered.iterdir() if p.is_file()}
            print(f"H{height} accepted the reframed original and refused the altered role with exit 19.")

        if profile == "resources" and height in (5, 11):
            altered = work / f"changed-grant-{height}"
            shutil.copytree(archive, altered)
            parent = altered / (previous_result + ".state")
            parts = list(bank_fields(parent))
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            control = work / f"control-{height}"
            control.mkdir()
            run("draft-round", *anchor, altered, app, control).check_returncode()
            assert (control / "result.bin").read_bytes().hex() == expected["result"]
            book = parts[3]
            if height == 11:
                a, b = next((a, b) for a, b in book_records(book, 0) if b"visits" in book[a:b])
                parts[3] = book[:a] + book[a:b].replace(b"visits", b"visitx") + book[b:]
                parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
                require_refusal(run("draft-round", *anchor, altered, app, draft), "altered account metadata", 19)
                assert not list(draft.iterdir())
                print("H11 refused altered account metadata.")
            a, b = next((a, b) for a, b in book_records(book, 9) if b"CanUnregisterAccount" in book[a:b])
            parts[3] = book[:a] + book[a:b].replace(b"CanUnregisterAccount", b"CanUnregisterAccounX") + book[b:]
            parent.write_bytes(reframe(parent.read_bytes(), compact(*parts)))
            require_refusal(run("draft-round", *anchor, altered, app, draft), "altered direct grant", 18)
            assert not list(draft.iterdir())
            print(f"H{height} accepted the reframed State and refused the altered direct grant.")
        if name == "text-upgrade":
            # The peer does not execute Upgrade: it must stop rather than commit a result.
            stopped = run("draft-round", *anchor, archive, app, draft)
            assert stopped.returncode != 0 and not stopped.stdout, (stopped.returncode, stopped.stderr)
            assert not list(draft.iterdir())
            print(f"H{height} {name}: the peer stops at the rejected executor upgrade with exit "
                  f"{stopped.returncode}; Rust commits R {expected['result']}.", flush=True)
            break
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
        parent = archive / (previous_result + ".state")
        state = complete_state(parent, bank_fields(parent))
        assert state[9] == (case / "closing.nrt").read_bytes()
        if name == "limit-above":
            book = state[3]
            start, end = next((a, b) for a, b in role_records(book) if b"alpha" in book[a:b])
            n, pos = end - start - 37, start + 37
            assert pos + n <= end and book[pos:pos + n] == (case / "alpha.bare").read_bytes()
        if roles:
            check_permission_root(state[3], case, height, profile)
        if profile == "direct_scale":
            check_direct_rows(state[3], case.name)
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
    parser.add_argument("--resources", dest="profile", action="store_const", const="resources")
    parser.add_argument("--direct-scale", dest="profile", action="store_const", const="direct_scale",
                        help="Compare direct permission sets past the former fixed limits")
    parser.add_argument("--role-scale", dest="profile", action="store_const", const="role_scale")
    parser.add_argument("--role-amendments", dest="profile", action="store_const", const="role_amendments")
    parser.add_argument("--role-verify", dest="profile", action="store_const", const="role_verify", help="Compare verifier-owned role bound edges")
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
