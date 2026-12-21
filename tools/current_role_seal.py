"""Open the current World role table and rebuild its FASTPQ permission root.

An empty table has no original bytes. Otherwise the originals form a compact
Norito sequence of bare roles in ascending World key digest order. The statement
commits all roles. Query authorization separately checks the signer's actual
assignments. See specs/fastpq_source_statements.md in the Rust repository.
"""

from check_current_contract import iroha_hash
from check_current_denied import value_hash, world_rows
from check_current_outputs import u64
from tamper_replay import compact, fields


def _record(raw, count):
    if count > len(raw):
        raise AssertionError("too many fields for the role original")
    try:
        parts = fields(raw, 0, len(raw), count)
    except IndexError as exc:
        raise AssertionError("truncated role original") from exc
    if compact(*parts) != raw:
        raise AssertionError("noncanonical field length in role original")
    return parts


def _sequence(raw, width=1):
    if len(raw) < 8:
        raise AssertionError("missing role sequence length")
    return _record(raw[8:], width * int.from_bytes(raw[:8], "little"))


def _text(raw):
    text, = _record(raw, 1)
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AssertionError("invalid UTF-8 in role original") from exc


def _permission_order(token):
    # BTreeSet compares the two strings, independently of their wire lengths.
    name, payload = _record(token, 2)
    encoded, = _record(payload, 1)
    return _text(name), _text(encoded)


def _roles(roles):
    if not roles:
        return
    originals = _sequence(roles)
    if not originals:
        raise AssertionError("omit the role original for an empty World table")
    previous = b""
    for original in originals:
        role_id, permissions, epochs = _record(original, 3)
        name, = _record(role_id, 1)
        key = value_hash(role_id)
        if not _text(name) or key <= previous:
            raise AssertionError("empty, repeated or unordered role ID")
        previous = key
        tokens = _sequence(permissions)
        ordered = [_permission_order(token) for token in tokens]
        if ordered != sorted(set(ordered)):
            raise AssertionError("unordered or duplicate role permission")
        # Sparse epoch keys must be an ordered subset of the permission set.
        stamps = _sequence(epochs, width=2)
        grants = dict.fromkeys(tokens, 0)
        for token, epoch in zip(stamps[::2], stamps[1::2], strict=True):
            if token not in grants or grants[token] or len(epoch) != 8 or not any(epoch):
                raise AssertionError("invalid role permission epoch")
            grants[token] = int.from_bytes(epoch, "little")
        if [token for token in tokens if grants[token]] != stamps[::2]:
            raise AssertionError("unordered role permission epochs")
        yield key, original, role_id, grants


def role_records(roles: bytes) -> dict[bytes, dict[bytes, int]]:
    """Map each bare RoleId to its bare permissions and their grant heights."""
    return {role_id: grants for _, _, role_id, grants in _roles(roles)}


def permission_root(world: bytes, roles: bytes) -> bytes:
    """Check exhaustive World coverage before sealing the sorted role tuples."""
    expected = {key: digest for (table, key), digest in world_rows(world).items()
                if table == "world.roles"}
    actual = {}
    entries = []
    for key, original, role_id, grants in _roles(roles):
        actual[key.hex()] = value_hash(original).hex()
        # World keys include the value domain and length. FASTPQ hashes each
        # bare Norito object directly and sorts the full 72-byte tuples.
        role_hash = iroha_hash(role_id)
        entries.extend(role_hash + iroha_hash(token) + u64(epoch) for token, epoch in grants.items())
    if actual != expected:
        raise AssertionError("role originals differ from the complete World role table")
    if not entries:
        return bytes(32)
    return iroha_hash(b"fastpq:v1:permission-table:blake2b-256" +
                      u64(len(entries)) + b"".join(sorted(entries)))
