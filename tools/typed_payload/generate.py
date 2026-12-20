"""Schema-driven instruction values for corpus coverage.

Rust fixtures seed only some instructions and few enum variants. This module builds,
for every built-in instruction and every enum variant reachable from one, a value of
the instruction's payload type that selects that variant, from the compiled wire
table. Leaves and nested values reuse payloads harvested from the validated fixture
seeds where one exists, so most generated values are admissible; the Rust oracle
decides each one, and admitted values are then mutated like fixture seeds.
"""

import collections

import key_leaf
import wire as W


def u32(n):
    return n.to_bytes(4, "little")


def u64(n):
    return n.to_bytes(8, "little")


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def fld(b):
    return varint(len(b)) + b


# Leaf payloads used when no fixture provides one.
DEFAULT_LEAF = {
    "account_commitment": u64(50) + bytes([4, 1]) + bytes(48),
    "hash": bytes(31) + b"\x01",
    "name": fld(b"a"),
    "json": fld(fld(b"null")),
    "hash_wire32": bytes([2, 1, 0, 2, 32, 0, 32]) + bytes(31) + b"\x01",
    "chain_id": fld(fld(b"makoto-chain")),
    "signature": u64(64) + b"\x01\x01" * 64,
}


# Values that satisfy a CHECKED rule whose derived default would not.
DEFAULT_CHECKED = {
    "multisig_policy": key_leaf.policy([key_leaf.member(0, key_leaf.ED25519_BASE, 1)], 1),
    "multisig_member": key_leaf.member(0, key_leaf.ED25519_BASE, 1),
    "sccp_bytes_4k": fld(u64(1) + b"\x07"),
    "sccp_bytes_1m": fld(u64(1) + b"\x07"),
    "sccp_bytes_8m": fld(u64(1) + b"\x07"),
}


def children(node):
    k = node[0]
    if k in (W.RECORD,):
        return list(node[1])
    if k == W.ENUM:
        return [p for _d, p, _i in node[1] if p is not None]
    if k in (W.OPTION, W.VEC, W.SET, W.ALIAS):
        return [node[1]]
    if k == W.ARRAY:
        return [node[1]]
    if k in (W.RESULT, W.MAP, W.ENTRIES):
        return [node[1], node[2]]
    if k in (W.CHECKED, W.TAIL):
        return [node[1]]
    return []


class Generator:
    def __init__(self, table, instructions):
        self.t = table
        self.instructions = instructions
        self.samples = {}  # node -> a validated payload
        self.parents = collections.defaultdict(set)
        for ty, node in enumerate(table.nodes):
            for ch in children(node):
                self.parents[ch].add(ty)

    def harvest(self, body, visits):
        for ty, start, end, _depth in visits:
            self.samples.setdefault(ty, bytes(body[start:end]))

    def path_to(self, root, target):
        """Nodes on one shortest path from root to target (inclusive), or None."""
        prev, queue, seen = {root: None}, collections.deque([root]), {root}
        while queue:
            ty = queue.popleft()
            if ty == target:
                path = set()
                while ty is not None:
                    path.add(ty)
                    ty = prev[ty]
                return path
            for ch in children(self.t.nodes[ty]):
                if ch not in seen:
                    seen.add(ch)
                    prev[ch] = ty
                    queue.append(ch)
        return None

    def value(self, ty, path=frozenset(), choice=None, depth=0):
        """A payload of node `ty`; nodes in `path` steer towards `choice` = (enum, disc)."""
        if depth > 24:
            path = frozenset()
        if ty not in path and ty in self.samples:
            return self.samples[ty]
        node = self.t.nodes[ty]
        k = node[0]
        rec = lambda ch: self.value(ch, path, choice, depth + 1)
        if k == W.RAW:
            return bytes(node[1])
        if k == W.NONZERO:
            return b"\x01" + bytes(node[1] - 1)
        if k == W.BOOL:
            return b"\x00"
        if k == W.CHAR:
            return u32(0x61)
        if k == W.UNIT:
            return b""
        if k == W.STRING:
            return fld(b"a")
        if k in (W.BYTES, W.BOUNDED_BYTES):
            return u64(0)
        if k == W.RECORD:
            parts = [rec(ch) for ch in node[1]]
            return None if None in parts else b"".join(fld(p) for p in parts)
        if k == W.CHECKED:
            if node[2] in DEFAULT_CHECKED:
                return DEFAULT_CHECKED[node[2]]
            return rec(node[1])
        if k == W.TAIL:
            parts = [rec(ch) for ch in self.t.nodes[node[1]][1][: node[3]]]
            return None if None in parts else b"".join(fld(p) for p in parts)
        if k == W.ALIAS:
            return rec(node[1])
        if k == W.ENUM:
            options = node[1]
            pick = None
            if choice and choice[0] == ty:
                pick = next((o for o in options if o[0] == choice[1]), None)
            if pick is None:
                pick = next((o for o in options if o[1] is not None and o[1] in path), None)
            for candidate in ([pick] if pick else []) + list(options):
                disc, p, inline = candidate
                if p is None:
                    return u32(disc)
                inner = rec(p)
                if inner is not None:
                    return u32(disc) + (inner if inline else fld(inner))
            return None
        if k == W.OPTION:
            if node[1] in path:
                inner = rec(node[1])
                if inner is not None:
                    return b"\x01" + fld(inner)
            return b"\x00"
        if k == W.RESULT:
            inner = rec(node[1])
            return None if inner is None else b"\x00" + fld(inner)
        if k == W.VEC:
            if node[1] in path:
                inner = rec(node[1])
                if inner is not None:
                    return u64(1) + fld(inner)
            return u64(0)
        if k == W.ARRAY:
            inner = rec(node[1])
            return None if inner is None else fld(inner) * node[2]
        if k in (W.SET, W.MAP, W.ENTRIES):
            return u64(0)
        if k == W.LEAF:
            return DEFAULT_LEAF.get(node[1])
        return None

    def cases(self):
        """(wire id, body, label) for every instruction and reachable enum variant."""
        out = []
        for wid, (root, *_rest) in sorted(self.instructions.items()):
            body = self.value(root)
            if body is not None:
                out.append((wid, body, "default"))
        # Each enum is reached through the first instruction (in wire-id order) that
        # reaches it; one value per variant.
        owner = {}
        # Prefer instructions whose frames Rust decodes: a tolerant frame is an opaque
        # envelope to the payload decode, so a variant inside it is never decoded there.
        order = sorted(self.instructions.items(), key=lambda item: (bool(item[1][-1]), item[0]))
        for wid, (root, *_rest) in order:
            for ty in self.path_to_all(root):
                if self.t.nodes[ty][0] == W.ENUM:
                    owner.setdefault(ty, (wid, root))
        for ty, (wid, root) in sorted(owner.items()):
            path = frozenset(self.path_to(root, ty))
            for disc, _p, _i in self.t.nodes[ty][1]:
                body = self.value(root, path, (ty, disc))
                if body is not None:
                    out.append((wid, body, f"variant {self.t.names[ty]}#{disc}"))
        return out

    def path_to_all(self, root):
        seen, stack = set(), [root]
        while stack:
            ty = stack.pop()
            if ty in seen:
                continue
            seen.add(ty)
            stack.extend(children(self.t.nodes[ty]))
        return sorted(seen)
