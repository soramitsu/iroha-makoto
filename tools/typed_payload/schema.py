"""Parse the Rust schema dump and compile it into Norito wire nodes.

`schema.tsv` lines are `type_id <TAB> type_name <TAB> shape`, written by the
`makoto_typed_payload_corpus schema` example from the pinned Rust `IntoSchema`
metadata. The schema describes Rust structure, not the wire: types with
hand-written codecs are mapped by `wire_overrides` in `wire.py`.
"""

from dataclasses import dataclass, field
from pathlib import Path


def split_top(text: str, sep: str) -> list[str]:
    """Split on `sep` outside <>, (), [] and {} brackets."""
    parts, depth, start = [], 0, 0
    for i, c in enumerate(text):
        if c in "<([{":
            depth += 1
        elif c in ">)]}":
            depth -= 1
        elif c == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p for p in parts if p != ""] if text else []


@dataclass
class Shape:
    kind: str
    # struct: [(name, type)], tuple: [type], enum: [(tag, disc, type|None)]
    items: list = field(default_factory=list)
    args: list = field(default_factory=list)


def parse_shape(shape: str) -> Shape:
    if shape.startswith("struct{") and shape.endswith("}"):
        body = shape[len("struct{") : -1]
        items = []
        for part in split_top(body, "|"):
            name, ty = part.split(":", 1)
            items.append((name, ty))
        return Shape("struct", items)
    if shape.startswith("tuple(") and shape.endswith(")"):
        return Shape("tuple", split_top(shape[len("tuple(") : -1], "|"))
    if shape.startswith("enum{") and shape.endswith("}"):
        items = []
        for part in split_top(shape[len("enum{") : -1], "|"):
            tag, rest = part.split("#", 1)
            if "(" in rest:
                disc, ty = rest.split("(", 1)
                items.append((tag, int(disc), ty[:-1]))
            else:
                items.append((tag, int(rest), None))
        return Shape("enum", items)
    for prefix, kind in (
        ("vec<", "vec"),
        ("option<", "option"),
        ("map<", "map"),
        ("result<", "result"),
    ):
        if shape.startswith(prefix) and shape.endswith(">"):
            return Shape(kind, args=split_top(shape[len(prefix) : -1], ","))
    if shape.startswith("array[") and shape.endswith("]"):
        ty, n = shape[len("array[") : -1].rsplit(";", 1)
        return Shape("array", args=[ty, int(n)])
    if shape.startswith("fixed(") and shape.endswith(")"):
        ty, n = shape[len("fixed(") : -1].rsplit(";", 1)
        return Shape("fixed", args=[ty, int(n)])
    if shape.startswith("bitmap<"):
        inner = shape[len("bitmap<") :]
        ty = inner.split(">{", 1)[0]
        return Shape("bitmap", args=[ty])
    if shape in ("int", "compact-int", "binary32", "binary64", "string", "bool"):
        return Shape(shape)
    raise ValueError(f"unknown shape {shape!r}")


@dataclass
class Schema:
    types: dict  # type_id -> (type_name, Shape)
    instructions: list  # dicts


def load(directory: Path) -> Schema:
    types = {}
    for line in (directory / "schema.tsv").read_text().splitlines():
        type_id, name, shape = line.split("\t")
        types[type_id] = (name, parse_shape(shape))
    instructions = []
    for line in (directory / "instructions.tsv").read_text().splitlines():
        wire, mode, root, frame, hash_hex, label, align = line.split("\t")
        instructions.append(
            {
                "wire_id": wire,
                "tolerant": mode == "tolerant",
                "root": root,
                "frame": frame,
                "hash": bytes.fromhex(hash_hex),
                "label": label,
                "align": int(align),
            }
        )
    return Schema(types, instructions)
