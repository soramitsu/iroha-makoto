"""Find record fields written as a literal `[u8; N]` in the Rust sources.

The Norito derive classifies a field by its syntax: a field whose declared type is
literally `[u8; N]` is written as `[len = N][N raw bytes]`, while the same array
reached through a type alias (`type DirectoryId = [u8; 32]`) or a wrapper is
written as N individually framed bytes. `IntoSchema` metadata cannot tell the two
apart, so the generator consults this scan. Output keys are `Owner.field` for named
fields and `Owner.<index>` for tuple fields, with `Enum::Variant` owners for enum
variants.
"""

import re
from pathlib import Path

ITEM = re.compile(r"\b(struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)")
LITERAL = re.compile(r"^\[\s*u8\s*;\s*[^\]]+\]$")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def matching(text: str, at: int) -> int:
    """Index after the bracket that closes text[at]."""
    pairs = {"{": "}", "(": ")", "[": "]", "<": ">"}
    stack = [pairs[text[at]]]
    i = at + 1
    while i < len(text) and stack:
        c = text[i]
        if c in "{([":
            stack.append(pairs[c])
        elif c in "})]" and stack and c == stack[-1]:
            stack.pop()
        i += 1
    return i


def split_top(body: str):
    parts, depth, start = [], 0, 0
    for i, c in enumerate(body):
        if c in "{([<":
            depth += 1
        elif c in "})]>":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(body[start:i])
            start = i + 1
    parts.append(body[start:])
    return [p.strip() for p in parts if p.strip()]


def strip_attrs(part: str) -> str:
    while part.startswith("#") and "[" in part:
        end = matching(part, part.index("["))
        part = part[end:].strip()
    return re.sub(r"^pub(\s*\([^)]*\))?\s+", "", part)


def fields(body: str, tuple_like: bool):
    out = []
    for index, part in enumerate(split_top(body)):
        part = strip_attrs(part)
        if tuple_like:
            out.append((str(index), part))
        elif ":" in part:
            name, ty = part.split(":", 1)
            out.append((name.strip(), ty.strip()))
    return out


def scan_file(text: str, found: set):
    text = strip_comments(text)
    for m in ITEM.finditer(text):
        kind, name = m.groups()
        i = m.end()
        # Skip generics and where clauses up to the body.
        while i < len(text) and text[i] not in "{(;":
            if text[i] == "<":
                i = matching(text, i)
                continue
            i += 1
        if i >= len(text) or text[i] == ";":
            continue
        end = matching(text, i)
        body = text[i + 1 : end - 1]
        if kind == "struct":
            for field, ty in fields(body, text[i] == "("):
                if LITERAL.match(ty):
                    found.add(f"{name}.{field}")
            continue
        for variant in split_top(body):
            variant = strip_attrs(variant)
            vm = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*([({])?", variant)
            if not vm or not vm.group(2):
                continue
            at = vm.end() - 1
            inner = variant[at + 1 : matching(variant, at) - 1]
            for field, ty in fields(inner, vm.group(2) == "("):
                if LITERAL.match(ty):
                    found.add(f"{name}::{vm.group(1)}.{field}")


MACRO = re.compile(r"macro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{")
TEMPLATE = re.compile(r"\bstruct\s+\$[A-Za-z_][A-Za-z0-9_]*\s*([({])")


def macro_templates(text: str, templates: dict):
    """Record literal byte fields of structs a macro defines under a `$name` parameter."""
    for m in MACRO.finditer(text):
        body = text[m.end() - 1 : matching(text, m.end() - 1)]
        for t in TEMPLATE.finditer(body):
            at = t.end() - 1
            inner = body[at + 1 : matching(body, at) - 1]
            keys = [f for f, ty in fields(inner, t.group(1) == "(") if LITERAL.match(ty)]
            if keys:
                templates.setdefault(m.group(1), set()).update(keys)


def macro_uses(text: str, templates: dict, found: set):
    """Apply templates to invocations; the type name is the first identifier argument."""
    for name, keys in templates.items():
        for m in re.finditer(r"\b" + name + r"!\s*([({\[])", text):
            args = text[m.end() : matching(text, m.end() - 1) - 1].strip()
            while args.startswith("#") and "[" in args:
                args = args[matching(args, args.index("[")) :].strip()
            first = re.match(r"[A-Za-z_][A-Za-z0-9_]*", args)
            if first:
                found.update(f"{first.group(0)}.{key}" for key in keys)


def scan(rust: Path) -> set:
    found = set()
    templates = {}
    # Schema closures reach types defined in many workspace crates.
    texts = [
        strip_comments(path.read_text(errors="replace"))
        for path in sorted((rust / "crates").glob("*/src/**/*.rs"))
    ]
    for text in texts:
        scan_file(text, found)
        macro_templates(text, templates)
    for text in texts:
        macro_uses(text, templates, found)
    return found


if __name__ == "__main__":
    import sys

    result = scan(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text("".join(f"{key}\n" for key in sorted(result)))
    print(f"{len(result)} literal [u8; N] fields")
