"""Classify hand-written Rust Norito decoders of types in the schema closure.

A type whose crate implements `DecodeFromSlice` or `DeserializePayload` by hand may
enforce rules the schema does not describe. The table may treat such a type
structurally only when every call in its hand-written decoders is a structural
field reader; any other call makes it a semantic type, which the generator must
map to a ported leaf or refuse.

Usage: python3 manual_decoders.py <rust-tree> <out.tsv>
"""

import re
import sys
from collections import Counter
from pathlib import Path

from byte_fields import matching, strip_comments

IMPL = re.compile(
    r"impl\s*<[^>]*>\s*(?:norito::core::|norito::|ncore::)?(DecodeFromSlice|DeserializePayload)\s*<\s*'[a-z_]+\s*>\s+for\s+([A-Za-z0-9_:]+)\s*(<[^{]*>)?\s*\{"
)
CALL = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:::<[^>]*>)?\s*(?:\(|!\s*[(\[{])")
KEYWORDS = {"if", "let", "match", "while", "for", "return", "macro_rules", "Some", "fn"}

STRUCTURAL = {
    # Field and frame readers that implement exactly the derived wire rule.
    "decode_aos_canonical_field", "read_aos_field", "effective_decode_flags",
    "default_encode_flags", "unwrap_or_else", "note_payload_access", "Ok", "Err", "Some",
    "read_enum_tag_from_slice", "decode_field_canonical", "decode_from_slice", "try_deserialize",
    "deserialize", "expect", "cast", "map", "map_err", "ok_or", "get", "checked_add", "len",
    "try_from", "from", "into", "Self", "matches", "panic", "format", "unreachable",
    "payload_slice", "read_len_from_slice", "read_len_from_slice_with_flags", "decode_context_framed_byte_array",
    "framed_byte_array_field", "Box", "new", "read_seq_len_slice", "inspect_len_from_slice",
    "smart_contract_code_decode_flags", "decode_enum_field", "decode_variant_field", "is_empty",
    "decode_aos_slice_field", "decode_context_byte_array", "decode_aos_byte_array_field",
    "read_archived_bytes", "try_read_archived_bytes", "finish_context_fields", "scalar_payload",
    "__norito_scalar", "from_le_bytes", "copy_from_slice", "take_field", "decode_exact_field",
    "inspect_seq_len_slice", "take_len_prefixed_slice", "decode_byte_box_fields", "ok_or_else",
    "debug_trace_enabled", "eprintln", "position", "unwrap_or", "min", "to_vec", "extend_from_slice",
    "as_str", "to_owned", "to_string", "is_some", "is_none", "decode", "materialize",
}


def structural_name(call: str) -> bool:
    return call in STRUCTURAL or call in KEYWORDS or call.endswith("_decode_flags") or call[0].isupper() and call not in SEMANTIC_CTORS


# Error constructors that carry a semantic refusal.
SEMANTIC_CTORS = {"Message", "InvalidValue", "InvalidTag", "SchemaMismatch"}


def impls(rust: Path):
    out = {}
    for path in sorted((rust / "crates").glob("*/src/**/*.rs")):
        if "/tests" in str(path) or path.name.endswith("tests.rs"):
            continue
        text = strip_comments(path.read_text(errors="replace"))
        for m in IMPL.finditer(text):
            body = text[m.end() - 1 : matching(text, m.end() - 1)]
            name = m.group(2).split("::")[-1]
            out.setdefault(name, []).append((m.group(1), str(path.relative_to(rust)), body))
    return out


def classify(bodies):
    calls = Counter()
    for _kind, _path, body in bodies:
        calls.update(CALL.findall(body))
    extra = sorted(c for c in calls if not structural_name(c))
    return extra


if __name__ == "__main__":
    rust, out = Path(sys.argv[1]), Path(sys.argv[2])
    found = impls(rust)
    rows = []
    for name in sorted(found):
        extra = classify(found[name])
        paths = sorted({p for _k, p, _b in found[name]})
        rows.append(f"{name}\t{'structural' if not extra else 'semantic'}\t{','.join(extra)}\t{','.join(paths)}")
    out.write_text("\n".join(rows) + "\n")
    print(f"{len(rows)} hand-written decoders")
