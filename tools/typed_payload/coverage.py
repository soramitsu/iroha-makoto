"""Coverage of the differential corpus: instructions and enum variants.

Usage: python3 coverage.py <evidence-dir> <rust-tree> <candidates> <index.jsonl> <rust-verdicts> [<out.tsv>]

For every built-in instruction wire id, and every variant of every enum node reachable
from TransactionPayload, counts the Rust-admitted candidates that contain it, and
the candidates (any verdict) whose mutation edited a value inside it. Prints a summary
and, with <out.tsv>, one line per instruction and per variant.
"""

import collections
import json
import struct
import sys
from pathlib import Path

import compare
import model
import wire as W


def reachable(table, root):
    seen, stack = set(), [root]
    while stack:
        ty = stack.pop()
        if ty in seen:
            continue
        seen.add(ty)
        node = table.nodes[ty]
        for part in node[1:]:
            if isinstance(part, int) and 0 <= part < len(table.nodes) and node[0] not in (W.RAW, W.NONZERO, W.BOUNDED_BYTES):
                stack.append(part)
            elif isinstance(part, list):
                for item in part:
                    if isinstance(item, int):
                        stack.append(item)
                    elif isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], int):
                        stack.append(item[1])
    return seen


def main():
    evidence, rust = Path(sys.argv[1]), Path(sys.argv[2])
    cands = compare.read_candidates(Path(sys.argv[3]))
    index = [json.loads(line) for line in Path(sys.argv[4]).read_text().splitlines()]
    verdicts = compare.read_verdicts(Path(sys.argv[5]))
    sc, c, instructions, roots = model.build(evidence, rust)
    v = W.Validator(c.table, instructions, model.leaves())
    table = c.table
    nodes = reachable(table, roots["payload"])
    for root, _hash, _align, tolerant in instructions.values():
        # A tolerant instruction's frame is an opaque envelope to Rust's payload decode
        # (wire.instruction), so its body's variants are not decoded there.
        if not tolerant:
            nodes |= reachable(table, root)
    variants = {(ty, disc) for ty in nodes if table.nodes[ty][0] == W.ENUM for disc, *_ in table.nodes[ty][1]}
    admitted_instr, mutated_instr = collections.Counter(), collections.Counter()
    admitted_var, mutated_var = collections.Counter(), collections.Counter()
    for payload, (status, msg), entry in zip(cands, verdicts, index):
        rust_ok = status == 1 or (status == 2 and msg.startswith("CryptoError"))
        v.visits = []
        v.value(roots["payload"], payload, 0, len(payload), W.MAX_DEPTH + 1)
        hit_instr, hit_var = set(), set()
        for ty, start, end, depth in v.visits:
            node = table.nodes[ty]
            while node[0] == W.ALIAS:
                # A transparent wrapper is visited under its own id; credit the enum.
                ty = node[1]
                node = table.nodes[ty]
            if node[0] == W.ENUM and end - start >= 4:
                hit_var.add((ty, struct.unpack_from("<I", payload, start)[0]))
        for wid in v.seen_wire_ids if hasattr(v, "seen_wire_ids") else ():
            hit_instr.add(wid)
        wid = entry.get("wire")
        if wid and wid != "-":
            hit_instr.add(wid)
        target = admitted_instr if rust_ok and entry.get("mutation") in ("seed", None) or rust_ok else None
        for key in hit_instr:
            (admitted_instr if rust_ok else collections.Counter())[key] += 1
            if entry.get("mutation") not in (None, "seed"):
                mutated_instr[key] += 1
        for key in hit_var:
            if rust_ok:
                admitted_var[key] += 1
            if entry.get("mutation") not in (None, "seed"):
                mutated_var[key] += 1
    v.visits = None
    all_instr = sorted(w.decode() for w in instructions)
    print(f"instructions: {len(all_instr)}; with an admitted candidate {sum(1 for w in all_instr if admitted_instr[w])};"
          f" with a mutation {sum(1 for w in all_instr if mutated_instr[w])}")
    print(f"enum variants reachable: {len(variants)}; with an admitted candidate"
          f" {sum(1 for k in variants if admitted_var[k])}; with a mutation {sum(1 for k in variants if mutated_var[k])}")
    if len(sys.argv) > 6:
        with open(sys.argv[6], "w") as out:
            for w in all_instr:
                out.write(f"instruction\t{w}\t{admitted_instr[w]}\t{mutated_instr[w]}\n")
            for ty, disc in sorted(variants, key=lambda k: (table.names[k[0]], k[1])):
                out.write(f"variant\t{table.names[ty]}#{disc}\t{admitted_var[(ty, disc)]}\t{mutated_var[(ty, disc)]}\n")


if __name__ == "__main__":
    main()
