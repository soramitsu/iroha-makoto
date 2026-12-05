#!/usr/bin/env python3
"""Summarise a macOS `sample` call graph by function.

Reads the text written by `sample PID SECONDS 1 -file OUT`, attributes every sample of the
selected thread to its leaf (self time) and to each distinct function on its stack (inclusive
time), and prints both tables. Makoto's C back end names functions `mk_fn<id>`; pass the
tab-separated `id, module::name, file` table of the same package build (`--names`) to print
source names instead.
"""

import argparse
import collections
import json
import re
import sys

LINE = re.compile(r"^(?P<prefix>[ +!:|]*)(?P<count>\d+) (?P<rest>.*)$")
SYMBOL = re.compile(r"^(?P<symbol>.+?)\s+\(in (?P<image>[^)]*)\)")


def parse(path):
    """Yield (depth, count, symbol, image) for each call-graph node of the first thread."""
    in_graph = False
    nodes = []
    with open(path, encoding="utf-8", errors="replace") as text:
        for raw in text:
            line = raw.rstrip("\n")
            if line.startswith("Call graph:"):
                in_graph = True
                continue
            if not in_graph:
                continue
            if not line.strip():
                if nodes:
                    break
                continue
            match = LINE.match(line)
            if not match:
                break
            depth = len(match["prefix"])
            rest = match["rest"]
            sym = SYMBOL.match(rest)
            if sym:
                symbol, image = sym["symbol"].strip(), sym["image"]
            else:
                symbol, image = rest.split("  ")[0].strip(), ""
            nodes.append((depth, int(match["count"]), symbol, image))
    return nodes


def attribute(nodes, threads):
    """Return (total, self_counts, inclusive_counts) over the selected root threads."""
    selfc = collections.Counter()
    incl = collections.Counter()
    total = 0
    stack = []  # (depth, count, symbol, child_sum); stack[0] is the thread, not a function
    thread_index = -1
    keep = False

    def pop_until(depth):
        while stack and stack[-1][0] >= depth:
            d, count, symbol, child = stack.pop()
            if keep and stack and count > child:
                selfc[symbol] += count - child

    for depth, count, symbol, _image in nodes:
        pop_until(depth)
        if not stack:
            thread_index += 1
            keep = threads is None or thread_index in threads
            if keep:
                total += count
        else:
            parent = stack[-1]
            stack[-1] = (parent[0], parent[1], parent[2], parent[3] + count)
            if keep and all(s[2] != symbol for s in stack[1:]):
                incl[symbol] += count
        stack.append((depth, count, symbol, 0))
    pop_until(-1)
    return total, selfc, incl


def merged_tree(nodes, root, depth_limit):
    """Merge the subtrees under every outermost `root` node, keyed by callee path."""
    tree = collections.Counter()
    stack = []  # symbols on the current path
    depths = []
    for depth, count, symbol, _image in nodes:
        while depths and depths[-1] >= depth:
            depths.pop()
            stack.pop()
        if root in stack:
            path = tuple(stack[stack.index(root) + 1:]) + (symbol,)
            if len(path) <= depth_limit and symbol not in stack[stack.index(root):]:
                tree[path] += count
        elif symbol == root:
            tree[()] += count
        depths.append(depth)
        stack.append(symbol)
    return tree


def load_names(path):
    names = {}
    with open(path, encoding="utf-8") as table:
        for row in table:
            parts = row.rstrip("\n").split("\t")
            if len(parts) >= 2 and parts[0].isdigit():
                names[f"mk_fn{parts[0]}"] = parts[1]
                names[f"mk_reuse_fn{parts[0]}"] = parts[1] + " (reuse)"
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", nargs="+", help="one or more `sample` output files")
    parser.add_argument("--names", help="mk_fn id table of the profiled build")
    parser.add_argument("--top", type=int, default=30)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--tree", help="print the merged callee tree under this source name")
    parser.add_argument("--depth", type=int, default=2, help="callee depth for --tree")
    parser.add_argument("--min", type=float, default=1.0, help="smallest percentage shown by --tree")
    args = parser.parse_args()
    names = load_names(args.names) if args.names else {}
    if args.tree:
        tree = collections.Counter()
        total = 0
        for path in args.sample:
            nodes = [(d, c, names.get(s, s), i) for d, c, s, i in parse(path)]
            total += attribute(nodes, None)[0]
            tree.update(merged_tree(nodes, args.tree, args.depth))
        print(f"{total} samples; callees of {args.tree} (percent of all samples)\n")
        print(f"{100 * tree[()] / total:6.2f}%  {args.tree}")

        def show(prefix):
            children = sorted(((p, c) for p, c in tree.items()
                               if len(p) == len(prefix) + 1 and p[:len(prefix)] == prefix),
                              key=lambda item: -item[1])
            for path, count in children:
                if 100 * count / total < args.min:
                    continue
                print(f"{100 * count / total:6.2f}%  {'  ' * len(path)}{path[-1]}")
                show(path)
        show(())
        return
    total = 0
    selfc = collections.Counter()
    incl = collections.Counter()
    for path in args.sample:
        t, s, i = attribute(parse(path), {0})
        total += t
        selfc.update(s)
        incl.update(i)
    label = lambda symbol: names.get(symbol, symbol)
    if args.json:
        json.dump(dict(samples=total,
                       self=[(label(k), v) for k, v in selfc.most_common(args.top)],
                       inclusive=[(label(k), v) for k, v in incl.most_common(args.top)]),
                  sys.stdout, indent=1)
        print()
        return
    print(f"{total} samples of the main thread in {len(args.sample)} file(s)\n")
    print("Self (leaf) time")
    for symbol, count in selfc.most_common(args.top):
        print(f"{100 * count / total:6.2f}%  {count:7d}  {label(symbol)}")
    print("\nInclusive time (each function counted once per stack)")
    for symbol, count in incl.most_common(args.top):
        print(f"{100 * count / total:6.2f}%  {count:7d}  {label(symbol)}")


if __name__ == "__main__":
    main()
