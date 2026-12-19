"""JSON depth sweep: at every Json and Metadata position of the corpus seeds (not only the
first few per type, as corpus.py does), JSON arrays nested from the walk's remaining depth
minus three to plus two.

Usage: python3 json_depth_sweep.py <evidence-dir> <rust-tree> <candidates> <index.jsonl>

Decide the candidates with the oracle and the checker as in sections 4 and 5; compare.py
reads them like the main corpus.
"""
import sys
from pathlib import Path
import corpus, model
from corpus import fld, u64, varint
import wire as W

class Sweep(corpus.Corpus):
    def header_mutations(self, *a): pass
    def pair_mutations(self, *a): pass
    def node_mutations(self, emit, body, fields, ty, start, end, index):
        name = self.c.table.names[ty]
        node = self.c.table.nodes[ty]
        if name not in ("Json", "Metadata"):
            return
        def put(label, a, b, repl):
            emit(label, corpus.edit(body, fields, a, b, repl), node=name, at=start, depth=self.depth)
        d = self.depth
        for k in range(max(1, d - 3), min(35, d + 3)):
            js = b"[" * k + b"]" * k
            if name == "Json":
                put(f"json-depth-{k:02}", start, end, fld(fld(js)))
            else:
                put(f"entries-json-depth-{k - d:+d}", start, end, u64(1) + fld(fld(fld(b"a")) + fld(fld(fld(js)))))

evidence, rust = Path(sys.argv[1]), Path(sys.argv[2])
c = Sweep(evidence, rust)
fixtures = model.load_fixtures(rust)
c.transaction_cases()
c.fixture_cases(evidence)
for entry in c.sc.instructions:
    for case, raw in enumerate(fixtures.get(entry["frame"], [])):
        c.seed(entry, raw, case)
c.generated_cases()
# Keep only the depth cases.
c.items = [it for it in c.items if "json-depth" in it[1].get("mutation", "")]
c.write(Path(sys.argv[3]), Path(sys.argv[4]))
print(len(c.items), "candidates")
