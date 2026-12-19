"""Compare verdicts of the Rust oracle with a second verdict source.

Usage:
  python3 compare.py <evidence-dir> <rust-tree> <candidates> <index.jsonl> <rust-verdicts> [<makoto-verdicts>]

Without Makoto verdicts the Python reference model is compared. Makoto verdicts are
one ASCII digit per candidate (1 admitted, 0 refused), as printed by the checker.
"""

import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

import model
import wire as W


def read_candidates(path: Path):
    data = path.read_bytes()
    at, out = 0, []
    while at < len(data):
        (n,) = struct.unpack_from("<I", data, at)
        out.append(data[at + 4 : at + 4 + n])
        at += 4 + n
    return out


def read_verdicts(path: Path):
    data = path.read_bytes()
    at, out = 0, []
    while at < len(data):
        status = data[at]
        (n,) = struct.unpack_from("<I", data, at + 1)
        at += 5 + n
        (m,) = struct.unpack_from("<I", data, at)
        message = data[at + 4 : at + 4 + m].decode(errors="replace")
        at += 4 + m
        out.append((status, message))
    return out


def model_verdicts(evidence: Path, rust: Path, candidates):
    sc, c, instr, roots = model.build(evidence, rust)
    v = W.Validator(c.table, instr, model.leaves())
    return [
        "1" if v.value(roots["payload"], p, 0, len(p), W.MAX_DEPTH + 1) and model.transaction_rules(p) else "0"
        for p in candidates
    ]


def main():
    evidence, rust = Path(sys.argv[1]), Path(sys.argv[2])
    candidates = read_candidates(Path(sys.argv[3]))
    index = [json.loads(line) for line in Path(sys.argv[4]).read_text().splitlines()]
    rust_verdicts = read_verdicts(Path(sys.argv[5]))
    if len(sys.argv) > 6:
        other = Path(sys.argv[6]).read_text().split()
        source = "makoto"
    else:
        other = model_verdicts(evidence, rust, candidates)
        source = "model"
    assert len(candidates) == len(index) == len(rust_verdicts) == len(other)
    agree = Counter()
    disagreements = defaultdict(list)
    for record, (status, message), mine in zip(index, rust_verdicts, other):
        # Status 2 is a verify_signature failure after a successful decode. A CryptoError
        # is the oracle's own key signing a payload that names another authority: the
        # payload decoded, so the decode verdict is "admitted". InvalidFeePaymentIntent
        # is an admission rule Makoto applies with the decode: "refused".
        signer = status == 2 and message.startswith("CryptoError")
        expected = "1" if status == 1 or signer else "0"
        label = record.get("mutation")
        if expected == mine:
            agree[expected] += 1
            continue
        kind = "rust-accepts" if expected == "1" else "rust-refuses"
        disagreements[(kind, label)].append((record, message))
    total = sum(agree.values()) + sum(len(v) for v in disagreements.values())
    print(f"{total} candidates; {source} agrees on {sum(agree.values())} "
          f"({agree['1']} admitted, {agree['0']} refused)")
    for (kind, label), cases in sorted(disagreements.items(), key=lambda kv: -len(kv[1])):
        record, message = cases[0]
        print(f"{len(cases):6} {kind:13} {label:32} e.g. {record.get('wire')} {record.get('node', '')} :: {message[:160]}")


if __name__ == "__main__":
    main()
