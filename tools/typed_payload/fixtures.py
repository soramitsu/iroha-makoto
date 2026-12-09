"""Collect the signed transaction payloads stored in captured fixtures.

Usage:
  python3 fixtures.py scan <out-candidates> <out-index.jsonl> <fixture-root>...
  python3 fixtures.py seeds <candidates> <rust-verdicts> <evidence-dir>
  python3 fixtures.py check <rust-verdicts> <makoto-verdicts>

`scan`: see below. `seeds` writes the smallest Rust-admitted contract call
executable and the smallest frame of each contract-code and BLS peer registration
instruction to the evidence directory, as corpus seeds. `check` is the fixture
admission test: every payload Rust decodes must be admitted by Makoto and every
payload Rust refuses must be refused.

Every file below the roots (build trees excluded) is scanned for the signed
envelope `[len 138][signature][len n][payload][01 00]` that `SignedTransactionV1`
writes in blocks, proposals, queues and standalone Norito files. Each distinct
payload is written once, in the candidate format of `corpus.py`, so that the Rust
oracle (`decide`) and the Makoto checker judge exactly the transactions the node
already executes.
"""

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

import wire as W

SKIP_DIRS = {"target", ".git", "deps", "incremental", "build", ".fingerprint", "node_modules"}
TEXT = {".mkt", ".json", ".jsonl", ".txt", ".log", ".toml", ".rs", ".py", ".lean", ".olean", ".md", ".sh", ".tsv", ".lock", ".gz"}
MAX_FILE = 64 << 20
SIGNATURE = b"\x8a\x01"


def payloads(data: bytes):
    at = data.find(SIGNATURE)
    while at >= 0:
        sig_end = at + 2 + 138
        body = W.field(data, sig_end, len(data))
        if body is not None and data[body[1] : body[1] + 2] == b"\x01\x00" and body[1] > body[0]:
            yield at, data[body[0] : body[1]]
        at = data.find(SIGNATURE, at + 1)


def files(root: Path):
    for directory, subdirs, names in os.walk(root):
        subdirs[:] = sorted(d for d in subdirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(directory) / name
            if path.suffix not in TEXT:
                try:
                    if path.stat().st_size <= MAX_FILE:
                        yield path
                except OSError:
                    continue


def rust_decodes(path: Path):
    """Per payload: Rust decoded it and applied the pre-signature rules.

    The oracle signs with its own key, so a fixture payload whose authority is
    another account ends at the signature check (status 2) once decoded."""
    data = path.read_bytes()
    at, out = 0, []
    while at < len(data):
        status = data[at]
        (n,) = struct.unpack_from("<I", data, at + 1)
        at += 5 + n
        (m,) = struct.unpack_from("<I", data, at)
        message = data[at + 4 : at + 4 + m]
        at += 4 + m
        out.append(status == 1 or (status == 2 and b"Signature verification failed" in message))
    return out


def read_candidates(path: Path):
    data = path.read_bytes()
    at, out = 0, []
    while at < len(data):
        (n,) = struct.unpack_from("<I", data, at)
        out.append(data[at + 4 : at + 4 + n])
        at += 4 + n
    return out


def instruction_pairs(executable: bytes):
    """(wire id, frame) of each instruction of an Executable::Instructions."""
    inner = W.field(executable, 4, len(executable))
    (n,) = struct.unpack_from("<Q", executable, inner[0])
    at = inner[0] + 8
    for _ in range(n):
        entry = W.field(executable, at, inner[1])
        name_field = W.field(executable, entry[0], entry[1])
        name = W.field(executable, name_field[0], name_field[1])
        carrier = W.field(executable, name_field[1], entry[1])
        yield executable[name[0] : name[1]], executable[carrier[0] + 8 : carrier[1]]
        at = entry[1]


BLS_KEY = struct.pack("<Q", 49) + b"\x01\x02"


def seeds(candidates: Path, verdicts: Path, evidence: Path):
    import corpus

    best = {}
    for payload, decoded in zip(read_candidates(candidates), rust_decodes(verdicts)):
        if not decoded:
            continue
        executable = corpus.split_payload(payload)[3]
        (tag,) = struct.unpack_from("<I", executable, 0)
        if tag == 1:
            key = b"contract-call"
            if key not in best or len(executable) < len(best[key]):
                best[key] = executable
            continue
        if tag != 0:
            continue
        for wire_id, frame in instruction_pairs(executable):
            wanted = b"smart_contract_code" in wire_id or (wire_id == b"iroha.register" and BLS_KEY in frame)
            if wanted and (wire_id not in best or len(frame) < len(best[wire_id])):
                best[wire_id] = frame
    call = best.pop(b"contract-call")
    (evidence / "fixture_executables.bin").write_bytes(struct.pack("<I", len(call)) + call)
    out = bytearray()
    for wire_id in sorted(best):
        frame = best[wire_id]
        out += struct.pack("<I", len(wire_id)) + wire_id + struct.pack("<I", len(frame)) + frame
    (evidence / "fixture_frames.bin").write_bytes(bytes(out))
    print(f"1 executable, {len(best)} instruction frames")


def check(verdicts: Path, makoto: Path):
    rust = rust_decodes(verdicts)
    mine = makoto.read_text().split()
    assert len(rust) == len(mine), (len(rust), len(mine))
    admitted = sum(1 for r, m in zip(rust, mine) if r and m == "1")
    refused = sum(1 for r, m in zip(rust, mine) if not r and m == "0")
    wrong = [i for i, (r, m) in enumerate(zip(rust, mine)) if r != (m == "1")]
    print(f"{len(rust)} fixture payloads: {admitted} admitted by both, {refused} refused by both, "
          f"{len(wrong)} disagreements {wrong[:10]}")
    sys.exit(1 if wrong else 0)


def scan():
    out, index = Path(sys.argv[2]), Path(sys.argv[3])
    roots = [Path(r) for r in sys.argv[4:]]
    seen = {}
    for root in roots:
        for path in files(root):
            try:
                data = path.read_bytes()
            except OSError:
                continue
            for offset, payload in payloads(data):
                digest = hashlib.sha256(payload).hexdigest()
                if digest not in seen:
                    seen[digest] = (payload, str(path), offset)
    with out.open("wb") as c, index.open("w") as ix:
        for digest in sorted(seen, key=lambda d: (seen[d][1], seen[d][2])):
            payload, path, offset = seen[digest]
            c.write(struct.pack("<I", len(payload)) + payload)
            ix.write(json.dumps({"source": path, "offset": offset, "sha256": digest}) + "\n")
    print(f"{len(seen)} distinct payloads")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "scan":
        scan()
    elif mode == "seeds":
        seeds(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
    elif mode == "check":
        check(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
