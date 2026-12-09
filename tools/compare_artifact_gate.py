"""Compare the peer's offline admission and hint gate with Rust's verifier.

usage: python3 tools/compare_artifact_gate.py PEER IMAGES_DIR WORK
IMAGES_DIR holds <id>.code/.signing/.entry/.signer/.signature/.hash and
verdicts.tsv (id, entry, verdict, text, ...). Prints counts and every
divergence; exits 1 if any image diverges.
"""
import collections, csv, os, subprocess, sys
from pathlib import Path
peer, images, work = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
work.mkdir(parents=True, exist_ok=True)
rows = list(csv.DictReader(open(images / "verdicts.tsv"), delimiter="\t"))
counts = collections.Counter(); divergent = []; local = collections.Counter()
for row in rows:
    i = row["id"]; d = work / i
    d.mkdir(exist_ok=True)
    for part in ("code", "signing", "entry", "signer", "signature", "hash"):
        link = d / part
        if not link.exists():
            # The peer opens inputs without following symbolic links.
            os.link(images / f"{i}.{part}", link)
    r = subprocess.run([peer, "artifact-gate", str(d)], capture_output=True, text=True, timeout=60)
    out = r.stdout.strip()
    if r.returncode != 0 or not out:
        divergent.append((i, "peer exit", r.returncode, r.stderr[-200:])); counts["peer-failed"] += 1; continue
    text = row["text"]; ok = row["verdict"].lower() in ("ok", "accepted", "deployed")
    entry = (images / f"{i}.entry").read_bytes().decode()
    if out.startswith("local"):
        local[(out, "rust-ok" if ok else "rust-refuses")] += 1; counts["local"] += 1; continue
    if out == "accepted":
        expected_ok = True; expected_text = ""
    elif out == "refused cycles":
        expected_ok = False; expected_text = "`max_cycles` exceeds upper bound"
    else:
        _, _, access, number = out.split()
        expected_ok = False
        expected_text = (f"invalid contract artifact: entrypoint `{entry}` marks access hints complete but "
                         f"under-reports transitively reachable {access} syscall 0x{int(number):06x}")
    if expected_ok == ok and (ok or expected_text == text):
        counts["agree-" + ("deploy" if ok else "refuse")] += 1
    else:
        counts["DIVERGE"] += 1
        divergent.append((i, out, row["verdict"], text[:160]))
print(len(rows), "images:", dict(counts))
print("local refusals by Rust verdict:", dict(local))
for d in divergent[:40]: print("DIVERGE", *d)
sys.exit(1 if divergent else 0)
