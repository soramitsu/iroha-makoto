"""Interrupt fresh physical proposal custody and compare each recovered generation with stock Core."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from check_lock_crashes import ROOT, bootstrap


def instrument(kamotsu, source_root, work, selector, marker):
    package = work / "bins/iroha3_peer"
    shutil.copytree(source_root / "bins/iroha3_peer", package, ignore=shutil.ignore_patterns("target"))
    (work / "libraries").symlink_to(source_root / "libraries", target_is_directory=True)
    source = package / "src/commit_custody.mkt"
    text = source.read_text()
    def insert(function, needle, label):
        nonlocal text
        start = text.index("fn " + function + "(")
        end = text.index("\n}", start)
        assert text.count(needle, start, end) == 1, (function, needle)
        at = text.index(needle, start, end) + int(needle.startswith("\n"))
        text = text[:at] + f"    pause_author({ord(label)});\n" + text[at:]
    insert("install_body", "    let unlinked =", "A")
    insert("install_body", "    if !body_matches(os_open(", "B")
    insert("install_body", "    let durable = linked", "C")
    insert("author_locked", "    if state.state == Preparation::Fresh {", "D")
    insert("install_record", "    let exchanged =", "E")
    insert("install_record", "    let durable = exchanged", "F")
    insert("author_locked", "    let row_suffix =", "G")
    insert("author_shares", "    let observed = os_unix_time_ms();", "H")
    insert("install_rows", "    let link = os_link(", "I")
    insert("install_rows", "    let installed = link", "J")
    insert("author_locked", "    if state.state != Preparation::Signed {", "K")
    insert("author_locked", "\n    Some(share)", "L")
    insert("author_with_scratch", "    let closed_guard =", "M")
    clock = "observed < 0 || !author_round::fresh_at_signing"
    assert text.count(clock) == 1
    text = text.replace(clock, "author_selected(84) || " + clock)
    def path_literal(path):
        return 'b"' + "".join(f"\\x{c:02x}" for c in os.fsencode(path)) + '"'
    text += """
fn author_selected(point:u8)->bool uses io {
    let selector=SELECTOR;
    let mut flag=[0u8;1];
    let fd=os_open(&selector,selector.len(),0);
    let n=read_durable(fd,&mut flag);
    n==Some(1) && flag[0]==point
}
fn pause_author(point:u8) uses io {
    if author_selected(point) {
        let marker=MARKER;
        let fd=os_open(&marker,marker.len(),1);
        let closed=os_close(fd);
        let mut i:usize=0;
        while i<300 decreases 300-i {
            let paused=os_sleep_ms(100); i+=1;
        }
    }
}
""".replace("SELECTOR", path_literal(selector)).replace("MARKER", path_literal(marker))
    source.write_text(text)
    subprocess.run([kamotsu, "--package", package, "build"], check=True)
    return package / "target/debug/iroha3_peer"


def check(kamotsu, peer, fixtures, custody, work, source_root=ROOT, command="author-round"):
    selector, marker = work / "point", work / "reached"
    crashing = instrument(kamotsu, source_root, work, selector, marker)
    genesis, checkpoint, archive = work / "genesis", work / "genesis.json", work / "archive"
    case, _ = bootstrap(fixtures, genesis, checkpoint)
    archive.mkdir()
    import json
    meta = json.loads((fixtures / "fresh-proposal/manifest.json").read_text())
    leader = meta["leader"]
    fallback = meta.get("view", 0) == 1
    original = custody / (f"seat-{leader}" if fallback else f"genesis-seat-{leader}")
    if fallback:
        shutil.copy(fixtures / "fresh-proposal/timeout.nrt", genesis / "timeout-cert.nrt")
    outputs = custody / "author"
    reserved, signed = [(outputs / (label+".record")).read_bytes() for label in ["reserved", "signed"]]
    args = [command, genesis, checkpoint, case["opening_root"], archive, genesis]
    for label in list("ABCDEFGHIJKLM") + ["T","E2","F2"]:
        live, out = work / f"store-{label}", work / f"out-{label}"
        shutil.copytree(original, live)
        out.mkdir()
        dir_ = live / "records"
        (dir_ / "proposal.body").unlink(missing_ok=True)
        slot = next(dir_.glob("*/*.record"))
        if fallback:
            slot.write_bytes((original / "timeout.record").read_bytes())
        opening = slot.read_bytes()
        # Re-enter from an actual unsigned reservation to exercise the second physical exchange.
        if len(label) == 2:
            slot.write_bytes(reserved)
        action = [*args, dir_, live / "id", str(leader), out]
        selector.write_text(label[0])
        if label == "T":
            refused = subprocess.run([crashing, *action], capture_output=True, timeout=120)
            assert refused.returncode != 0 and slot.read_bytes() == reserved
        else:
            marker.unlink(missing_ok=True)
            with subprocess.Popen([crashing, *action]) as process:
                try:
                    deadline = time.monotonic()+120
                    while not marker.is_file():
                        assert process.poll() is None and time.monotonic() < deadline, label
                        time.sleep(.01)
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait()
            want = opening if label in "ABCDE" else (
                signed if label in ("L","M","F2") else reserved)
            assert slot.read_bytes() == want, label
        assert not list(out.iterdir()), label
        selector.unlink()
        subprocess.run([peer, *action], check=True, timeout=120)
        assert slot.read_bytes() == signed
        if command == "author-round":
            assert (out / "proposal-message.nrt").read_bytes() == (outputs / "message.nrt").read_bytes()
            assert (out / "block.nrt").read_bytes() == (fixtures / "block.nrt").read_bytes()
        else:
            assert (out / "proposal.sig").read_bytes() == (outputs / "proposal.sig").read_bytes()
        assert next(dir_.glob("*.rows")).read_bytes() == (outputs / "availability-shares.bin").read_bytes()
    print("15 process-death cuts and one at-signing admission refusal recovered the exact original H2 proposal.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("kamotsu", "peer", "fixtures", "custody"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="first-proposal-crashes-") as path:
        check(args.kamotsu.resolve(), args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve(), Path(path))
