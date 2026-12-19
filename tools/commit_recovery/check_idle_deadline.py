"""Compare H2 idle deadlines and rebroadcast with a stock Core and a controlled monotonic clock."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap


def inject(kamotsu, work, clock, pending):
    # Only this disposable host adapter accepts a controllable elapsed time.
    pkg = work / "bins/iroha3_peer"
    shutil.copytree(ROOT / "bins/iroha3_peer", pkg, ignore=shutil.ignore_patterns("target"))
    (work / "libraries").symlink_to(ROOT / "libraries", target_is_directory=True)
    src = pkg / "src"
    full = src / "main.mkt"
    full.write_text("mod idle_clock;\n" + full.read_text())
    authority = src / "timeout_authority.mkt"
    original = authority.read_text()
    assert original.count("os_steady_ms()") == 2 and original.count("os_sleep_ms(slice)") == 1
    authority.write_text(original.replace("os_steady_ms()", "idle_clock::now()")
                         .replace("os_sleep_ms(slice)", "idle_clock::pause(slice)"))
    def path_literal(p):
        return 'b"' + "".join(f"\\x{b:02x}" for b in os.fsencode(p)) + '"'
    (src / "idle_clock.spec.mkt").write_text("pub fn now()->i64 uses io;\npub fn pause(ms:u32)->i64 uses io;\n")
    (src / "idle_clock.mkt").write_text(r"""
pub fn now()->i64 {
    let path=CLOCK; let fd=os_open(&path,path.len(),0); if fd<0 { return -1; }
    let mut buf=[0u8;4]; let n=os_read(fd,&mut buf,0,4); let c=os_close(fd);
    if n!=4 || c!=0 { return -1; }
    (buf[0] as i64) | ((buf[1] as i64)<<8u32) | ((buf[2] as i64)<<16u32) | ((buf[3] as i64)<<24u32)
}
pub fn pause(ms:u32)->i64 {
    let from=now(); if from<0 { return -1; }
    let path=PENDING; let rm=os_unlink(&path,path.len()); if rm!=0 && rm != -2 {return -1;}
    let fd=os_open(&path,path.len(),1); if fd<0 {return -1;}
    let raw=[(ms & 255u32) as u8,((ms>>8u32) & 255u32) as u8,((ms>>16u32) & 255u32) as u8,(ms>>24u32) as u8];
    let n=os_write(fd,&raw,0,4); let c=os_close(fd); if n!=4 || c!=0 {return -1;}
    let mut i:usize=0;
    while i<15000 decreases 15000-i {
        if now()!=from {return 0;}
        if os_sleep_ms(1)!=0 {return -1;}
        i+=1;
    }
    -1
}
""".replace("CLOCK", path_literal(clock)).replace("PENDING", path_literal(pending)))
    subprocess.run([kamotsu, "--package", pkg, "build"], check=True)
    return pkg / "target/debug/iroha3_peer"


def check(kamotsu, capture, stock, work):
    clock, pending = work / "clock", work / "pending"
    peer = inject(kamotsu, work, clock, pending)
    case, _ = bootstrap(capture, work / "input", work / "checkpoint")
    archive = work / "archive"
    archive.mkdir()
    anchor = [work / "input", work / "checkpoint", case["opening_root"], archive]
    wait_ms, rebroadcast_ms = map(int, (stock / "idle-deadlines.txt").read_text().split())
    base = stock / "seat-0"
    current = work / "store"
    shutil.copytree(base / "records", current)
    initial = (base / "initial.record").read_bytes()
    timed = (base / "timeout.record").read_bytes()
    record = next(current.glob("*/*.record"))
    record.write_bytes(initial)
    expected = (base / "timeout.nrt").read_bytes()
    def set_time(t):
        tmp = clock.with_suffix(".tmp")
        tmp.write_bytes(t.to_bytes(4, "little"))
        tmp.replace(clock)
    def start(label, t):
        set_time(t)
        pending.unlink(missing_ok=True)
        out = work / label
        out.mkdir()
        process = subprocess.Popen([peer, "await-timeout", *anchor, current, base / "id", "0", out],
                                   env={**os.environ, "PATH": ""})
        return process, out
    def at_sleep(process, duration):
        limit = time.monotonic() + 30
        while time.monotonic() < limit:
            assert process.poll() is None, process.returncode
            try:
                if pending.read_bytes() == duration.to_bytes(4, "little"):
                    return
            except FileNotFoundError:
                pass
            time.sleep(.005)
        raise RuntimeError(f"timer did not request {duration} ms")
    def guarded(label, start_ms, delay, entry, exit_bytes, expected_status=0, before_release=None):
        process, out = start(label, start_ms)
        try:
            at_sleep(process, min(1000, delay))
            set_time(start_ms + delay - 1)
            at_sleep(process, 1)
            assert record.read_bytes() == entry and not list(out.iterdir())
            if before_release:
                before_release()
            set_time(start_ms + delay)
            assert process.wait(timeout=60) == expected_status
            assert record.read_bytes() == exit_bytes
            if expected_status == 0:
                assert (out / "timeout.nrt").read_bytes() == expected
            else:
                assert not list(out.iterdir())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    process, out = start("stopped", 100)
    try:
        at_sleep(process, min(wait_ms, 1000))
        set_time(100 + wait_ms - 1)
        at_sleep(process, 1)
        assert record.read_bytes() == initial and not list(out.iterdir())
    finally:
        process.kill()
        process.wait()
    # Prior process elapsed time is never carried into the restarted Core.
    guarded("restart", 100 + wait_ms, wait_ms, initial, timed)
    guarded("rebroadcast", 20000, rebroadcast_ms, timed, timed)
    record.write_bytes(initial)
    key = current / "validator.key"
    offline = current / "offline"
    key.rename(offline)
    try:
        guarded("offline", 28000, wait_ms, initial, timed, 19)
    finally:
        offline.rename(key)
    guarded("restored-key", 29000, rebroadcast_ms, timed, timed)
    record.write_bytes(initial)
    guarded("committed", 30000, wait_ms, initial, initial, 19,
            lambda: shutil.copy(capture / "2.wire", archive / "2.wire"))
    (archive / "2.wire").unlink()
    advanced = (base / "signed.record").read_bytes()
    guarded("changed", 40000, wait_ms, initial, advanced, 19, lambda: record.write_bytes(advanced))
    print(f"Stock idle {wait_ms} ms and restored rebroadcast {rebroadcast_ms} ms matched. "
          "Checked early and equal times, process restart, exact retry, committed height and changed local record.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("kamotsu", "capture", "stock"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="idle-deadline-") as temp:
        check(args.kamotsu.resolve(), args.capture.resolve(), args.stock.resolve(), Path(temp))
