"""Check process death at both record exchanges on the real filesystem.

The temporary instrumented executable acknowledges a selected checkpoint and waits.
The harness kills its own process there. The ordinary executable carries out recovery.
"""
import os
import subprocess
import time

POINTS = {
    "1": "    let cleanup = os_unlink(&stage, n);",
    "2": "    let ready = (cleanup == 0 || cleanup == -2)",
    "3": "    let mut at: usize = 0;",
    "4": "    let wrote = os_write(fd, &bytes, at, used - at);",
    "5": "    let synced = os_sync(fd);",
    "6": "    let closed = os_close(fd);\n    ok && synced",
    "7": "    let exchanged = ready && os_exchange(",
    "8": "    let durable = exchanged && os_sync(dir) == 0;",
    "9": "    let removed = durable && os_unlink(",
    "A": "    let closed = os_close(dir);\n    durable",
    "B": "    durable && removed && closed == 0",
    "C": "    let secret_name = b\"validator.key\";",
    "D": "        state.state = Preparation::Signed;\n        state.signature = signed.signature;",
    "E": "    Some(signed)\n}",
}


def instrument(source, point_arg=9):
    original = source.read_text()
    for label, needle in POINTS.items():
        if original.count(needle) != 1:
            raise ValueError(f"custody operation moved at cut {label}")
        cut = f'    stop_at({ord(label)});\n'
        if label == "4":
            # A real short write followed by process death before the loop can continue.
            cut = f"""    if selected({ord(label)}) {{
            let amount = os_write(fd, &bytes, at, (used - at) / 2);
            if amount > 0 {{ stop_at({ord(label)}); }}
        }}
"""
        original = original.replace(needle, cut + needle)
    inserted = """
fn selected(point: u8) -> bool uses io {
    let mut wanted = [0u8; 1];
    let n = os_arg(9, &mut wanted);
    n == 1 && wanted[0] == point
}
fn stop_at(point: u8) uses io {
    if selected(point) {
        let mut path = [0u8; 1024];
        let n = os_arg(10, &mut path);
        if n > 0 {
            let fd = os_open(&path, n as usize, 1);
            let close = os_close(fd);
            let mut i: usize = 0;
            while i < 300 decreases 300 - i {
                let waited = os_sleep_ms(100);
                i += 1;
            }
        }
    }
}
"""
    source.write_text(original + inserted.replace("os_arg(10,", f"os_arg({point_arg + 1},")
                      .replace("os_arg(9,", f"os_arg({point_arg},"))


def kill_at(command, marker, timeout):
    """Wait for the instrumented process to reach this cut, then kill only that child."""
    marker.unlink(missing_ok=True)
    with subprocess.Popen([*command, marker]) as child:
        try:
            deadline = time.monotonic() + timeout
            while not marker.exists():
                if child.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError((marker, "process did not reach crash point", child.returncode))
                time.sleep(0.005)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()


def run(driver, crashing_driver, reference, base, invoke):
    current = next((base / "records").glob("*/*.record"))
    before = (base / "initial.record").read_bytes()
    reserved = (base / "reserved.record").read_bytes()
    signed = (base / "signed.record").read_bytes()
    seat = base.name.split("-")[1]
    reader = subprocess.Popen([reference, base, seat])
    ready = base / "reader-ready"
    stop = base / "reader-stop"
    checks = 0
    try:
        deadline = time.monotonic() + 30
        while not ready.exists():
            if reader.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("stock record reader failed to start")
            time.sleep(0.01)
        for start, finish in ((before, reserved), (reserved, signed)):
            for label in POINTS:
                staging = current.with_suffix(".reset")
                staging.write_bytes(start)
                os.replace(staging, current)
                # Remove optional debris from the independent previous test.
                (current.parent / ".makoto-prepare-stage").unlink(missing_ok=True)
                reached = base / "cut-reached"
                cmd = invoke(crashing_driver, base, "v", True, True) + [label]
                kill_at(cmd, reached, 30)
                expected = start if label < "8" else finish
                if label in ("C", "D"):
                    expected = reserved
                if label == "E":
                    expected = signed
                assert current.read_bytes() == expected, (label, start == before)
                subprocess.run(invoke(driver, base, "v", True, True), check=True)
                assert current.read_bytes() == signed
                checks += 1
    finally:
        stop.touch()
        if reader.wait(timeout=30) != 0:
            raise RuntimeError("concurrent stock record decoding failed")
    return checks
