"""Exercise the stock H2 execution clock boundary, durable voting retry and certified replay."""
import argparse
import itertools
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap


def inject(kamotsu, work, clock):
    """Only this temporary executable reads the two test-clock bytes."""
    pkg = work / "bins/iroha3_peer"
    shutil.copytree(ROOT / "bins/iroha3_peer", pkg, ignore=shutil.ignore_patterns("target"))
    (work / "libraries").symlink_to(ROOT / "libraries", target_is_directory=True)
    directory = pkg / "src"
    for module, index in (("instruction_world", 1), ("execution_clock", 0)):
        path = directory / (module + ".mkt")
        text = path.read_text()
        assert text.count("os_unix_time_ms()") == 1
        path.write_text(text.replace("os_unix_time_ms()", f"test_clock::read({index})"))
    full = directory / "main.mkt"
    full.write_text("mod test_clock;\n" + full.read_text())
    (directory / "test_clock.spec.mkt").write_text("pub fn read(index:usize)->i64 uses io;\n")
    literal = 'b"' + ''.join(f'\\x{b:02x}' for b in os.fsencode(clock)) + '"'
    (directory / "test_clock.mkt").write_text(f"""pub fn read(index:usize)->i64 {{
    let file={literal};
    let fd=os_open(&file,file.len(),0);
    if fd<0 {{return -1;}}
    let mut b=[0u8;2];
    let n=os_read(fd,&mut b,0,2);
    let closed=os_close(fd);
    if n!=2 || closed!=0 || index>=2 || b[index]==255 {{ -1 }} else {{ b[index] as i64 }}
}}
""")
    subprocess.run([kamotsu, "--package", pkg, "build"], check=True)
    return pkg / "target/debug/iroha3_peer"


def check(kamotsu, capture, stock, work):
    clock = work / "clock"
    peer = inject(kamotsu, work, clock)
    inputs, config = work / "inputs", work / "checkpoint.json"
    case, _ = bootstrap(capture, inputs, config)
    created, drift = map(int, (stock / "clock-boundary.txt").read_text().split())
    assert created == case["block_time_ms"] and 1 < created - drift < 255
    anchor = [inputs, config, case["opening_root"]]
    base = stock / "seat-0"
    store = work / "installed"
    shutil.copytree(base / "records", store)
    record = next(store.glob("*/*.record"))
    record.write_bytes((base / "timeout.record").read_bytes())
    shutil.copy(capture / "fresh-proposal/payload.nrt", store / "proposal.body")
    local = [store, base / "id", "0"]
    seq = itertools.count()

    def run(mode, cmd, status):
        clock.write_bytes(bytes(mode))
        result = subprocess.run([peer, *cmd], capture_output=True, timeout=300,
                                env={**os.environ, "PATH": ""})
        assert result.returncode == status, (cmd[0], mode, result.returncode, result.stderr, status)
        return result.stdout

    def vote(mode, command, status, suffix=None, expected=None):
        out = work / f"out-{next(seq)}"
        out.mkdir()
        args = [command, *anchor, *local, out]
        if suffix is not None:
            args.append(suffix)
        run(mode, args, status)
        if expected:
            assert (out / expected).read_bytes() == (base / expected).read_bytes()
        else:
            assert not list(out.iterdir())

    equality = created - drift
    early = equality - 1
    # These two files form an independently signed and availability-checked proposal.
    # Its signed input or immutable parent floor already rules it out.
    for name, prior in (("block.nrt", "time-floor-block.nrt"), ("proposal-message.nrt", "time-floor-message.nrt")):
        shutil.copy(stock / prior, inputs / name)
    assert run((early - 1, early - 1), ["execute-round", *anchor], 19) == b""
    for name, prior in (("block.nrt", "payload.nrt"), ("proposal-message.nrt", "message.nrt")):
        shutil.copy(capture / "fresh-proposal" / prior, inputs / name)
    for clock_ms in (early, 255):
        assert run((clock_ms, equality), ["execute-round", *anchor], 75) == b""
        vote((clock_ms, equality), "prepare-round", 75)
        assert record.read_bytes() == (base / "timeout.record").read_bytes()
    lines = run((equality, early), ["execute-round", *anchor], 0).splitlines()
    results = [bytes(map(int, line.split()[3:])).hex() for line in lines if line.startswith(b"consensus-result ")]
    assert results == [case["result"]]
    vote((equality, early), "prepare-round", 19)
    assert record.read_bytes() == (base / "reserved.record").read_bytes()
    vote((early, equality), "prepare-round", 75)
    assert record.read_bytes() == (base / "reserved.record").read_bytes()
    vote((equality, equality), "prepare-round", 0, expected="prepare.nrt")
    assert record.read_bytes() == (base / "signed.record").read_bytes()
    (store / "validator.key").rename(store / "offline")
    vote((early, early), "prepare-round", 0, expected="prepare.nrt")
    assert record.read_bytes() == (base / "signed.record").read_bytes()
    (store / "offline").rename(store / "validator.key")
    vote((early, early), "commit-round", 0, stock / "prepare-qc.nrt", "commit.nrt")
    assert record.read_bytes() == (base / "locked.record").read_bytes()
    vote((early, early), "resume-round", 0, expected="commit.nrt")
    for phase in ("prepare", "commit"):
        out = work / f"form-{phase}"
        out.mkdir()
        originals = [stock / f"seat-{i}/{phase}.nrt" for i in (0, 1, 3)]
        run((early, early), ["form-round", *anchor, phase, out, *originals], 0)
        assert (out / f"{phase}-qc.nrt").read_bytes() == (stock / f"{phase}-qc.nrt").read_bytes()
    archive = work / "archive"
    archive.mkdir()
    run((early, early), ["finalize-round", *anchor, stock / "prepare-qc.nrt", archive], 19)
    assert not list(archive.iterdir())
    run((255, 255), ["finalize-round", *anchor, stock / "commit-qc.nrt", archive], 0)
    assert (archive / "2.wire").read_bytes() == (capture / "2.wire").read_bytes()
    print("Cold reports and reserves defer, equality admits, first signing resamples, "
          "keyless durable Prepare and certified reconstruction survive clock rewind.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kamotsu", "capture", "stock"):
        parser.add_argument("--" + name, type=Path, required=True)
    opt = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-execution-clock-") as tmp:
        check(opt.kamotsu.resolve(), opt.capture.resolve(), opt.stock.resolve(), Path(tmp))
