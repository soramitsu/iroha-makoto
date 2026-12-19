"""Alternate complete, byte-checked scale replays on a single host.

The stock test chain reauthors availability, signs the recorded Set A and
publishes in one process. The checked peer uses the participant's publication
and recovery functions in one process, verifying the supplied QC at each height and
extending the membership it rebuilt for the previous block, as the participant does.
Times include those differences, process startup and output checks. Fixture generation,
negative controls and input preparation are outside the timed interval.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
from statistics import median
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_separate_assets import (
    Block, DERIVED, PROFILES, bank_fields, bootstrap, check_permission_root, complete_state,
)
from tamper_replay import compact, reframe


def build(kamotsu, work):
    here = Path(__file__).resolve().parent
    peer = here.parents[1] / "bins/iroha3_peer"
    stage = work / "replay"
    shutil.copytree(peer / "src", stage / "src")
    manifest = (peer / "Kamotsu.toml").read_text()
    manifest = re.sub(r'path = "([^"]+)"', lambda m: f'path = "{os.path.relpath(peer / m[1], stage)}"', manifest)
    (stage / "Kamotsu.toml").write_text(manifest)
    main = stage / "src/main.mkt"
    original = main.read_text().replace("fn main() -> u8", "fn operator_main() -> u8")
    main.write_text(original + "\n" + (here / "replay.mkt").read_text())
    subprocess.run([kamotsu, "--package", stage, "build"], check=True)
    return stage / "target/debug/iroha3_peer"


def prepare(root, work):
    cases = PROFILES["role_scale"]
    genesis = work / "genesis"
    checkpoint = work / "checkpoint.json"
    bootstrap(root / cases[0], genesis, checkpoint)
    for item in (*DERIVED, "opening.nrt", "consensus-schedule.bare"):
        (genesis / item).unlink(missing_ok=True)
    replay = [root, "--role-scale", "--replay"]
    inputs = work / "inputs"
    inputs.mkdir()
    archive = work / "committed"
    commits = []
    for height, name in enumerate(cases, 2):
        case = root / name
        fresh = case / "fresh-proposal"
        seats = json.loads((fresh / "manifest.json").read_text())["set_a"]
        replay.extend([name, *map(str, seats)])
        shutil.copyfile(fresh / "payload.nrt", inputs / f"{height}.payload")
        shutil.copyfile(fresh / "message.nrt", inputs / f"{height}.proposal")
        wire = case / f"{height}.wire"
        qc = inputs / f"{height}.qc"
        qc.write_bytes(Block(wire.read_bytes()).qc)
        commits.append(wire)
    args = ["role-chain", genesis, checkpoint, "genesis", archive, inputs, str(len(cases) + 1)]
    return replay, args, commits, archive


def cpu():
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.process_time() + children.ru_utime + children.ru_stime


def refuse_tampered(binary, work, publish, commits, archive, middle):
    """Within one process the peer extends the membership it rebuilt for the previous
    block. A restarted peer rebuilds it from the signed genesis and every archived block,
    so it must refuse a changed archived block and changed stored membership nodes, and
    publish nothing. An archived block that is missing is not refused: the peer resumes
    at the first missing height, executes it again from the certified input and must
    publish the same bytes without changing any retained file. Return the exit codes
    and, for the missing block, the digests of the archive that run left."""
    case = commits[middle - 2].parent
    state = (json.loads((case / "manifest.json").read_text())["result"]) + ".state"

    def changed_byte(path, at):
        data = bytearray(path.read_bytes())
        data[at] ^= 1
        path.write_bytes(bytes(data))

    def changed_nodes(path):
        parts = list(bank_fields(path))
        cursor, nodes = parts[10], parts[11]
        assert len(cursor) == 88 and nodes and len(nodes) % 114 == 0
        parts[11] = nodes[:-1] + bytes([nodes[-1] ^ 1])
        path.write_bytes(reframe(path.read_bytes(), compact(*parts)))

    codes = {}
    for label, change in (
        ("changed archived H3", lambda d: changed_byte(d / "3.wire", (d / "3.wire").stat().st_size // 2)),
        ("missing archived H3", lambda d: (d / "3.wire").unlink()),
        (f"changed membership nodes of H{middle}", lambda d: changed_nodes(d / state)),
    ):
        altered = work / "tampered"
        shutil.copytree(archive, altered)
        change(altered)
        retained = {p.name: p.read_bytes() for p in altered.iterdir() if p.is_file()}
        args = [altered if a == archive else a for a in publish]
        run = subprocess.run([binary, *args], cwd=work, stdout=subprocess.DEVNULL)
        left = {p.name: p.read_bytes() for p in altered.iterdir() if p.is_file()}
        if label.startswith("missing"):
            if (run.returncode != 0 or (altered / "3.wire").read_bytes() != (archive / "3.wire").read_bytes()
                    or any(left.get(name) != data for name, data in retained.items())):
                raise ValueError(f"restart after H{middle} did not re-derive {label}")
            print(f"Restart after H{middle} executed {label} again and kept every retained file")
            codes["rederived"] = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(left.items())}
        else:
            if run.returncode == 0 or retained != left:
                raise ValueError(f"restart after H{middle} accepted {label}")
            print(f"Restart after H{middle} refused {label} with exit {run.returncode}")
            codes[label] = run.returncode
        shutil.rmtree(altered)
    return codes


def restart(binary, work, publish, commits, archive):
    archive.mkdir()
    middle = str(1 + len(commits) // 2)
    subprocess.run([binary, *publish[:-1], middle], cwd=work, check=True, stdout=subprocess.DEVNULL)
    codes = refuse_tampered(binary, work, publish, commits, archive, int(middle))
    subprocess.run([binary, *publish], cwd=work, check=True, stdout=subprocess.DEVNULL)
    final = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(archive.iterdir()) if p.is_file()}
    if codes.pop("rederived") != final:
        raise ValueError("the restart that executed a missing H3 again left a different archive")
    for height, wire in enumerate(commits, 2):
        case = wire.parent
        result = json.loads((case / "manifest.json").read_text())["result"]
        parent = archive / (result + ".state")
        state = complete_state(parent, bank_fields(parent))
        if ((archive / wire.name).read_bytes() != wire.read_bytes()
                or state[9] != (case / "closing.nrt").read_bytes()):
            raise ValueError(f"different published cut at height {height}")
        check_permission_root(state[3], case, height, "role_scale")
        print(f"H{height} World, result {result} and {wire.stat().st_size} Kura bytes agree")
    print(f"Verified restart after H{middle}")
    shutil.rmtree(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kamotsu", "rust", "fixtures"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        # On macOS the temporary directory can be reached through /var.
        # Compute manifest-relative dependencies from the physical path.
        work = Path(directory).resolve()
        replay, publish, commits, archive = prepare(args.fixtures.resolve(), work)
        # Other checkouts can rebuild an example under the same Cargo target
        # name. Time one fixed pair of executables throughout the run.
        rust = shutil.copy2(args.rust.resolve(), work / "rust-oracle")
        programs = {"rust": rust, "makoto": build(args.kamotsu.resolve(), work)}
        samples = {name: [] for name in programs}
        for name, binary in programs.items():
            with binary.open("rb") as stream:
                print(name, "SHA256", hashlib.file_digest(stream, "sha256").hexdigest())
        print(programs, len(commits), "blocks", flush=True)
        restart(programs["makoto"], work, publish, commits, archive)
        for pair in range(30):
            for name, binary in programs.items():
                if name == "makoto":
                    archive.mkdir()
                load = os.getloadavg()
                start, ticks = time.monotonic(), cpu()
                if name == "rust":
                    subprocess.run([binary, *replay], cwd=work, check=True)
                else:
                    subprocess.run([binary, *publish], cwd=work, check=True,
                                   stdout=subprocess.DEVNULL)
                    for wire in commits:
                        if (archive / wire.name).read_bytes() != wire.read_bytes():
                            raise ValueError(f"different published block {wire}")
                sample = (cpu() - ticks, time.monotonic() - start)
                samples[name].append(sample)
                print(pair + 1, name, "cpu, elapsed", sample, "load", load, flush=True)
                if name == "makoto":
                    shutil.rmtree(archive)
        for name, rows in samples.items():
            print(name, "median CPU and elapsed seconds", *map(median, zip(*rows)))


if __name__ == "__main__":
    main()
