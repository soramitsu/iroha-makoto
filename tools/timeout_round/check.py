#!/usr/bin/env python3
"""Verify live fresh-view execution, quorum voting and restart against native Rust originals."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from check_certified_world import bank_fields
from check_initial_round import bootstrap
from check_instruction_world import require_refusal
from tamper_replay import Block


def build_probe(kamotsu, work):
    package = work / "bins" / "iroha3_peer"
    package.mkdir(parents=True)
    (work / "libraries").symlink_to(ROOT / "libraries")
    shutil.copyfile(ROOT / "bins/iroha3_peer/Kamotsu.toml", package / "Kamotsu.toml")
    shutil.copytree(ROOT / "bins/iroha3_peer/src", package / "src")
    main = package / "src/main.mkt"
    source = main.read_text()
    main.write_text(source[:source.index("fn main() -> u8")] + (HERE / "capability.mkt").read_text())
    subprocess.run([kamotsu, "--package", package, "build"], check=True)
    return package / "target/debug/iroha3_peer"


def check(peer, stock, reference, work, custody, probe):
    inputs = work / "inputs"
    checkpoint = work / "genesis.json"
    initial, _ = bootstrap(stock, inputs, checkpoint)
    genesis = [inputs, checkpoint, initial["opening_root"]]
    committed = work / "committed"
    committed.mkdir()

    def files(directory):
        return {p.relative_to(directory): p.read_bytes() for p in directory.rglob("*") if p.is_file()}

    def run(cmd, *args):
        return subprocess.run([peer, cmd, *args], cwd=work, env={**os.environ, "PATH": ""},
                              capture_output = True, text=True, timeout=180)

    for height in (2, 3):
        src = stock if height == 2 else stock / "fresh-height-3"
        case = json.loads((src / "manifest.json").read_text())
        fresh = src / "fresh-proposal"
        votes = work / f"votes-{height}"
        subprocess.run([reference, src, votes], check=True)
        if height == 2:
            intro = genesis
            offered = inputs
            commands = ("execute-round", "form-round", "finalize-round")
        else:
            offered = work / "next"
            offered.mkdir()
            shutil.copyfile(src / "block.nrt", offered / "block.nrt")
            shutil.copyfile(fresh / "message.nrt", offered / "proposal-message.nrt")
            intro = [*genesis, committed, offered]
            commands = ("execute-next-round", "form-next-round", "finalize-next-round")
        execute, form, finalize = commands
        if height == 2:
            shutil.copyfile(fresh / "timeout.nrt", offered / "expected-timeout.nrt")
        verified = subprocess.run([probe, "next" if height == 3 else "h2", *intro],
                                  cwd = work, env={**os.environ, "PATH": ""}, capture_output=True,
                                  text = True, timeout=180)
        assert verified.returncode == 0, (height, verified.returncode, verified.stderr)
        meta = json.loads((fresh / "manifest.json").read_bytes())
        if height == 2:
            seats = [int(p.stem.split("-")[-1]) for p in votes.glob("prepare-[0-9]*.nrt")]
        else:
            seats = meta["set_a"]
        assert verified.stdout.strip() == f"{meta['view']} {meta['leader']} {sum(1 << seat for seat in seats)}"

        message = offered / "proposal-message.nrt"
        original = message.read_bytes()
        if height == 2:
            for name in ("missing-timeout.nrt", "wrong-timeout.nrt", "locked-timeout.nrt", "bad-signature.nrt"):
                shutil.copyfile(fresh / name, message)
                require_refusal(run(execute, *intro), name)
            message.write_bytes(original)
            # The live aggregate consumes outside signed shares. Local signing
            # still requires a physical record in the admitted view.
            seat = custody / "seat-1"
            records = work / "existing-validator"
            shutil.copytree(seat / "records", records)
            record, = records.glob("*/*.record")
            emitted = work / "local-vote"
            emitted.mkdir()
            attempts = [
                    ("prepare-round", "initial", []),
                    ("commit-round", "signed", [votes / "prepare-qc.nrt"]),
                    ("resume-round", "locked", []),
            ]
            for command, wal, extra in attempts:
                shutil.copyfile(seat / f"{wal}.record", record)
                before = files(records)
                require_refusal(run(command, *intro, records, seat / "id", "1", emitted, *extra), command)
                assert before == files(records)
                assert not list(emitted.iterdir())
        worker = run(execute, *intro)
        assert worker.returncode == 0, (height, worker.returncode, worker.stdout, worker.stderr)
        result = " ".join(map(str, bytes.fromhex(case["result"])))
        assert any(line.endswith(result) and line.startswith("consensus-result ") for line in worker.stdout.splitlines())
        for phase in ("prepare", "commit"):
            dest = work / f"{phase}-{height}"
            dest.mkdir()
            shares = sorted(votes.glob(f"{phase}-[0-9]*.nrt"))
            alternate = sorted(votes.glob(f"other-{phase}-[0-9]*.nrt"))
            cases = [shares[:2], [shares[0], shares[0], shares[1]], [*shares[:2], alternate[-1]], alternate]
            if height == 2:
                cases.append(sorted(votes.glob(f"earlier-{phase}-[0-9]*.nrt")))
            for controls in cases:
                require_refusal(run(form, *intro, phase, dest, *controls), f"{height} {phase} wrong or inadequate quorum")
                assert not (dest / f"{phase}-qc.nrt").exists()
            selected = run(form, *intro, phase, dest, *shares)
            assert selected.returncode == 0,(height, phase, selected.returncode, selected.stderr)
            assert (dest / f"{phase}-qc.nrt").read_bytes() == (votes / f"{phase}-qc.nrt").read_bytes()
        wrong_certificates = ["prepare-packet.nrt", "other-commit-packet.nrt"]
        if height == 2:
            wrong_certificates.append("earlier-commit-packet.nrt")
        for name in wrong_certificates:
            require_refusal(run(finalize, *intro, votes / name, committed), name)
            assert not (committed / f"{height}.wire").exists()
        certificate = votes / "commit-packet.nrt"
        run(finalize, *intro, certificate, committed).check_returncode()
        state = committed / f"{case['result']}.state"
        wire = committed / f"{height}.wire"
        kept = [state, wire]
        assert wire.read_bytes() == (src / f"{height}.wire").read_bytes()
        fields = bank_fields(state)
        assert fields[9] == (src / "closing.nrt").read_bytes()
        assert fields[12] == (src / "executed.wire").read_bytes()
        assert fields[16] == Block(wire.read_bytes()).preimage
        sidecar = committed / f"{height}.proposal.nrt"
        if height == 2:
            assert sidecar.read_bytes() == original
            kept.append(sidecar)
            partial = work / "partial"
            partial.mkdir()
            shutil.copyfile(state, partial / state.name)
            shutil.copyfile(sidecar, partial / sidecar.name)
            run(finalize, *intro, certificate, partial).check_returncode()
            assert (partial / wire.name).read_bytes() == wire.read_bytes()
            conflict = work / "conflict"
            conflict.mkdir()
            shutil.copyfile(fresh / "missing-timeout.nrt", conflict / sidecar.name)
            refused = run(finalize, *intro, certificate, conflict)
            assert refused.returncode == 12 and not refused.stdout and not (conflict / wire.name).exists()
            assert (conflict / sidecar.name).read_bytes() == (fresh / "missing-timeout.nrt").read_bytes()
        else:
            assert not sidecar.exists()
        before = [p.stat().st_ino for p in kept]
        run(finalize, *intro, certificate, committed).check_returncode()
        assert before == [p.stat().st_ino for p in kept]
        print(f"H{height} local execution, both stock quorums and exact {wire.stat().st_size}-byte publication matched.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--custody", type=Path, required=True,
                        help="stock physical view-zero H2 store with its signed and locked records")
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, default=ROOT / ".toolchain/target-observer/release/kamotsu")
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / "libraries/iroha_data_model/conformance/proposal_admission"))
    from compare import compile_reference
    with tempfile.TemporaryDirectory(prefix="timeout-round-") as folder:
        work = Path(folder).resolve()
        reference = work / "reference"
        compile_reference(args.core.resolve(), args.iroha.resolve(), reference,
                          HERE / "reference.rs", ("iroha_sumeragi",))
        probe = build_probe(args.kamotsu.resolve(), work / "probe")
        check(args.peer.resolve(), args.fixtures.resolve(), reference, work, args.custody.resolve(), probe)
