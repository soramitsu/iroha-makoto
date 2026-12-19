#!/usr/bin/env python3
"""Drive the four public CertifiedTestChain fixture owners from H1 through H21."""

import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

from check import bootstrap, state_name
from signing import provision, sign_round

HERE = Path(__file__).resolve().parent


def produce(args, work, binary, builder=None):
    capture = args.capture.resolve()
    anchor, archive = bootstrap(args, work)
    owners = work / "owners"
    subprocess.run([binary, capture, owners], check=True)

    if args.sign_pulses:
        provision(capture, owners)

    def invoke(*argv, refuse=False):
        p = subprocess.run([args.peer, *argv], capture_output=True, timeout=300)
        assert p.returncode == (19 if refuse else 0), (argv, p.returncode, p.stdout, p.stderr)

    for height in range(2, 22):
        at = capture / f"height-{height}"
        topo = owners if height == 2 else at
        permutation = struct.unpack("<8I", (topo / "topology.bin").read_bytes())
        count, leader, mask = permutation[0], permutation[-3], permutation[-1]
        assert count == 4 and mask.bit_count() == 3 and mask & (1 << leader)
        base = owners / str(leader)
        records = base / "records"
        slot, = records.glob("*/*.record")
        prior = slot.read_bytes()
        stage = work / f"h{height}"
        source = stage / "source"
        source.mkdir(parents=True)
        shutil.copyfile(at / "block.nrt", source / "block.nrt")
        pulse = source / "pulse.nrt"

        def author(label, refuse=False):
            out = stage / label
            out.mkdir()
            invoke("author-round", *anchor, archive, source, records, base / "id", str(leader), out,
                   refuse=refuse)
            if refuse:
                assert not list(out.iterdir()) and slot.read_bytes() == prior
            else:
                for name in ("block.nrt", "proposal-message.nrt"):
                    assert (out / name).read_bytes() == (at / name).read_bytes(), (height, name)
            return out

        if height in (9, 19):
            author("missing-pulse", True)
            shutil.copyfile(capture / f"height-{28-height}/pulse.nrt", pulse)
            author("other-pulse", True)
            if args.sign_pulses:
                pulse.unlink()
                sign_round(args, work, owners, anchor, archive, height, source)
                assert pulse.read_bytes() == (at / "pulse.nrt").read_bytes()
            elif args.form_pulse:
                pulse.unlink()
                invoke("form-pulse", *anchor, archive, str(height), source,
                       at / "partial-4.nrt", at / "partial-1.nrt")
                assert pulse.read_bytes() == (at / "pulse.nrt").read_bytes()
            else:
                shutil.copyfile(at / "pulse.nrt", pulse)
        elif height in (8, 10, 11, 20, 21):
            shutil.copyfile(capture / "height-9/pulse.nrt", pulse)
            author("out-of-window", True)
            if height == 10:
                pulse.write_bytes(bytes(1025))
                author("oversized", True)
            pulse.unlink()

        if builder:
            (source / "block.nrt").unlink()
            txs = owners / f"height-{height}"
            shutil.copyfile(txs / "clock.bin", anchor[0] / "clock.bin")
            subprocess.run([builder, "build-round", *anchor, archive, str(height), source,
                            *sorted(txs.glob("*.nrt"))], check=True, timeout=300)
            for name in ("block.nrt", "result.bin"):
                assert (source / name).read_bytes() == (at / name).read_bytes(), (height, name)
        fresh = author("fresh")
        if height in (9, 10, 11, 19, 20, 21):
            signed = slot.read_bytes()
            key = records / "validator.key"
            offline = base / "offline"
            key.rename(offline)
            author("restarted")
            assert slot.read_bytes() == signed
            offline.rename(key)
        if height == 2:
            for name in ("block.nrt", "proposal-message.nrt"):
                shutil.copyfile(fresh / name, anchor[0] / name)
        suffix = "-round" if height == 2 else "-next-round"
        inputs = anchor if height == 2 else [*anchor, archive, fresh]
        # Each follower retains the original body before asking its signer for Prepare.
        payload = (fresh / "block.nrt").read_bytes()
        name = hashlib.sha256(payload).hexdigest() + ".body"
        for seat in range(count):
            if mask & (1 << seat) and seat != leader:
                (owners / str(seat) / "records" / name).write_bytes(payload)
        certs = []
        for phase in ("prepare", "commit"):
            def sign(seat):
                owner = owners / str(seat)
                out = stage / f"{phase}-{seat}"
                out.mkdir()
                invoke(phase + suffix, *inputs, owner / "records", owner / "id", str(seat), out, *certs)
                return out / f"{phase}.nrt"

            with ThreadPoolExecutor(max_workers=3) as local:
                signed = list(local.map(sign, (s for s in range(count) if mask & (1 << s))))
            target = stage / phase
            target.mkdir()
            invoke("form" + suffix, *inputs, phase, target, *signed)
            certs.append(target / f"{phase}-qc.nrt")
        assert certs[-1].read_bytes() == (at / "commit-qc.nrt").read_bytes(), height
        invoke("finalize" + suffix, *inputs, certs[-1], archive)
        wire = f"{height}.wire"
        assert (archive / wire).read_bytes() == (at / wire).read_bytes(), height
        assert (archive / state_name(at)).is_file()
        print(f"H{height} leader {leader}, Set A {mask:#06b}: exact Rust proposal, CommitQC and Kura", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--iroha", required=True, type=Path)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--libraries", type=Path, default=HERE.parents[1] / "libraries")
    parser.add_argument("--kamotsu", type=Path, help="also reconstruct every payload from separate signed transactions")
    parser.add_argument("--package", type=Path, default=HERE.parents[1] / "bins/iroha3_peer")
    pulse = parser.add_mutually_exclusive_group()
    pulse.add_argument("--sign-pulses", type=Path, metavar="RUST_EXPORTER",
                       help="sign every local partial, compare with Rust and form both pulses from Makoto shares")
    pulse.add_argument("--form-pulse", action="store_true",
                        help="combine public shares from the capture before authoring both mandatory proposals")
    args = parser.parse_args()
    builder = args.libraries / "iroha_data_model/conformance/proposal_admission/compare.py"
    compile_reference = runpy.run_path(str(builder))["compile_reference"]
    with tempfile.TemporaryDirectory(prefix="epoch-author-") as temp:
        work = Path(temp)
        binary = work / "owners-bin"
        compile_reference(args.core.resolve(), args.iroha.resolve(), binary, HERE / "owners.rs",
                          extra=["iroha_sumeragi"])
        builder = None
        if args.kamotsu:
            clock = runpy.run_path(str(HERE.parent / "application_queue/check.py"))["peer_at_fixture_clock"]
            builder = clock(work / "builder", args.kamotsu, args.package, args.libraries)
        produce(args, work, binary, builder)
        if args.sign_pulses:
            for corpus in ("signed", "alternate"):
                print(f"Rust verifying {corpus} proofs", flush=True)
                subprocess.run([args.sign_pulses, args.capture.resolve(), "--check-shares", work / corpus],
                               check=True, timeout=300)


if __name__ == "__main__":
    main()
