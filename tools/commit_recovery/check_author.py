"""Compare fresh local author custody and every phase of the resulting round with Rust."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap


def check(peer, fixtures, custody, work, through):
    inputs, checkpoint = work / "genesis", work / "genesis.json"
    case, _ = bootstrap(fixtures, inputs, checkpoint)
    archive = work / "committed"
    archive.mkdir()
    anchor = [inputs, checkpoint, case["opening_root"]]
    stores = []
    for seat in range(4):
        name = f"genesis-seat-{seat}"
        base = work / name
        shutil.copytree(custody / name, base)
        (base / "records/proposal.body").unlink()
        stores.append(base)

    def run(*args, accepted=True):
        result = subprocess.run([peer, *args], capture_output=True, timeout=300,
                                env={**os.environ, "PATH": ""})
        assert (result.returncode == 0) == accepted, (args[0], result.returncode, result.stderr[:200])

    for height in range(2, through + 1):
        capture = fixtures if height == 2 else fixtures / f"fresh-height-{height}"
        stock = custody if height == 2 else custody / ("successor" if height == 3 else f"height-{height}")
        source = work / f"application-{height}"
        source.mkdir()
        payload = (capture / "fresh-proposal/payload.nrt").read_bytes()
        (source / "block.nrt").write_bytes(payload)
        leader = json.loads((capture / "fresh-proposal/manifest.json").read_text())["leader"]
        base = stores[leader]
        directory = base / "records"
        slot = next(directory.glob("*/*.record"))
        initial = slot.read_bytes()
        key = directory / "validator.key"
        offline = base / "offline"
        def author(label, accepted=True, seat=leader, identity=None):
            out = work / f"author-{height}-{label}"
            out.mkdir()
            run("author-round", *anchor, archive, source, directory, identity or base / "id",
                str(seat), out, accepted=accepted)
            if accepted:
                assert (out / "proposal-message.nrt").read_bytes() == (stock / "author/message.nrt").read_bytes()
                assert (out / "block.nrt").read_bytes() == payload
            else:
                assert not list(out.iterdir())
            return out

        author("wrong-seat", False, (leader + 1) % 4)
        wrong_id = base / "different-id"
        wrong_id.write_bytes(bytes(16))
        author("wrong-id", False, identity=wrong_id)
        assert slot.read_bytes() == initial
        key.rename(offline)
        author("offline", False)
        assert slot.read_bytes() == (stock / "author-refused/reserved.record").read_bytes()
        retained_body = directory / (hashlib.sha256(payload).hexdigest() + ".body")
        assert retained_body.read_bytes() == payload
        offline.rename(key)
        fresh = author("resumed")
        assert slot.read_bytes() == (stock / "author/signed.record").read_bytes()
        rows = directory / ((stock / "block-hash").read_bytes().hex() + ".rows")
        assert rows.read_bytes() == (stock / "author/availability-shares.bin").read_bytes()
        key.rename(offline)
        author("offline-replay")
        offline.rename(key)
        h2 = height == 2
        if h2:
            shutil.copyfile(fresh / "proposal-message.nrt", inputs / "proposal-message.nrt")
        source_args = anchor if h2 else [*anchor, archive, fresh]
        suffix = "-round" if h2 else "-next-round"
        votes = {}
        for phase in ("prepare", "commit"):
            signed = []
            for seat, voter in enumerate(stores):
                expected = stock / f"seat-{seat}" / f"{phase}.nrt"
                if seat != leader:
                    (voter / "records/proposal.body").write_bytes(payload)
                out = work / f"{height}-{phase}-{seat}"
                out.mkdir()
                cmd = [phase + suffix, *source_args, voter / "records", voter / "id", str(seat), out]
                if phase == "commit":
                    cmd.append(votes["prepare"])
                run(*cmd, accepted=expected.is_file())
                if expected.is_file():
                    assert (out / expected.name).read_bytes() == expected.read_bytes()
                    signed.append(out / expected.name)
            out = work / f"{height}-form-{phase}"
            out.mkdir()
            run("form" + suffix, *source_args, phase, out, *signed)
            certificate = out / f"{phase}-qc.nrt"
            assert certificate.read_bytes() == (stock / certificate.name).read_bytes()
            votes[phase] = certificate
        locked = slot.read_bytes()
        assert locked == (stock / f"seat-{leader}/locked.record").read_bytes()
        key.rename(offline)
        author("after-lock")
        assert slot.read_bytes() == locked
        offline.rename(key)
        run("finalize" + suffix, *source_args, votes["commit"], archive)
        expected_wire = capture / ("fresh-proposal/certified.wire" if h2 else f"{height}.wire")
        assert (archive / f"{height}.wire").read_bytes() == expected_wire.read_bytes()
        print(f"H{height} freshly authored and finalized from the four original key stores. "
              "All signed records, proposal, votes, certificates and Kura bytes match.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("peer", "fixtures", "custody"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--through", type=int, default=3)
    args = parser.parse_args()
    assert args.through >= 2
    with tempfile.TemporaryDirectory(prefix="local-proposal-round-") as path:
        check(args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve(), Path(path), args.through)
