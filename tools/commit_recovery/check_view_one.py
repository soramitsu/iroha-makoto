"""Compare the first fallback view from installed H1 custody with the in-process Rust Core."""
import argparse
import hashlib
import itertools
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap


def check(peer, capture, stock, work):
    inputs, checkpoint = work / "input", work / "checkpoint.json"
    case, _ = bootstrap(capture, inputs, checkpoint)
    anchor = [inputs, checkpoint, case["opening_root"]]
    archive = work / "committed"
    archive.mkdir()
    seq = itertools.count()
    refusals = 0

    def run(command, args, extra=(), accepted=True):
        nonlocal refusals
        out = work / f"out-{next(seq)}"
        out.mkdir()
        result = subprocess.run([peer, command, *args, out, *extra], capture_output=True,
                                env={**os.environ, "PATH": ""}, timeout=300)
        assert (result.returncode == 0) == accepted, (command, args, extra, result.returncode, result.stderr)
        if not accepted:
            assert not list(out.iterdir()), (command, list(out.iterdir()))
            refusals += 1
        return out

    shares = [stock / f"seat-{seat}/timeout.nrt" for seat in range(4)]
    stores = []
    native = []
    for seat in range(4):
        expected = stock / f"seat-{seat}"
        store = work / f"seat-{seat}"
        shutil.copytree(expected / "records", store)
        record = next(store.glob("*/*.record"))
        record.write_bytes((expected / "initial.record").read_bytes())
        local = [store, expected / "id", str(seat)]
        stores.append((local, record))
        others = [shares[i] for i in range(4) if i != seat]
        args = [*anchor, archive, *local]
        if seat == 0:
            for refused in [[], others[:1], [others[0], others[0]], [shares[seat], others[0]], others]:
                run("join-timeout", args, refused, False)
                assert record.read_bytes() == (expected / "initial.record").read_bytes()
            (store / "validator.key").rename(store / "offline")
            run("join-timeout", args, others[:2], False)
            assert record.read_bytes() == (expected / "timeout.record").read_bytes()
            (store / "offline").rename(store / "validator.key")
        # Use the original boxed Timeout from one remote peer and the typed vote from the other.
        inbound = [others[0].with_suffix(".wire"), others[1]]
        vote = run("join-timeout", args, inbound) / "timeout.nrt"
        assert vote.read_bytes() == shares[seat].read_bytes()
        assert record.read_bytes() == (expected / "timeout.record").read_bytes()
        replay = run("join-timeout", args, list(reversed(others[:2]))) / "timeout.nrt"
        assert replay.read_bytes() == vote.read_bytes()
        packet = run("round-packet", [vote]) / "round-message.nrt"
        assert packet.read_bytes() == shares[seat].with_suffix(".wire").read_bytes()
        native.append(vote)
    formed = []
    stock_tc = (capture / "fresh-proposal/timeout.nrt").read_bytes()
    alternate = None
    stock_alternate = stock / "nonreporting-leader"
    for combination in itertools.combinations(native, 3):
        certificate = run("form-timeout", [*anchor, archive], list(reversed(combination))) / "timeout-cert.nrt"
        if certificate.read_bytes() == stock_tc:
            formed.append(certificate)
        elif certificate.read_bytes() == (stock_alternate / "timeout-cert.nrt").read_bytes():
            alternate = certificate
    assert len(formed) == 1 and alternate is not None
    packet = run("round-packet", [formed[0]]) / "round-message.nrt"
    assert packet.read_bytes() == (stock / "timeout-cert.wire").read_bytes()
    run("round-packet", [stock / "seat-0/initial.record"], accepted=False)
    run("form-timeout", [*anchor, archive], native[:2], False)

    proposal = inputs / "proposal-message.nrt"
    leader = 1
    local, record = stores[leader]
    opening = (stock / "seat-1/timeout.record").read_bytes()
    source = work / "unsigned"
    source.mkdir()
    payload = (capture / "fresh-proposal/payload.nrt").read_bytes()
    (source / "block.nrt").write_bytes(payload)
    actor = [*anchor, archive, source, *local]
    run("prepare-round", [*anchor, *local], accepted=False)
    run("author-round", actor, accepted=False)
    assert record.read_bytes() == opening
    for name in ["prepare-qc.nrt", "wrong-timeout-cert.nrt", "locked-timeout-cert.nrt"]:
        shutil.copy(stock / name, source / "timeout-cert.nrt")
        run("author-round", actor, accepted=False)
        assert record.read_bytes() == opening
    clean = work / "direct-leader"
    shutil.copytree(local[0], clean)
    direct_record = next(clean.glob("*/*.record"))
    direct_record.write_bytes((stock / "seat-1/initial.record").read_bytes())
    shutil.copy(alternate, source / "timeout-cert.nrt")
    direct = run("author-round", [*anchor, archive, source, clean, *local[1:]])
    assert (direct / "proposal-message.nrt").read_bytes() == (stock_alternate / "author/message.nrt").read_bytes()
    assert direct_record.read_bytes() == (stock_alternate / "author/signed.record").read_bytes()
    shutil.copy(formed[0], source / "timeout-cert.nrt")
    run("author-round", [*anchor, archive, source, *stores[2][0]], accepted=False)
    assert stores[2][1].read_bytes() == (stock / "seat-2/timeout.record").read_bytes()
    key, offline = local[0] / "validator.key", local[0] / "offline"
    key.rename(offline)
    run("author-round", actor, accepted=False)
    assert record.read_bytes() == (stock / "author-refused/reserved.record").read_bytes()
    offline.rename(key)
    produced = run("author-round", actor)
    assert record.read_bytes() == (stock / "author/signed.record").read_bytes()
    assert (produced / "proposal-message.nrt").read_bytes() == (stock / "author/message.nrt").read_bytes()
    assert (produced / "block.nrt").read_bytes() == payload
    assert (local[0] / (hashlib.sha256(payload).hexdigest() + ".body")).read_bytes() == payload
    assert next(local[0].glob("*.rows")).read_bytes() == (stock / "author/availability-shares.bin").read_bytes()
    key.rename(offline)
    replay = run("author-round", actor)
    assert (replay / "proposal-message.nrt").read_bytes() == (produced / "proposal-message.nrt").read_bytes()
    shutil.copy(alternate, source / "timeout-cert.nrt")
    run("author-round", actor, accepted=False)
    assert record.read_bytes() == (stock / "author/signed.record").read_bytes()
    shutil.copy(formed[0], source / "timeout-cert.nrt")
    offline.rename(key)
    shutil.copy(produced / "proposal-message.nrt", proposal)
    for seat, (member, _) in enumerate(stores):
        if seat != leader:
            shutil.copy(produced / "block.nrt", member[0] / "proposal.body")
    voters = {}
    for phase in ["prepare", "commit"]:
        originals = []
        for seat, (local, record) in enumerate(stores):
            base = stock / f"seat-{seat}"
            expected = base / f"{phase}.nrt"
            args = [*anchor, *local]
            if phase == "prepare" and seat == 0:
                for name in ["missing-timeout.nrt", "wrong-timeout.nrt", "locked-timeout.nrt"]:
                    shutil.copy(capture / "fresh-proposal" / name, proposal)
                    run("prepare-round", args, accepted=False)
                    assert record.read_bytes() == (base / "timeout.record").read_bytes()
                shutil.copy(capture / "fresh-proposal/message.nrt", proposal)
                (local[0] / "validator.key").rename(local[0] / "offline")
                run("prepare-round", args, accepted=False)
                assert record.read_bytes() == (base / "reserved.record").read_bytes()
                (local[0] / "offline").rename(local[0] / "validator.key")
            extra = [voters["prepare"]] if phase == "commit" else []
            if phase == "commit" and seat == 0:
                run("commit-round", args, [stock / "commit-qc.nrt"], False)
                assert record.read_bytes() == (base / "signed.record").read_bytes()
                (local[0] / "validator.key").rename(local[0] / "offline")
                run("commit-round", args, extra, False)
                assert record.read_bytes() == (base / "locked.record").read_bytes()
                (local[0] / "offline").rename(local[0] / "validator.key")
            out = run(phase + "-round", args, extra, expected.exists())
            if expected.exists():
                vote = out / expected.name
                assert vote.read_bytes() == expected.read_bytes()
                target = base / ("signed.record" if phase == "prepare" else "locked.record")
                assert record.read_bytes() == target.read_bytes()
                replay = run(phase + "-round", args, extra) / expected.name
                assert replay.read_bytes() == expected.read_bytes()
                if phase == "commit":
                    recovery = run("resume-round", args) / expected.name
                    assert recovery.read_bytes() == expected.read_bytes()
                originals.append(vote)
        out = run("form-round", [*anchor, phase], originals)
        certified = out / f"{phase}-qc.nrt"
        assert certified.read_bytes() == (stock / certified.name).read_bytes()
        voters[phase] = certified

    locked = (stock / "seat-1/locked.record").read_bytes()
    assert stores[leader][1].read_bytes() == locked
    key.rename(offline)
    after_lock = run("author-round", actor)
    assert (after_lock / "proposal-message.nrt").read_bytes() == (produced / "proposal-message.nrt").read_bytes()
    assert stores[leader][1].read_bytes() == locked
    offline.rename(key)
    result = subprocess.run([peer, "finalize-round", *anchor, voters["commit"], archive], check=True,
                            capture_output=True, timeout=300)
    assert (archive / "2.wire").read_bytes() == (capture / "2.wire").read_bytes()
    run("join-timeout", [*anchor, archive, *stores[0][0]], native[1:3], False)
    print(f"Four original timeout votes, exact TC, locally authored view-one proposal, six active votes, both QCs and H2 Kura matched. "
          f"{refusals} refused releases, durable offline-key cuts and restarted votes verified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["peer", "capture", "stock"]:
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-first-fallback-") as tmp:
        check(a.peer.resolve(), a.capture.resolve(), a.stock.resolve(), Path(tmp))
