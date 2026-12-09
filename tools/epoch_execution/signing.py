"""Exercise private custody only in the disposable signed-epoch fixture directory."""
import fcntl
from hashlib import sha256
import os
import shutil
import subprocess

from tamper_replay import compact, fields, reframe


def altered_response(frame):
    parts = fields(frame, 40, len(frame), 4)
    proof = fields(parts[3], 0, len(parts[3]), 5)
    proof[2] = proof[2][:-1] + bytes([proof[2][-1] ^ 1])
    return reframe(frame, compact(*parts[:3], compact(*proof)))


def provision(capture, owners):
    raw = (capture / "height-8/beacon-session.bare").read_bytes()
    session = fields(raw, 0, len(raw), 3)[0]
    parts = fields(session, 0, len(session), 11)
    instance = (capture / "height-2/instance.bin").read_bytes()
    for seat in range(4):
        base = owners / str(seat)
        records = base / "records"
        records.chmod(0o700)
        owner = sha256(b"iroha.makoto.global-share.owner.v2\0" + (base / "id").read_bytes()
                       + instance + (base / "validator.pub").read_bytes()
                       + parts[2] + parts[10] + bytes([seat + 1])).digest()
        with os.fdopen(os.open(records / "beacon.record", os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                               0o600), "wb") as file:
            file.write(bytes([0]) + owner)
            file.flush()
            os.fsync(file.fileno())
        shutil.copy(capture / f"fixture-shares/seat-{seat}", records / "beacon.share")


def sign_round(args, work, owners, anchor, archive, height, source):
    destination = work / f"signed/height-{height}"
    destination.mkdir(parents=True)
    alternate = work / f"alternate/height-{height}"
    alternate.mkdir(parents=True)
    prefix = [*anchor, archive, str(height)]

    def invoke(command, argv, status=0):
        run = subprocess.run([args.peer, command, *argv], capture_output=True, timeout=300)
        assert run.returncode == status, (command, argv, run.returncode, run.stderr)

    for seat in range(4):
        base = owners / str(seat)
        records = base / "records"
        journal = records / "beacon.record"
        share = records / "beacon.share"
        target = destination / f"partial-{seat+1}.nrt"

        def sign(label, status=0, index=seat, request=prefix):
            out = destination / f"{seat}-{label}"
            out.mkdir()
            before = journal.read_bytes() if journal.exists() else None
            invoke("sign-pulse", [*request, records, base / "id", str(index), out], status)
            if status:
                assert not list(out.iterdir())
                assert (journal.read_bytes() if journal.exists() else None) == before
                return None
            return (out / "partial.nrt").read_bytes()

        if seat == 3 and height == 19:
            missed = journal.read_bytes()
            assert missed[0] == 1 and int.from_bytes(missed[33:41], "little") == 9
        if seat == 0:
            with (records / "signer.lock").open("a+b") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                sign("busy", 19)
            sign("other-seat", 19, 1)
            journal.rename(base / "offline-record")
            sign("missing", 19)
            (base / "offline-record").rename(journal)
            share.rename(base / "offline-share")
            shutil.copy(args.capture / "fixture-shares/seat-1", share)
            sign("wrong-opening", 19)
            (base / "offline-share").replace(share)
            share.chmod(0o644)
            sign("permissions", 19)
            share.chmod(0o600)
            sign("outside", 19, request=[*anchor, archive, str(height - 1)])
            # Publication fails after the completed journal is durable.
            invoke("sign-pulse", [*prefix, records, base / "id", str(seat), destination / "absent"], 12)

        target.write_bytes(sign("signed"))
        saved = journal.read_bytes()
        assert saved[0] == 2 and saved[105:477] == target.read_bytes()
        assert sha256(saved[:477]).digest() == saved[477:]
        for name in ("beacon.share", "validator.key"):
            (records / name).rename(base / name)
        assert sign("offline") == target.read_bytes() and journal.read_bytes() == saved
        for name in ("beacon.share", "validator.key"):
            (base / name).rename(records / name)

        if seat == 0:
            # Preserve both the Norito CRC and journal checksum. Recovery must
            # independently validate the representation proof before release.
            invalid = saved[:105] + altered_response(target.read_bytes())
            journal.write_bytes(invalid + sha256(invalid).digest())
            sign("bad-proof", 19)
            # Recreate the exact public bytes at the earlier reservation cut in
            # this disposable fixture. Retrying must recover the same proof.
            reservation = bytes([1]) + saved[1:105] + bytes(372)
            conflict = bytearray(reservation)
            conflict[41] ^= 1
            journal.write_bytes(conflict + sha256(conflict).digest())
            sign("other-statement", 19)
            journal.write_bytes(reservation + sha256(reservation).digest())
            (records / ".makoto-prepare-stage").write_bytes(b"interrupted write")
            assert sign("reserved") == target.read_bytes() and journal.read_bytes() == saved
            if height == 19:
                sign("regression", 19, request=[*anchor, archive, "9"])

        # Exercise a second salt on the same statement only in this disposable
        # test journal. Rust checks the complete second corpus independently.
        retry = bytearray(b"\x01" + saved[1:105] + bytes(372))
        retry[73] ^= 1
        journal.write_bytes(retry + sha256(retry).digest())
        other = sign("alternate")
        first_fields = fields(target.read_bytes(), 40, 372, 4)
        other_fields = fields(other, 40, 372, 4)
        assert first_fields[:3] == other_fields[:3]
        first_points = fields(first_fields[3], 0, len(first_fields[3]), 5)
        other_points = fields(other_fields[3], 0, len(other_fields[3]), 5)
        assert all(a != b for a, b in zip(first_points[:2], other_points[:2]))
        (alternate / target.name).write_bytes(other)
        journal.write_bytes(saved)
        if seat == 3 and height == 9:
            # Leave seat 4 reserved across a real commit by a different pair.
            retry[73] ^= 1
            journal.write_bytes(retry + sha256(retry).digest())

    one = (destination / "partial-1.nrt").read_bytes()
    body = fields(one, 40, len(one), 4)
    wrong = reframe(one, compact(body[0], b"\x02\x00", *body[2:]))
    altered = altered_response(one)
    for name, data in (("wrong-index", wrong), ("wrong-response", altered)):
        bad = destination / f"{name}.nrt"
        bad.write_bytes(data)
        invoke("form-pulse", [*prefix, source, destination / "partial-3.nrt", bad], 19)
        assert not (source / "pulse.nrt").exists()
    if height == 19:
        old = work / "signed/height-9/partial-1.nrt"
        invoke("form-pulse", [*prefix, source, old, destination / "partial-3.nrt"], 19)
        assert not (source / "pulse.nrt").exists()
    invoke("form-pulse", [*prefix, source, destination / "partial-3.nrt", destination / "partial-1.nrt"])
    print(f"H{height} recovered every local partial and formed a Makoto-only pulse.", flush=True)
