"""Exercise both stdio checkpoint encodings against one signed Rust block."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

PEER = Path(__file__).resolve().parents[1]
ROOT = PEER.parents[1]
FIXTURE = ROOT / "fixtures/native-finality"
sys.path[:0] = [str(PEER), str(ROOT / "tools")]
import sync
from tamper_replay import Block, byte_vector, compact, fields, reframe


def response(block, certificate):
    # Reuse the inner WireMessage frame schema from the captured relay.
    relay = (PEER / "tests/fixtures/relay_response.bin").read_bytes()
    template = relay[relay.rindex(b"NRT0"):]
    manifest = compact(block.header[40:], block.availability[40:])
    entry = compact(manifest, certificate)
    contents = compact(block.header_fields[0], struct.pack("<Q", 1) + compact(entry))
    return sync.pack(reframe(template, struct.pack("<I", 7) + compact(contents)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=PEER / "target/debug/iroha3_peer")
    binary = parser.parse_args().binary
    data = json.loads((FIXTURE / "checkpoint.json").read_bytes())
    current = sync.Checkpoint(data)
    del data["wire_profile"]
    legacy = sync.Checkpoint(data)
    old = legacy.bootstrap(legacy.tip)
    new = current.bootstrap(current.tip)
    count = struct.calcsize("<32sQ32sQ32s32s5I")
    if (old[count] != len(data["epochs"][0]["roster"])
            or new != old[:count] + b"\x00\x02" + old[count:]):
        raise AssertionError("unexpected bootstrap profile or historical roster position")
    for invalid in (None, True, 0, 1, 2.0, "2", 3, 256):
        try:
            sync.Checkpoint(dict(data, wire_profile=invalid))
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid wire_profile {invalid!r}")

    def check(stream, status):
        result = subprocess.run([binary], input=stream, capture_output=True, timeout=80)
        if result.returncode != status or b"certified " in result.stdout:
            raise AssertionError(f"expected exit {status}, got {result.returncode}: {result.stderr}")
        return result.stdout.splitlines()

    for invalid in (new[:count + 1], new[:count + 2], new[:count + 1] + b"\x03" + new[count + 2:]):
        if check(invalid, 1):
            raise AssertionError("requested a block before validating the bootstrap")
    block = Block((FIXTURE / "2.wire").read_bytes())
    # Rewrap only the aggregate signature for the historical decoder.
    qc = fields(block.qc, 40, len(block.qc), 9)
    historical = compact(*qc[:-1], compact(byte_vector(qc[-1])))
    for correct, wrong, certificate in ((new, old, block.qc[40:]), (old, new, historical)):
        frame = response(block, certificate)
        # Stop after the verified manifest. EOF on the first row is intentional.
        lines = check(correct + frame, 2)
        if (len(lines) != 3 or lines[1] != f"rows {block.count()}".encode()
                or not lines[2].startswith(b"request ")):
            raise AssertionError("missing row request after the authenticated manifest")
        if check(wrong + frame, 5) != lines[:1]:
            raise AssertionError("wrong certificate profile reached row acquisition")
    print("Both checkpoint profiles verified the selected QC and refused the other encoding.")


if __name__ == "__main__":
    main()
