#!/usr/bin/env python3
"""Check the normal retained round opener using elected Rust blocks and original World projections.

This exercises archive authentication. The local state carrier carries Rust's canonical
executed block, result preimage, schedule, parameters and World. Its application-specific
fields are intentionally empty: the opener does not execute transactions or issue votes.
"""

import argparse
import hashlib
import json
import shutil
from pathlib import Path
import struct
import subprocess
import tempfile

from tamper_replay import Block, compact, reframe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer", type=Path)
    parser.add_argument("capture", type=Path, help="makoto_epoch_execution --elected or --on-chain")
    args = parser.parse_args()
    peer = args.peer.resolve()
    source = args.capture.resolve()
    first = source / "height-2"
    initial = source / "height-1"
    network = (first / "network.bin").read_bytes()
    root = (first / "before.root").read_bytes()
    one = Block((first / "2.wire").read_bytes())
    label = b"sumeragi-certified-test-chain"
    instance = (first / "instance.bin").read_bytes()
    meta = json.loads((source / "epoch-execution.json").read_text())
    continuous = meta["h8_certified_root"] == meta["h9_execution_parent"]

    with tempfile.TemporaryDirectory(prefix="epoch-kura-") as tmp:
        work = Path(tmp)
        archive = work / "committed"
        genesis = work / "genesis"
        archive.mkdir()
        genesis.mkdir()
        for src, dst in (("world.nrt", "opening.nrt"), ("consensus-schedule.bare", "consensus-schedule.bare"),
                         ("parameters.bare", "parameters.bare")):
            shutil.copyfile(initial / src, genesis / dst)
        checkpoint = work / "checkpoint.json"
        checkpoint.write_text(json.dumps(dict(height=1, genesis_hash=network.hex(), block_hash=network.hex(),
                                               execution_result=one.header_fields[5][1:].hex(), instance=instance.hex(),
                                               epochs=[], chain_id_hex=label.hex())))
        records = {}
        for height in range(2, 21):
            h = source / f"height-{height}"
            name = f"{height}.wire"
            shutil.copyfile(h / name, archive / name)
            b = Block((h / name).read_bytes())
            # Kura publication appends only its certificate to the already executed original.
            executed = b"\x01" + reframe(b.frame, compact(b.signatures, b.proposal, b.result, b"\0"))
            assert b.preimage == (h / "result-preimage.bin").read_bytes()
            def read(name):
                return (h / name).read_bytes()
            body = compact(network, struct.pack("<Q", height), read("after.root"), b"", b"", b"",
                           read("parameters.bare"), b"", read("consensus-schedule.bare"), read("world.nrt"),
                           b"", b"", executed, b"\0", bytes(32), bytes(32), b.preimage)
            header = bytearray(b.frame)
            header[6:22] = hashlib.sha256(b"norito:v1:type-name\0makoto::iroha3_peer::OrdinaryExecutionStateV3").digest()[:16]
            saved = archive / (read("result.bin").hex() + ".state")
            saved.write_bytes(reframe(header, body))
            records[height] = saved

        def run(height, ok):
            cmd = [peer, "open-next-round", genesis, checkpoint, root.hex(), archive, source / f"height-{height}", str(height)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            lines = result.stdout.splitlines()
            if ok:
                raw = (source / f"height-{height}" / "topology.bin").read_bytes()
                topology = [v for (v,) in struct.iter_unpack("<I", raw)]
                leader = topology[1 + topology[0]]
                assert result.returncode == 0 and lines[0] == f"height {height} view 0 leader {leader} stage 0", (height, result)
                bh = (source / f"height-{height}" / "core-hash.bin").read_bytes()
                assert lines[1] == "block " + " ".join(map(str, bh)), (height, lines)
            else:
                assert result.returncode == 19 and not lines, (height, result)

        for height in (3,8):
            run(height, True)
        if continuous:
            for height in (10, 11, 18, 20, 21):
                run(height, True)
            original = records[10].read_bytes()
            records[10].write_bytes(records[9].read_bytes())
            run(11, False)
            records[10].write_bytes(original)
        else:
            run(10, False)
        print("Continuous opening through H21 and refusal of a stale boundary state." if continuous else
              "Ordinary H3 and H8 opening verified. The externally seeded H9 World prevents opening H10.")


if __name__ == "__main__":
    main()
