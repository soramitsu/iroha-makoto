#!/usr/bin/env python3
"""Exercise real WireMessage votes and certificates against the installed validator and its local State."""
import argparse
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from check_initial_round import bootstrap
from check_instruction_world import require_refusal


def check(peer, fixture, custody, reference, work):
    case, _ = bootstrap(fixture, work / "inputs", work / "genesis.json")
    anchor = [work / "inputs", work / "genesis.json", case["opening_root"]]

    def run(command, *args):
        return subprocess.run([peer, command, *args], cwd=work, env={**os.environ, "PATH": ""},
                              capture_output=True, text=True, timeout=180)

    def packet(original):
        label = original.parent.name + "-" + original.stem
        expected = work / (label + ".wire")
        subprocess.run([reference, original, expected], check=True)
        dest = work / label
        dest.mkdir()
        run("round-packet", original, dest).check_returncode()
        output = dest / "round-message.nrt"
        assert output.read_bytes() == expected.read_bytes()
        require_refusal(run("round-packet", expected, work), "wrong transport layer")
        return expected

    misplaced = work / "certificate-in-vote-pool.nrt"
    subprocess.run([reference, custody / "commit-qc.nrt", misplaced], check=True)
    certs = {}
    for phase in ("prepare", "commit"):
        votes = [packet(custody / f"seat-{seat}/{phase}.nrt") for seat in (3, 1, 2)]
        dest = work / phase
        dest.mkdir()
        corrupted = work / "truncated.nrt"
        corrupted.write_bytes(votes[-1].read_bytes()[:-1])
        for name, frames in (("repeated seat", [*votes[:2], votes[1]]),
                             ("incomplete frame", [*votes[:2], corrupted]),
                             ("certificate in vote pool", [*votes[:2], misplaced])):
            require_refusal(run("form-round", *anchor, phase, dest, *frames), name)
        run("form-round", *anchor, phase, dest, *votes).check_returncode()
        qc = dest / f"{phase}-qc.nrt"
        assert qc.read_bytes() == (custody / qc.name).read_bytes()
        certs[phase] = packet(qc)

    seat = work / "signer"
    shutil.copytree(custody / "seat-3", seat)
    physical = next((seat / "records").glob("*/*.record"))
    physical.write_bytes((seat / "signed.record").read_bytes())
    result = work / "committed-vote"
    result.mkdir()
    signer = [*anchor, seat / "records", seat / "id", "3", result]
    require_refusal(run("commit-round", *signer, certs["commit"]), "CommitQC in PrepareQC slot")
    run("commit-round", *signer, certs["prepare"]).check_returncode()
    assert (result / "commit.nrt").read_bytes() == (seat / "commit.nrt").read_bytes()
    assert physical.read_bytes() == (seat / "locked.record").read_bytes()

    store = work / "store"
    store.mkdir()
    require_refusal(run("finalize-round", *anchor, certs["prepare"], store), "PrepareQC for finalization")
    run("finalize-round", *anchor, certs["commit"], store).check_returncode()
    assert (store / "2.wire").read_bytes() == (fixture / "fresh-proposal/certified.wire").read_bytes()
    print("Six vote and two QC network frames matched stock Rust. The peer formed both QCs from network votes, "
          "signed after a network PrepareQC and published the exact stock block from a network CommitQC.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    for name in ("fixtures", "custody", "core", "iroha"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="consensus-network-") as tmp:
        work = Path(tmp).resolve()
        reference = work / "reference"
        compile_reference = runpy.run_path(ROOT / "libraries/iroha_data_model/conformance/proposal_admission/compare.py")["compile_reference"]
        compile_reference(args.core.resolve(), args.iroha.resolve(), reference, HERE / "reference.rs", ("iroha_sumeragi",))
        check(args.peer.resolve(), args.fixtures.resolve(), args.custody.resolve(), reference, work)
