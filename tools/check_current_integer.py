#!/usr/bin/env python3
"""Compare the signed C10 Int deployment and two calls through certified publication.

Run 'python3 -B tools/check_current_integer.py --recorded --peer PEER'.
For a fresh comparison use --fixtures DIR or --oracle EXAMPLE in place of
--recorded. Build the isolated example as in check_current_contract.py with
tools/current_contract.patch. This script supplies C10_INT_IMAGE from the
first successful Int admission binding. Use --bindings PATH to override
the input corpus and --rust-verifier PATH for a second finality verifier.
Add --regenerate to save a successfully checked fresh export.

Height 2 deploys run(int value) -> int. Height 3 calls it with 1 and a gas
limit of 1000. Height 4 passes -1 and a gas limit of 632. The final call
exhausts its budget while validating the returned pointer. The four signed
siblings exercise missing or malformed arguments and a preparation budget
one unit short. Each stage uses the previous Makoto publication. Certified
mode additionally takes the signed Rust carrier and a verified checkpoint.
The reference receipts and closing snapshots are comparison data only.

The initial capture reused the signed genesis and opening permissions from
the Boolean export after matching the genesis wire and parent certificate.
Its applied roots came from the next three committed Rust headers. The full
dev-tools exporter can also provide an applied snapshot at each height.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import check_current_certified as certified
import check_current_contract as calls
import check_current_deployment as deployment
import check_current_outputs as outputs
import check_current_result as result
from check_current_outputs import u32, u64
from tamper_replay import Block, compact, reframe, vector

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from int_call import BINDINGS, bindings
from values import number


BUNDLE = calls.BUNDLE.with_name("integer.zip")
SOURCE = b"seiyaku Sample { kotoage fn run(int value) authorize(anyone) -> int { value } }"
IMAGE_HASH = "0812e153d64cbeceef887d11d453588fba655332b0f63a06cf08cd14f204ac30"
PROFILE = dict(guest="int", source=SOURCE, image_hash=IMAGE_HASH)
ORIGIN = {**calls.ORIGIN, "binding": "int", "binding_index": 0, "chain": certified.CHAIN,
          "issuer": certified.ISSUER, "image": "C10_INT_IMAGE"}
ORIGIN["binding_revision"] = ORIGIN.pop("unit_revision")
EXPECTED = {3: (633, 1), 4: (533, 180)}
HEIGHTS = (2, *EXPECTED)
# Pin the four original, independently signed proposals. Otherwise a damaged
# signature would mask an accepted argument by producing the same refusal.
DENIED = {
    "missing-record": "014588ccb444dffb95c624f68eee6509119100c55d06b2df4e4663b78ab8c694",
    "wrong-schema": "66d5c5785336728754952ff29dc4dc66c0c469065a7fbadfab344da8e44bc2f2",
    "wrong-atom": "714c180dbb5128053a4883c3a846d5db7e5940abf0bf501e9cf2592a4b160498",
    "short-cap": "67ed7c52c128cd18f1ec734f6120aa15c9dceea2ab6678ee21791bb09fb41785",
}
# A successor opens the predecessor's exact closing World. The first two
# certified blocks are already carried as the next calls' parent.wire.
OBSERVATIONS = (*outputs.EVIDENCE, result.INCARNATION, "witness.nrt", *result.FASTPQ)
FILES = (
    "int.ko", "int.to", *deployment.INPUTS, *calls.REFERENCE, *calls.DEPLOYMENT,
    *(f"fresh-height-{h}/{name}" for h in EXPECTED
      for name in (*calls.PROPOSAL, *calls.REFERENCE) if name != "opening.nrt"),
    "one.record", "minus.record",
    *(f"fresh-height-3/{name}.{suffix}" for name in DENIED for suffix in ("nrt", "txt", "hash")),
    result.AMX, "genesis.wire", "4.wire",
    *(f"int/{h}/{name}" for h in HEIGHTS for name in OBSERVATIONS),
)


def image(path):
    binding = next(bindings(path))
    if (not binding.accepted or binding.entry != "run"
            or hashlib.sha256(binding.image).hexdigest() != IMAGE_HASH):
        raise AssertionError("unexpected signed Int identity binding")
    return binding.image


def export(args, work, program):
    if args.fixtures:
        return args.fixtures
    folder = work / "rust"
    folder.mkdir()
    source = work / "int.to"
    source.write_bytes(program)
    env = {**os.environ, "C10_INT_IMAGE": str(source)}
    env.pop("C10_SIGNED_IMAGE", None)
    env.pop("C10_BOOL_IMAGE", None)
    subprocess.run([args.oracle.resolve(strict=True), folder, "--contract-state"],
                   check=True, env=env, timeout=1200)
    return folder


def load_rust(root, program):
    files = {**deployment.opening_files(root), "int.ko": SOURCE, "int.to": program}
    for name in calls.DEPLOYMENT:
        files[name] = (root / f"2.{name}").read_bytes()
    for name in (result.AMX, "genesis.wire"):
        files[name] = (root / name).read_bytes()
    prior = None
    for h in HEIGHTS:
        folder = root if h == 2 else root / f"fresh-height-{h}"
        if prior is not None:
            if ((prior / "closing.nrt").read_bytes() != (folder / "opening.nrt").read_bytes()
                    or (prior / f"{h - 1}.wire").read_bytes() != (folder / "parent.wire").read_bytes()
                    or (folder / "genesis.wire").read_bytes() != files["genesis.wire"]):
                raise AssertionError(f"discontinuous Rust history before height {h}")
        # Some Rust builds export the applied root from the next committed
        # header, others include the full post-publication snapshot as well.
        applied = folder / "applied.nrt"
        if applied.exists() and applied.read_bytes() != (folder / "closing.nrt").read_bytes():
            raise AssertionError(f"Rust publication changed the World at height {h}")
        for name in OBSERVATIONS:
            files[f"int/{h}/{name}"] = (folder / name).read_bytes()
        prior = folder
    files["4.wire"] = (prior / "4.wire").read_bytes()
    for name in FILES:
        if name not in files:
            files[name] = (root / name).read_bytes()
    # The optional dev-tools publication diff is diagnostic. Preserve the
    # authenticated applied root and all execution observations.
    for name in ("manifest.json", "fresh-height-3/manifest.json", "fresh-height-4/manifest.json"):
        manifest = json.loads(files[name])
        if manifest.pop("publication_changes", []):
            raise AssertionError(f"unexpected post-execution change in {name}")
        files[name] = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    return files


def record(value, variant=None):
    """Build the nominal argument schema and record independently of the Rust exporter."""
    schema_header = bytes.fromhex("4e5254300000c87966a4103ad5d1ce81ead2de65b1ed00")
    node = u32(5) + compact(u32(0))  # Leaf(Int)
    field = compact(compact(b"value"), compact(u64(1) + compact(node)))
    schema = reframe(schema_header, compact(u64(1) + compact(field)), flags=2)
    digest = bytearray(calls.iroha_hash(b"KOTODAMA_ENTRYPOINT_ARGUMENT_SCHEMA_V1\0" + schema))
    if variant == "wrong-schema":
        digest[0] ^= 1
    header = bytes.fromhex("4e525430000087eabd05a0dae4719e421ca815f3444900")
    atom = (u32(0) + compact(b"\1") if variant == "wrong-atom"
            else u32(2) + compact(vector(number(17, value))))
    return reframe(header, compact(bytes(digest), u64(1) + compact(atom)), flags=2)


def arguments(files, cases):
    args = {}
    for height, name, value, gas in ((3, "one", 1, 1000), (4, "minus", -1, 632)):
        _, proposal, _ = calls.block_parts(cases[height][1]["block.nrt"])
        body = calls.transaction_body(proposal)
        wire = files[f"{name}.record"]
        if (wire != record(value) or body[7:] != [bytes(8), b"\0"]
                or not body[6].endswith(b"\1\x08" + u64(gas))):
            raise AssertionError(f"wrong signed Int record or gas limit at height {height}")
        args[height] = b"\1" + compact(vector(wire))
    return args


def rejected(files, cases):
    """Require signed Rust siblings to change only the stated argument or budget."""
    target, code, _, _ = deployment.deployment_inputs(files, files["signing.nrt"], guest="int")
    _, baseline, header = calls.block_parts(cases[3][1]["block.nrt"])
    for name, digest in DENIED.items():
        prefix = f"fresh-height-3/{name}"
        wire, tx_hash, verdict = (files[f"{prefix}.{ext}"] for ext in ("nrt", "hash", "txt"))
        _, proposal, candidate = calls.block_parts(wire)
        expected = calls.transaction_body(baseline)
        if name == "short-cap":
            expected[6] = expected[6][:-8] + u64(483)
            reason = "invalid contract argument record: out of gas"
        else:
            if name == "missing-record":
                args = b"\0"
                reason = "parameterized entrypoint requires an argument record"
            else:
                args = b"\1" + compact(vector(record(1, name)))
                reason = "invalid contract argument record: instruction decode error"
            expected[3] = u32(1) + compact(compact(target, code, compact(b"run"), args))
        outcome = f'Err(Baseline(Validation(NotPermitted("{reason}")))) receipt=None'
        if (hashlib.sha256(wire).hexdigest() != digest or verdict.decode().strip() != outcome
                or len(tx_hash) != 32 or proposal[7].count(tx_hash) != 1
                or calls.transaction_body(proposal) != expected
                or any(candidate[i] != header[i] for i in range(len(header)) if i not in (2, 10))):
            raise AssertionError(f"{name} does not match the signed Rust refusal")
        yield name, wire


def validate(files):
    # Store each complete World once. Fresh import verifies the exact chain
    # before discarding the duplicate opening bytes.
    originals = {**files, "fresh-height-3/opening.nrt": files["closing.nrt"],
                 "fresh-height-4/opening.nrt": files["fresh-height-3/closing.nrt"]}
    cases = {2: (deployment.verify(originals, **PROFILE), originals),
             **calls.captures(originals, EXPECTED, **PROFILE)}
    rows = []
    previous = None
    evidence = dict(files)
    for h in HEIGHTS:
        label = f"int/{h}"
        manifest, inputs = cases[h]
        raw = {name: files[f"{label}/{name}"] for name in outputs.EVIDENCE}
        tip, execution = outputs.verify(manifest, inputs, raw, fault_pc=40)
        opening = json.loads(inputs["opening.json"])
        if previous and previous != (opening["parent_hash"], opening["parent_result"]):
            raise AssertionError(f"wrong certified predecessor at height {h}")
        previous = tip, manifest["result"]
        wire = files["4.wire"] if h == 4 else cases[h + 1][1]["parent.wire"]
        evidence[f"{label}/preimage.bin"] = Block(wire).preimage
        row = label, manifest, inputs, raw, execution
        result.controls(row, evidence)
        rows.append(row)
    return cases, rows, evidence


def check(peer, verifier, files, work):
    cases, rows, evidence = validate(files)
    args = arguments(files, cases)
    negatives = list(rejected(files, cases))
    # Exercise the ordinary execution command without any finality carrier.
    deployment.check(peer, files, work, **PROFILE)
    deployment.follow(peer, work, files, cases, EXPECTED, args, guest="int")
    refuse = calls.call_refusals(peer, {h: cases[h] for h in EXPECTED}, work)
    for name, wire in negatives:
        refuse(name, changes={"block.nrt": wire})

    # Independently verify the carrier chain and obtain each preceding
    # checkpoint via observer replay. Another valid history on the same
    # genesis supplies a real, signed wrong-proposal control.
    saved = {"unit/genesis.wire": files["genesis.wire"], "int/4.wire": files["4.wire"]}
    histories = certified.certified_history(peer, verifier, work / "chain", "int", {"int": cases},
                                            saved, files, evidence, heights=HEIGHTS)
    unit = calls.unpack(calls.BUNDLE.read_bytes())
    alternate = certified.unpack(certified.BUNDLE.read_bytes())
    previous = None
    for row in rows:
        label, manifest, inputs, raw, execution = row
        h = manifest["height"]
        if previous is not None:
            opening = previous.read_bytes()
            if opening != inputs["opening.nrt"]:
                raise AssertionError(f"{label} does not extend the certified Makoto publication")
            row = label, manifest, {**inputs, "opening.nrt": opening}, raw, execution
        other = alternate["unit/4.wire"] if h == 4 else unit[f"fresh-height-{h + 1}/parent.wire"]
        certified.check(peer, work, row, evidence, histories, other_wire=other)
        previous = work / label / "published/instruction-world.nrt"
    print("Matched the certified Int deployment, identity call and paid fault at heights 2–4, "
          f"including complete Worlds, receipts and results. Refused {refuse.count} altered calls "
          "including all four signed Rust siblings.")


def unpack(data):
    return calls.unpack(data, FILES, origin=ORIGIN)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--peer", type=Path, default=calls.ROOT / "bins/iroha3_peer/target/debug/iroha3_peer")
    parser.add_argument("--rust-verifier", type=Path, help="first_release_receipts Rust verifier")
    parser.add_argument("--bindings", type=Path, default=BINDINGS, help="signed Int admission corpus")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--recorded", action="store_true", help="use the recorded signed Rust export")
    source.add_argument("--fixtures", type=Path, help="fresh Rust Int export directory")
    source.add_argument("--oracle", type=Path, help="patched Rust makoto_certified_world_execution")
    parser.add_argument("--regenerate", action="store_true", help="record a successful fresh comparison")
    args = parser.parse_args()
    if args.recorded and args.regenerate:
        parser.error("--regenerate requires --fixtures or --oracle")
    program = image(args.bindings)
    peer = args.peer.resolve(strict=True)
    verifier = args.rust_verifier.resolve(strict=True) if args.rust_verifier else None
    with tempfile.TemporaryDirectory(prefix="makoto-current-int-") as tmp:
        work = Path(tmp)
        if args.recorded:
            files = unpack(BUNDLE.read_bytes())
            if files["int.to"] != program:
                raise AssertionError("signed Int binding differs from the deployed image")
        else:
            files = load_rust(export(args, work, program), program)
        check(peer, verifier, files, work)
        if args.regenerate:
            data = calls.pack(files, FILES, origin=ORIGIN)
            if unpack(data) != files:
                raise AssertionError("Int archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and unpack(BUNDLE.read_bytes()) != files:
            raise AssertionError("recorded Int evidence differs from Rust")


if __name__ == "__main__":
    main()
