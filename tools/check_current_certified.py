#!/usr/bin/env python3
"""Join the seven current C10 executions to their original Rust commit certificates.

    python3 -B tools/check_current_certified.py --recorded --peer PEER

Use --oracle EXAMPLE or --unit-fixtures DIR --bool-fixtures DIR --denied-fixtures
DIR as in check_current_result.py. Add --rust-verifier VERIFIER to replay every
history and each damaged carrier with tools/first_release_receipts.rs linked to
the reference model. Add --regenerate to save a successful fresh comparison.

The independent genesis pins come from the Rust example's --genesis-anchor
export for --contract-state and --contract-no-grant. Unit and Bool have the
same signed genesis but distinct valid H2 proposals. The peer must verify the
certificate and match its proposal, execution bytes and result to local work
before publishing. Each next checkpoint comes from verified observer replay.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import check_current_contract as calls
import check_current_deployment as deployment
import check_current_outputs as outputs
import check_current_result as result
from bench_replay import native_receipts
from check_native_finality import run, rust_rows
from tamper_replay import Block, compact, fields, reframe


BUNDLE = calls.BUNDLE.with_name("certified.zip")
CHAIN = "sumeragi-certified-test-chain"
ISSUER = "53840868cb293a6e0a636b1f2245befbe1988fb287bd6a9d84df5df4a519dd11"
# SHA-256 of the signed genesis, genesis header hash and local execution result.
PINS = {
    "unit": ("aacee6abfbd0852c60f1bb709167f3111b548f1e1e2b85df8465335c88a91bcd",
             "61c0e5b36037eaff5521909ba8d047cc3c08c26e5035a87fe7499feac9ac6fa9",
             "bcaa3fd737762b992c8eab36c99f59153869281f7f8b1538b4a1f3c9cb468474"),
    "denied": ("d78a7cdf06fae4de05ad17a457df11e168be49811544827f22d204a5600b1adb",
               "3b08fc18c689d71304843cbdb9d3c33b7fd3b8b7af0dddc6ffd16f092626992f",
               "69b01b85b9910652e497b99119cfb7713d06fc46ade41a345216a90112eace96"),
}
# Output limits and asset definition ownership are signed into genesis.
OUTPUT_PINS = {
    "ledger-cross-payers": (
        "614620ffbf959efcda945efe854e0c8fb3d1ec53259f3ccc79de1e018ca6895f",
        "e03ad4d7d5383f918f64dc221ceff206692caf50714862e89ffdb11f293bbe7d",
        "5f07651509139fea405c10017b603e626a1ad4d8cafab27edbdbcdf394843fad"),
    "ledger-cross": (
        "7b923c11907a82321d6aecd624ac2d2b2952abc82647d7a7b0987acb1e7c29e1",
        "cab24f9dbc7bd3aab218a7c4e2ea9efeba615068c6de43051bff9ee42364ed4b",
        "b9caf2646bfd2cb27cf3f3e8dcb47372a80fbb02c58fe67ab036ccad971f0ed0"),
    "ledger-routes-create": (
        "ba02c1f3449877b893821b0c93eb2531c35bb34e1b20bcf02fd15375568e0a14",
        "51c05b92d60c37899815b04bdd981615d8468d7d007002b5b62abe1e681b9847",
        "35a1b19e376848c67ace6677c94c6f6709bcaf2f9cf40a4b440a0966143b696f"),
    "ledger-routes": (
        "077f96108f239867d8f9fb71ebf884a2e59db227d0790780c78c25e2b8e849eb",
        "271661d375f3b06327cdf03f12013765dbd08643347aff6e27b3b52b31a6586b",
        "0eac2d32c978e01653761b32996b41173c3921be684a3ff05398bcc8bebe8cbb"),
    "ledger-other": (
        "fb4d2d9d79d13dad9068a8e55eeb4a19febf2a027f283ffb52dcbeadde99ab31",
        "0c916ff5a78266d06d604c01ba8a6f1a0e13d4976e433ef4c015fef63be9a28f",
        "a23cca4682d2220030448e08eadb0effc07f173b591cd4c60d775259dc04c3c1"),
    "ledger-mixed-bytes": (
        "66b22e23c8d535c481675fa52f81d63174fc61742628bf12badb48795fdf36a6",
        "403ac40eeb9a371caffa5f92cc4afab42347d4f790d8b160dda82c70c085964b",
        "4d5f42f99022a802d3c3a3684ba34347ace749f98c55eb90fae0119b9aec0042"),
    "ledger-mint": (
        "6cb372a723baa21953ca5b30b886c7b8d36751a4034ee99c0654b25b8b6f72bb",
        "55068baa559efe1e43d1ffce22358519585b32b38f4d5019178b218efbfdadb3",
        "f3cf89cbb400d4a18175cbdc7fd90f845317d6aa1854ddbead27bedec295ad10"),
    "ledger-mint-bytes": (
        "95f159e4e82f06b8dee7290b90bad6ca16bf4a2c119b9d5e1a1be6f051f4b5f5",
        "3e7d4dbdce2ca1e65b8dd89a59dce5b6532cc38de563666cbfd8c65a3e4898ad",
        "327a5c8d3bdea12c46fd941b1def5cf242a8279556ef01deb5e9330251101a1c"),
    "ledger-mint-pair-bytes": (
        "4bc3ac69a0e261ae624895e04fcd3cd826c0b40e82b4ae6bcebc9195c87b3b5a",
        "4148057f193057314b617cd234a78ca0af8ecb4a334190e61d6bf51e70c391db",
        "e37259b096d94d8fd04fe1b2b957091f30d1efb422e7e436e98e6a6eecd203fe"),
    "ledger-pair-bytes": (
        "a0ddb673e548472c59f6537b7e8bb551e952787aff23c675e02a5a63ae0797d6",
        "b6d0444f1aab5bc97a66d5057ab95aab9797e40649938477138ef17aae2db19d",
        "b863984ccc2fec6fe8522a9b2ed33edfceb5b0f83274cd79befefdeb87b58df9"),
    "ledger-transfer-bytes": (
        "bb52c0f8ca1026b1c967cab4fcc44c485733ab9df29c2739f90d48a479698c3a",
        "59bf5225ec37301b85f8d0c192c2689e4667589ebed5511eb89349d22ab0581b",
        "3be39faddbac569599988a42c7e573b3d7d3358a072bc3429a5c4613550f8e61"),
    "state-group-multi-large-open": (
        "aacee6abfbd0852c60f1bb709167f3111b548f1e1e2b85df8465335c88a91bcd",
        "61c0e5b36037eaff5521909ba8d047cc3c08c26e5035a87fe7499feac9ac6fa9",
        "a1b50c1dbfa465d9d64c2b1a4c2666f248d00c8ea17748d0fb0fdb78e5e80802"),
    "state-group-multi-foreign-get": (
        "aacee6abfbd0852c60f1bb709167f3111b548f1e1e2b85df8465335c88a91bcd",
        "61c0e5b36037eaff5521909ba8d047cc3c08c26e5035a87fe7499feac9ac6fa9",
        "f3b8ae7751c7d53ef80ef4b9c53a038e7e8b884330c26d0582279489f466f160"),
    "state-group-multi-malformed-open": (
        "aacee6abfbd0852c60f1bb709167f3111b548f1e1e2b85df8465335c88a91bcd",
        "61c0e5b36037eaff5521909ba8d047cc3c08c26e5035a87fe7499feac9ac6fa9",
        "406a62ee8686e026a33e881d565903988896422523faa53a0dbe522f09c20623"),
    "state-group-items-1": (
        "87ea53439ef6264aa6eb9b1ed5f6e9085bc2785aff78d04d8565d34c8363ca8f",
        "e68e354e350435ab746f2f1befabab16d69ebe06997f96fa22ce1a08e407d809",
        "99376bf230c62f807318130c632dd731f053b31bbd31a9e53804d9ed9e1b36e7"),
    "state-group-items-2": (
        "5abcd1fe673db134e93abe6ab5912f848a77426d337864247b321e59f7dd7737",
        "b8b03d8354517a4b8a2ef7a21bdaaed21a0d13b8070b0d583e371dc6312367cb",
        "60373afc5f1ef08668f7c7b0a0113acf21efabd36429baa080a717afdd4fd5a5"),
    "state-group-multi-delete-2": (
        "aacee6abfbd0852c60f1bb709167f3111b548f1e1e2b85df8465335c88a91bcd",
        "61c0e5b36037eaff5521909ba8d047cc3c08c26e5035a87fe7499feac9ac6fa9",
        "b796e554ac52f1adc8f10aee870da8ce202008d7c96ef0f33cf44cdafc144962"),
    "state-group-multi-delete-8": (
        "aacee6abfbd0852c60f1bb709167f3111b548f1e1e2b85df8465335c88a91bcd",
        "61c0e5b36037eaff5521909ba8d047cc3c08c26e5035a87fe7499feac9ac6fa9",
        "162d21d160651d179c6af86de0c69ed75e69ea93322c51b74cd367b30e94b328"),
    "state-output-short": (
        "297a94a466d224c9f2f95b55847a14603f37b3a0d4f2952f15fdcd9f08dffb4e",
        "5912a733c4b041b61b1c23242c26ed3dd844e2d05f4f2143868b9cfcb2860cb3",
        "2d64b73c291921bbd8e2304a7071ec8f4cef17fc6558ea0cf5eb008acfc895c5"),
    "state-output-exact": (
        "38d8cee32564288346eb410998c2bacb52f1ec98dcc7c641ed033d394c89034c",
        "5becb8b3ed1532501675dc74d0dae7de4aac2b0286c2371e498af6cf20982e87",
        "d11c9b41963ee33f8913ac58a63c448e868afb82120355b9cf26f80134d64372"),
    "state-output-above": (
        "cde59fabdb5f860ce214594cad73bab0684f0ec99e97be0006a32ace2f745cdb",
        "29358f10d9c9c38f237a11b546878d7dbe61d0e548b78234dad5436753ad0dc1",
        "807cc7d068081a73d39633df77849b76761c9d7c221b0172605b2ae200e3e216"),
}
ORIGIN = {**result.ORIGIN, "result": "result.zip", "chain": CHAIN, "issuer": ISSUER,
          "verifier": "tools/first_release_receipts.rs"}
# The other certified blocks already occur as the next proposal's parent.wire.
FILES = ("unit/genesis.wire", "denied/genesis.wire", "unit/4.wire", "bool/4.wire", "denied/2.wire")


def unpack(data):
    return calls.unpack(data, FILES, origin=ORIGIN)


def load_rust(roots, cases):
    saved = {f"{key}/genesis.wire": (roots[key] / "genesis.wire").read_bytes() for key in PINS}
    for guest, heights in outputs.HEIGHTS.items():
        anchor = "denied" if guest == "denied" else "unit"
        for h in heights:
            folder = roots[guest] if h == 2 else roots[guest] / f"fresh-height-{h}"
            if (folder / "genesis.wire").read_bytes() != saved[f"{anchor}/genesis.wire"]:
                raise AssertionError(f"{guest}/{h}: different signed genesis")
            wire = (folder / f"{h}.wire").read_bytes()
            if h == heights[-1]:
                saved[f"{guest}/{h}.wire"] = wire
            elif wire != cases[guest][h + 1][1]["parent.wire"]:
                raise AssertionError(f"{guest}/{h}: next parent differs from the certified block")
    return saved


def damaged(wire):
    """Keep outer and nested checksums valid for each substitution."""
    yield next(calls.damaged_transactions(wire))
    block = Block(wire)
    body = block.preimage[221:]
    original = fields(body, 40, len(body), 5)
    projection = fields(original[1], 0, len(original[1]), 10)
    # Replace the closing World root with the opening root, retaining
    # canonical field lengths, hash shape, and both frame checksums.
    if projection[4] == projection[3]:
        raise AssertionError("missing World change")
    projection[4] = projection[3]
    original[1] = compact(*projection)
    block.preimage = block.preimage[:221] + reframe(body, compact(*original))
    yield "preimage", block.wire()
    block = Block(wire)
    # A changed receipt must fail independently of the signed input and QC.
    proposal = fields(block.proposal, 0, len(block.proposal), 8)
    count = int.from_bytes(proposal[1][:8], "little")
    original = block.result
    # One committed fragment per signed transaction, including a paid
    # failure. A repeated ContractCall inside a Batch never adds another.
    # Keep every receipt and the field width intact, as in Iroha
    # prepared_signatures/parent_result.rs at b87098e6cd.
    body, = fields(original, 1, len(original), 1)
    result_fields = fields(body, 0, len(body), 7)
    if original[:1] != b"\x01" or result_fields[2] != count.to_bytes(8, "little"):
        raise AssertionError("committed fragment count differs from the signed transaction count")
    wrong_count = count - 1
    if count == 1:
        executable = calls.transaction_body(proposal)[3]
        if executable[:4] == outputs.u32(4):
            batch, = fields(executable, 4, len(executable), 1)
            wrong_count = int.from_bytes(batch[:8], "little")
    if wrong_count and wrong_count != count:
        result_fields[2] = wrong_count.to_bytes(8, "little")
        block.result = b"\x01" + compact(compact(*result_fields))
        yield "committed fragment count", block.wire()
    # A transfer also carries the intent in its transcript map key and
    # value. Mutate the receipt alone, preserving those two references.
    executed = result_fields[0]
    for i, (_, tx) in enumerate(calls.signed_transactions(proposal, count)):
        source = calls.iroha_hash(outputs.u32(0) + compact(tx[1]))
        if executed.count(source) != 1:
            raise AssertionError("missing unique receipt source")
        result_fields[0] = executed.replace(source, bytes([source[0] ^ 1]) + source[1:])
        result_fields[2] = count.to_bytes(8, "little")
        block.result = b"\x01" + compact(compact(*result_fields))
        yield f"executed receipt {i}", block.wire()
    transcripts = result_fields[3]
    if transcripts != bytes(8):
        result_fields[0] = executed
        result_fields[3] = transcripts[:-1] + bytes([transcripts[-1] ^ 1])
        block.result = b"\x01" + compact(compact(*result_fields))
        yield "transfer transcript", block.wire()
        groups = int.from_bytes(transcripts[:8], "little")
        if groups > 1:
            # Move intact transcript groups, then exchange only their
            # values under the original sorted signed-intent keys.
            rows = fields(transcripts, 8, len(transcripts), 2 * groups)
            for name, start in (
                ("transcript map order", [*rows[2:4], *rows[:2]]),
                ("transcript source", [rows[0], rows[3], rows[2], rows[1]]),
            ):
                result_fields[3] = transcripts[:8] + compact(*start, *rows[4:])
                block.result = b"\x01" + compact(compact(*result_fields))
                yield name, block.wire()
    yield from damaged_signatures(wire)


def damaged_signatures(wire):
    """Keep the carrier intact apart from one signature and its enclosing checksums."""
    block = Block(wire)
    block.qc = reframe(block.qc, block.qc[40:-1] + bytes([block.qc[-1] ^ 1]))
    yield "commit signature", block.wire()
    block = Block(wire)
    block.table = block.table[:-1] + bytes([block.table[-1] ^ 1])
    yield "availability signature", block.wire()


def certified_history(peer, verifier, directory, guest, cases, saved, originals, evidence, *,
                      heights=None, genesis_pins=None):
    directory.mkdir()
    anchor = "denied" if guest == "denied" else "unit"
    # HAS, GET and atomic batches use the same signed item limit.
    policy = guest.replace("state-group-items-get-", "state-group-items-")
    policy = policy.replace("state-batch-items-", "state-group-items-")
    if guest.startswith("ledger-cross-payers"):
        policy = "ledger-cross-payers"
    elif guest.startswith("ledger-cross"):
        policy = "ledger-cross"
    elif guest.startswith("ledger-routes-create"):
        policy = "ledger-routes-create"
    elif guest.startswith(("ledger-routes", "ledger-recipients")):
        policy = "ledger-routes"
    elif guest.startswith(("ledger-other-", "ledger-dual")):
        policy = "ledger-other"
    elif guest in ("ledger-mint-pair", "ledger-mixed", "ledger-mixed-denied", "ledger-mixed-reverse"):
        policy = "ledger-mint"
    elif guest in ("ledger-burn-bytes", "ledger-burn-pair-bytes"):
        policy = guest.replace("-burn-", "-mint-")
    elif guest == "ledger-transfer-items":
        policy = "state-group-items-1"
    digest, network, initial = OUTPUT_PINS.get(policy, PINS[anchor]) if genesis_pins is None else genesis_pins
    if guest == "state-present":
        # The same signed genesis opens over a populated test World.
        # Rust's H1 carrier authenticates a distinct genesis result.
        initial = "bb60ec714747afedca2759a57addf5714e9d739c4303312596e4c1cb695ca870"
    if guest in ("state-range-scan", "state-range-count", "state-range-full-page",
                 "state-range-scan-gas", "state-range-exact"):
        # Both Boolean keys and the lexical neighbour balance_extra.
        initial = "d95378219533ecad9db2a578ce120e0b303f175d0875ebce3b63a7a407253054"
    if guest in ("state-count-remove", "state-count-remove-gas"):
        # A populated balance, an unrelated key and a lexical neighbour.
        initial = "723f4b3a4f1f5bb9bdccf23ae432fac97f5a0ae05996f491c7966f84418d7f32"
    genesis = saved[f"{anchor}/genesis.wire"]
    if hashlib.sha256(genesis).hexdigest() != digest:
        raise AssertionError(f"{guest}: wrong genesis pin")
    signed = directory / "genesis.wire"
    signed.write_bytes(genesis)
    # Rust verifies the committed H1 carrier separately from the signed genesis.
    (directory / "1.wire").write_bytes(cases[guest][2][1]["parent.wire"])
    run([peer, "genesis-anchor-current", signed, digest, initial, directory, CHAIN, ISSUER])
    checkpoint = directory / "checkpoint.json"
    if heights is None:
        heights = outputs.HEIGHTS[guest]
    rows = [(1, network, initial)]
    accepted = {}
    for height in heights:
        label = f"{guest}/{height}"
        manifest, files = cases[guest][height]
        opening = json.loads(files["opening.json"])
        parent = json.loads(checkpoint.read_bytes())
        if (parent["wire_profile"] != 2 or parent["genesis_hash"] != network
                or manifest["network_id"] != network
                or parent["iroha_block_hash"] != manifest["parent_iroha_hash"]
                or (parent["height"], parent["block_hash"], parent["execution_result"]) != rows[-1]
                or (opening["parent_height"], opening["parent_hash"], opening["parent_result"]) != rows[-1]):
            raise AssertionError(f"{label}: parent pin differs from replay")
        wire = (saved[f"{guest}/{height}.wire"] if height == heights[-1]
                else cases[guest][height + 1][1]["parent.wire"])
        block = Block(wire)
        executed = calls.block_parts(originals[f"{label}/executed.wire"])[0]
        if (block.header != originals[f"{label}/core-header.nrt"]
                or block.preimage != evidence[f"{label}/preimage.bin"]
                or [block.signatures, block.proposal, block.result] != executed[:3]):
            raise AssertionError(f"{label}: certified block differs from the Rust execution")
        core = outputs.core_hash(block.header, files["block.nrt"], opening, height)
        rows.append((height, core, manifest["result"]))
        path = directory / f"{height}.wire"
        path.write_bytes(wire)
        exported = directory / f"tip-{height}"
        exported.mkdir()
        report = run([peer, "checkpoint-wire", checkpoint, directory, str(height), exported])
        tip = exported / "checkpoint.json"
        application = calls.application_hash(calls.block_parts(wire)[2]).hex()
        if (native_receipts(report) != rows[-1:]
                or json.loads(tip.read_bytes())["iroha_block_hash"] != application):
            raise AssertionError(f"{label}: wrong certified receipt or application hash")
        accepted[label] = (checkpoint, wire, report.strip())
        checkpoint = tip

    if verifier:
        command = [verifier, directory, CHAIN, network, str(heights[-1]), "--include-genesis"]
        if rust_rows(command) != rows:
            raise AssertionError(f"{guest}: Rust finality receipts differ")
        for height in heights:
            path = directory / f"{height}.wire"
            wire = path.read_bytes()
            for name, invalid in damaged(wire):
                path.write_bytes(invalid)
                if rust_rows(command, 1) != rows[:height - 1]:
                    raise AssertionError(f"{guest}/{height}: Rust accepted changed {name}")
            path.write_bytes(wire)
    return accepted


def check(peer, work, row, evidence, histories, *, other_wire=None, transfer=None):
    label, manifest, *_ = row
    guest = label.split("/")[0]
    height = manifest["height"]
    checkpoint, wire, receipt = histories[label]
    inputs, lines = result.controls(row, evidence, transfer=transfer)
    name = f"{height}.wire"
    inputs[name] = wire
    outputs.check(peer, work, *row, extra_inputs=inputs, result_lines=[*lines, receipt],
                  option_args=("--certified", checkpoint))
    folder = work / label / "inputs"
    refused = work / label / "refused"
    mode = deployment.MODE if outputs.is_deployment(height, row[2]) else calls.MODE

    def reject(case, carrier, parent=checkpoint):
        (folder / name).write_bytes(carrier)
        command = [peer, mode, folder, manifest["network_id"], manifest["opening_root"],
                   manifest["parent_iroha_hash"], str(height), refused, "--certified", parent]
        observed = subprocess.run(command, cwd=folder, env={**os.environ, "PATH": ""},
                                  capture_output=True, timeout=300)
        if observed.returncode != 19 or observed.stdout or any(refused.iterdir()):
            raise AssertionError(f"{label}: {case} leaked output or returned {observed.returncode}")

    for cause, changed in damaged(wire):
        reject(cause, changed)
    # Both H2 proposals certify against exactly the same parent. A valid QC
    # for the other proposal must never authorize publication of this World.
    if other_wire is None:
        other = "bool" if guest == "unit" else "unit"
        other_wire = histories[f"{other}/{height}"][1]
    reject("different certified block", other_wire)
    wrong = work / label / "wrong.json"
    for key in ("execution_result", "wire_profile", "block_hash", "iroha_block_hash"):
        if height == 2 and key in ("block_hash", "iroha_block_hash"):
            continue  # Genesis has one header, pinned independently above.
        parent = json.loads(checkpoint.read_bytes())
        if key == "wire_profile":
            del parent[key]
        else:
            parent[key] = calls.changed_hash(parent[key])
        wrong.write_text(json.dumps(parent))
        reject("wrong checkpoint " + key, wire, wrong)


def main():
    args = outputs.parse_args(__doc__, certified=True)
    peer = args.peer.resolve(strict=True)
    verifier = args.rust_verifier.resolve(strict=True) if args.rust_verifier else None
    cases = outputs.checked_cases(args)
    originals = outputs.unpack(outputs.BUNDLE.read_bytes())
    rows = outputs.validate(cases, originals)
    evidence = result.unpack(result.BUNDLE.read_bytes())
    with tempfile.TemporaryDirectory(prefix="makoto-current-certified-") as tmp:
        work = Path(tmp)
        if args.recorded:
            saved = unpack(BUNDLE.read_bytes())
        else:
            roots = outputs.export(args, work)
            if (outputs.load_rust(roots, cases) != originals
                    or result.load_rust(roots, rows) != evidence):
                raise AssertionError("fresh Rust executions differ from outputs.zip or result.zip")
            saved = load_rust(roots, cases)
        histories = {}
        for guest in outputs.HEIGHTS:
            histories.update(certified_history(peer, verifier, work / f"chain-{guest}", guest,
                                               cases, saved, originals, evidence))
        for row in rows:
            check(peer, work, row, evidence, histories)
        if args.regenerate:
            data = calls.pack(saved, FILES, origin=ORIGIN)
            if unpack(data) != saved:
                raise AssertionError("certified history archive did not round-trip")
            with tempfile.TemporaryDirectory(dir=BUNDLE.parent) as staging:
                target = Path(staging) / BUNDLE.name
                target.write_bytes(data)
                target.replace(BUNDLE)
        elif not args.recorded and unpack(BUNDLE.read_bytes()) != saved:
            raise AssertionError("fresh Rust certificates differ from the saved history")
    print("Matched seven certified C10 executions, their full receipts, result digests and published Worlds. "
          "Rejected altered carriers, other certified blocks, wrong checkpoints and missing evidence.")


if __name__ == "__main__":
    main()
