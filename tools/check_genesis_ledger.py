"""Start an ordinary validator from signed genesis and compare independently executed Rust cuts."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from check_certified_world import bank_fields
from check_initial_round import bootstrap
from tamper_replay import Block, compact, fields, reframe

DERIVED = (
    "opening.json", "parameters.bare", "definition.bare", "fee-definition.bare",
    "fee-holdings.json", "contract-keys.bare", "asset-incarnation.bare", "fee-asset-incarnation.bare",
)


def command(args, directory):
    return subprocess.run(
        args, cwd=directory, env={**os.environ, "PATH": ""}, capture_output=True,
        timeout=300, check=False,
    )


def bare_block(wire):
    signature, application, _, _ = fields(wire, 41, len(wire), 4)
    return wire[:1] + reframe(wire[1:41], compact(signature, application, b"\0", b"\0"))


def signed_controls(wire):
    signature, payload, result, qc = fields(wire, 41, len(wire), 4)
    def block(sigs, application):
        return wire[:1] + reframe(wire[1:41], compact(sigs, application, result, qc))

    def flipped(value):
        return value[:-1] + bytes([value[-1] ^ 1])

    body = list(fields(payload, 0, len(payload), 8))
    entries = body[1]
    count = int.from_bytes(entries[:8], "little")
    rows = list(fields(entries, 8, len(entries), count))
    assert rows[0][:4] == bytes(4)
    envelope, = fields(rows[0], 4, len(rows[0]), 1)
    tx_signature, tx_payload, multi = fields(envelope, 0, len(envelope), 3)
    # The first signed genesis AccountId is a bare single Ed25519 controller.
    from tamper_replay import varint
    domain_size, start = varint(tx_payload, 0)
    size, at = varint(tx_payload, start + domain_size)
    authority = tx_payload[at:at + size]
    assert len(authority) == 79 and len(authority[16::2]) == 32
    rows[0] = bytes(4) + compact(compact(flipped(tx_signature), tx_payload, multi))
    body[1] = count.to_bytes(8, "little") + compact(*rows)
    return authority[16::2].hex(), {
        "genesis block signature": block(flipped(signature), payload),
        "genesis transaction signature": block(signature, compact(*body)),
    }


def changed(name, original):
    if name == "opening.json":
        hints = json.loads(original)
        hints["accounts"][0]["balance"] = "918273"
        return json.dumps(hints).encode()
    if name == "fee-holdings.json":
        hints = json.loads(original)
        hints[0] = "918273"
        return json.dumps(hints).encode()
    cut = len(original) // 2
    return original[:cut] + bytes([original[cut] ^ 16]) + original[cut + 1:]


def checked(peer, fixture, stock, world_oracle, work):
    inputs, checkpoint, archive = work / "genesis", work / "checkpoint.json", work / "archive"
    case, _ = bootstrap(fixture, inputs, checkpoint)
    archive.mkdir()
    args = [inputs, checkpoint, "genesis"]
    stock_hints = {name: (inputs / name).read_bytes() for name in DERIVED if (inputs / name).exists()}
    for name in stock_hints:
        (inputs / name).unlink()
    parent = inputs / "parent.wire"
    original = parent.read_bytes()
    if bare_block(original) != (fixture / "genesis.wire").read_bytes():
        raise AssertionError("the stock Kura and signed bundle disagree about the original application")
    signer, refused = signed_controls(original)

    def run(verb, *tail):
        return command([peer, verb, *args, *tail], work)

    detached = work / "signed.wire"
    detached.write_bytes(bare_block(original))
    reference = command([stock, detached, signer], work)
    reference.check_returncode()
    assert reference.stdout.splitlines()[1].decode() == case["network_id"]

    expected = bytes.fromhex(case["result"])

    def result(result_run):
        result_run.check_returncode()
        rows = [line.split() for line in result_run.stdout.splitlines() if line.startswith(b"consensus-result ")]
        assert len(rows) == 1 and bytes(map(int, rows[0][3:])) == expected

    full = work / "reconstructed"
    full.mkdir()
    canonical = command([peer, "genesis-world", detached, case["network_id"], full], work)
    canonical.check_returncode()
    marker, *digest = canonical.stdout.split()
    assert marker == b"genesis-world" and bytes(map(int, digest)).hex() == case["opening_root"]
    assert (full / "opening.nrt").read_bytes() == (fixture / "opening.nrt").read_bytes()
    opening = inputs / "opening.nrt"
    opening.unlink()
    schedule = inputs / "consensus-schedule.bare"
    clean_schedule = schedule.read_bytes()
    schedule.unlink()
    result(run("execute-round"))
    result(command([peer, "execute-round", inputs, checkpoint, case["opening_root"]], work))
    schedule.write_bytes(changed(schedule.name, clean_schedule))
    assert run("execute-round").returncode, "substituted schedule"
    schedule.unlink()
    for label, forged in refused.items():
        detached.write_bytes(bare_block(forged))
        assert command([stock, detached, signer], work).returncode, label
        parent.write_bytes(forged)
        assert run("execute-round").returncode, label
    parent.write_bytes(original)
    for name, baseline in stock_hints.items():
        path = inputs / name
        path.write_bytes(changed(name, baseline))
        assert run("execute-round").returncode, f"substituted {name}"
        path.unlink()
    result(run("execute-round"))

    worlds = work / "altered-worlds"
    variants = command([world_oracle, fixture / "opening.nrt", worlds], work)
    variants.check_returncode()
    for item in variants.stdout.decode().splitlines():
        label, substituted_root = item.split()
        opening.write_bytes((worlds / (label + ".nrt")).read_bytes())
        # Install the substituted snapshot's correct Rust root as the pin too. The independent
        # signed-ledger reconstruction must be what rejects the missing or altered business row.
        forged = command([peer, "execute-round", inputs, checkpoint, substituted_root.lower()], work)
        assert forged.returncode == 19, (label, forged.returncode)
    opening.unlink()
    world_count = len(variants.stdout.splitlines())
    assert world_count >= 12

    authored = fixture / "fresh-proposal"
    app, draft = work / "proposal", work / "draft"
    app.mkdir()
    draft.mkdir()
    shutil.copyfile(authored / "payload.nrt", app / "block.nrt")
    view = json.loads((authored / "manifest.json").read_bytes())["view"]
    if view == 1:
        missing = run("draft-round", archive, app, draft)
        assert missing.returncode == 19 and not any(draft.iterdir()), "unsigned view advance"
        shutil.copyfile(authored / "timeout.nrt", app / "timeout-cert.nrt")
    run("draft-round", archive, app, draft).check_returncode()
    assert (draft / "result.bin").read_bytes() == expected
    assert (draft / "core-header.nrt").read_bytes() == (authored / "core-header.nrt").read_bytes()
    complete = authored / "certified.wire"
    if not complete.exists():
        # Earlier handler fixtures retain the candidate's R and typed World without its elected certificate.
        print(f"{fixture.name}: matched elected H2 header and result, refused {world_count + len(refused) + len(stock_hints)} originals")
        return
    certificate = work / "commit.nrt"
    certificate.write_bytes(Block(complete.read_bytes()).qc)
    run("finalize-round", certificate, archive).check_returncode()
    assert (archive / "2.wire").read_bytes() == complete.read_bytes()
    saved = list(bank_fields(archive / (expected.hex() + ".state")))
    assert saved[9] == (fixture / "applied.nrt").read_bytes()
    assert saved[6] == (fixture / "parameters.bare").read_bytes()
    assert saved[7] == (fixture / "contract-keys.bare").read_bytes()
    after = fixture / "fresh-height-3"
    if (after / "3.wire").exists():
        next_app = after / "fresh-proposal"
        shutil.copyfile(next_app / "payload.nrt", app / "block.nrt")
        shutil.copyfile(next_app / "message.nrt", app / "proposal-message.nrt")
        wire = (after / "3.wire").read_bytes()
        certificate.write_bytes(Block(wire).qc)
        run("finalize-next-round", archive, app, certificate, archive).check_returncode()
        assert (archive / "3.wire").read_bytes() == wire
        successor = bytes.fromhex(json.loads((after / "manifest.json").read_bytes())["result"])
        assert bank_fields(archive / (successor.hex() + ".state"))[9] == (after / "applied.nrt").read_bytes()
    print(f"{fixture.name}: published stock H2{', restarted into H3' if (after / '3.wire').exists() else ''}; "
          f"refused {len(refused)} signature substitutions, {len(stock_hints)} conflicting originals and {world_count} re-rooted Worlds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--rust-reference", type=Path,
                        help="stock genesis verifier built by iroha_genesis/conformance/compare.py")
    parser.add_argument("--world-oracle", type=Path, help="compiled genesis_ledger/world.rs")
    parser.add_argument("--rust-core", type=Path, help="pinned iroha_core dev-tools rlib for building both Rust helpers")
    parser.add_argument("--iroha", type=Path, help="matching pinned Rust source checkout")
    parser.add_argument("fixtures", type=Path, nargs="+",
                        help="height-two stock makoto_certified_world_execution fixture directories")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="genesis-ledger-oracles-") as temporary:
        if args.rust_core and args.iroha:
            output = Path(temporary)
            root = Path(__file__).resolve().parents[1]
            helper = root / "libraries/iroha_data_model/conformance/proposal_admission/compare.py"
            spec = importlib.util.spec_from_file_location("iroha_reference_build", helper)
            builder = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(builder)
            stock, world = output / "stock", output / "world"
            builder.compile_reference(args.rust_core.resolve(), args.iroha.resolve(), stock,
                                      root / "libraries/iroha_genesis/conformance/reference.rs",
                                      extra=("iroha_genesis", "iroha_model_base", "iroha_sumeragi", "hex"))
            builder.compile_reference(args.rust_core.resolve(), args.iroha.resolve(), world,
                                      root / "tools/genesis_ledger/world.rs")
        elif args.rust_reference and args.world_oracle:
            stock, world = args.rust_reference.resolve(), args.world_oracle.resolve()
        else:
            parser.error("supply --rust-core and --iroha, or --rust-reference and --world-oracle")
        for fixture in args.fixtures:
            with tempfile.TemporaryDirectory(prefix="signed-genesis-ledger-") as tmp:
                checked(args.peer.resolve(), fixture.resolve(), stock, world, Path(tmp))


if __name__ == "__main__":
    main()
