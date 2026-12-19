#!/usr/bin/env python3
"""Compare Makoto's ordinary opening and successor application checks with the stock certified Rust worker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PEER = ROOT / "bins/iroha3_peer"
VARIABLE = {
    "account_permissions", "accounts", "asset_definitions", "assets", "axt_asset_incarnations",
    "consensus_keys", "consensus_keys_by_pk", "consensus_schedule", "domains",
    "musubi_resolver_index_checkpoints", "parameters", "peers", "smart_contract_state", "tx_sequences",
}


def field_list(data):
    """Read all original compact field payloads."""
    result = []
    i = 0
    while i < len(data):
        length = shift = 0
        while True:
            b = data[i]
            length |= (b & 127) << shift
            shift += 7
            i += 1
            if b < 128:
                break
        if i + length > len(data):
            raise ValueError("truncated compact field")
        result.append(data[i:i + length])
        i += length
    return result


def profile(snapshot):
    schema, seq = field_list(snapshot[40:])
    rows = field_list(seq[8:])
    assert len(schema) == 32 and len(rows) == int.from_bytes(seq[:8], "little")
    digest = hashlib.blake2b(b"iroha:ordinary-first-height:static-world:v1\0", digest_size=32)
    for row in rows:
        name, *_ = field_list(row)
        (key,) = field_list(name)
        if key.decode().removeprefix("world.") not in VARIABLE:
            digest.update(struct.pack("<Q", len(row)))
            digest.update(row)
    return digest.digest()


def compile_peer(kamotsu, tmp):
    src = tmp / "src"
    src.mkdir()
    modules = ["application_h2", "application_window", "genesis_route"]
    for name in modules:
        for suffix in (".mkt", ".spec.mkt"):
            source = name + suffix
            shutil.copyfile(PEER / "src" / source, src / source)
    manifest = (PEER / "Kamotsu.toml").read_text().replace("../../libraries", os.path.relpath(ROOT / "libraries", tmp))
    (tmp / "Kamotsu.toml").write_text(manifest)
    main = src / "main.mkt"
    mods = [f"mod {name};" for name in modules]
    main.write_text("\n".join(mods) + "\n" + (PEER / "tests/application_h2.mkt").read_text())
    subprocess.run([kamotsu, "--package", tmp, "build"], check=True)
    return tmp / "target/debug/iroha3_peer"


def prove_window(kamotsu, tmp, epoch=None):
    src = tmp / "src"
    src.mkdir(parents=True)
    for source in (PEER / "src").glob("application_window*.mkt"):
        shutil.copyfile(source, src / source.name)
    (tmp / "Kamotsu.toml").write_text(
        '[package]\nname = "application_window"\nversion = "0.1.0"\nedition = "2027"\n'
        '[toolchain]\nmakoto = "0.1.0"\n[library]\nmodules = ["application_window"]\n'
    )
    subprocess.run([kamotsu, "--package", tmp, "prove"], check=True)

    if epoch is None:
        return
    cases = json.loads((epoch / "epoch-window.json").read_text())
    observed = [(r["height"], r["last"], r["ordinary"], r["pending"], r["boundary"]) for r in cases]
    if observed != [(8, 10, True, False, False), (9, 10, False, True, False), (10, 10, False, False, True)]:
        raise AssertionError(f"unexpected stock NPoS boundary outcomes: {observed}")
    checks = []
    for row in cases:
        height, last = row["height"], row["last"]
        expected = str(row["ordinary"]).lower()
        checks.append(f"let covered{height} = application_window::covers({height},{last});")
        checks.append(f"if covered{height} != {expected} {{ return 1; }}")
    manifest = (tmp / "Kamotsu.toml").read_text().split("[library]")[0]
    (tmp / "Kamotsu.toml").write_text(manifest)
    (src / "main.mkt").write_text("mod application_window;\nfn main() -> u8 {\n" + "\n".join(checks) + "\n0\n}\n")
    subprocess.run([kamotsu, "--package", tmp, "build"], check=True)
    subprocess.run([tmp / "target/debug/application_window"], check=True)
    print("Matched the Rust NPoS ordinary H8, pending H9 and committee transition H10.")


def marked(data):
    raw = bytearray(hashlib.blake2b(data, digest_size=32).digest())
    raw[-1] |= 1
    return bytes(raw)


def check(executable, fixtures, changed_view=None):
    def read(name):
        return (fixtures / name).read_bytes()

    case = json.loads(read("manifest.json"))
    root = bytes.fromhex(case["opening_root"])
    amx = read("genesis-amx.bare")
    reference = [read("block.nrt"), read("genesis.wire"), read("opening.nrt"), amx,
                 read("contract-keys.bare"), read("parameters.bare"), root, marked(amx), b"", hashlib.sha256(read("genesis.wire")).digest(),
                 read("fresh-proposal/signing-preimage.bin")[13:45], bytes(8)]
    fixed = profile(read("default-world.nrt"))
    if fixed != profile(reference[2]):
        raise ValueError("native ordinary genesis differs from the stock empty maintenance profile")
    count = 0

    def attempt(name, expected, **replacements):
        nonlocal count
        values = list(reference)
        for key, value in replacements.items():
            values[int(key[1:])] = value
        wire = b"".join(struct.pack("<I", len(value)) + value for value in values)
        proc = subprocess.run([executable], input=wire, capture_output=True, timeout=60)
        if proc.returncode != int(not expected):
            raise AssertionError(f"{name}: expected {expected}, got {proc.returncode} {proc.stderr!r}")
        count += 1

    attempt("stock H2", True)
    attempt("wrong authenticated origin", False, i11=struct.pack("<Q", 1))
    attempt("actual leader's H2", True, i0=read("fresh-proposal/payload.nrt"))
    for name, error in (("wrong-da-policy", "DaProofPolicyMismatch"),
                        ("wrong-confidential-features", "ConfidentialFeatureDigestMismatch")):
        if not read(name + ".txt").decode().endswith(f"Some({error})"):
            raise AssertionError("wrong stock worker rejection")
        attempt(name, False, i0=read(name + ".nrt"))
    attempt("wrong parent World", False, i6=bytes(32))
    attempt("wrong signed AMX", False, i7=bytes(32))
    attempt("wrong contract originals", False, i4=bytes(8))
    attempt("wrong Parameters original", False, i5=reference[5].replace(b"ed25519", b"unknown"))
    attempt("not first height", False, i0=read("height-3/block.nrt"))
    # These are independently rerooted canonical states outside the ordinary projection.
    for name in ("casting", "fee-head", "lane-state"):
        base = "witness-exclusions/" + name
        attempt(name, False, i2=read(base + ".nrt"), i6=bytes.fromhex(read(base + ".root").decode()))
    for name, expected, has_parameters in (
        ("ed-only", True, True), ("mixed", True, True), ("without-ed", False, True),
        ("other-output-policy", False, True), ("musubi", False, False),
        ("unopened-definition", False, False),
    ):
        base = "application-controls/" + name
        changes = {"i2": read(base + "/opening.nrt"), "i6": bytes.fromhex(read(base + "/opening.root").decode())}
        if has_parameters:
            changes["i5"] = read(base + "/parameters.bare")
        attempt(name, expected, **changes)
    for case_name in ("height-3", "height-4", "fresh-height-3", "fresh-height-4", "fresh-height-5", "fresh-height-6"):
        directory = fixtures / case_name
        original = (directory / "block.nrt").read_bytes()
        trusted = json.loads((directory / "manifest.json").read_bytes())
        values = {
            "i2": (directory / "opening.nrt").read_bytes(),
            "i6": bytes.fromhex(trusted["opening_root"]),
            "i8": (directory / "parent.wire").read_bytes(),
        }
        attempt(f"{case_name} original", True, i0=original, **values)
        attempt(f"{case_name} wrong parent", False, i0=original, **{**values, "i8": reference[1]})
        for name, expected in (
            ("other-parent-quorum", True), ("wrong-parent-result", False), ("wrong-parent-block", False),
            ("small-parent-quorum", False), ("missing-parent-service", False),
            ("wrong-da-policy", False), ("wrong-confidential-features", False),
        ):
            if expected:
                assert len(bytes.fromhex((directory / f"{name}.result").read_text())) == 32
            else:
                assert "Ok(Some(Invalid))" in (directory / f"{name}.txt").read_text()
            attempt(f"{case_name} {name}", expected, i0=(directory / f"{name}.nrt").read_bytes(), **values)
        if case_name == "fresh-height-3":
            # Both certified H2 histories have identical Iroha roots and different
            # Sumeragi block identities. The service must select the exact parent.
            attempt("other H2 service certificate", False, i0=read("height-3/block.nrt"), **values)
            attempt("other H2 retained certificate", False, i0=original,
                    **{**values, "i8": read("height-3/parent.wire")})
    if changed_view is not None:
        for height in (2, 3, 4):
            directory = changed_view if height == 2 else changed_view / f"fresh-height-{height}"
            manifest = json.loads((directory / "manifest.json").read_bytes())
            round_original = json.loads((directory / "fresh-proposal/manifest.json").read_bytes())
            view = round_original["view"]
            assert view == int(height == 2)
            local = {
                "i0": (directory / "block.nrt").read_bytes(),
                "i2": (directory / "opening.nrt").read_bytes(),
                "i6": bytes.fromhex(manifest["opening_root"]),
                "i8": b"" if height == 2 else (directory / "parent.wire").read_bytes(),
            }
            attempt(f"H{height} after timeout", True, i11=struct.pack("<Q", view), **local)
            attempt(f"H{height} origin mismatch", False, i11=struct.pack("<Q", view + 1), **local)
    print(f"Matched {count} ordinary application admission cases at heights 2–6.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fixtures", required=True, type=Path, help="output of makoto_certified_world_execution")
    p.add_argument("--kamotsu", default=ROOT / ".toolchain/target-observer/release/kamotsu", type=Path)
    p.add_argument("--epoch-window", type=Path, help="output of the stock example with --epoch-window")
    p.add_argument("--view-change", type=Path, help="output of the stock example with --view-change")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="makoto-h2-application-") as temp:
        work = Path(temp).resolve()
        prove_window(args.kamotsu.resolve(), work / "window", args.epoch_window)
        check(compile_peer(args.kamotsu.resolve(), work), args.fixtures.resolve(), args.view_change)


if __name__ == "__main__":
    main()
