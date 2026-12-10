"""Compare Initial's role gates and detached originals from --role-amendments."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check_separate_assets import compact, fields, marked, permission_digest, role_projection


def build(kamotsu, work):
    peer = HERE.parents[1] / "bins/iroha3_peer"
    shutil.copy(peer / "Kamotsu.toml", work)
    shutil.copytree(peer / "src", work / "src")
    main = work / "src/main.mkt"
    modules = [line for line in main.read_text().splitlines() if line.startswith("mod ")]
    main.write_text("\n".join(modules) + "\n" + (HERE / "driver.mkt").read_text())
    subprocess.run([kamotsu, "--package", work, "build"], check=True)
    return work / "target/debug/iroha3_peer"


def check(binary, fixtures, scratch):
    opening = fixtures / "amend-opening"
    info = json.loads((opening / "manifest.json").read_bytes())
    assert info["decisions"] == [1, 150]
    files = ("opening.json", "definition.bare", "parameters.bare", "fee-definition.bare",
             "fee-holdings.json", "fresh-proposal/payload.nrt", "closing.nrt")
    args = [opening / name for name in files]
    checked = subprocess.run([binary, "c", *args, info["network_id"], info["closing_root"]])
    assert checked.returncode == 18, checked.returncode
    print("H2 checked transfers refused certified 150 without role evidence, preserving balances.")
    probes = (fixtures / "normalization.txt").read_text().splitlines()
    decisions = {}
    token = scratch / "token"
    payload_refusals = 0
    for line in probes:
        name, expected, encoded = line.split()
        decisions.setdefault(name, set()).add(int(expected))
        token.write_bytes(bytes.fromhex(encoded))
        actual = subprocess.run([binary, "n", opening / "parameters.bare", token])
        if name == "CanTransferAsset" and expected == "0" and actual.returncode == 169:
            # The generator labels only the null-payload text 169 and any other
            # NotPermitted text 0. Makoto decides this payload refusal with
            # Rust's text, which libraries/iroha_core/conformance/transfer_payload
            # compares byte for byte (JSON numbers included).
            payload_refusals += 1
            continue
        assert actual.returncode == int(expected), (line, actual.returncode)
    assert payload_refusals == 1, payload_refusals
    # Zero means the executor took another diagnostic path. The peer must
    # withhold a possession verdict for that input.
    assert decisions["UnknownRoleToken"] == {0}
    assert decisions["CanRegisterDomain"] == {150}
    assert decisions["CanTransferAsset"] == {0, 150, 169}
    assert decisions["CanManageSmartContractCode"] == {0, 166}
    assert decisions["CanGrantSmartContractCodeManagement"] == {0, 165}
    assert decisions["CanPrepareAmx"] == {167}
    assert len(decisions) >= 109
    print(f"{len(probes)} Initial decisions agree across {len(decisions) - 1} builtins and one unknown name.")
    # Rust json_edges checks both JSON constructors. Exercise the same size
    # and nesting boundaries directly at the Makoto decoder.
    source, = [bytes.fromhex(line.split()[-1]) for line in probes if line.startswith("CanTransferAsset 150 ")]
    ident, payload = fields(source, 0, len(source), 2)
    text, = fields(payload, 0, len(payload), 1)
    original, = fields(text, 0, len(text), 1)
    prefix = original[:original.index(b'"extra":')] + b'"extra":'
    for extra in (0, 1):
        large = prefix + b'"' + b'x' * (1048576 + extra - len(prefix) - 3) + b'"}'
        deep = prefix + b'[' * (31 + extra) + b'null' + b']' * (31 + extra) + b'}'
        for document in (large, deep):
            token.write_bytes(compact(ident, compact(compact(document))))
            actual = subprocess.run([binary, "n", opening / "parameters.bare", token])
            assert actual.returncode == (0 if extra else 150), (len(document), actual.returncode)
    print("Rust Json byte and depth boundaries agree at equality and one beyond.")
    for label, count in (("sparse", 3), ("many", 512)):
        before, token, after, root = [fixtures / f"{label}-{part}.bare"
                                      for part in ("before", "token", "after", "root")]
        role, entries = role_projection(after.read_bytes())
        assert len(entries) == count and dict(entries)[token.read_bytes()] == (8).to_bytes(8, "little")
        assert sum(epoch == bytes(8) for _, epoch in entries) == (1 if label == "sparse" else 511)
        assert permission_digest([marked(role) + marked(t) + h for t, h in entries]) == root.read_bytes()
        key = marked(b"iroha:world-net-delta:value:bare-v1\0" + role + len(role).to_bytes(8, "little"))
        subprocess.run([binary, "h", before, token, after, root, key.hex()], check=True)
        print(f"{label} original, {count} permissions and root {root.read_bytes().hex()} agree.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--fixtures", required=True, type=Path)
    args = parser.parse_args()
    # Keep the peer manifest's relative library paths valid.
    with tempfile.TemporaryDirectory(dir=HERE.parents[1] / "bins") as temp:
        work = Path(temp)
        check(build(args.kamotsu, work), args.fixtures, work)
