#!/usr/bin/env python3
"""Check a signed C10 conjunction with 16 ordered Boolean inputs.

Run 'python3 -B tools/check_current_conjunction.py --recorded --peer PEER'.
Use --fixtures DIR or --oracle EXAMPLE for fresh Rust evidence. Build the
example as in check_current_contract.py with tools/current_contract.patch.
The selector uses binding 44 from the signed multi-Bool corpus. Override
the corpus with --bindings PATH. Supply --rust-verifier PATH for independent
certificate verification or --regenerate to record a successful fresh run.

Height 3 sets flags 0, 8 and 15. The call consumes 1055 of 1100 gas. Height
4 sets all flags and pays for 1047 gas. Its allowance of 1052 covers argument
preparation and falls short on the result word at Execute offset 72. Eight
signed height-3 siblings fail before receiving any fee receipt. The first
capture checks the signed genesis against the single-Bool export and obtains
the applied roots from the three following Rust commitments.
"""

import hashlib
import sys
from itertools import islice
from pathlib import Path

import check_current_contract as calls
import check_current_scalar as scalar
from check_current_outputs import u32
from tamper_replay import compact

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from bool_call import bindings
from multi_bool import BINDINGS


BUNDLE = calls.BUNDLE.with_name("conjunction.zip")
INDEX = 44
NAMES = tuple(f"flag{i}".encode() for i in range(16))
SOURCE = (b"seiyaku Sample { kotoage fn run(" + b", ".join(b"bool " + name for name in NAMES)
          + b") authorize(anyone) -> bool { flag0 && flag8 && flag15 } }")
IMAGE_HASH = "1cce3934b6bb8d0eadbef74d91e803ce9dd764204dec09f65e3856eeb47191da"
SCHEMA = scalar.schema(NAMES, 3)
# Require the original signed proposals, including the unaffordable sibling.
DENIED = {
    "missing-record": "5e7ccc980bb9981938cd98d88ef24342f9cddb9d7f1b879a359b9cc6d81e88bb",
    "wrong-schema": "67146307999eb844a9169aae6289689682a43bf4186cc6c3516060a725e4775f",
    "wrong-atom": "9ae707005a53ca49e3c1bf277574f3d78cffc230642cd4e4244686bd936c0d8d",
    "short-cap": "1e7dc10ffc3301cc1f1a1b67d67e8d68456ead63044ca90dd2e6cb3cabb1b872",
    "wrong-middle": "73d2dac7339191ab6d34c9549a3a77cf1f2ea5918d0b8ba4b6a63d3d08fed14d",
    "wrong-last": "c0de9a51a1041cdaa1f96ecc2b3a456c9aad40368361dccfa2612863043ccd28",
    "no-last": "697feb71e89554cd2364040938eddc674e8db23ff5153e9c72cd50c01bf29c65",
    "extra-atom": "fa225d7e1630bbf65c1293f7499d02eb409610843d88d16d01eed90cb4c06540",
}


def image(path):
    binding, count = next(islice(bindings(path, multi=True), INDEX, None))
    if (not binding.accepted or binding.entry != "run" or count != 16
            or hashlib.sha256(binding.image).hexdigest() != IMAGE_HASH
            or binding.image.count(SCHEMA[40:]) != 1):
        raise AssertionError("unexpected 16-Boolean binding")
    return binding.image


def record(mask, variant=None):
    atoms = [u32(1) + compact(bytes([(mask >> i) & 1])) for i in range(16)]
    wrong = {"wrong-atom": 0, "wrong-middle": 8, "wrong-last": 15}
    if variant in wrong:
        atoms[wrong[variant]] = u32(0) + compact(b"\1")
    elif variant == "no-last":
        atoms.pop()
    elif variant == "extra-atom":
        atoms.append(u32(1) + compact(b"\1"))
    return scalar.record(SCHEMA, atoms, variant)


SCENARIO = scalar.Scenario(
    guest="conjunction", bundle=BUNDLE, environment="C10_BOOL_IMAGE", source=SOURCE, image_hash=IMAGE_HASH,
    invocations=(scalar.Call("selected", 0x8101, 1100, 1055, 1), scalar.Call("all", 0xFFFF, 1052, 1047, 180)),
    minimum=1052, denied=DENIED, record=record, schema=SCHEMA, fault_pc=72, binding_index=INDEX,
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, BINDINGS, image)
