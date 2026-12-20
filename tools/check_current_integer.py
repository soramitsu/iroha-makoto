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

import hashlib
import sys
from pathlib import Path

import check_current_contract as calls
import check_current_scalar as scalar
from check_current_outputs import u32
from tamper_replay import compact, vector

sys.path.insert(0, str(Path(__file__).resolve().parent / "c10"))
from int_call import BINDINGS, bindings
from values import number


BUNDLE = calls.BUNDLE.with_name("integer.zip")
SOURCE = b"seiyaku Sample { kotoage fn run(int value) authorize(anyone) -> int { value } }"
IMAGE_HASH = "0812e153d64cbeceef887d11d453588fba655332b0f63a06cf08cd14f204ac30"
# Pin the four original, independently signed proposals. Otherwise a damaged
# signature would mask an accepted argument by producing the same refusal.
DENIED = {
    "missing-record": "014588ccb444dffb95c624f68eee6509119100c55d06b2df4e4663b78ab8c694",
    "wrong-schema": "66d5c5785336728754952ff29dc4dc66c0c469065a7fbadfab344da8e44bc2f2",
    "wrong-atom": "714c180dbb5128053a4883c3a846d5db7e5940abf0bf501e9cf2592a4b160498",
    "short-cap": "67ed7c52c128cd18f1ec734f6120aa15c9dceea2ab6678ee21791bb09fb41785",
}


def image(path):
    binding = next(bindings(path))
    if (not binding.accepted or binding.entry != "run"
            or hashlib.sha256(binding.image).hexdigest() != IMAGE_HASH):
        raise AssertionError("unexpected signed Int identity binding")
    return binding.image


def record(value, variant=None):
    atom = (u32(0) + compact(b"\1") if variant == "wrong-atom"
            else u32(2) + compact(vector(number(17, value))))
    return scalar.record(scalar.schema([b"value"], 0), [atom], variant)


SCENARIO = scalar.Scenario(
    guest="int", bundle=BUNDLE, environment="C10_INT_IMAGE", source=SOURCE, image_hash=IMAGE_HASH,
    invocations=(scalar.Call("one", 1, 1000, 633, 1), scalar.Call("minus", -1, 632, 533, 180)),
    minimum=484, denied=DENIED, record=record, fault_pc=40,
)


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIO, BINDINGS, image)
