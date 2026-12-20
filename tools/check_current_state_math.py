#!/usr/bin/env python3
r"""Verify C10 numeric and pointer traps after a provisional state write.

Use the Rust f97cf37652 example with dev-tools. The math probes have
explicit numeric operands independent of their Boolean storage type.

    for mode in math-mantissa math-scale math-repeat math-exact-scale math-bad-scale \
                math-inexact math-negative-quantity math-underflow math-rounding \
                math-mode math-reserved math-root math-address int-pointer decimal-pointer
    do
        python3 -B tools/check_current_state_math.py --case "$mode" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded to replay offline. Each rejection must match its original
wire discriminant and PC. The published World must contain no new state.
"""

import check_current_scalar as scalar
from check_current_state_fault import fault
from check_current_state_write import scenario


SCENARIOS = {
    "int-pointer": scenario(
        "fault-int-pointer", state_type="int", typed_args=("pointer",),
        image_hash="24f5cd0fe933e9f7965d21f25d974af8a72548930ec250f730b776697e409514",
        invocations=(scalar.Call("pointer", 0, 200_000, 1353, 183),), fault_pc=92, fault_kind="wrong-type"),
    "decimal-pointer": scenario(
        "fault-decimal-pointer", state_type="decimal", typed_args=("pointer",),
        image_hash="c240a905d4f5cdc404d5b1722432249a67d2c18c2593d9d889460eb20f0feedc",
        invocations=(scalar.Call("pointer", 0, 200_000, 1357, 183),), fault_pc=92, fault_kind="wrong-type"),
    "math-mantissa": fault("math-mantissa",
        "aaf64e52d49aaf80a743378b1af0b040a474732cd7f49ac6b1ce5b0493465776", 1766, 96, numeric=1),
    "math-scale": fault("math-scale",
        "63cd81a6701334967d4b1145dc155f74c62ef1e1b199331fbe26d3843e4d4843", 1438, 96, numeric=2),
    "math-repeat": fault("math-repeat",
        "08deb59bd7c1c364f8fc88853daeeeb0fbd02264c9f1199cb6dee82aa4e56bcf", 1434, 96, numeric=4),
    "math-exact-scale": fault("math-exact-scale",
        "f84369ad11cf6392d1cc71baac511176375a9bcb9611efe61ad15fd1a3eacadd", 3274, 96, numeric=5),
    "math-bad-scale": fault("math-bad-scale",
        "d8ed4fb61b9c72ec60188583cfee2c3dbbde4f813194e8a623dcc7c6782ce48d", 1492, 100, numeric=6),
    "math-inexact": fault("math-inexact",
        "b381daf3bff3d42cc4ae339b73916198a0faceda9164c7e38aafd06bad3e23e5", 1274, 92, numeric=7),
    "math-negative-quantity": fault("math-negative-quantity",
        "de498f498462eaf119bae7b9c5a7fae792392dc0860254881b34e7327f450772", 1176, 92, numeric=8),
    "math-underflow": fault("math-underflow",
        "ab85c0a18be6ee7434cc64c4d78293d326ebff8c1aaa01b54c51234367c4da79", 1350, 96, numeric=9),
    "math-rounding": fault("math-rounding",
        "099d9271871765fa0c34a7282242f41a297b22a309a8701f4701efa75060f875", 1493, 104, numeric=10),
    "math-mode": fault("math-mode",
        "4dead0bdc9036852c723594581f16fb6726a140c25443d442c00ea0cd9b818e2", 1331, 100, numeric=11),
    "math-reserved": fault("math-reserved",
        "ff7c15480df07d19b35b143cb5ce982ee52f5732fce34caa7f12b65555e19ae5", 1331, 100, numeric=12),
    "math-root": fault("math-root",
        "af57b44c991a38fa6e5b6fde2be7678ebdf442749d5fb2197e9bf1270c2f4bdc", 1176, 92, numeric=13),
    "math-address": fault("math-address",
        "d6338b003ef07aaa54d110a517abfc4293e61bad7a66d4e7635b395d12354d5d", 1024, 100, kind="invalid-address"),
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["math-mantissa"], scenarios=SCENARIOS)
