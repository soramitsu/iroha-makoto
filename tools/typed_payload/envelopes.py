"""Write checker input from Rust verdicts.

python3 envelopes.py payloads <candidates.bin> <out>       mode 0: bare payloads
python3 envelopes.py signed <verdicts.bin> <network> <out>  mode 1: Rust-signed envelopes
python3 envelopes.py block <verdicts.bin> <network> <out>   mode 2: the same, checked as
                                                            a one-transaction block sequence
"""

import struct
import sys
from pathlib import Path


def main():
    mode = sys.argv[1]
    if mode == "payloads":
        Path(sys.argv[3]).write_bytes(b"\x00" + Path(sys.argv[2]).read_bytes())
        return
    data = Path(sys.argv[2]).read_bytes()
    network = Path(sys.argv[3]).read_bytes()
    assert len(network) == 32
    out = bytearray((b"\x02" if mode == "block" else b"\x01") + network)
    at = 0
    while at < len(data):
        (n,) = struct.unpack_from("<I", data, at + 1)
        out += struct.pack("<I", n) + data[at + 5 : at + 5 + n]
        at += 5 + n
        (m,) = struct.unpack_from("<I", data, at)
        at += 4 + m
    Path(sys.argv[4]).write_bytes(bytes(out))


if __name__ == "__main__":
    main()
