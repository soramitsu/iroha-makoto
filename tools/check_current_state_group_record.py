#!/usr/bin/env python3
r"""Check paired typed records against the Rust C10 literals at f97cf37652.

    for ty in bool string bytes name int decimal quantity unit
    do
        python3 -B tools/check_current_state_group_record.py --case "$ty" --peer "$PEER" \
            --regenerate --oracle "$EXAMPLE" || exit 1
    done

Use --recorded to replay offline. The two physical slots share a value
hash. Verify both path claims, including when Unit replacement leaves
the original unchanged. Each signed image starts with two path literals
followed by the insertion and replacement records at indices 2 and 3.
"""

import check_current_scalar as scalar
from check_current_state_write import scenario


def pair(ty, digest, first, second):
    return scenario(f"group-record-{ty}", image_hash=digest, state_type=ty,
                    typed_args=("multi-slots", "2"), state_names=(b"balance", b"reserve"),
                    invocations=(scalar.Call("insert", 0, 200_000, first, 1, closing_literal=2),
                                 scalar.Call("replace", 0, 200_000, second, 1, closing_literal=3)))


SCENARIOS = {
    ty: pair(ty, *values) for ty, values in {
        "bool": ("d88d6e05e95bdcc24acbeb0055a65e844ae7995554b0afc75dc02cffdb5dada3", 499, 675),
        "string": ("8c57cc434b602596f60920d5752fd92e1351e4016fb61dba47096e7309daead3", 583, 849),
        "bytes": ("43ff1af5aaa840689cad780354d66d9ddcd6f46b21aa01eda07f8acefd301f27", 589, 853),
        "name": ("fc26e460188ba6a7f3f29dccd2a21d347bca9ef35386200b6dc8b7afd714ffb0", 679, 1035),
        "int": ("3bbdc6cefef657a2c03bbbebc36cf9304e1001791c9aa9b7367446197b5b50fb", 673, 1025),
        "decimal": ("22f18c4b7c8fa1408b3845de6587104c0c2359914b0c910b3022a42b800e313f", 675, 1029),
        "quantity": ("8af9a13c9b892bd45b11002f2f32b6ef2abb4db63464a7f28910f5f119470bc2", 675, 1029),
        "unit": ("baf594d29e9ea8ce2fc9937371fbaf27e770ceb076025ccf306b28c1da3748b9", 497, 671),
    }.items()
}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["bool"], scenarios=SCENARIOS)
