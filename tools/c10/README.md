# C10 execution comparisons

The checked peer runs each program on a fresh Makoto VM. Only the test adapters link Rust. Run these commands from the node checkout after the [staged build](../../README.md#build).

```sh
peer=target/check/bins/iroha3_peer/target/debug/iroha3_peer
python3 -B tools/c10/compare.py --peer "$peer"
python3 -B tools/c10/compare.py --peer "$peer" --values
python3 -B tools/c10/compare.py --peer "$peer" --host
python3 -B tools/c10/unit.py --peer "$peer"
python3 -B tools/c10/bool_call.py --peer "$peer"
python3 -B tools/c10/multi_bool.py --peer "$peer"
python3 -B tools/c10/int_call.py --peer "$peer"
```

Standalone execution, value and host fixtures store the complete request bytes in hex. Signed call fixtures bind the request by SHA-256. Boolean and Int rows also store the original argument record. The comparisons check admission, terminal status, PC, remaining gas, completed cycles and every architectural register. Contract calls additionally check the completed result count and word. The [peer guide](../../bins/iroha3_peer/README.md#execute-a-c10-program) documents the input and output formats.

- `programs.py` covers whole images, both standalone profiles, scalar and control instructions, memory permissions, aliasing, gas boundaries and trace limits. The worker also receives truncated and invalid streams.
- `values.py` constructs typed literals, numeric operations, signatures and JSON fields. Guest loads bring output bytes back through registers for comparison. The AccountId cases include single-key, multisignature and protocol commitments, a retired ID and damaged text. Four additional controls check the Rust guest result and the Makoto local refusal separately for unsupported domain and controller inputs. The local refusal must preserve the instruction, registers and gas.
- `host.py` fills in the remaining public syscall numbers. Regeneration checks the combined inventory against Rust's policy. A number exercised with a missing operand establishes that refusal only. A default-host trap says nothing about a ledger host with an authenticated World.
- The signed call runners consume the [admission library's bindings](../../libraries/ivm_artifact_admission/conformance/executable). The tests change the signed image, selector, manifest, signer and registered hash independently. Validly signed programs also exercise frame faults, return integrity and noncanonical results. Boolean calls carry the canonical argument record when required by the schema. Int identity calls validate the returned pointer and all eight little-endian 64-bit limbs of the signed result.

## Regenerate from Rust

Start with the isolated Rust checkout and target from the [reference build](../../docs/CONFORMANCE.md#rebuild-the-rust-reference). Use one build for all the libraries. Recreate the isolated target if a wildcard would select artifacts from several builds.

```sh
(cd "$rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 -p ivm -p kotodama_lang)
deps="$target/debug/deps"
set -- --ivm-rlib "$deps"/libivm-*.rlib \
    --norito-rlib "$deps"/libnorito-*.rlib \
    --iroha-crypto-rlib "$deps"/libiroha_crypto-*.rlib \
    --iroha-allocation-rlib "$deps"/libiroha_allocation-*.rlib
python3 -B libraries/ivm_artifact_admission/conformance/executable/compare.py \
    --kamotsu "$k" "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib \
    --kotodama-lang-rlib "$deps"/libkotodama_lang-*.rlib --write-fixture
python3 -B tools/c10/compare.py --ivm-rlib "$deps"/libivm-*.rlib --write-fixture
python3 -B tools/c10/compare.py --ivm-rlib "$deps"/libivm-*.rlib --values --write-fixture
python3 -B tools/c10/compare.py --ivm-rlib "$deps"/libivm-*.rlib --host --write-fixture
python3 -B tools/c10/unit.py "$@" --write-fixture
python3 -B tools/c10/bool_call.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib --write-fixture
python3 -B tools/c10/multi_bool.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib --write-fixture
```

Omit `--write-fixture` to compare a Rust build against the recorded rows. After regeneration, replay all seven suites with the peer. Review changes to the signed bindings in the admission repository separately from the execution observations here.

### Multiple signed Boolean arguments

`multi_bool.py` uses the same `run-c10-bool` command and manifest checks as
`bool_call.py`. Its signed admission bindings cover two through sixteen
parameters, the current local limit. Each parameter occupies one read-only
little-endian word in declaration order. The protected result table follows
the last argument. The Rust adapter generates the schema-bound record,
including reordered input values and malformed variants.

The suite compares the first, middle and final argument, two different
parameter names, a view and short-circuit Boolean expressions. Gas controls
separate refusal before preparation from a paid fault after entry.
The original single-argument and constant suite keeps its own bindings and
transcript.

### Signed Int identity

Use the signed Int admission bindings from the executable comparison above.
The Rust adapter constructs `EntrypointArgumentRecordV1` using the signed
schema and the canonical Int pointer encoding. It prepares the record,
precharges the VM, and reads the protected result only after completion.
The peer receives the original record as `int.record`. An invalid record
must fail before execution. A paid trap must leave the result count,
pointer and all eight limbs zero.

The suite covers zero and both signed limits of every mantissa width from
one to 64 bytes. It exercises nested length changes, pointer alignment,
preparation, protected return charges and signed programs with malformed
results. The parameter names `value` and `amount` yield distinct signed
schemas. Swapping their records must fail.

With the same `deps` directory and positional arguments as above, regenerate
and replay the signed Int transcript with

```sh
python3 -B tools/c10/int_call.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib \
    --iroha-primitives-rlib "$deps"/libiroha_primitives-*.rlib --write-fixture --peer "$peer"
```
