# C10 execution comparisons

The checked peer runs each program on a fresh Makoto VM. Only the test adapters link Rust. Run these commands from the node checkout after the [staged build](../../README.md#build).

```sh
peer=target/check/bins/iroha3_peer/target/debug/iroha3_peer
python3 -B tools/c10/compare.py --peer "$peer"
python3 -B tools/c10/compare.py --peer "$peer" --values
python3 -B tools/c10/compare.py --peer "$peer" --host
python3 -B tools/c10/unit.py --peer "$peer"
python3 -B tools/c10/unit_arguments.py --peer "$peer"
python3 -B tools/c10/bool_call.py --peer "$peer"
python3 -B tools/c10/multi_bool.py --peer "$peer"
python3 -B tools/c10/int_call.py --peer "$peer"
python3 -B tools/c10/int_math.py --peer "$peer"
python3 -B tools/c10/mixed.py --peer "$peer"
```

Standalone execution, value and host fixtures store the complete request bytes in hex. Signed call fixtures bind the request by SHA-256. Boolean and Int rows also store the original argument record. The comparisons check admission, terminal status, PC, remaining gas, completed cycles and every architectural register. Contract calls additionally check the completed result count and word. The [peer guide](../../bins/iroha3_peer/README.md#execute-a-c10-program) documents the input and output formats.

- `programs.py` covers whole images, both standalone profiles, scalar and control instructions, memory permissions, aliasing, gas boundaries and trace limits. The worker also receives truncated and invalid streams.
- `values.py` constructs typed literals, numeric operations, signatures and JSON fields. Guest loads bring output bytes back through registers for comparison. The AccountId cases include single-key, multisignature and protocol commitments, a retired ID and damaged text. Two additional controls compare the Rust guest result and Makoto local refusal for domain labels requiring IDNA. The local refusal must preserve the instruction, registers and gas.
- [AccountId return records](account_values.py) cover the complete 275-byte Blob returned by `VALUE_ENCODE`. The test follows the guest pointer and reads the whole record in two runs. The current profile expects a fixed 98-byte AccountId frame containing a counted 50-byte commitment. All three controller classes, unknown single-key curves, wrong schema and controller combinations, the retired Ed25519 encoding and gas boundaries are covered. `VALUE_TO_STRING` rejects this schema before it inspects the table.
- `host.py` fills in the remaining public syscall numbers. Regeneration checks the combined inventory against Rust's policy. A number exercised with a missing operand establishes that refusal only. A default-host trap says nothing about a ledger host with an authenticated World.
- The signed call runners consume the [admission library's bindings](../../libraries/ivm_artifact_admission/conformance/executable). The tests change the signed image, selector, manifest, signer and registered hash independently. Validly signed programs also exercise frame faults, return integrity and noncanonical results. Boolean calls carry the canonical argument record when required by the schema. Int calls validate the returned pointer and all eight little-endian 64-bit limbs of the signed result.

### Numeric fault diagnostics

The worker preserves status 11 for division by zero. Other NumericFaultV1 tags
use diagnostic status 22 + tag for tags 1–2 and 21 + tag for tags 4–13. The
value suite checks every trapped tag and ten recoverable cases. A recovered
call continues with zero in r10 and its ABI tag in r11. A charged execution
failure retains the original nested fault tag in the protocol output.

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

Omit `--write-fixture` to compare a Rust build against the recorded rows. After regeneration, replay all nine suites with the peer. Review changes to the signed bindings in the admission repository separately from the execution observations here.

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

### Signed Int identity and arithmetic

Use the signed Int admission bindings from the executable comparison above.
The Rust adapter constructs `EntrypointArgumentRecordV1` using the signed
schema and the canonical Int pointer encoding. It prepares the record,
precharges the VM, and reads the protected result only after completion.
The peer receives the original record as `int.record`. An invalid record
must fail before execution. A paid trap must leave the result count,
pointer and all eight limbs zero.

`int_call.py` covers zero and both signed limits of every mantissa width from
one to 64 bytes. It exercises nested length changes, pointer alignment,
preparation, protected return charges and signed programs with malformed
results. The parameter names `value` and `amount` yield distinct signed
schemas. Swapping their records must fail.

`int_math.py` uses the same adapter and Rust's default host for numeric
syscalls. Its separate signed programs exercise addition, subtraction,
negation, multiplication, division, remainder and a chained expression.
The runner checks the returned value against Python integer arithmetic
and the pointer against the aligned input allocations. It tests both
sides of the 512-bit squaring limit. Separate cases probe gas just below
and at the cost of division by zero and signed overflow.

With the same `deps` directory and positional arguments as above, regenerate
and replay both signed Int transcripts with

```sh
python3 -B tools/c10/int_call.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib \
    --iroha-primitives-rlib "$deps"/libiroha_primitives-*.rlib --write-fixture --peer "$peer"
python3 -B tools/c10/int_math.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib \
    --iroha-primitives-rlib "$deps"/libiroha_primitives-*.rlib --write-fixture --peer "$peer"
```

### Signed Boolean and Int parameters

The [mixed runner](mixed.py) checks the result of each branch, both
possible argument orders, the six signed comparison operations and
arithmetic on different operands. It includes sixteen integers and
alternating types. The pointer for a returned argument must be the
address of that particular occurrence in INPUT. Equal integers occupy
distinct aligned allocations. Cases around the gas thresholds distinguish
the initial reservation, the materialization cost and the validation of
each argument at entry.

Use the same bindings and Rust libraries as above.

```sh
python3 -B tools/c10/mixed.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib \
    --iroha-primitives-rlib "$deps"/libiroha_primitives-*.rlib --write-fixture --peer "$peer"
```

The [parameterized Unit suite](unit_arguments.py) uses the same six Rust
libraries as the mixed runner. It includes the signed approval guest and
four compiler-built entries with Boolean, Int and mixed parameters.
The Rust VM and the peer refuse 297 gas before execution. At 298 the
approval guest spends 248. The false input produces a nonzero Unit word
and traps at RETURN. The transcript includes all registers and the
published result count, including zero after a trap.

```sh
python3 -B tools/c10/unit_arguments.py "$@" --ivm-abi-rlib "$deps"/libivm_abi-*.rlib \
    --iroha-primitives-rlib "$deps"/libiroha_primitives-*.rlib --write-fixture --peer "$peer"
```

## Repeat the VM source comparison

The execution transcripts are pinned to `a1fce15b31`. The separate comparison at
`521bc2adef` used that later VM source with the pinned dependencies. It also
checked the four Rust cases in `crates/ivm/tests/json_admission.rs`. The ABI
source directory was identical across these two revisions. Use a fresh directory
for each build. Run the nine execution commands above without `--write-fixture`
to compare the later VM with the original transcripts.

```sh
work=$(mktemp -d)
mkdir "$work/rust"
git -C ../iroha archive a1fce15b31 | tar -xf - -C "$work/rust"
git -C ../iroha archive 521bc2adef crates/ivm/src crates/ivm/tests/json_admission.rs \
    | tar -xf - -C "$work/rust"
(cd "$work/rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$work/build" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 2 -p ivm --lib \
    --no-default-features --features dev-tools)
deps="$work/build/debug/deps"
```

This check covers the VM source. A full reference update also needs fresh
model, core, ledger and network comparisons.
