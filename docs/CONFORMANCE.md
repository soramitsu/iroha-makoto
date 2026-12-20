# Current Rust conformance

The [reference manifest](../fixtures/rust-reference.json) records the Rust commit and SHA-256 digests for the inputs used by these checks. The [current history](../fixtures/native-finality/manifest.json) comes from Rust’s deterministic `NativeFinalityFixture`. Its public test keys sign real transactions, availability rows and certificates. Its execution results are synthetic. The four carriers also occur byte for byte in the Rust native-finality proof corpus. The earlier first-release history uses a different aggregate signature format.

Use the historical comparison only with matching files from Rust `f852713cfd`. At `a1fce15b31`, `fixtures/core/first_release_history/manifest.json` starts at genesis `6428032e…` while `tests/interop/makoto/observer_checkpoint.json` still pins `b6fbb15d…`. A peer must refuse that combination.

## Replay without a Rust build

Run the [node build](../README.md#build) with the listed library revisions. The checks below use temporary copies of the fixtures. They need neither a network nor a validator key.

```sh
peer=target/check/bins/iroha3_peer/target/debug/iroha3_peer
shadow=target/check/bins/iroha3_shadow/target/debug/iroha3_shadow
python3 -B tools/check_native_finality.py --recorded --peer "$peer"
python3 -B tools/check_network_decisions.py --recorded --peer "$peer"
python3 -B tools/check_native_shadow.py --shadow "$shadow"
```

The first check builds an observer checkpoint from authenticated genesis, compares its roster and epoch with Rust, then checks three successor receipts, checkpoint export and restart. It exercises invalid genesis signatures and witnesses, transaction damage, invalid certificate encodings, changed signatures, truncation and order. For a fault at height 3 the last receipt must be height 2. The network decision check compares each network input with its own output position and outcome. In the [mixed C10 block](../fixtures/native-finality/c10-mixed/decisions.json) a governance row precedes the transaction rows. Rust verifies the individual input and output membership proofs. Makoto reads the whole certified block and checks the ordered source indices. Both refuse four altered histories.

The final check feeds the shadow each durable marker from Rust’s Kura writer with the later bytes already in the store. The follower must report just the published tip. It separately checks three damaged transactions and use of the wrong profile.

## Rebuild the Rust reference

From the node root, use an empty directory for the Rust archive and a separate Cargo target. The archive leaves the sibling checkout available for other work. Rust is only used for tests.

```sh
revision=$(python3 -c 'import json; print(json.load(open("fixtures/rust-reference.json"))["revision"])')
work="$PWD/.toolchain/conformance-$revision"
rust="$work/rust"
target="$work/target"
mkdir -p "$work"
mkdir "$rust"
git -C ../iroha archive "$revision" | tar -xf - -C "$rust"
(cd "$rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 \
    -p iroha_data_model --features test-fixtures,transparent_api -p ivm_abi)
model=$(find "$target/debug/deps" -name 'libiroha_data_model-*.rlib')
k="$PWD/.toolchain/target-observer/release/kamotsu"
export MAKOTO_BLST_PREFIX="$PWD/.toolchain/blst-c/stage"
export RUSTUP_TOOLCHAIN=1.99.1
```

Use one model library from the isolated build. Run these commands in the same shell, with the peer and shadow paths above.

```sh
python3 -B tools/check_native_finality.py --rust "$rust" --rust-model-lib "$model" --peer "$peer"
python3 -B tools/check_network_decisions.py --rust "$rust" --rust-model-lib "$model" --peer "$peer"
python3 -B libraries/iroha_data_model/conformance/account_commitment/compare.py \
    --kamotsu "$k" --model-rlib "$model" --blocks fixtures/native-finality
"$k" --package tools/typed_payload/checker build
python3 -B tools/typed_payload/current.py --rust "$rust" --rust-model-lib "$model" \
    --checker tools/typed_payload/checker/target/debug/typed_payload_checker --check --scan-fields
python3 -B tools/typed_payload/table.py --current --check
python3 -B tools/instruction_inventory.py "$rust" --check
python3 -B libraries/ivm_abi/conformance/compare.py --kamotsu "$k" \
    --ivm-abi-rlib "$target"/debug/deps/libivm_abi-*.rlib
```

For a fresh Kura publication, supply the matching full `iroha_core` library with its Cargo dependencies and fingerprints. This is the heavier Rust node build. Use a separate target so its feature set does not change the model build above.

```sh
(cd "$rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$work/core" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 -p iroha_core)
python3 -B tools/check_native_shadow.py --rust "$rust" --shadow "$shadow" \
    --rust-core-lib "$work"/core/debug/deps/libiroha_core-*.rlib
```

## Regenerate the fixtures

1. Add `--regenerate` to the Rust-backed `check_native_finality.py`, `check_network_decisions.py` and `check_native_shadow.py` commands in that order. They compare the newly generated data with the Makoto binaries before writing it. The Kura fixtures retain the index, hash journal and four markers. They share the numbered block wires with the finality check.
2. Follow the [transaction schema instructions](../tools/typed_payload/README.md) to regenerate the type table, templates and verdicts. Rebuild the checker after any table change. Run the inventory command without `--check` to update the [coverage report](INSTRUCTIONS.md).
3. The independent [IVM ABI](../libraries/ivm_abi/README.md), [literal admission](../libraries/ivm_artifact_admission/README.md) and [scalar execution](../libraries/ivm/README.md) repositories own their fixture streams. Each comparison accepts `--write-fixture` with its Rust inputs. These commands run the saved comparisons without Rust.

```sh
for lib in ivm_abi ivm_artifact_admission ivm; do
    python3 -B "libraries/$lib/conformance/compare.py" --kamotsu "$k"
done
```

When advancing the reference, review the protocol changes and update the source digests, Rust-generated outputs, library specifications and tests together. Keep the historical readers and captures available for regression checks. A profile is selected from trusted configuration before any block is read.
