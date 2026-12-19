# Iroha 3 in Makoto

An independent implementation of the Hyperledger Iroha 3 node, written in [Makoto](https://github.com/soramitsu/makoto). The Rust node in [hyperledger-iroha/iroha](https://github.com/hyperledger-iroha/iroha) remains a maintained implementation of the same protocol. Both follow the same Norito, Sumeragi and IVM specifications and run the same conformance vectors. The aim is a network whose validators can run either node, so that a defect in one codebase does not become a defect of the network.

## Current state

The Makoto peer follows stock Rust validators as a **nonvoting observer**. The validator candidate can build ordinary Global applications from signed transactions, execute them against its own State, sign RS16 availability and Sumeragi votes, and publish the resulting certified Kura blocks. Four installed Makoto seats have completed five consecutive rounds. They can also elect a fallback leader after their idle deadline. A stock Rust observer exchanged proposals, votes and certified blocks with the Makoto candidate over authenticated SoraNet sessions across a restart.

Cold startup derives the complete height-one World from the signed genesis and release schema, including the 771 baseline runtime definitions. The validator can execute from that root and restart from its own certified State. General instruction and IVM execution, continuous validator operation and Torii service remain in development. Stock validator admission requires the complete baseline IVM host `abi.v1`.

[What is implemented, what is open and how it compares with Rust](docs/PARITY.md)

## Layout

| Path | Contents |
| --- | --- |
| [`bins/iroha3_peer`](bins/iroha3_peer/README.md) | The nonvoting network peer. It grows into the `iroha3d` daemon. |
| [`bins/iroha3_shadow`](bins/iroha3_shadow/README.md) | A read-only follower of a Rust Kura store, used as a local diagnostic. |
| [`libraries/sources.toml`](libraries/sources.toml) | Published library revisions and source digests. The validator build also uses the revisions listed below. |
| [`docs/PARITY.md`](docs/PARITY.md) | Component status against the Rust node and the performance ledger. |

Protocol libraries are separate repositories named `soramitsu/makoto-<library>`, for example [makoto-iroha-sumeragi](https://github.com/soramitsu/makoto-iroha-sumeragi) and [makoto-ivm](https://github.com/soramitsu/makoto-ivm). This repository assembles them into executables. The cross-implementation checks that start Rust validators live in the Rust repository under `tests/interop/makoto`.

## Build

Use arm64 macOS with the Xcode command-line tools, Rust, Python 3.11 or newer, Git with SHA-256 repository support, and OpenSSL 3.5 or newer in the Homebrew `openssl@3` prefix. In a fresh checkout, fetch the pinned libraries into `libraries/`. Each one is an independent Git checkout verified against its commit and source digest in [`libraries/sources.toml`](libraries/sources.toml).

```sh
python3 libraries/checkout.py
```

The validator needs atomic file exchange, a Unix millisecond clock and `os_bls_partial`. The coordinator supplies the unpublished revisions for these APIs. Ensure the private clone at `.toolchain/makoto` contains signed compiler revision `cf62f80` and the library checkouts contain the commits listed in the check command below. [Toolchain notes](docs/PARITY.md#toolchain)

Build the compiler from its archived sources.

```sh
mkdir -p .toolchain/validator-src-cf62f80
git -C .toolchain/makoto archive cf62f80f97611a355b39b6462843f3a7b55806a50ab30f21e6f1bf48e0525a6d | tar -x -C .toolchain/validator-src-cf62f80
(cd .toolchain/validator-src-cf62f80 && RUSTC_WRAPPER= CARGO_TARGET_DIR="$PWD/../target-observer" cargo build --locked --release -p kamotsu -p makotoc)
```

Build and stage the blst C library for the native host runtime.

```sh
git init --object-format=sha1 .toolchain/blst-c
git -C .toolchain/blst-c fetch --depth=1 --no-tags https://github.com/supranational/blst.git e7f90de551e8df682f3cc99067d204d8b90d27ad
git -C .toolchain/blst-c checkout --detach FETCH_HEAD
(cd .toolchain/blst-c && ./build.sh)
export MAKOTO_BLST_PREFIX="$PWD/.toolchain/blst-c/stage"
mkdir -p "$MAKOTO_BLST_PREFIX/include" "$MAKOTO_BLST_PREFIX/lib"
cp .toolchain/blst-c/bindings/blst.h .toolchain/blst-c/bindings/blst_aux.h "$MAKOTO_BLST_PREFIX/include/"
cp .toolchain/blst-c/libblst.a "$MAKOTO_BLST_PREFIX/lib/"
```

Run the complete check before committing. It stages the selected commits under `target/check`, verifies the source digests of the libraries that use the catalog pins, checks formatting, builds both node packages and runs the peer suite. Local edits in `libraries/` do not affect the staged build.

```sh
tools/check.sh --revision blst=0122778 --revision curve25519_dalek=7b12d7a \
    --revision iroha_core=6b591ad --revision iroha_crypto=77c213a \
    --revision iroha_data_model=e9d3a5e --revision iroha_executor_data_model=871b738 \
    --revision iroha_genesis=bb0503c --revision iroha_model_base=d809d44 \
    --revision iroha_p2p=42a8b8b --revision iroha_primitives=a72b58a \
    --revision iroha_sumeragi=754330d --revision ivm=fc2db52 \
    --revision ivm_abi=3a04140 --revision ivm_artifact_admission=5805352
```

The checked peer executable is `target/check/bins/iroha3_peer/target/debug/iroha3_peer`. For a build using your working directories, see the [peer build instructions](bins/iroha3_peer/README.md#build).

`tools/bench_replay.py` compares certified block replay with the Rust node, and `tools/profile_sample.py` summarises a macOS `sample` profile of a Makoto build by source function. [Performance](docs/PARITY.md#performance)

For the offline comparison, use the fixtures, observer checkpoint and BLS-enabled Rust data model from Iroha revision `f852713cfd6939f2358b1f01ffc2a8550804ef40` in the sibling `../iroha` checkout. The check compares both successor receipts and the last accepted height for incomplete and out-of-order histories.

```sh
python3 tools/check_first_release_replay.py --rust-model-lib "$RUST_MODEL_RLIB"
```

The checks that compare the node with running Rust validators are in the Rust repository. Run them from a sibling `iroha` checkout as described in `../iroha/tests/interop/makoto/README.md`.

## Reproduce the 192-block Rust replay

Build the staged peer using the steps above. The [Rust replay capture](https://github.com/soramitsu/iroha-makoto/releases/tag/rust-capture-20261203) contains the signed genesis, checkpoint, canonical Rust Kura store, and recorded Rust receipts for heights 2–193 from the 4→7→4 committee rotation test.

From the repository root, download and verify the archive, then compare the Makoto replay with the recorded Rust heights, block hashes, and execution-result hashes.

```sh
capture_dir=target/rust-replay
archive=iroha-rust-capture-192.tar.gz
mkdir -p "$capture_dir" &&
curl --fail --location --output "$capture_dir/$archive" \
  https://github.com/soramitsu/iroha-makoto/releases/download/rust-capture-20261203/iroha-rust-capture-192.tar.gz &&
(cd "$capture_dir" &&
  printf '%s  %s\n' 'f80110377d7caeb6b62532f2e82da9345e3fd041ecc987c80ff07547285937bf' "$archive" | shasum -a 256 --check &&
  tar -xzf "$archive") &&
python3 tools/bench_replay.py --verify-capture \
  --capture "$capture_dir/makoto-native-4-7-4-20261203T2315Z" \
  --peer target/check/bins/iroha3_peer/target/debug/iroha3_peer --through 193
```

The command prints `Verified 192 certified receipts for heights 2 through 193.` and exits successfully when every receipt matches.

## License

Apache-2.0.
