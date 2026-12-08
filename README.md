# Iroha 3 in Makoto

An independent implementation of the Hyperledger Iroha 3 node, written in [Makoto](https://github.com/soramitsu/makoto). The Rust node in [hyperledger-iroha/iroha](https://github.com/hyperledger-iroha/iroha) remains a maintained implementation of the same protocol. Both follow the same Norito, Sumeragi and IVM specifications and run the same conformance vectors. The aim is a network whose validators can run either node, so that a defect in one codebase does not become a defect of the network.

## Current state

The node is a **nonvoting observer**. It authenticates Rust validators, fetches certified blocks, verifies BLS certificates and signed RS16 availability, follows committee changes from a trusted checkpoint, and replays a subset of ledger execution against certified World roots. It does not yet execute blocks independently, vote, or serve Torii. Stock validators refuse its direct SoraNet admission until it implements the complete baseline IVM host `abi.v1`. The signed Torii subscription path works today.

[What is implemented, what is open and how it compares with Rust](docs/PARITY.md)

## Layout

| Path | Contents |
| --- | --- |
| [`bins/iroha3_peer`](bins/iroha3_peer/README.md) | The nonvoting network peer. It grows into the `iroha3d` daemon. |
| [`bins/iroha3_shadow`](bins/iroha3_shadow/README.md) | A read-only follower of a Rust Kura store, used as a local diagnostic. |
| [`libraries/sources.toml`](libraries/sources.toml) | The library revisions and source digests this node builds from. |
| [`docs/PARITY.md`](docs/PARITY.md) | Component status against the Rust node and the performance ledger. |

Protocol libraries are separate repositories named `soramitsu/makoto-<library>`, for example [makoto-iroha-sumeragi](https://github.com/soramitsu/makoto-iroha-sumeragi) and [makoto-ivm](https://github.com/soramitsu/makoto-ivm). This repository assembles them into executables. The cross-implementation checks that start Rust validators live in the Rust repository under `tests/interop/makoto`.

## Build

Use arm64 macOS with the Xcode command-line tools, Rust, Python 3.11 or newer, Git with SHA-256 repository support, and OpenSSL 3.5 or newer in the Homebrew `openssl@3` prefix. Fetch the pinned libraries into `libraries/`. Each one is an independent Git checkout verified against its commit and source digest in [`libraries/sources.toml`](libraries/sources.toml).

```sh
python3 libraries/checkout.py
```

Fetch and build the pinned Makoto observer compiler. [Toolchain details](docs/PARITY.md#toolchain)

```sh
mkdir -p .toolchain/observer-src
git init --bare --object-format=sha256 .toolchain/observer-makoto.git
git -C .toolchain/observer-makoto.git fetch --depth=1 --no-tags https://github.com/soramitsu/makoto.git 2c550b87c9ae0bc527ab4a4d9906accc339ff3358a435b2e45f13162bdbbda75
git -C .toolchain/observer-makoto.git archive FETCH_HEAD | tar -x -C .toolchain/observer-src
```

```sh
(cd .toolchain/observer-src && RUSTC_WRAPPER= CARGO_TARGET_DIR="$PWD/../target-observer" cargo build --locked --release -p kamotsu)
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

Build and test the peer.

```sh
.toolchain/target-observer/release/kamotsu --package bins/iroha3_peer build
```

```sh
.toolchain/target-observer/release/kamotsu --package bins/iroha3_peer test --native
```

Before committing, run the complete check. It verifies every library pin, stages the pinned library sources under `target/check` so that local changes in `libraries/` cannot affect the result, then format-checks and builds both packages and runs the peer suite. Set `KAMOTSU` to try another compiler.

```sh
tools/check.sh
```

`tools/bench_replay.py` compares certified block replay with the Rust node, and `tools/profile_sample.py` summarises a macOS `sample` profile of a Makoto build by source function. [Performance](docs/PARITY.md#performance)

The checks that compare the node with running Rust validators are in the Rust repository. Run them from a sibling `iroha` checkout as described in `../iroha/tests/interop/makoto/README.md`.

## Reproduce the 192-block Rust replay

Build the peer from a clean clone using the steps above. The [Rust replay capture](https://github.com/soramitsu/iroha-makoto/releases/tag/rust-capture-20261203) contains the signed genesis, checkpoint, canonical Rust Kura store, and recorded Rust receipts for heights 2–193 from the 4→7→4 committee rotation test.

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
  --peer bins/iroha3_peer/target/debug/iroha3_peer --through 193
```

The command prints `Verified 192 certified receipts for heights 2 through 193.` and exits successfully when every receipt matches.

## License

Apache-2.0.
