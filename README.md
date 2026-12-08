# Iroha 3 in Makoto

An independent implementation of the Hyperledger Iroha 3 node, written in [Makoto](https://github.com/soramitsu/makoto). The Rust node in [hyperledger-iroha/iroha](https://github.com/hyperledger-iroha/iroha) remains a maintained implementation of the same protocol. Both follow the same Norito, Sumeragi and IVM specifications and run the same conformance vectors. The aim is a network whose validators can run either node, so that a defect in one codebase does not become a defect of the network.

## Current state

The network peer runs as a **nonvoting observer**. It authenticates Rust validators, follows certified blocks and committee changes, and verifies signed RS16 availability. The validator branch independently executes ordinary Global asset transactions, publishes a certified Kura block with its local State and uses that State for the next proposal. Its offline voting tests use installed validator keys and compare original vote frames and certificates with Rust. Full ledger and IVM coverage, proposal production, live consensus and Torii service remain open. Stock validators require the complete baseline IVM host `abi.v1` for direct SoraNet admission. The signed Torii subscription works today.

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

Use arm64 macOS with Rust, Python 3.11 or newer, OpenSSL 3.5 or newer and Git. Fetch the pinned libraries into `libraries/`. Each one is an independent Git checkout verified against its commit and source digest in [`libraries/sources.toml`](libraries/sources.toml).

```sh
python3 libraries/checkout.py
```

Build the pinned compiler from a Makoto checkout next to this repository. The node currently uses the `codex/iroha3-observer-toolchain` revision. [Why it is not the newest compiler](docs/PARITY.md#toolchain)

```sh
git clone ../makoto .toolchain/makoto
```

```sh
mkdir -p .toolchain/observer-src && git -C .toolchain/makoto archive 2c550b87c9ae0bc527ab4a4d9906accc339ff3358a435b2e45f13162bdbbda75 | tar -x -C .toolchain/observer-src
```

```sh
(cd .toolchain/observer-src && RUSTC_WRAPPER= CARGO_TARGET_DIR="$PWD/../target-observer" cargo build --locked --offline --release -p kamotsu)
```

Stage the blst C library as described in section 6.4 of `kotowari/01-language.md` in the Makoto checkout and set `MAKOTO_BLST_PREFIX` to its directory. Then build and test the peer.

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

To compare the pinned Rust history offline, run the check below with the BLS-enabled Rust data model built from the same Iroha checkout as the fixtures. It compares both successor receipts and the last accepted height for incomplete and out-of-order histories.

```sh
python3 tools/check_first_release_replay.py --rust-model-lib "$RUST_MODEL_RLIB"
```

The checks that compare the node with running Rust validators are in the Rust repository. Run them from a sibling `iroha` checkout as described in `../iroha/tests/interop/makoto/README.md`.

## License

Apache-2.0.
