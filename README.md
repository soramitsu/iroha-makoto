# Iroha 3 in Makoto

An independent implementation of the Hyperledger Iroha 3 node, written in [Makoto](https://github.com/soramitsu/makoto). The Rust node in [hyperledger-iroha/iroha](https://github.com/hyperledger-iroha/iroha) remains a maintained implementation of the same protocol. Both follow the same Norito, Sumeragi and IVM specifications and run the same conformance vectors. The aim is a network whose validators can run either node, so that a defect in one codebase does not become a defect of the network.

## Current state

The base comparison is pinned to [`a1fce15b31`](fixtures/rust-reference.json). The [inherited movement checks](docs/CONFORMANCE.md#regenerate-inherited-movement-permissions) also match Rust `789fbd25c5`, which applies the movement host fixes and exporter to `d987188896`. The Makoto peer can derive an observer checkpoint from signed genesis, verify the current account commitments, authority witnesses and BLS commit certificates, and restart from a later checkpoint. For one signed Global asset batch the peer authenticates the opening World and computes the closing snapshot, instruction outcome and handler event root.

The peer also runs public C10 images and deploys signed Unit, Boolean and 512-bit Int contracts from genesis. The first transaction can deploy two contracts under one owner, with separate aliases and either shared or distinct code. Different owners can also deploy in successive blocks, each starting at nonce zero. A single transaction can then grant permissions to both subjects. Calls can take up to sixteen parameters in any combination of Boolean and Int. The three-height replays reproduce the complete World and event root for success, paid gas exhaustion and arithmetic overflow. A separate deployment replay verifies rollback when the owner lacks the alias grant. A Unit contract can read, insert, replace or delete up to sixteen declared scalars or the two keys of a Boolean-key map in its own address-scoped state.

A signed batch can mix public single-key and grouped State writers from different deployers. Each call can also change ledger holdings. Up to sixteen physical State keys can be open across all targets. Two writers can use the same key name because each contract address has its own State. Its items share gas and roll back together, including when a later call revisits a contract. A writer with one Boolean slot can receive up to sixteen Boolean and Int parameters. Each parameterized call supplies its own record in the order declared by that target. A batch can also include calls that take no arguments. If preparation fails, the batch rolls back and the signer pays for the work already done.

Separately signed transactions to the same single-key or grouped writer keep independent fees and rollback points within a block. Single-key writers can count live keys under their prefix. Read-only Boolean map entries support counting and paginated scans. Paid failures preserve the opening value, including after a provisional deletion. Writers can also read the block height, signed transaction time, signer, contract subject, address and entrypoint. A writer can query the signer’s Global fee holding and both business assets across deployments. Each read includes earlier successful items and excludes the current guest’s queued movements. The next signature sees the previous fee. A single guest can read the signer, a deployer and a recipient. The signer can read another account through a direct or inherited permission covering that account or the entire ledger. Different reads in one batch can rely on different roles. Separately signed calls to a stateless entry can also supply different reviewed arguments.

A deployed writer can mix up to 32 transfers, mints and burns in order across two Global business assets and multiple registered recipients, including the signer. The limit applies across all calls in one signed batch. Separately signed transactions in a block can call up to sixteen single-key ledger writers across different deployers. Each address keeps its own State, subject and grants, even when two deployments share code. The deployer supplies the business assets. For a public writer with a separate fee currency, a different signer can pay for any call in the block. Each transaction sees earlier committed holdings and State. A first-use signer retains its controller even after a paid failure. Each operation requires permission for the protocol subject. The subject can combine direct grants with roles assigned by the deployer, including roles scoped to an entire asset definition. A burn can also spend from a separate fee currency with its own grant. Each instruction sees the provisional holdings and supply left by earlier operations on its asset. Asset changes and State writes commit together, and a rejected invocation still pays for its execution.

Across 1,327 certified blocks in 356 histories, the peer also derives the original fee receipts, transaction outputs, both transaction roots, the complete pre-certificate executed block, the state witness and the consensus result. In certified mode it checks these local results against the committee’s signed block before publishing each World. The shadow follower checks the current Kura history. The [regeneration guide](docs/CONFORMANCE.md) covers the Rust reference build and the offline tests.

Earlier network trials demonstrated nonvoting observation, five consecutive ordinary rounds with four installed seats, fallback leadership and a restart with a Rust observer. Those trials used the historical wire and runtime profiles. Requalifying the validator on the current profile requires the remaining ledger host calls, general transaction execution and continuous consensus. Torii service is also outstanding.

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
tools/check.sh --revision blake2=557f16a --revision blst=0122778 --revision curve25519_dalek=7b12d7a \
    --revision iroha_core=dd031ee --revision iroha_crypto=77c213a \
    --revision iroha_data_model=72cf8d9 --revision iroha_executor_data_model=bed3a4f \
    --revision iroha_genesis=cc89852 --revision iroha_model_base=d809d44 \
    --revision iroha_p2p=42a8b8b --revision iroha_primitives=a72b58a \
    --revision iroha_sumeragi=4b26968 --revision ivm=02ce804 \
    --revision ivm_abi=d5c5d9c --revision ivm_artifact_admission=765e7a5
```

The checked peer executable is `target/check/bins/iroha3_peer/target/debug/iroha3_peer`. For a build using your working directories, see the [peer build instructions](bins/iroha3_peer/README.md#build).

[Current signed-chain replay](docs/PARITY.md#current-signed-chain-replay) covers the optional checked BLS verifier and the Rust release comparison. `tools/bench_replay.py` compares historical certified block replay with the Rust node, and `tools/profile_sample.py` summarises a macOS `sample` profile of a Makoto build by source function. [Performance](docs/PARITY.md#performance)

For the current offline comparison, follow [Current Rust conformance](docs/CONFORMANCE.md).

For a current three-block capture, run `python3 -B tools/check_first_release_replay.py --rust-model-lib "$RUST_MODEL_RLIB"` with the matching Rust model and a manifest that contains `observer_checkpoint`. The checker compares the genesis receipt, both successors, restart and the accepted prefix of each damaged history.

For the historical three-block comparison, use the fixtures, observer checkpoint and BLS-enabled Rust data model from Iroha revision `f852713cfd6939f2358b1f01ffc2a8550804ef40` in the sibling `../iroha` checkout. The check compares both successor receipts and the last accepted height for incomplete and out-of-order histories.

```sh
python3 tools/check_first_release_replay.py --rust-model-lib "$RUST_MODEL_RLIB" \
    --checkpoint ../iroha/tests/interop/makoto/observer_checkpoint.json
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
