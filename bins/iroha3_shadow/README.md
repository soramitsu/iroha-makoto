# Follow a Rust Iroha 3 store from Makoto

Run this local diagnostic alongside a Rust writer with a fully resident, append-only
Kura history. It takes no validator key, opens no network connection and never
writes the store. Its output describes the last observed header. Treat it as
an interoperability check only. It cannot establish finality or serve State.

## Build and reproduce

Build on the checked native target (arm64 macOS) from this repository's root.
Fetch the pinned libraries and build the observer compiler into
`.toolchain/target-observer` as described in the
[repository README](../../README.md#build). The Rust side of the comparisons
uses a sibling `iroha` checkout.

```sh
.toolchain/target-observer/release/kamotsu --package bins/iroha3_shadow build
```

The checked executable is written to `bins/iroha3_shadow/target/debug/iroha3_shadow`.
`tools/check.sh` builds it from the pinned library sources together with the peer.

For a current store, pass `--current` to `follow.py` and pin the genesis header hash independently. This selects the committed account and separate authority witness throughout the history. The executable takes the same switch. A refusal stops the reader without trying another profile.

```sh
python3 -B tools/check_native_shadow.py
python3 -B bins/iroha3_shadow/follow.py --current --store "$KURA_DIRECTORY" --genesis "$GENESIS_HEADER_HASH"
```

[Current Rust conformance](../../docs/CONFORMANCE.md) explains how to regenerate the four durable markers. The examples below use the earlier embedded-controller profile.

The [comparison](../../../iroha/tests/interop/makoto/check_shadow.py) starts a Rust
[BlockStore writer](../../../iroha/crates/iroha_core/examples/makoto_shadow_history.rs)
and one Makoto process. Rust decodes and republishes the three canonical blocks
[captured from four validators](../../../iroha/fixtures/core/first_release_history/README.md)
in a new temporary store. Makoto checks each publication against the pinned
manifest. The runner also exercises rejection on disposable copies and confirms
that unpublished journal entries cannot advance the reported tip.

```sh
(cd ../iroha && scripts/cargo_fast.sh --stable-local-metadata --incremental -- build --locked -p iroha_core --example makoto_shadow_history)
python3 -B ../iroha/tests/interop/makoto/check_shadow.py
```

To inspect the same capture manually, keep a disposable store and run the
one-shot command. The pin below applies only to this fixture.

```sh
KURA_DIRECTORY="$(mktemp -d)/blocks"
GENESIS_HEADER_HASH=b6fbb15d1ca0259dcdbd5f55b06687c3e36665e3a11de9aa13f1c55871c6cb99
printf '\n\n\n' | ../iroha/target/debug/examples/makoto_shadow_history "$KURA_DIRECTORY"
python3 -B bins/iroha3_shadow/follow.py --store "$KURA_DIRECTORY" --genesis "$GENESIS_HEADER_HASH"
```

The expected height is 3 and the hash is
`9d19c1607f16bb4187c19b2020784fc460a9ebfd5bae11847b0ae930cee879f3`.

## Follow four running Rust test validators

Build the Rust library test harness. Set `IROHA_CORE_TEST` to the executable
path printed by Cargo for this build.

```sh
(cd ../iroha && scripts/cargo_fast.sh --stable-local-metadata --incremental -- test --locked -p iroha_core --lib --no-run)
python3 -B ../iroha/tests/interop/makoto/check_validators.py --rust-test "$IROHA_CORE_TEST"
```

The [live comparison](../../../iroha/tests/interop/makoto/check_validators.py) starts
the Rust history capture in a private temporary directory. Four Sumeragi
validators run in that test process with test transport. A separate Makoto
process follows one validator's Kura publications, using the checked-in
fixture's genesis header hash as its pin. Rust commits two new blocks and
checks that all four stores agree. The runner compares each observed tip with
the fresh Rust manifest and requires progress through height three. Later
hashes can vary between runs. If the reader misses the short-lived stores,
the comparison fails. Use the fixed writer comparison above for deterministic
replay and corruption cases.

This exercises concurrent publication and reading. Independent peer transport,
State replay and voting remain separate milestones.

## Observe a local store

Supply the directory containing `blocks.count.norito` and an independently
obtained 64-digit hexadecimal genesis **header hash** for this chain. Omit
`--follow` for one publication. With it, the bridge polls once per second.

```sh
python3 -B bins/iroha3_shadow/follow.py --store "$KURA_DIRECTORY" --genesis "$GENESIS_HEADER_HASH" --follow
```

The Python bridge provides read-only file ranges and checks the previous
journal tip. Makoto decodes the publication marker and index, consumes each
versioned Norito `SignedBlockWire`, checks its schema, lengths and CRC64-XZ,
and reconstructs the external entrypoint Merkle root and consensus header hash.
It checks the presence and compact payload hashes of the DA proof policy,
NPoS effects, threshold beacon pulse and execution context against the header.
It checks the pinned genesis, heights, parents, journal and published tip before
printing `observed_header height=… hash=…`. A poll can span multiple blocks.
Only the tip of a complete publication is printed. Restart scans from genesis.

The reader supports compact V1 frames with up to 64 MiB of frame payload and
resident slots. It stops on unsupported entrypoint variants, missing bodies,
detected journal changes or inconsistent markers. Use a stable copy during
compaction, repair or replacement. Reading multiple open files provides no
atomic snapshot across rewrites. The checked executable uses Makoto's
`read_byte()` input effect and flushed line replies. This input path remains
outside the current release proof profile.

For each of the five captured transactions, Makoto checks the single Ed25519
authority and verifies the signature over the marked hash of the bare compact
payload. Genesis uses its own signing domain. Later transactions must name
the pinned genesis hash. The entrypoint root excludes signatures, so the test
also changes just a signature byte and repairs the frame checksum. The follower
rejects this history. A separate test swaps two intact signed transactions
and repairs the checksum to isolate the ordered entrypoint root check.
Other signing algorithms and multisig bundles stop the scan.

Every transaction payload of the block is then typed-decoded as admission decodes
it (`block_wire::finish_typed`, the generated TransactionPayload table): a value the
pinned Rust decoder refuses stops the scan with status 6. The frame payload is held
in a 16 MiB buffer, the bound of the peer's proposal buffer; a larger block stops the
scan with status 9.

Block signature and committee verification, execution results,
DA commitment and pin-intent trees, signed availability, execution, durable
recovery and peer transport remain open. A party
able to rewrite the store can construct a self-consistent history. Keep this
diagnostic out of signing, settlement and checkpoint selection.
