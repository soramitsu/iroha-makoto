# Parity with the Rust node

This page records what the Makoto node does today against the Rust node, what blocks each next step, and how fast each implementation is. Update a row when its evidence changes. Results that predate this repository come from the build records under `../iroha/dist/makoto-*` and are marked as carried over until they are measured again here.

## Node capability

| Capability | Rust node | Makoto node | Blocking the next step |
| --- | --- | --- | --- |
| Norito wire formats | Complete | Uncompressed fixed, compact and dense frames. 102 frames and 18 rejections match Rust. | Compressed, columnar and streaming forms where the node consumes them. |
| Transaction authentication | Complete | Ed25519, secp256k1 and SM2 single-authority signatures on stock transactions. | Remaining authority variants, metadata and attachments. |
| Certificates and availability | Complete | BLS PrepareQC, CommitQC and TimeoutCert verification with exact quorum, proofs of possession, signed RS16 manifests and row reconstruction. | Certificate formation and RS16 production for a voting node. |
| Block sync | Complete | Over the signed Torii subscription from stock validators, with failover, restart and checkpoint export. Direct SoraNet transport works against a control profile. | **Direct SoraNet admission.** Stock validators require the complete baseline IVM host `abi.v1` and refuse the node's honest declaration. |
| Committee changes | Complete | Follows 4→7→4 rotations and later elections from one trusted checkpoint. | None for observation. |
| IVM | Complete | Baseline scalar, memory, vector and cryptographic instructions, five default-host system calls and several deployed-contract context calls. Matches Rust on the compared programs. | The remaining `abi.v1` system calls, pointer types, nested contract calls and ZK execution. |
| Ledger execution | Complete | Replays asset transfer, mint, burn and fee debits against certified World roots, and the `VerifyProof` registry and receipt path. | Independent execution of every instruction, triggers, queries and publication of the full State commitment. |
| Confidential proofs | Complete | Verifies all five stock native PIPA-R relations. | Admission, fee accounting and retention inside ledger execution. |
| Consensus voting | Complete | Reducer rules match 360 Lean model decisions. The node does not vote. | Sumeragi reducer and driver, durable signing record, timers and block proposal. |
| Storage | Kura | An observer history with atomic publication and offline replay. | A complete State store and recovery from an authenticated checkpoint. |
| Torii, CLI, telemetry | Complete | A signed read client only. | Server-side API, operator CLI and telemetry. |
| Targets | Linux and macOS | arm64 macOS through the C11 back end. | Linux arm64 and x86-64. |

## Performance

The target is a Makoto node that is faster than the Rust node on the same hardware. The method is in [AGENTS.md](../AGENTS.md#performance). All rows were measured on an Apple M4 Max with 16 cores. The host was heavily shared on 5 December 2026, so the load average is given, CPU medians are primary and elapsed times are not comparable between rows.

- **Measured** rows were measured on 5 December 2026 with 30 or more alternating samples.
- **Candidate** marks signed library commits that are not yet published or pinned in `libraries/sources.toml`, built with a revision of the performance compiler (`node/perf`; the replay rows used the merged node compiler `node/next` `44feca8`, the performance kernels plus `Vec<T>`). The node builds from the pins and the observer compiler until both move. The node passes its 650 native checks with `633b00e` unchanged, and the peer its 741 with `44feca8`.
- **Reported** rows come from a library stream's report and have not been measured again.
- **Carried over** rows come from the build records under `../iroha/dist/makoto-*`.

A ratio above 1 means Makoto is slower.

| Operation | Rust | Makoto | Makoto ÷ Rust | State |
| --- | ---: | ---: | ---: | --- |
| Block replay from genesis, 192 certified blocks across 4→7→4 committee changes, node as pinned | 2.47 s | 39.7 s | 16 | Equal work since node commit `6d90cdc`, against the Rust `--release` exporter. Both sides accept a block only if its signed payload-availability evidence holds: the canonical availability frame, the proposal length and hash, the proposer's signature over the manifest statement and over each RS16 row, each signature's subgroup membership, RS16 re-encoding and every row hash. `tools/tamper_replay.py` gives both sides 15 single faults at 7 heights; both reject all 105 stores at the faulty height, and before the check the peer accepted 77 of them. **Slower.** Three runs outside the rotation at load 490–950, not 30 rounds: 37.5, 39.7 and 40.7 s, 513.9 G instructions against 24.0 G; receipts equal Rust's. Rust is the median of the next row's rounds at the same load. The pinned `blst` verifies the seven signatures of a block one by one with its earlier field arithmetic, so this row moves with the pins. Without the check the pinned node took 2.71 s against 1.21 s at load 14–23, which was not equal work. |
| The same replay, candidate libraries and performance compiler | 2.47 s | 1.07 s | 0.43 | Measured, candidate, equal work: `tools/bench_replay.py`, 30 rotating rounds, load median 814; every run's 192 receipts equal Rust's. **Faster.** CPU medians with quartiles: Rust 2.47 s [2.28, 2.66], 24.0 G instructions; Makoto 1.07 s [0.99, 1.17], 10.3 G instructions. The ratio is the median of the per-round ratios [0.41, 0.46]; Makoto took less CPU time in all 30 rounds. CPU seconds at this load are about twice those at load 14–23 (Rust 1.21 s there for the same 23.8 G instructions), so compare ratios and instructions, not seconds, with earlier records. The peer verifies the seven availability signatures of a block in one pairing product under 128-bit weights derived from a transcript of the batch (`bls_min_pk::verify_same_key`), after checking each signature's subgroup membership. Verifying each signature on its own, as Rust does, takes 2.37 s [2.24, 2.55], ratio 0.97 [0.92, 1.01]: level. The batched replay built with the observer compiler takes 2.52 s, ratio 1.02 [0.97, 1.05]: level. The same build without the availability check took 0.32 s, which was not equal work. Candidates: `blst` `96d4ddd` (`agents/node-availability`), `iroha_sumeragi` `b524f63`. |
| BLS cached certificate, 4 to 31 seats | 1.19–1.28 ms | 1.37–1.49 ms | 1.15–1.19 | Measured, candidate, load 550–575. The pinned library took 22.3–23.3 ms. |
| PIPA-R verification, degree 13 | 0.184 s | 0.204 s | 1.11 | Measured, candidate, load 222–245. Elapsed 0.931 s against 0.165 s: the Makoto verifier is single-threaded. The pinned library took 4.197 s (carried over). |
| Ed25519 verification | 47.1 / 48.5 µs | 46.0 / 56.7 µs | 1.02 / 1.05 | Measured in two runs, candidate, load 620–990. Level. The pinned library took 836 µs. |
| Ed25519 signing from a seed | 14.7 / 13.9 µs | 25.0 / 30.0 µs | 1.84 / 1.81 | Measured, candidate. **Slower.** Rust signs with Graviola's assembly. |
| X25519 | 78.0 / 36.5 µs | 38.9 / 45.5 µs | 0.97 / 1.01 | Measured, candidate. Level. |
| secp256k1 verification | 60.0 / 51.9 µs | 54.8 / 53.7 µs | 0.94 / 0.99 | Measured, candidate. Level. |
| SM2 verification | 181.1 / 180.1 µs | 96.0 / 106.7 µs | 0.54 / 0.55 | Measured, candidate. **Faster.** |
| Argon2id, 64 MiB | 0.0911 s | 0.0824 s | 0.90 | Reported, candidate. The pinned library took 0.248 s against 0.127 s (carried over). |
| BLAKE2b-256, 16 MiB | 0.0233 s | 0.0240 s | 1.03 | Reported, candidate. |
| SHA-256, 16 MiB | 10.92 ms | 10.99 ms | 1.01 | Reported, candidate. |
| SHA3-256, 16 MiB | 32.2 ms | 30.6 ms | 0.95 | Reported, candidate. |
| BLAKE3, 16 MiB | 13.6 ms | 23.2 ms | 1.70 | Reported, candidate. **Slower** in CPU time. |
| RS16 encoding, 16 MiB | 3.22 ms | 3.15 ms | 0.98 | Reported, candidate. |
| RS16 reconstruction, 16 MiB | 4.03 ms | 3.78 ms | 0.94 | Reported, candidate. |
| Norito encode, prevalidated strings | — | — | 0.33–0.71 | Carried over. Makoto won all 272 size and process medians. |
| Norito three-call library API, 4 KiB | — | — | 1.12–1.16 | Carried over. **Slower.** `write_text` copies and `seal` reads the bytes again. |
| World snapshot verification, 845 rows | 4.53 ms | 5.13 ms | 1.13 | Carried over. **Slower.** |

The per-operation ratios of the signature rows are medians of per-round ratios; their interquartile ranges are wide at this load, so a 5% difference is not established.

The cryptographic kernels dominate block verification, so they decide whether the node as a whole is faster. BLS signature verification, of the availability evidence and of the commit certificate, is most of block replay on both sides (next section).

### Where Makoto block replay spends its time

A macOS `sample` profile of the checked peer built from the pins, replaying heights 2–193 of `makoto-native-4-7-4-20261203T2315Z` (two runs, 26,804 samples), with function names from `tools/fnmap` for the same sources:

| Share of all samples | Function |
| ---: | --- |
| 94.7% self | BLS12-381 base-field arithmetic: the Montgomery product `bls_min_pk::mul` 73.8%, `diff` 10.2%, `plus` 6.5%, `sub` 4.2% |
| 83.7% inclusive | Commit certificate verification, `bls_min_pk::verify_common_key` |
| 47.4% inclusive | G2 scalar multiplication, `g2_scalar`: cofactor clearing in hash to G2 and the signature subgroup check, both by plain scalar multiplication |
| 33.5% inclusive | Pairing check, of which 15.5% is the final exponentiation (13.3% in `f12_sq`) and 9.1% the Miller loop lines |
| 13.6% inclusive | Proofs of possession of each new committee at the epoch boundaries, `bls_pop::verify` |
| under 2% | Everything outside BLS: wire decoding, hashes, file reads and receipts |

The `blst` candidate addresses exactly these: six 64-bit limbs with an integrated Montgomery product, cofactor clearing through the endomorphism, the subgroup test ψ(P) = [x]P, sparse line multiplication and cyclotomic squaring. With it the same replay retires 9.3 G instructions instead of 67.2 G on the observer compiler, and 3.6 G with the performance compiler. Its profile on the observer compiler: the pairing check is 63% of the replay (final exponentiation 25%, Miller loop 20%), hashing to G2 18%, proofs of possession 13%, and the authentication of the executed block wires (`certified_outputs::authenticate`, decoding and hashing) 6%, now the largest part outside BLS.

Both profiles predate the availability check. With the check, the candidate libraries and the performance compiler (40 runs, 221,155 samples; Rust exporter 12 runs, 238,689 samples), per block at the load of the replay rows:

| Work per block | Rust, share and M cycles | Makoto, share and M cycles |
| --- | ---: | ---: |
| Whole replay | 100%, 29.9 | 100%, 13.0 |
| Availability signatures, seven per block | 74.1%, 22.2, each verified on its own | 69.7%, 9.0, one pairing product |
| Commit certificate | 9.2%, 2.7 | 20.6%, 2.7 |
| Committee keys and proofs of possession | 6.7%, 2.0, keys parsed again for every block | 4.3%, 0.55, each committee admitted once per epoch |
| RS16 re-encoding and row hashes | 0.1%, 0.04 | 0.8%, 0.10 |
| Reading and decoding the block and certificate | 8.4%, 2.5, from the Kura store | 2.2%, 0.28, from the cut wire files |
| Other | 1.5%, 0.4 | 2.4%, 0.3: executed outputs 1.0%, zeroing the stripe buffer 1.0% |

Inside the Makoto availability product the two weighted sums are about 20% of the replay, signature decoding with the subgroup checks 12%, mapping the statements to the curve and one cofactor clearing 12%, the Miller loop 12% and the final exponentiation 9%. The sums and the loop are inlined into one function, so their split is an estimate.

The runtime checks are not a measurable cost: the same checked C with every fault branch removed ran in 5.05 s CPU against 4.98 s for the checked build (median of 10 alternating runs each at load about 220). Every compiler revision refuses release-mode C for a program with native host calls, so the node stays a checked build either way.

## Toolchain

The node builds with the compiler revision `codex/iroha3-observer-toolchain` (`2c550b8`), at `.toolchain/target-observer`. `tools/check.sh` builds and tests it from the pinned library sources. The newest compiler (`node/toolchain`, `db7bf12`, at `.toolchain/target`) verifies the whole linked program in every `check`, `build`, `run` and `test`, and refuses both packages. Measured on 4–5 December 2026 from the same pinned sources:

| Package | Result with the newest compiler | Needed |
| --- | --- | --- |
| `iroha3_peer` | Refused in 34 s with `U0006`: the obligation generator has no proof rule for the 22 external host operations the peer calls (`os_open`, `os_read`, `os_tls_connect`, `os_bls_sign` and others). No obligation is generated or attempted. | A compiler change: Ukehi call rules for each host operation. The peer's own open obligations can be counted only after that. |
| `iroha3_shadow` | Refused after 640 s with `K0208`: 1,282 of its 9,145 obligations open, reported as native proof limits or unsupported forms (`K0207`). One was in the package's own source and is fixed; 1,281 are in 26 libraries, led by `iroha_data_model` (370), `iroha_primitives` (214) and `iroha_core` (202). | 456 are assertions in the libraries' own `#[test]` functions, which the binary's linked program includes. The other 825 (447 overflow, 271 bounds, 107 among the rest) need contracts, loop invariants or proof scripts in the libraries, or the Lean fallback (`proof_profile = "saniwa/0.1"`), which has not been tried. |

The `iroha_pasta` head adds a `[generator]` manifest section that only the newest compiler reads; its Makoto sources equal the current pin. The pin can therefore move together with the compiler switch without changing code.

Every compiler revision here, the newest included, refuses release-mode C for a program with native host calls ("native host calls require checked execution"). The node is therefore a checked build: its runtime safety checks stay in place even where proofs exist.
