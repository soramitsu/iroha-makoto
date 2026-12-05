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
- **Candidate** marks signed library commits that are not yet published or pinned in `libraries/sources.toml`, built with a revision of the performance compiler (`node/perf`; the replay rows used `633b00e`). The node builds from the pins and the observer compiler until both move. The node passes its 650 native checks with `633b00e` unchanged.
- **Reported** rows come from a library stream's report and have not been measured again.
- **Carried over** rows come from the build records under `../iroha/dist/makoto-*`.

A ratio above 1 means Makoto is slower.

| Operation | Rust | Makoto | Makoto ÷ Rust | State |
| --- | ---: | ---: | ---: | --- |
| Block replay from genesis, 192 certified blocks across 4→7→4 committee changes, node as pinned | 1.21 s | 2.71 s | 2.23, not yet equal work | Measured against the Rust `--release` exporter with `tools/bench_replay.py`, 30 rotating rounds, load 14–23 for most rounds; every run's 192 receipts equal Rust's. **The two sides do not yet do the same work:** 79% of the Rust run is verification of the signed payload-availability evidence (the proposer's signature over the statement and one per RS16 row, then re-encoding and row hashes), which the Makoto replay path reads and does not check. |
| The same replay, candidate libraries and performance compiler | 1.21 s | 0.18 s | 0.15, not yet equal work | Measured in the same rounds; 3.6 G instructions against 23.8 G for Rust and 67.1 G for the pinned node. Without the availability check this is not a result: by profile share the work both sides do costs Rust about 0.25 s. The check is being added to the Makoto replay, after which this row is re-measured. |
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

The cryptographic kernels dominate block verification, so they decide whether the node as a whole is faster. BLS certificate verification is most of block replay (next section).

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

The runtime checks are not a measurable cost: the same checked C with every fault branch removed ran in 5.05 s CPU against 4.98 s for the checked build (median of 10 alternating runs each at load about 220). Every compiler revision refuses release-mode C for a program with native host calls, so the node stays a checked build either way.

## Toolchain

The node builds with the compiler revision `codex/iroha3-observer-toolchain` (`2c550b8`), at `.toolchain/target-observer`. `tools/check.sh` builds and tests it from the pinned library sources. The newest compiler (`node/toolchain`, `db7bf12`, at `.toolchain/target`) verifies the whole linked program in every `check`, `build`, `run` and `test`, and refuses both packages. Measured on 4–5 December 2026 from the same pinned sources:

| Package | Result with the newest compiler | Needed |
| --- | --- | --- |
| `iroha3_peer` | Refused in 34 s with `U0006`: the obligation generator has no proof rule for the 22 external host operations the peer calls (`os_open`, `os_read`, `os_tls_connect`, `os_bls_sign` and others). No obligation is generated or attempted. | A compiler change: Ukehi call rules for each host operation. The peer's own open obligations can be counted only after that. |
| `iroha3_shadow` | Refused after 640 s with `K0208`: 1,282 of its 9,145 obligations open, reported as native proof limits or unsupported forms (`K0207`). One was in the package's own source and is fixed; 1,281 are in 26 libraries, led by `iroha_data_model` (370), `iroha_primitives` (214) and `iroha_core` (202). | 456 are assertions in the libraries' own `#[test]` functions, which the binary's linked program includes. The other 825 (447 overflow, 271 bounds, 107 among the rest) need contracts, loop invariants or proof scripts in the libraries, or the Lean fallback (`proof_profile = "saniwa/0.1"`), which has not been tried. |

The `iroha_pasta` head adds a `[generator]` manifest section that only the newest compiler reads; its Makoto sources equal the current pin. The pin can therefore move together with the compiler switch without changing code.

Every compiler revision here, the newest included, refuses release-mode C for a program with native host calls ("native host calls require checked execution"). The node is therefore a checked build: its runtime safety checks stay in place even where proofs exist.
