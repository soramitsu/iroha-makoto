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

The target is a Makoto node that is faster than the Rust node on the same hardware. The method is in [AGENTS.md](../AGENTS.md#performance). All rows were measured on an Apple M4 Max and are carried over from the build records.

| Operation | Rust | Makoto | Ratio | State |
| --- | ---: | ---: | ---: | --- |
| Norito encode, prevalidated strings | — | — | Makoto 1.4–3.0× faster | Makoto won all 272 size and process medians. |
| Norito three-call library API, 4 KiB | — | — | Makoto 0.86–0.89× | **Slower.** `write_text` copies and `seal` reads the bytes again. |
| World snapshot verification, 845 rows | 4.53 ms | 5.13 ms | Makoto 13% slower | **Slower.** |
| BLAKE2b-256 | — | — | Rust about 3× faster in the first comparison | **Slower.** A later change halved Makoto's 16 MiB hash time to 36 ms. Not compared again. |
| Argon2id, 64 MiB | 0.127 s | 0.248 s | Rust 2.0× faster | **Slower.** |
| BLS aggregate verification, cached keys | 0.83–1.08 ms | 17.6–17.9 ms | Rust about 17–20× faster | **Slower.** Rust uses the blst assembly kernels. |
| PIPA-R verification, degree 13 | 0.202 s | 4.197 s | Rust 20.8× faster | **Slower.** |
| Block sync end to end | — | — | — | Not measured. |

The cryptographic kernels dominate block verification, so they decide whether the node as a whole is faster. The work is ordered by its share of block verification time: field and curve arithmetic for BLS first, then the PIPA-R verifier, then the hashes.

## Toolchain

The node builds with the compiler revision `codex/iroha3-observer-toolchain` (`2c550b8`). Two differences keep it off the newest published compiler head:

- The `iroha_pasta` head ships a `[generator]` manifest section that only the newest compiler reads. The library pin here is one commit earlier.
- The newest compiler proves source contracts during a checked build. The follower's build then stops at a native proof limit (`K0207`) after about five minutes.

Both must be resolved before the node can follow the published compiler.
