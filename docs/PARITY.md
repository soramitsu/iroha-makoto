# Parity with the Rust node

This page records what the Makoto node does today against the Rust node, what blocks each next step, and how fast each implementation is. Update a row when its evidence changes. Results that predate this repository come from the build records under `../iroha/dist/makoto-*` and are marked as carried over until they are measured again here.

## Node capability

| Capability | Rust node | Makoto node | Blocking the next step |
| --- | --- | --- | --- |
| Norito wire formats | Complete | Uncompressed fixed, compact and dense frames. 102 frames and 18 rejections match Rust. | Compressed, columnar and streaming forms where the node consumes them. |
| Transaction authentication | Complete | Ed25519, secp256k1 and SM2 single-authority signatures on stock transactions. **Gap:** `signed_payload` frames payload fields 2–8 by length without a typed decode before it hashes them and checks the signature, so a correctly signed payload whose instruction bytes do not decode passes this check, while Rust rejects it. The peer decodes only the fields its transfer, contract and proof paths read. | Typed decoding of payload fields 2–8 before admission (the tx-decode stream, in `iroha_data_model` and `norito`); remaining authority variants, metadata and attachments. |
| Certificates and availability | Complete | BLS PrepareQC, CommitQC and TimeoutCert verification with exact quorum, proofs of possession, signed RS16 manifests and row reconstruction. The pinned peer verifies a block’s commit certificate and each availability signature before advancing its checkpoint. Integration candidate `ef48b8b` batches up to 64 blocks with unpublished library revisions (see Performance). Certificates formed from recorded votes match Rust byte for byte. A streaming vote intake over a committee admitted once per epoch gives Rust's pools, certificates and equivocation reports on recorded, crowded and interleaved votes. | General timeout and view-change handling in a continuously running validator. |
| Block sync | Complete | Over the signed Torii subscription from stock validators, with failover, restart and checkpoint export. A stock Rust observer exchanged proposal, vote and sync traffic over eight authenticated SoraNet sessions, including restarts. | **Direct SoraNet admission.** Stock validators require the complete baseline IVM host `abi.v1` and refuse the node's honest declaration. |
| Committee changes | Complete | Follows 4→7→4 rotations and later elections from one trusted checkpoint. | None for observation. |
| IVM | Complete | Baseline scalar, memory, vector and cryptographic instructions, five default-host system calls, several deployed-contract context calls and the pointer codecs. Typed Boolean scalar state writes and deletes are staged through protected contract returns in the library. Matches Rust on the compared programs. | The remaining `abi.v1` system calls, including `STATE_SCAN` and `STATE_COUNT`; publication of contract state writes by the peer; nested contract calls and ZK execution. |
| Ledger execution | Complete | Replays the `VerifyProof` registry and independently executes ordinary Global asset transfers, mint, burn and fee debits. The candidate reproduces full Worlds, witnesses, consensus results and certified Kura blocks across successive ordinary rounds. Coverage includes signed registrations, metadata, direct permissions, inherited roles, membership changes, role permission amendments, role registration and removal, the first direct contract deployment, separate fee currencies, ordered multi-currency batches, finite issuance and rollback. | Independent execution of every instruction, triggers, queries and publication of the full State commitment. |
| Confidential proofs | Complete | Verifies all five stock native PIPA-R relations. | Admission, fee accounting and retention inside ledger execution. |
| Consensus voting | Complete | The reducer agrees with 360 Lean model decisions. The validator candidate executes a fresh ordinary Global proposal and forms PrepareQC and CommitQC from authenticated votes. Three installed Makoto seats signed the first ordinary round. The peer certified the exact Rust Kura block. | Live consensus transport and timers, proposal production, view changes, and voting across the full ledger and IVM instruction set. |
| Storage | Kura | The observer publishes verified history. The validator candidate durably publishes a locally computed State and then the certified Kura block. It reopens that State to execute the next proposal. | General ledger State, pruning, and recovery across committee changes. |
| Torii, CLI, telemetry | Complete | A signed read client only. | Server-side API, operator CLI and telemetry. |
| Targets | Linux and macOS | arm64 macOS through the C11 back end. | Linux arm64 and x86-64. |

## Independent proposal production

On 9 December 2026 the checked peer constructed canonical Sumeragi headers and independently executed the original applications at Global heights 2 through 6. Each full result commitment and unsigned header matched the pinned Rust worker. The inputs were the genesis anchor, the peer’s committed State and Kura records, and one resultless application. The original leader’s header, signature table and round message were withheld. The worker also rejected Rust’s invalid parent-service cases. [Draft and execution comparison](../tools/check_draft_proposal.py)

At heights 2 through 6, four physically installed Makoto seats ran five consecutive rounds from proposal construction through final Kura publication. Each elected leader signed the manifest, six RS16 rows and the proposal itself. Rust and Makoto produced identical proposal envelopes, write-ahead records, Prepare and Commit shares, aggregate certificates and certified blocks. After a successful proposal was persisted, the leader could replay it with the signing key offline. [Leader and voter comparison](../tools/commit_recovery/check_author.py) [First-proposal recovery checks](../tools/commit_recovery/check_author_crashes.py)

The signed-transaction builder reproduced the stock resultless applications and their full execution results at all five heights. The original paid inputs went through Rust’s typed transaction codec, then Makoto authenticated their signatures and constructed the ordered entrypoint root, routing context, policy, time and parent-service evidence. A separate test issued a new signed transaction, let the production Makoto process choose the timestamp on its wall clock and asked Rust to rebuild at that timestamp. The full signed proposal, World snapshot, consensus result and certified Kura bytes agreed. Interrupting the builder after saving the body preserved its timestamp on retry. [Five-height assembly comparison](../tools/application_queue/check.py) [Production-clock comparison](../tools/application_queue/live.py)

The elected leader built a 6,901-byte application from eleven newly signed paid inputs, the full capacity of the bootstrap profile. Rust independently rebuilt it at Makoto’s chosen time. Both workers produced the same complete World, signed proposal, consensus result `b5beb851caafb080976e50c8a2b99f97a530abde94d04d25318c6fbf68f17264` and 23,049 certified Kura bytes. A separate comparison covers 123 authenticated output and FASTPQ policy combinations, including 61 refusals. Lean checked all five obligations for exact reservation arithmetic. [Live builder comparison](../tools/application_queue/live.py) [Policy differential](../libraries/iroha_data_model/conformance/fastpq_capacity/compare.py)

A second Global currency can now move independently of the network fee currency. The checked peer built the result and certified the complete Rust World at heights two through four, including creation and removal of business holdings and two successive restarts. At height three an overdrawn transfer produced the native `InstructionFailed(Math(NotEnoughQuantity))` result and paid 183 units in the fee currency. The following transfer succeeded in the same block and paid its own fee. Both implementations computed `7f79c873fd15cd485f618a146059d25fcbc86786bb3a906157eb81f091976c29` for that block. Makoto refused substituted fee definitions and asset incarnations on initial execution and recovery. [Separate-currency comparison](../tools/check_separate_assets.py)

## First-release interoperability checks

On 8 December 2026 the checked observer build passed all 652 native comparisons using the 76 library revisions and source digests in `libraries/sources.toml`. Offline replay used the three-block first-release fixture in Rust revision `f852713cfd6939f2358b1f01ffc2a8550804ef40`. Makoto and Rust’s `SumeragiFinalityVerifier` agreed on both successor receipts and the accepted prefix when either successor was truncated or height 3 appeared in position 2. The exported height-2 checkpoint matched Rust’s core hash, execution result and Iroha header hash. The peer resumed from it and reproduced the height-3 receipt. [Offline replay check](../tools/check_first_release_replay.py)

The stock Rust Kura writer and Makoto shadow follower also agreed at heights 1–3. The follower rejected 20 invalid histories and ignored an unpublished tail. The peer recovered both certified payloads across disconnect, catch-up and offline restart using the Rust loopback adapter. [Shadow comparison](../../iroha/tests/interop/makoto/check_shadow.py) · [Peer comparison](../../iroha/tests/interop/makoto/check_peer.py)

Five Rust-generated committee histories cover replacement with four or seven seats, contraction to four, a full 4→7→4 rotation, and retention of the incumbent four. The pinned peer matched all 18 Rust receipts through both archived sync responses and executed block wires. The candidate peer matched all 18 from the executed wires. With the final wire truncated, both builds stopped at the last complete receipt in every history. These fixtures have Rust-signed certificates and availability manifests with synthetic execution roots and beacon outputs. [Epoch comparison](../../iroha/tests/interop/makoto/check_epoch_boundary.py)

The following signed revisions were tested together in a checked build. All 655 peer and 415 shadow tests and examples agreed between native execution and the interpreter.

| Candidate | Rust comparison |
| --- | --- |
| `iroha_data_model` `f331977`, proof `dcdb84e` | Streamed compact payloads check the width of creation time and the optional, nonzero encodings of TTL and nonce. Both implementations accepted 13 payloads and rejected 25. Lean checked all six obligations for the representation of accepted optional integers. Executable, fee, metadata and attachment decoding remain partial. |
| `ivm` `7a3c78b` | Baseline EXIT and ABORT agree with Rust for retirement and gas at the funding boundary. A signed contract that exits before the protected return produces no public Unit result, even if its guest stores initialized the result word. The comparison covers 56 standalone termination cases and 57 signed-entry cases and controls. |
| Node `701452b` and `iroha_data_model` `53d359b` (includes the timing proof) | Ordinary Log instructions can appear alone or alongside transfer, mint and burn. Ten stock Rust-signed proposals exercise wire encoding, metered gas and fee receipts. Rust's native instruction handlers provide the balance and rollback results for the supported operations. Rust accepts the domain-registration control while the peer stops at the boundary of its supported instructions. Another 548 asset-instruction checks matched Rust. [Log comparison](../tools/check_log_replay.py) |

The cumulative data-model candidate is `d54b71e`. It includes the package formatting in `09109a2` and the corrected Rust fixture command. All 42 source files pass the formatter and all 372 native checks match the interpreter. Formatting preserved all 8,048 proof obligation IDs and goal digests. The six timing goals above were the scope of the proof run.

To repeat the Log comparison, check out the listed library candidates, set `MAKOTO_BLST_PREFIX` for the checked build, and pass the path to the sibling Rust checkout’s built `libiroha_core-*.rlib`.

```sh
python3 tools/check_log_replay.py --rust-core-lib "$RUST_CORE_RLIB"
```

The comparison also led to two protocol specification corrections on Rust branch `makoto-spec-parity`. Numeric syscall instruction words differ between baseline v1 and C10. The 29-test Rust numeric syscall suite passed, including the new comparison across both profiles (`69409f4c8e`). An ordinary Log preserves State. Its reserved deferred retail assessment form can consume its authenticated pending marker once. Rust's executor and the Lean model both implement that distinction (`09d04e5903`). [Lean Log model](../../iroha/formal/lean/Iroha/Isi/Kernel.lean)

Rust's fixture generator requires both `test-fixtures` and `transparent_api`. The corrected Cargo manifest and invocation expose that requirement. The epoch checker now exercises executed wires and the acceptance of the incumbent quorum under a signed retention decision.

### Direct permissions and genesis

Rust revision `52ca0c4753` makes account permission sets sparse. Its previous storage API reported a first insertion as an existing permission, and revoking the last grant left a committed empty row. A grant followed by its revocation on an otherwise empty World now restores the original root, `86f4b3d2da93d7f9af468522e975fde53699496d8cec48fc8fce5e7b55bd4e53`. The Rust storage and instruction tests cover first insertion, duplication, partial and final revocation, and a missing permission. The Lean registry models prior membership and deletion of the last row.

Makoto and Rust independently executed seven certified blocks from H2 through H8 covering grants, revocations, attempted foreign grants, duplicate and missing permissions, and rollback. The first grant produced World root `722cd57c98f9a43bf48c311cabfe195a7df181663d24c4acc46642dacfef092b`. The last revocation at H4 produced `336387f48e93d944188b1b8481f0d2e78e1c3b71408f9fc3cc42c7242ccb8a39`. The peer refused the certificate for Rust's previous empty-row result at H4 and preserved its local archive. On a second four-block chain, two accounts signed thirteen transactions. A grant allowed the recipient’s next signed metadata write in the same block, and a revoke denied the next write. Partial revocation preserved an unrelated permission. Both comparisons checked every closing World, consensus result and certified block byte. [Permission and delegation differential](../tools/check_separate_assets.py)

The cold ledger reconstructs the complete canonical H1 World from the signed genesis. Three ordinary deployments matched byte for byte, including 831 entries (82,812 bytes) in the shared-asset deployment and 834 entries (83,103 bytes) in the separate-asset deployment. With the opening snapshot, schedule and application originals removed, Makoto published the stock H2 and reopened its State for H3. Re-rooting any of 34 altered Worlds still failed. The signed-clock NPoS genesis also matched all 82,355 bytes, with root `807d4b7714294519c2b71a23f34922e9e3a45db35ba06c42dface7d6e60d481b`. [Cold-start comparison](../tools/check_genesis_ledger.py)

Seven certified blocks exercised 18 transactions from two independent signers. Rust and Makoto agreed on the full closing World, result and stored block at every height. A transfer grant can bind one holding or every holder of a definition. The fee burn and authority digest use the signer, while the quantity debit and transfer delta use the source holder. A grantee could pass on its exact token and withdraw it. A later attempt after withdrawal produced the same committed refusal. The scope proof and 7,860 differential token and set cases cover both address discriminators. [Delegated transfer comparison](../tools/check_separate_assets.py)

Six further blocks alternated the working currency among three registered definitions. Makoto reopened previously used holdings, compared all six full roots, and refused 12 independently altered retained definitions, balances and incarnations. In three additional blocks, transactions interleaved quantities, permission changes, metadata and logs. Both implementations rolled back every provisional business write on a late refusal and retained the measured fee. [Currency and ordered instruction comparisons](../tools/check_separate_assets.py)

Six more blocks settled several currencies in a single ordered transaction, including rollback during fee settlement. Five blocks exercised transfers back to the same holding. A full self-transfer from 950 units must record the intermediate zero balance before crediting 950. Looking only at the final balance would lose the transfer evidence. Zero, absent-source and overdrawn transfers have distinct outcomes. The complete Worlds, consensus results and Kura bytes matched the certified Rust blocks. [Multi-currency and self-transfer comparisons](../tools/check_separate_assets.py)

### Inherited permissions and membership

Starting from signed genesis, Makoto reconstructed all 83,562 bytes of the role deployment’s World. Sixteen certified blocks then matched the complete Rust Worlds, result roots and Kura wires through H17. The H17 result was `aea86217ba99e64755dd7bd58909ababb943754397475345724ddde06cb98d95`. Rust revisions `e561f3d05e`, `c72d36a65b`, `d33995611a` and `d931bd68ff` generate these cases with `--ledger-roles`. Run the [ledger comparison](../tools/check_separate_assets.py) with the same flag.

A signer can inherit the right to mint, transfer or edit metadata. Removing a direct grant preserves any independent role grant. Membership changes take effect within the transaction and roll back on a later refusal. A successful grant followed by revocation emits both events and leaves the assignment table unchanged. Duplicate grants, missing assignments and nonmember requests have distinct committed rejections. Eight substitutions of retained role data, including an omitted member, a duplicate replacing another member and the former epoch of a reissued permission, prevented publication.

H13 through H17 amend a role that has members. `Grant<Permission, Role>` stamps the new permission with the block height, and every other permission keeps its original epoch. A member used the new permission later in the same block. A second revocation inside one transaction rolled back the first, and the member kept the permission. Revoking and reissuing the permission at H15 moved its epoch from 13 to 15, although the permission set ended unchanged. After the permission was removed at H16, the member’s next write was refused. An authority outside the destination role, and a member without authority over the token, each receive a distinct committed rejection. When that change landed, Lean replayed all 284 stored obligations of the core package, including 26 for the amendment decision, the retained epoch and the statement slot.

The role comparison caught a difference after the World, event tree and executed wire already agreed. Every FASTPQ source statement must bind the permission projection of the **whole role table**. This hashes bare role IDs and permissions, sorted with their grant epochs. World table keys use an additional domain and length. The comparison opens this projection in all 50 Rust statements. Its digest is `51b31eeda59ffdca3ef8b454cf3e6c4b3f3e244b758afcb2a374fe37974c311d` through H12 and again from H16. It is `f153c9e16d5fc51c9a176eab90f360080453b00daaa341e87a63270735b75663` at H13 and H14, and `5e185f65383fcb78bef2df321db01d328fdcbe0a5d7813d4e1483297d7982d11` at H15. Rust binds the table **as it stands when the block closes**, so a transaction that ran before an amendment in the same block still commits the amended table. Makoto therefore holds each transaction’s statement until the last transaction has executed. A unit test of that holding area caught a Makoto fault before it reached a block. A transaction with 256 or more effects overflowed the byte conversion of its effect count, which stops a checked build. The count is now written one byte at a time, and the test covers 16,909,060 effects.

Direct grants and account assignments have separate World rows. The current profile supports membership changes and permission amendments for roles made up of supported delegable tokens.

Roles can also be registered and unregistered after genesis. A second chain of eleven certified blocks, H2 through H12, matched the complete Rust Worlds, result roots and Kura wires, ending at `32d27b16a52fc5812d5b2a5719591b03597f2558bd02d96f8a0c993a8478fc8d`. Rust revision `73a2fccf4a` generates it with `--role-lifecycle`, and the same flag runs the comparison. The cases cover creation with its errors, deletion rolled back by a later refusal, re-creation under a new incarnation, management inherited through a role and then removed, a missing owner, quantity seeds, removal of the last member and deletion of an unassigned role. Seven altered archives were refused before publication, among them a caller-supplied epoch, a changed member order, a previous incarnation and resurrected assignments. A holder cannot delegate `CanManageRoles` through a role. Rust rejects that even for a direct manager, and the first Makoto rule allowed it.

An independent review of the amendment change found three places where Makoto refuses a block that Rust commits. None of them commits a different World or root. They are open.

- Makoto decides authority over the token before it decides whether the signer holds the role. For a token outside the metadata and supply families it cannot decide, so it refuses the block. Rust checks possession first and commits rejection 150 for a non-member.
- The checked-transfers path evaluates an amendment against an empty role table and accepts a certified 150 without role evidence.
- A role holds at most 511 permissions, a retained entry at most 16 KiB, and the retained book, which roles share with balances, direct permissions and currencies, at most 32 KiB. Rust has no such limits. Reaching one refuses the block.

### Deployed contracts

The peer executes the first Universal deployment at height two. One transaction carries the three instructions and the signed manifest. The peer derives the address, the subject, the lifecycle record, the deployer nonce and the four events, and a restarted peer checks the retained registration against the parent World before the next call. The deployment and the restarted invocation matched the complete Rust Worlds, executed blocks and consensus preimages. Four altered retained originals were refused, as were twenty missing or changed call originals. Scalar calls match Rust at 168 gas and pointer-codec calls at 620. [Contract comparison](../tools/check_contract_state.py)

When the authority has no alias grant, the third instruction fails. Rust commits rejection 181, charges 576 gas over the three instructions and rolls back the registration writes and events, and Makoto now does the same. Makoto had required an empty direct permission set before it would establish the denial, while Rust's fixture retained an unrelated grant. Combining this stream with the role amendments exposed a second defect: an open-ended range test on rejection codes encoded 181 as a missing permission. The complete World still agreed, and only the executed block differed. The range is now bounded.

The profile is narrow. It needs a fresh ordinary owner, a supported scalar contract, empty contract tables and no protected namespace policy, and it declines permission scopes it cannot resolve.

In the IVM library, a contract's Boolean scalar writes and deletes are staged in an overlay and take effect only when the protected call returns. 287 signed write executions and 270 read executions matched Rust, and seven certified executions matched its decision, gas and scalar World delta: 632 gas for an insert or replacement, 702 for a clear, 162 for a rollback and 206 for a denied deletion in a reserved namespace. Makoto had omitted the underscore descendants of native-owned keys from that denial. **The peer does not publish these writes yet.** It refuses all three write fixtures, and the full-World agreement so far was reached only in a scratch copy with a test-only adapter.

### Retained NPoS epochs and threshold shares

From signed genesis the peer reproduces twenty certified publications, H2 through H21, of the NPoS fixture: complete Worlds, schedules and result preimages. Eight stale commit certificates and four mismatched originals were refused before publication. A cold peer opens the same history from its own archive, including both authenticated pulses and the retained boundary elections, and refuses a wrong key, cursor, key inventory, pulse history or stale boundary state. [Epoch comparison](../tools/epoch_execution/check.py)

As leader, the peer authors the mandatory controls and elections from the same verified history that followers check. With the four fixture owners installed at H1 and no later vote, leader record or lock preloaded, it produced the exact Rust proposal, CommitQC and Kura block at every height through H21. [Authoring comparison](../tools/epoch_execution/author.py)

The two mandatory pulses, at H9 and H19, are formed locally from public threshold shares. Each partial is checked against its proof before two verified shares are interpolated. All six signer pairs at each height gave the Rust pulse, as did a retry and the full set. A single share, a duplicate-only set, a wrong index and an altered response were refused. The BLS equations matched `blstrs` on 14 accepted and 11 refused inputs. Makoto had omitted the leading Global role byte when hashing to the curve, so it rejected genuine shares. [Pulse comparison](../tools/epoch_execution/pulses.py)

Every partial in these comparisons was signed by Rust. The node does not yet sign its own partial, deal or receive DKG shares, or rotate the threshold key, and the fixture exercises only retention with an empty eligible pool.

### Stored proofs after the merge

The streams above were developed apart and merged on 9 December 2026. Goal digests cover their surrounding module, so every stored proof was re-bound to the merged sources and replayed. Lean accepted all 470 library obligations: 339 in `iroha_core`, 63 in `iroha_data_model`, 55 in `blst` and 13 in `iroha_executor_data_model`. It also accepted the 85 obligations of the peer's pure deployment module and the 15 of the IVM scalar overlay. The peer's entry points perform host I/O and remain outside these proofs.

### Finite issuance

The Makoto proof requires every finite allowance to be positive and representable as a 32-bit count. The Rust constructor enforced that rule, but binary decoding and direct JSON decoding of the token admitted zero. Consuming the invalid allowance then succeeded once. The corrected Rust type stores a nonzero count. Both decoders reject zero and retain the valid wire representation. Nine targeted Rust tests and 7,239 cross-implementation cases passed. [Allowance comparison](../libraries/iroha_core/conformance/mint_budget/compare.py) and [Makoto specification](../libraries/iroha_core/src/mint_budget.spec.mkt)

Five certified blocks exercised failed fee settlement, a late instruction refusal, the final permitted mint, a burn restoring the original supply, and attempted issuance after exhaustion. Makoto preserved the changed policy even when the total returned to its initial value. Each closing World, consensus result and stored block matched Rust both before and after the decoder correction. The final result was `26a5418681a640d6d735d56233df8a9f34a384048cc5da53742c848c7e63b4c1`. The integrated core revision `6cee8e9` replayed all 246 stored proof obligations, including 77 for the allowance transition and positive count conversion. [Certified comparison](../tools/check_separate_assets.py)

### Authenticated service and voting

The stock nonvoting Rust observer and Makoto established eight authenticated SoraNet sessions in the H2 fallback and H3 view-zero rounds. They recovered across restarts. The four nonempty synchronization responses matched the stock certified block and Makoto’s durable publication. The peer also returned eight empty responses and rejected four independently authenticated control messages. [SoraNet observer comparison](../tools/consensus_relay/check_observer.py)

The long-running Makoto service also recovered the H2 and H3 originals from a stock Rust observer over encrypted connections. The comparison covered a successor arriving before publication, missing rows reconstructed from parity, restart, two authenticated refusals and three invalid local startup states. [Service comparison](../tools/consensus_relay/check_service.py)

### Independent instruction execution and World roots

The validator-development branch uses the signed core candidate `d43e1cb`. The peer authenticates a complete predecessor World and computes asset and supply writes, including direct fees and transaction rollback. It can publish the complete canonical successor snapshot. Nine Rust instruction-handler cases agreed on transaction decisions, all 25 changed row pairs, full roots and snapshot bytes. The Rust harness uses metered signed proposals. Its instruction-phase root omits block scheduling. The reference examples are in Rust candidate `a34879124f`, based on `f852713cfd`. [End-to-end comparison](../tools/check_instruction_world.py)

The core comparison applies 14 accepted and 18 rejected World updates against the stock Rust decoder, accumulator and canonical encoder. The proofs cover addition and removal of a contribution modulo 65536 and preservation of the caller’s published output on materialization refusal. [Core comparison and proof commands](../libraries/iroha_core/conformance/world_updates/README.md)

The retained-schedule candidate `9bd1df4` and transaction-admission candidate `7dcd94e` add block-local duplicate and timing checks and the ordinary consensus schedule transition. On the real in-process Rust chain at `4775d9d82f`, the Makoto peer derived the following World roots and full snapshot bytes from the proposal and the parent cut. The second invocation used the World snapshot emitted by the first. Each invocation still received the corresponding authenticated typed originals.

| Height | Signed transactions | Certified and applied World root |
| --- | --- | --- |
| 2 | Accepted transfer | `53f0e405e7a59f334bf312fb72314599ba83691b9fa105ae53f9df24f02edd1b` |
| 3 | Accepted transfer, rejected burn with retained fee | `fb107bb655def69c68169f2345c2b875769850335916c140c10273c0195b537f` |
| 4 | Rejected transfer with retained fee, accepted Log | `91d4b749271105fcaa9c0be86eeab805c3cd4eb0436bac15e1d4c52504b15323` |

Both heights changed two asset holdings, the asset definition and the schedule singleton. Rust’s cold reconstruction after publication matched its certified execution cut at both heights. The separate schedule comparison preserved three different lagged parameter values against Rust’s validated `ConsensusSchedule::advanced` transition. [Certified comparison](../tools/check_certified_world.py)

The peer’s `execute-block` path reproduced both ordered event commitments and the stock transaction-membership frontier. Height two emitted six events; height three emitted eight. A separate process executed height three with only its signed proposal, the parent header carrier and Makoto’s atomically published height-two state file. It reauthenticated the stored typed originals against the trusted roots. The comparison also refused a substituted membership root and a locally modified holding in a well-framed state file. Both invocations also matched the transaction input and output roots from the certified execution. The height-three output commits the typed reason for the refused burn and the fee the ledger retained. The peer also produced every byte of the canonical pre-certificate executed blocks (2,250 and 3,748 bytes). It recovered the second from its own height-two execution state and checked the archived first result against the parent carrier. The core, crypto and data-model candidates for these runs are `91ad3de`, `7da4f0c` and `a30215c`.

The peer also reconstructed each complete Sumeragi execution-result preimage. It authenticated the primary lane against the signed Nexus/AMX genesis parameters, derived all five witness writes from execution, and included the native-lane value and all 256 sparse Merkle siblings. The comparison checked each original byte against the stock certificate and checked the raw SHA-256 consensus result separately. Restart rejected a CRC-correct substitution in the archived result preimage.

| Height | Result preimage bytes | Sumeragi execution result |
| --- | ---: | --- |
| 2 | 10,463 | `286aaa5420e027ea4e1cfef298c3883cea6955059cfbd7094aad810048f8c262` |
| 3 | 10,463 | `ff0829cbc0965fd4cbcab64cf84c94e3e02f045700e9fdcb3e531eafb406fc59` |
| 4 | 10,463 | `87a19667893d78411534253aad3c00e386f677d8852ad5c6377374c3ece227e1` |

At height four the provisional transfer left too little for its fee. Both implementations rolled it back, charged 183 against the opening balance, and charged 18 for the following Log. The five events, empty transfer transcript map and complete 3,033-byte executed block agreed. The result is ready before a committee certificate exists. [Certified comparison](../tools/check_certified_world.py)

The peer also consumes the original signed round proposal at Global height two and view zero. It derives the leader and committee from the genesis World and retained schedule, verifies the leader signature, authenticates the RS16 availability table, and executes the available payload. Rust’s fresh proposal had leader seat 2. The peer matched its block hash, World and execution result. The comparison refused a signature from a different installed validator, a corrupted signature, availability from a different proposer, a substituted application block, a changed predecessor World root and a changed genesis execution result. [Fresh proposal comparison](../tools/check_initial_round.py)

The signed node change `7b0e170` finalizes height two from its original proposal and a CommitQC over the locally computed result. Three independent installed seats produced the Prepare and Commit votes on the custody candidate `89bac82`. Both aggregates and the 14,290-byte certified Kura block matched Rust. Restart after publishing State and before publishing the block completed the original cut. An existing conflicting file was preserved. [Vote comparison](../tools/check_round_votes.py) · [Storage comparison](../tools/check_round_finalization.py)

The next elected leader proposed an application carrying that height-two certificate. Although the ordinary transfer and rejected burn gave the same height-three World as the earlier replay, the signed application referenced a different certified parent. Rust and Makoto both computed consensus result `1edac350c9588f93bee6068aa415ad68dee36887ab4712986aeaa58bb1f16d59`. The peer recovered the transaction-membership frontier from certified intent hashes, matched all eight events, the complete result preimage, and all 15,788 bytes of the certified height-three block. It refused independently altered membership data and a certificate from the previous height. [Successor execution comparison](../tools/check_successor_execution.py)

The same store then processed the next three elected proposals. The whole Kura blocks matched at H4 (15,073 bytes), H5 (14,675 bytes) and H6 (13,882 bytes). The H4 comparison exposed a Makoto restart bug. Inserting the H3 intents in wire order or sorted order gave the same membership root but different immutable arena bytes. Recovery now verifies the entrypoint Merkle root in wire order, then uses the same sorted order as live admission to rebuild the local membership records. The comparison removes an intermediate certified block, mutates retained membership fields and retries every successful publication. The fresh Rust membership reference reads all six certified Kura blocks. [Continuous execution comparison](../tools/check_successor_execution.py)

Rust and Makoto produced byte-identical Sumeragi network frames for six votes and both corresponding certificates. The normal validator commands counted network votes, durably installed a network PrepareQC, and published the original Kura bytes using a network CommitQC. The comparison verifies message kind, truncated framing, duplicate voters and phase separation. [Consensus network frame comparison](../tools/round_wire/check.py)

### Supply, custody and fallback rounds

At five consecutive heights Makoto independently derived the same complete World, Sumeragi execution result and Kura bytes as Rust for ordinary Global mint and burn. H2 minted 40 to a different account. H4 removed an exhausted holding, H5 recreated it, and H6 retained the 153-unit fee after an overdrawn burn. A second five-height run used the fee currency for the business operation. It reproduced the H4 rollback when the successful business debit left too little for the fee and removed the payer’s holding at H6 when the two debits exhausted it exactly. Ten kernel-checked obligations cover atomic failure and ordinal advancement when appending each physical effect. [Reproducible supply comparison](../tools/check_separate_assets.py)

Twelve further certified blocks tested account-specific grants, definition-wide grants, and an authority with neither grant. Both implementations returned the same typed mint and burn refusals, charged the same fees, and rejected a substituted permission set on restart.

Four local Makoto seats advanced an idle H2 round into view one. The first two timed out independently. The other two joined on receipt of signed reports. Rust and Makoto both withheld the idle report at 7,199 ms and released it at 7,200 ms. The elected leader’s proposal, six votes, prepare and commit certificates and all 14,348 Kura bytes matched Rust. The authenticated session also restored the first quorum across disconnects and published the certified block before responding. [Idle deadline comparison](../tools/commit_recovery/check_idle_deadline.py) · [Session recovery comparison](../tools/consensus_relay/check_session.py)

A signed contract using `SYSVAR_CONTRACT_SUBJECT` consumed 166 gas. Rust’s WSV host rejected it when funded with exactly 166 because the syscall reservation exceeded the charge. After Rust fix `c3b822ca70`, the WSV host, production CoreHost and Makoto all accepted 166 and rejected 165. The correction concerns the WSV host’s reservation. [Makoto IVM source](../libraries/ivm)

## Performance

The target is a Makoto node that is faster than the Rust node on the same hardware. The method is in [AGENTS.md](../AGENTS.md#performance). All rows were measured on an Apple M4 Max with 16 cores. The host was heavily shared on 5 December 2026, so the load average is given, CPU medians are primary and elapsed times are not comparable between rows.

- **Measured** rows were measured on 5 December 2026 with 30 or more alternating samples.
- **Candidate** marks signed library commits that are not yet published or pinned in `libraries/sources.toml`, built with a revision of the performance compiler (`node/perf`; the replay rows used the merged node compiler `node/next` `44feca8`, the performance kernels plus `Vec<T>`, and its successor `a34c247`, which adds enums with payloads, arrays and structs of structs and inline word access). The node builds from the pins and the observer compiler until both move. The node passes its 650 native checks with `633b00e` unchanged, and the peer its 755 with `a34c247` and with the observer compiler. The same peer sources give the same Core program on `44feca8` and `a34c247`.
- Rows citing `.agents/verify/SCOREBOARD.md` were measured by the coordinator; the section is named in the row.
- **Reported** rows come from a library stream's report and have not been measured again.
- **Carried over** rows come from the build records under `../iroha/dist/makoto-*`.

A ratio above 1 means Makoto is slower.

| Operation | Rust | Makoto | Makoto ÷ Rust | State |
| --- | ---: | ---: | ---: | --- |
| Block replay from genesis, 192 certified blocks across 4→7→4 committee changes, node as pinned | 2.47 s | 39.7 s | 16 | Equal work since node commit `6d90cdc`, against the Rust `--release` exporter. Both sides accept a block only if its signed payload-availability evidence holds: the canonical availability frame, the proposal length and hash, the proposer's signature over the manifest statement and over each RS16 row, each signature's subgroup membership, RS16 re-encoding and every row hash. `tools/tamper_replay.py` gives both sides 15 single faults at 7 heights; both reject all 105 stores at the faulty height, and before the check the peer accepted 77 of them. **Slower.** Three runs outside the rotation at load 490–950, not 30 rounds: 37.5, 39.7 and 40.7 s, 513.9 G instructions against 24.0 G; receipts equal Rust's. Rust is the median of an earlier 30-round run at load median 814, 2.47 s [2.28, 2.66]. The pinned `blst` verifies the seven signatures of a block one by one with its earlier field arithmetic, so this row moves with the pins. Without the check the pinned node took 2.71 s against 1.21 s at load 14–23, which was not equal work. |
| The same replay, candidate libraries and performance compiler, node `10e5aa3` | 2.09 s | 0.79 s | 0.38 | Measured, candidate, equal work (SCOREBOARD, "Equal-work replay and BLS after the availability and BLS streams"): node `10e5aa3`, `blst` `57b81f3`, `iroha_sumeragi` `bd215d6`, compiler `44feca8`; 30 rotating rounds at load 490–700 and again at load 33–81, per-round ratio 0.38 [0.37, 0.39] in both, Makoto below Rust in 30 of 30 rounds each time; 23.85 G instructions against 10.22 G; receipts equal Rust's. CPU medians at load 490–700: Rust 2.09 s [2.05, 2.20], Makoto 0.79 s [0.75, 0.86]. **Faster.** The peer verifies the seven availability signatures of a block in one pairing product (`bls_min_pk::verify_same_key`) and the commit certificate on its own. The same peer built with the observer compiler: 0.99 [0.96, 1.01], 29.95 G instructions: level. CPU seconds move with the host load (Rust took 1.21 s for the same instructions at load 14–23), so compare ratios and instructions between rows. |
| The same replay, commit certificate in the availability product and up to 64 blocks in one product | 2.43 s | 0.54 s | 0.22 | Measured, candidate, equal work: `tools/bench_replay.py`, 30 rotating rounds at load 48–94 (median 73), every run's 192 receipts equal Rust's; the peer of this commit on `blst` `2fafedc` and `iroha_sumeragi` `769c74f`, compiler `a34c247`. **Faster.** CPU medians with quartiles: Rust 2.43 s [2.36, 2.51], 23.91 G instructions, 5.54 G cycles; Makoto 0.54 s [0.52, 0.56], 5.94 G instructions, 1.21 G cycles. Per-round ratio 0.22 [0.22, 0.23] in CPU and 0.22 [0.21, 0.22] in cycles; Makoto below Rust in 30 of 30 rounds. The same peer on the observer compiler: 0.58 [0.56, 0.60], 17.80 G instructions, below Rust in 30 of 30 rounds. The node `d67a085` peer in the same rounds: 0.38 [0.38, 0.39]. Tampered stores (`tools/tamper_replay.py`, the 15 cases above and `certificate-cancel`, at 7 heights): Rust rejects 112 of 112 at the faulty height, and the peer gives the same verdict at the same height with the same receipts before it on both compilers (113 stores with the control, 0 disagreements). Steps in the next section. |
| BLS certificate verification, one certificate, 4 / 7 / 10 / 31 seats | 2.45 / 2.43 / 2.45 / 2.45 M cycles | 2.20 / 2.22 / 2.22 / 2.21 M cycles | 0.90–0.91 | Measured, candidate (SCOREBOARD, "Equal-work replay and BLS…"), cold single certificate at load 40, `blst` `57b81f3` + `iroha_sumeragi` `bd215d6`, compiler `44feca8`. Warm, 16 per request, at load 38–40: Rust 2.43–2.54, Makoto 2.12–2.22 M cycles, 0.86–0.87. Medians over samples with at least 90% of their cycles on performance cores. The pinned library took 22.3–23.3 ms. |
| Certificate formation, 24 certificates from verified votes per round | 410.0 ms, 0.999 G cycles | 130.0 ms, 0.319 G cycles | 0.32 | Measured, candidate (same section), load 523–702: cycles 0.32 [0.31, 0.34], CPU 0.31 [0.29, 0.35]. **Faster.** Before the BLS stream (`blst` `8623ef2`): 1.85. |
| Certificate batches for block sync, 1 / 2 / 8 / 32 / 128 certificates | — | — | 0.89 / 0.81 / 0.69 / 0.65 / 0.64 | Measured, candidate (same section), cycles per round at load 36–38; on one core 0.92 / 0.85 / 0.61 / 0.53 / 0.50. **Faster** from 2 certificates. |
INTAKEROW
| PIPA-R verification, degree 13 | 0.184 s | 0.204 s | 1.11 | Measured, candidate, load 222–245. Elapsed 0.931 s against 0.165 s: the Makoto verifier is single-threaded. The pinned library took 4.197 s (carried over). |
| Ed25519 verification | 45 µs | 39 µs | 0.88 / 0.91 | Measured, candidate (SCOREBOARD, "Merged compiler `node/next` `44feca8`"): `curve25519_dalek` `de0dedd`, `ed25519_dalek` `3dc9529`, two runs of 30 rounds at load about 420, against the node's Rust verifier. The Rust and Makoto columns of the signature rows are the minimum CPU per operation; the ratios are per-round medians of each run. Admission alone 0.93 / 0.93 (Makoto 13.4 µs, Rust 14.7 µs). The pinned library took 836 µs. |
| Ed25519 batch verification, per signature, 16 / 64 signatures | 30 / 28 µs | 18 / 18 µs | 0.60 / 0.69 at 16, 0.65–0.69 / 0.67–0.68 at 64 | Measured, candidate (same section). **Faster.** |
| Ed25519 signing from a seed | 14.2 µs | 17.0 µs | 1.49 / 1.20 | Measured, candidate (same section). **Slower.** Rust signs with Graviola's assembly. |
| Ed25519 signing with an expanded key | 6.7 µs | 9.1 µs | 1.40 / 1.41 | Measured, candidate (same section). **Slower.** |
| X25519 | 34 µs | 26 µs | 0.77 / 0.76 | Measured, candidate (same section). **Faster.** |
| secp256k1 verification | 50 µs | 45 µs | 0.91 / 0.87 | Measured, candidate (same section). |
| SM2 verification | 176 µs | 83 µs | 0.46 / 0.47 | Measured, candidate (same section). **Faster.** |
| Signed transaction frame check: header, schema hash and CRC64 of 618 bytes | 28.4 ns | 34.0 ns | 1.19 | Measured, current heads (SCOREBOARD, "Signed transfer and frame check, current heads"): compiler `a34c247`, load 53, 30 pairs, 1.19 [1.17, 1.22]; 1.22 / 1.26 with `44feca8`. **Slower.** The verification of the whole signed transfer is not compared, because the two sides do different work (Transaction authentication above). |
| Argon2id, 64 MiB | 0.0911 s | 0.0824 s | 0.90 | Reported, candidate. The pinned library took 0.248 s against 0.127 s (carried over). |
| BLAKE2b-256, 16 MiB | 0.0233 s | 0.0240 s | 1.03 | Reported, candidate. |
| SHA-256, 64 B / 4 KiB / 16 MiB | — | — | 0.88 [0.77, 0.95] / 0.99 [0.93, 1.08] / 1.00 [0.94, 1.04] | Measured, candidate (SCOREBOARD, "Merged compiler `node/next` `44feca8`"), 30 trials, load 270–380. The hash ratios are the scoreboard's per-trial Rust ÷ Makoto medians and quartiles, inverted. |
| SHA3-256, 64 B / 4 KiB / 16 MiB | — | — | 0.86 [0.78, 0.93] / 0.96 [0.85, 1.02] / 0.96 [0.93, 1.00] | Measured, candidate (same section). |
| BLAKE3, 64 B / 4 KiB / 16 MiB | — | — | 0.93 [0.87, 0.97] / 0.99 [0.95, 1.02] / 0.76 [0.72, 0.80] | Measured, candidate (same section). **Faster** at 16 MiB. |
| IVM register proofs, dense ×127 / sparse ×572 | 888 / 896 µs, 3,495 / 3,535 µs | 439 / 455 µs, 1,405 / 1,413 µs | 0.49 / 0.51, 0.40 / 0.40 | Measured, candidate (same section), CPU µs per pass, two runs of 30 alternating samples. **Faster.** |
| IVM full memory proofs ×128 | 5,118 / 4,675 µs | 4,378 / 3,978 µs | 0.86 / 0.85 | Measured, candidate (same section). **Faster**; 10–15% slower on the older performance build. |
| Norito frame open, 16 B / 256 B | 20.42 / 30.69 ns | 13.57 / 23.27 ns | 0.68 / 0.77 | Measured, candidate, with the compiler change `node/codec-inline` `3a7c5ab` (`.agents/perf-codec-4/timing/coord-nextinline.txt`): 60 rounds, load about 773–785, ASCII 0.68 [0.67, 0.74] and 0.77 [0.74, 0.85], multilingual 0.69 and 0.76. **Faster.** Without the change level: 1.03–1.04 at 16 B and 0.98–0.99 at 256 B (SCOREBOARD, "Norito readers"). |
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

Two later changes remove the product per block. First the commit certificate joins the availability product (`bls_min_pk::verify_certified_rows`): three pairs, e(PK_seat, clear(Σ r_i Q_i)) · e(APK, H_c) = e(g1, Σ r_i s_i + s_c), with row weights from a transcript that covers the roster, every row and the certificate's signers, digest and signature, so that a row offset cannot be cancelled against the certificate signature (the `certificate-cancel` case of `tools/tamper_replay.py` builds exactly that forgery; both sides reject it, and a build whose transcript leaves out the certificate accepts it). Then the replay queues the blocks of an epoch (at most 64) and decides them in one product (`bls_min_pk::decide_certified`): fresh weights for every statement and certificate from a root over all block transcripts, one pair per proposing seat and per distinct signer bitmap, and the exact per-block decision for every block when the product fails. Receipts are printed only after the decision, so the output and the first rejected height equal those of the per-block replay. Profile of that replay (the build of the last row of the step table below, the same algorithm as the committed `blst` `2fafedc` and `iroha_sumeragi` `769c74f`; compiler `44feca8`, 30 runs, 18,999 samples), with the cycles of that row:

| Work per block, Makoto after both changes | Share of the replay | M cycles |
| --- | ---: | ---: |
| Whole replay | 100% | 6.2 |
| Availability signatures and commit certificates, one product per batch | 92.1% | 5.7 |
| of which the weighted sums of points | 35.9% | 2.2 |
| of which signature decoding with the subgroup checks (square roots 11.8%) | 26.8% | 1.7 |
| of which mapping the statements to the curve and clearing cofactors | 26.7% | 1.7 |
| of which the Miller loop and the final exponentiation | 3.5% | 0.2 |
| Committee keys and proofs of possession at epoch boundaries | 6.1% | 0.4 |
| Everything else: wire decoding, RS16 re-encoding and row hashes, executed outputs, receipts | 1.8% | 0.1 |

Rust spends 28.0 M cycles per block in the same bench (5.38 G cycles for 192 blocks), each signature and the certificate verified on its own. The replay steps, each measured against Rust `--release` in 30 rotating rounds (`tools/bench_replay.py`, every run's receipts equal Rust's; per-round CPU ratio, median [q1, q3]):

| Step | Makoto CPU s | Instructions G | Cycles G | Makoto ÷ Rust | Kept |
| --- | ---: | ---: | ---: | ---: | --- |
| Node `d67a085`: availability product per block, certificate on its own | 0.912 [0.873, 0.972] | 10.23 | 2.10 | 0.39 [0.39, 0.40] | baseline |
| Commit certificate in the availability product, proposer key from the admitted roster | 0.755 [0.725, 0.814] | 8.58 | 1.76 | 0.33 [0.32, 0.34] | yes |
| The stripe buffer allocated once per replay | 0.739 [0.706, 0.796] | 8.48 | 1.72 | 0.32 [0.31, 0.33] | yes |
| Up to 64 blocks in one product, exact per-block fallback | 0.521 [0.504, 0.544] | 5.94 | 1.20 | 0.22 [0.22, 0.23] | yes |

These four ran in the same 30 rounds against Rust 2.273 s [2.225, 2.496], 23.87 G instructions and 5.38 G cycles, at load 115–300 (median 267), compiler `44feca8`; every step was below Rust in 30 of 30 rounds. The committed form of the last step on `a34c247` is the replay row above (0.22). The same sources give the same Core program on `44feca8` and `a34c247`, and the batched replay retired 5.946 G instructions with `44feca8` and 5.907 G with `a34c247` in single runs.

The runtime checks are not a measurable cost: the same checked C with every fault branch removed ran in 5.05 s CPU against 4.98 s for the checked build (median of 10 alternating runs each at load about 220). Every compiler revision refuses release-mode C for a program with native host calls, so the node stays a checked build either way.

## Toolchain

The validator candidate builds with signed compiler revision `6249257`, installed under `.toolchain/target-observer`. It extends the observer compiler `2c550b8` with an atomic exchange of two installed files and a bounded Unix millisecond clock. The former preserves the existing safety record at every crash cut and the latter enforces the authenticated clock-drift bound before a fresh vote. The build instructions list the signed library revisions used by the validator candidate. [Build instructions](../README.md#build)

The following comparison used the observer compiler and pinned library sources. The newest compiler (`node/toolchain`, `db7bf12`, at `.toolchain/target`) verifies the whole linked program in every `check`, `build`, `run` and `test`, and refuses both packages. Measured on 4–5 December 2026 from the same pinned sources:

| Package | Result with the newest compiler | Needed |
| --- | --- | --- |
| `iroha3_peer` | Refused in 34 s with `U0006`: the obligation generator has no proof rule for the 22 external host operations the peer calls (`os_open`, `os_read`, `os_tls_connect`, `os_bls_sign` and others). No obligation is generated or attempted. | A compiler change: Ukehi call rules for each host operation. The peer's own open obligations can be counted only after that. |
| `iroha3_shadow` | Refused after 640 s with `K0208`: 1,282 of its 9,145 obligations open, reported as native proof limits or unsupported forms (`K0207`). One was in the package's own source and is fixed; 1,281 are in 26 libraries, led by `iroha_data_model` (370), `iroha_primitives` (214) and `iroha_core` (202). | 456 are assertions in the libraries' own `#[test]` functions, which the binary's linked program includes. The other 825 (447 overflow, 271 bounds, 107 among the rest) need contracts, loop invariants or proof scripts in the libraries, or the Lean fallback (`proof_profile = "saniwa/0.1"`), which has not been tried. |

The `iroha_pasta` head adds a `[generator]` manifest section that only the newest compiler reads; its Makoto sources equal the current pin. The pin can therefore move together with the compiler switch without changing code.

Every compiler revision here, the newest included, refuses release-mode C for a program with native host calls ("native host calls require checked execution"). The node is therefore a checked build: its runtime safety checks stay in place even where proofs exist.
