# Initial Prepare and Commit custody

Run from the node checkout with the candidate compiler, matching Rust workspace and built Rust core library. The first-Prepare writer uses the private compiler's atomic file exchange.

```sh
python3 tools/commit_recovery/compare.py --kamotsu "$KAMOTSU" --iroha "$IROHA" --core "$IROHA_CORE_RLIB"
```

The fixture installs four deterministic public test keys in the stock Rust FileRecordStore and supplies an explicitly advanced height-two record on each active key. Rust's PayloadAuthoring worker signs the availability table for the original payload. Its Core consumes the signed proposal, available body and fixture execution completion. For all four seats the comparison checks the complete initial, reserved or signed envelopes and original Prepare vote. The stale execution owner exercises the refusal immediately before first signing. The stage-zero standby seat remains in its initial state.

Makoto opens the configured record directory and checks the active store id from the independent installation registry. Every writer must participate in its signer.lock. The candidate reads the original proposal.body and the owner-private validator.key. Both inputs belong to the fixture's configured custody directory. The first-Prepare adapter requires an existing canonical safety record in that store. It reserves the authenticated worker's block and result, checks the first-signing admission and captures the successful signature before returning a vote. Each update syncs its staged file, exchanges two existing directory entries, then syncs the record directory. The canonical filename determines the active generation after restart. An authenticated retained signature can be retransmitted during a local-clock refusal.

The interruption check builds a temporary instrumented copy of the writer. That copy reports when it reaches one named file operation and waits. The harness kills its own child at that point and resumes with the ordinary binary. A separate stock FileRecordStore reader repeatedly opens and decodes the canonical record. The check covers empty, partially written and complete staged files, the atomic exchange, directory sync, cleanup, and the intervals before and after first signing. These are process-death tests on the host filesystem. Hardware power-loss behavior depends on the filesystem's durability guarantees.

Commit recovery uses Core restart with the stock active record, a successful local Prepare and matching retained PrepareQC. Both routed Commit messages are compared again after reopening the store. Controls cover timeout, missing lock, unsigned reservation, mismatched worker output, busy store, missing or incomplete files, and an unrelated installed scalar.

The test issuer is compiled only into the conformance driver. Production requires the opaque worker-owned execution and the node's independently populated proposal, membership and freshness gates. The first round below installs a Global height-two, view-zero lock. The successor round below advances installed voting custody to H3.

Run both safety models with Lean 4.30.0.

```sh
lean tools/commit_recovery/FirstPrepare.lean
lean tools/commit_recovery/Stage.lean
```

FirstPrepare.lean proves that a current-view reservation keeps its value and a released vote retains exactly its value and signature across subsequent crashes and restarts in the atomic-generation model. Stage.lean proves that a lock containing the local seat satisfies Rust's recovery-stage condition for every assignment and prior stage.

## Certified first round

Generate the durable Rust originals beside an existing fresh Global H2 capture, then run the native node. The generator reads the captured parent schedule and parameters, decodes the actual funded ProposalMessage, checks the exact availability/header against the original payload and feeds it through stock Core events. Its execution owner supplies the result previously produced by the independent certified worker.

```sh
python3 tools/commit_recovery/certified.py --iroha "$IROHA" --core "$IROHA_CORE_RLIB" --capture-dir "$FIXTURES" --output "$STOCK_CUSTODY"
python3 tools/commit_recovery/check_certified.py --peer "$PEER" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY"
python3 tools/commit_recovery/check_lock_crashes.py --kamotsu "$KAMOTSU" --peer "$PEER" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY"
lean tools/commit_recovery/CommitLock.lean
```

The output directory must start empty. Each seat has a stock installed record directory, a separate 16-byte store id and the original phase outputs when eligible. The leader's initial record retains its already-signed proposal. On this capture the eligible seats are 2, 1 and 3. Seat 0 abstains. Store copies let the peer update its own safety files while preserving the comparison originals.

For each eligible seat, use the original input directory, genesis checkpoint and trusted genesis World root with the active record directory and independently retained store id. Both local phases require the original verified execution. Prepare writes its own reservation and successful signature. Commit also requires the original authenticated PrepareQC and durably installs its lock before producing the vote. The leader preserves its original proposal signature across both phases. The output directory receives a canonical prepare.nrt or commit.nrt. Form-round collects authenticated individual shares and writes the matching canonical certificate.

```sh
iroha3_peer prepare-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR
iroha3_peer form-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT prepare OUTPUT_DIR VOTE_FILE...
iroha3_peer commit-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR PREPARE_QC
iroha3_peer form-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT commit OUTPUT_DIR VOTE_FILE...
```

The first-Commit process-death comparison interrupts the checked writer around each actual file barrier and immediately before publication, then restarts the regular peer. CommitLock.lean proves the persistence of the original authenticated lock and agreement of every released Commit in this single-slot transition model. These first-round transitions cover the initial set-A stage of the supported H2 worker.

## Starting a follower at genesis

The same Rust generator emits `genesis-seat-*` directories whose active records come directly from the operator’s H1 `FileRecordStore::install`. Each store has its independently pinned store id, an owner-private little-endian validator scalar and the original available proposal body. With the trusted genesis checkpoint and World root, run the same `prepare-round` command against an active follower’s installed directory. The first persisted H2 record reserves the exact authenticated block and result. The stock Core keeps the height transition in memory until that reservation. The active followers in this capture are seats 1 and 3. Both later consume the same PrepareQC and produce identical Commit bytes to the explicitly advanced H2 stores.

Seat 0 remains at H1 during the opening stage. The elected leader, seat 2, must retain the H2 record of its prior proposal signature before it can vote on its own proposal. A missing record, an occupied H1 slot, or a leader whose local record predates its published signature all leave custody untouched. Proposal authoring is a separate operation.

```sh
python3 tools/commit_recovery/check_genesis.py --kamotsu "$KAMOTSU" --peer "$PEER" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY"
```

The comparison checks all four store histories, including a missing signing key after follower reservation. It kills and restarts one follower at each of 14 first-signing barriers. FirstPrepare.lean also proves that advancing an authenticated fresh genesis installation to its first reservation emits no vote.

## Voting after the first local commit

Pass the signed initial proposal and trusted genesis inputs, the committed directory containing the parent wire and its R-named local State, and the complete H3 application input directory. The opening mask comes from the authenticated H2 CommitQC. In the four-seat stock fixture, H2 seats 1, 2 and 3 signed the commit. H3 starts in stage zero with seats 0, 1 and 3. Seat 0 can still have an untouched H1 installation. Seat 3 advances its durable H2 lock. Seat 1 already authored the H3 proposal and must recover its own signed H3 proposal record.

```sh
iroha3_peer prepare-next-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR NEXT_INPUT CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR
iroha3_peer form-next-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR NEXT_INPUT prepare OUTPUT_DIR VOTE_FILE...
iroha3_peer commit-next-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR NEXT_INPUT CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR PREPARE_QC
iroha3_peer form-next-round INPUT_DIR GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR NEXT_INPUT commit OUTPUT_DIR VOTE_FILE...
```

Each new H3 record includes the entire local H2 commit certificate. A retained H3 record authenticates its original parent certificate against the local parent value. A retained leader signature authenticates the attachments of that exact record. An active key that appears in the parent quorum must still have its successful matching H2 Prepare and durable H2 lock. The stock R3 classifier marks an older, checksummed H2 Prepare-only generation as past by height. The Makoto store additionally refuses this generation when the authenticated H2 quorum proves that the same key signed a later H2 Commit. The conformance driver checks this deliberate local recovery difference. Iroha’s Sumeragi specification §7.4, “Record provenance”, and invariant SR33 assume that a present file is the latest durable record for its instance and key. Backups exclude these files. The R3 rule advances beyond committed heights under that assumption. The Lean model in `formal/lean/Sumeragi/RestartSigning.lean` uses a summary of the actual durable prefix. Substituting an older checksummed generation falls outside this failure model. Process death at a durability barrier is covered by the separate crash tests. A prior-height request cannot overwrite an H3 record.

Generate the H3 reference from the certified execution capture, then run both heights through the normal peer. Supply an empty output directory to retain locally signed votes and certificates.

```sh
python3 tools/commit_recovery/certified.py --iroha "$IROHA" --core "$IROHA_CORE_RLIB" --capture-dir "$FIXTURES" --successor "$FIXTURES/fresh-height-3" --output "$STOCK_CUSTODY"
python3 tools/commit_recovery/check_successor.py --peer "$PEER" --kamotsu "$KAMOTSU" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY" --output "$LOCAL_OUTPUT"
lean tools/commit_recovery/HeightAdvance.lean
```

The stock Core restarts on its actual committed H2 header and certificate, consumes the fresh H3 proposal, dispatches execution and signs the independently derived H3 result. The comparison checks phase decisions, exact durable records, both complete aggregates, and reopening after process death. HeightAdvance.lean proves monotonic durable height and preservation of the selected value and parent throughout a same-height trace in the transition model.

Pass `--successor "$FIXTURES/fresh-height-4"` after the H3 successor argument to capture the next two stock voting phases as well. The H4 originals appear in `$STOCK_CUSTODY/height-4`.

## Recovering a previously inactive member

At H4 of the stock capture, the participating seats are 3, 0 and 2. Seat 2 last wrote a nonempty record as the H2 leader. It was outside the H3 opening quorum. The signer resolves that public key against each retained height’s actual committee, authenticates its old proposal, vote and lock, and checks for any later observable participation before advancing. A record that predates a later certified local proposal or a Commit signed by the same key refuses. The history walk must reach the worker’s exact local parent certificate. Reopening a current same-epoch slot verifies its own parent and signatures directly.

```sh
python3 tools/commit_recovery/check_heights.py --peer "$PEER" --kamotsu "$KAMOTSU" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY" --output "$LOCAL_OUTPUT"
```

To verify H2 through H6, append each certified successor in height order to the generator and retain all four local key stores throughout the native test. At every height the test compares the local Prepare and Commit votes, safety records, both aggregate certificates and the complete published Kura block with Rust.

```sh
python3 tools/commit_recovery/certified.py --iroha "$IROHA" --core "$IROHA_CORE_RLIB" --capture-dir "$FIXTURES" --successor "$FIXTURES/fresh-height-3" --successor "$FIXTURES/fresh-height-4" --successor "$FIXTURES/fresh-height-5" --successor "$FIXTURES/fresh-height-6" --output "$STOCK_CUSTODY"
python3 tools/commit_recovery/check_heights.py --peer "$PEER" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY" --through 6 --output "$LOCAL_OUTPUT"
```

The current execution worker admits continuous ordinary view-zero history within its authenticated genesis epoch. Certificate admission accepts distinct current and prior committees once a worker can authenticate both sides of a change.

## Authoring the first proposal at a height

The elected local key can author a fresh view-zero proposal directly from its existing installation. At H2 the original is the empty H1 record. Later rounds reuse the same store and authenticate its latest participation against the retained chain. The operator supplies the ordinary application in `PROPOSAL_DIR/block.nrt`. The worker authenticates the parent, executes the original application, selects the leader, constructs the RS16 row commitments and retains the complete candidate under a process-local capability. At first signing it rechecks the candidate creation time against the local clock.

```sh
iroha3_peer author-round GENESIS_INPUT GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR PROPOSAL_DIR CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR
python3 tools/commit_recovery/check_author.py --peer "$PEER" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY" --through 6
python3 tools/commit_recovery/check_author_crashes.py --kamotsu "$KAMOTSU" --peer "$PEER" --fixtures "$FIXTURES" --custody "$STOCK_CUSTODY"
lean tools/commit_recovery/Proposal.lean
```

The custody actor installs the original payload at `<SHA256(payload)>.body`, synchronizes it, then atomically reserves the exact block and parent certificate in the stock record. It signs the canonical manifest and rows, checks first-publication admission and signs the proposal. Before releasing the result it synchronizes the complete share table at `<block_hash>.rows` and the successful stock record. A process may stop at any of these boundaries. An unsigned reservation still needs fresh admission. A matching successful proposal may be recovered with the online key removed, including after the local Prepare and lock. Recovery verifies the stored manifest and row signatures over the same original payload and preserves every subsequent voting field.

The stock `Core` comparison drives both first-publication decisions from its own local build request, application control, real RS16 authoring and original application owner. The genuine rejection retains the unsigned reservation. Its successful branch supplies the two durable record generations, every availability signature and the complete published ProposalMessage for each height. The local check starts all four installed stores at genesis without a supplied successful leader slot. It follows every new proposal through Prepare, Commit and Kura publication. `Proposal.lean` proves that release requires a successful physical generation and that retries preserve its original value, signature and availability evidence in the modeled slot.

### First fallback view

An idle validator at H2 can originate the first view-zero timeout by running the following command. It checks the installed local key record and parent authority, then waits on its process-local monotonic clock. The active ready slot supplies the payload retry interval. At level zero the local defaults add 200 ms for building and 2,000 ms for a committee of fewer than ten, or 3,000 ms for a larger committee. An installed timeout instead waits for the first rebroadcast at 500 or 1,000 ms. A restart starts the elapsed time at zero. The signer releases the unchanged original only while the same height and record are still current. This command covers an idle genesis successor with an empty store record or its retained opening timeout.

```sh
iroha3_peer await-timeout GENESIS_INPUT GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR
```

At H2, `join-timeout` accepts at least f+1 distinct authenticated reports from other seats before quorum. The committed directory must still be at genesis. The local record must be its untouched installation or the same stock timed-out generation. The peer syncs the timeout record before signing. `form-timeout` combines exactly one quorum of distinct reports under the parent roster. It writes `timeout-cert.nrt`. `round-packet` wraps these votes and certificates for Rust. The join accepts both the typed vote and its original boxed network message.

The original admitted H2/view-one proposal binds the preceding no-high TimeoutCert, elected seat, availability and local execution. Preparing it preserves the timeout and the full justification. A signer named in the TimeoutCert must have retained its own timeout. The elected leader produces its own proposal with `author-round`. Supply the unsigned view-one Iroha application in `PROPOSAL_DIR/block.nrt` and the checked quorum evidence in `PROPOSAL_DIR/timeout-cert.nrt`. The worker derives the skipped keys and elected seat from this view. It reserves the complete justification before signing the proposal and retains it across a later Prepare and lock. A later Commit requires the exact signed local Prepare and the matching durable PrepareQC.

Generate the two sides of this offline comparison with the same stock capture and checked peer.

```sh
python3 tools/commit_recovery/view_one.py --iroha "$IROHA" --core "$CORE" --capture "$FALLBACK" --output "$STOCK"
python3 tools/commit_recovery/check_view_one.py --peer "$PEER" --capture "$FALLBACK" --stock "$STOCK"
python3 tools/commit_recovery/check_idle_deadline.py --kamotsu "$KAMOTSU" --capture "$FALLBACK" --stock "$STOCK"
lean tools/commit_recovery/IdleDeadline.lean
lean tools/commit_recovery/FirstTimeout.lean
```

The stock run emits local pacemaker timeouts from all four installations and independently repeats the f+1 peer-triggered transition. The Makoto check starts two independent local timers and feeds their original reports to the other two installations. It exercises peer-triggered joining, retries after key unavailability, exact boxed messages, quorum construction, first-publication admission, WAL restoration, member selection and final Kura publication. The elected leader's reservation, successful record, complete proposal, manifest and every availability share are compared to the Rust Core. The Lean models check the release threshold, retention of the selected certificate and vote/lock prerequisites.

### Full-State execution clock

Fresh ordinary rounds check CT1 before applying the proposal. The signed input floor and committed parent cadence take precedence. A validator whose wall clock is behind the governed allowance returns local retry status 75. The same proposal executes at equality. A first Prepare samples the clock again at its signing boundary. A previously signed local Prepare, a matching quorum of votes, or a certified Commit can supply the specific result for a replay. The independent reconstruction must produce that result before reporting or signing.

The following commands reproduce the stock State worker and physical Makoto comparisons. `$STOCK` is the fallback custody output from the current Rust generator. The comparison builds a temporary peer with separate injected execution and signing clocks. The installed peer uses its local clock.

```sh
cargo test --offline --locked -p iroha_core --lib --features dev-tools,iroha-core-tests -- sumeragi::executor::clock_tests::prepare_withheld_while_block_time_ahead --exact
cargo test --offline --locked -p iroha_core --lib --features dev-tools,iroha-core-tests -- sumeragi::executor::clock_tests::certified_execution_skips_clock_guards --exact
cargo test --offline --locked -p iroha_core --lib --features dev-tools,iroha-core-tests -- sumeragi::executor::prepare_admission_tests::ct1_native_first_prepare_rechecks_original_clock_after_execution --exact
cargo test --offline --locked -p iroha_core --lib --features dev-tools,iroha-core-tests -- sumeragi::executor::clock_tests::deterministic_time_floor_rejects_before_local_clock_refusal --exact
python3 tools/commit_recovery/check_execution_clock.py --kamotsu "$KAMOTSU" --capture "$FALLBACK" --stock "$STOCK"
lean tools/commit_recovery/ExecutionClock.lean
```
