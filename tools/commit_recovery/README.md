# Initial Prepare and Commit custody

Run from the node checkout with the candidate compiler, matching Rust workspace and built Rust core library. The first-Prepare writer uses the private compiler's atomic file exchange.

```sh
python3 tools/commit_recovery/compare.py --kamotsu "$KAMOTSU" --iroha "$IROHA" --core "$IROHA_CORE_RLIB"
```

The fixture installs four deterministic public test keys in the stock Rust FileRecordStore and supplies an explicitly advanced height-two record on each active key. Rust's PayloadAuthoring worker signs the availability table for the original payload. Its Core consumes the signed proposal, available body and fixture execution completion. For all four seats the comparison checks the complete initial, reserved or signed envelopes and original Prepare vote. The stale execution owner exercises the refusal immediately before first signing. The stage-zero standby seat remains in its initial state.

Makoto opens the configured record directory and checks the active store id from the independent installation registry. Every writer must participate in its signer.lock. The candidate reads the original proposal.body and the owner-private validator.key. Both inputs belong to the fixture's configured custody directory. The first-Prepare adapter requires an existing canonical safety record in that store. It reserves the authenticated worker's block and result, checks the first-signing admission and captures the successful signature before returning a vote. Each update syncs its staged file, exchanges two existing directory entries, then syncs the record directory. The canonical filename determines the active generation after restart. An authenticated retained signature can be retransmitted during a local-clock refusal.

The interruption check builds a temporary instrumented copy of the writer. That copy reports when it reaches one named file operation and waits. The harness kills its own child at that point and resumes with the ordinary binary. A separate stock FileRecordStore reader repeatedly opens and decodes the canonical record. The check covers empty, partially written and complete staged files, the atomic exchange, directory sync, cleanup, and the intervals before and after first signing. These are process-death tests on the host filesystem. Hardware power-loss behavior depends on the filesystem's durability guarantees.

Commit recovery uses Core restart with the stock active record, a successful local Prepare and matching retained PrepareQC. Both routed Commit messages are compared again after reopening the store. Controls cover timeout, missing lock, unsigned reservation, mismatched worker output, busy store, missing or incomplete files, and an unrelated installed scalar.

The test issuer is compiled only into the conformance driver. Production requires the opaque worker-owned execution and the node's independently populated proposal, membership and freshness gates. The candidate first round handles Global height two and view zero. Lock installation, later views and height advancement have separate custody requirements.

Run both safety models with Lean 4.30.0.

```sh
lean tools/commit_recovery/FirstPrepare.lean
lean tools/commit_recovery/Stage.lean
```

FirstPrepare.lean proves that a current-view reservation keeps its value and a released vote retains exactly its value and signature across subsequent crashes and restarts in the atomic-generation model. Stage.lean proves that a lock containing the local seat satisfies Rust's recovery-stage condition for every assignment and prior stage.
