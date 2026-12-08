# Initial Commit recovery comparison

Run from the Makoto node checkout with the approved compiler and the matching Rust workspace.

```sh
python3 tools/commit_recovery/compare.py --kamotsu "$KAMOTSU" --iroha "$IROHA" --core "$IROHA_CORE_RLIB"
```

Rust installs deterministic fixture keys in a new temporary FileRecordStore, writes the canonical safety envelope, and restarts the production Sumeragi Core over the on-disk record contents. Its selected seats emit original Commit messages. The Makoto helper reopens the stock store and compares those complete Norito vote frames, including repeat recovery. Controls cover a recorded timeout, a missing PrepareQC, an unsigned Prepare reservation, mismatched worker output, a busy signer lock, unavailable or incomplete files, and a different installed scalar.

The harness compiles a fixture-only ordinary execution issuer for fixed public block, result and body identities. The production opaque type exposes only the worker's accessors. The recovery helper takes an active record store controlled by one validator process. The independent installation registry supplies its current 128-bit id in little-endian order. The configured private key is loaded from its local owner-private `validator.key` file. The test places the exact available body in `proposal.body`. Both are candidate driver paths. The current scope is Global height two, view zero, with previously durable body, successful Prepare and matching PrepareQC lock. A first Prepare, first lock installation, subsequent views and height advancement require additional validator transitions.

The Lean theorem in `Stage.lean` proves that requiring the local seat in a verified PrepareQC satisfies Rust's recovery-stage condition for every set-A assignment and prior stage. Run `lean tools/commit_recovery/Stage.lean` with Lean 4.30.0 from the checkout root.
