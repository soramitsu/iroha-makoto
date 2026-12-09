# Retained NPoS execution

Use the stock in-process `makoto_epoch_execution` captures with the checked peer.

```sh
python3 tools/epoch_execution/check.py "$PEER" "$SIGNED_GENESIS_CAPTURE"
python3 tools/epoch_execution/check.py "$PEER" "$FREE_TRANSFER_CAPTURE" --free-transfer
```

The fixture supplies signed genesis, its checkpoint, the deployment AMX original
authenticated by the genesis hash commitment, and the proposals and commit
certificates. The peer derives the complete opening World from signed genesis. Every successor from height 2 through 21 must independently reproduce
the Rust Kura bytes, World, parameters, schedule and full result preimage. A stale
certificate must leave both publication files absent.

Height 8 exercises the first Global threshold-key installation. This slice requires
one instruction in one signed, zero-charge transaction under the four-seat
generation-zero authority with both beacon tables still empty. The three lifecycle
signers authorize the current height. The retained key and the governance event use
the following height. See the data model's `conformance/beacon_dkg` for the Rust
record, certificate and rejection comparisons.

Subsequent processes can reconstruct the active key and public session from the
certified application in their local archive. The pulse and election handlers check
both original values against the current parent World. They also recover the latest
cursor and ordered pulse history from certified result preimages, the current XOR
definition from local State, and sorted initial validator records from signed genesis.
Each recovered value must open the corresponding current World claim. Explicitly
supplied originals undergo the same checks. The fixture exercises Retain with
the empty eligible pool. It does not exercise key rotation or private-share generation.

## Author and certify every successor

At a mandatory height, put the original signed threshold control in `pulse.nrt`
beside `block.nrt` for `draft-round` and `author-round`. For `build-round`, put
it in the output directory before submitting the signed transactions. The peer
checks the control against the exact retained tip, cursor and session before
including those bytes in the Core header. Other heights refuse this file.
The next height derives the frozen election locally. An explicitly supplied
original must be readable, complete and consistent with the authenticated row.

Run the comparison against the signed-genesis capture. Use a Rust core rlib built
with `dev-tools,iroha-core-tests` and its matching Cargo dependency directory.

```sh
python3 tools/epoch_execution/author.py "$PEER" "$SIGNED_GENESIS_CAPTURE" \
    --iroha "$RUST_CHECKOUT" --core "$CORE_RLIB" --kamotsu "$KAMOTSU"
```

The Rust helper installs the four public test-chain owners at H1 in an empty
temporary directory. No later vote, leader record or lock is preloaded. The peer
authors the proposal, signs the elected Prepare and Commit shares, forms both
certificates and publishes each successor. The comparison requires exact stock
proposal, CommitQC and Kura bytes. It also checks pulse omissions, wrong heights,
unchanged records after refusal and offline replay of reserved signatures.

With `--kamotsu`, the comparison also assembles each application from the
separate stock signed transactions. Only the assembly test build substitutes
the captured millisecond clock. The supplied peer runs the real signing and
publication paths. Omit that flag to use the original resultless blocks.
For staged packages use `--package` and `--libraries` to select matching sources.

## Form the mandatory pulse from public shares

Regenerate the signed fixture with the Rust exporter that includes the public
partial signatures. Run the comparison from this checkout.

```sh
(cd "$RUST_CHECKOUT" && cargo run --offline -p iroha_core \
    --features dev-tools,iroha-core-tests --example makoto_epoch_execution \
    -- "$SIGNED_GENESIS_CAPTURE" --signed-genesis)
python3 "$LIBRARIES/iroha_data_model/conformance/beacon_pulse/compare.py" \
    --kamotsu "$KAMOTSU" --partials "$SIGNED_GENESIS_CAPTURE"
python3 tools/epoch_execution/pulses.py "$PEER" "$SIGNED_GENESIS_CAPTURE"
```

Set `LIBRARIES` to the libraries directory used to build the peer. The data
model comparison checks each admission decision and recovers quorum on the
same reducer after a refused share.

The Rust exporter checks the two-of-four reducer at both pulse heights and
writes its exact accepted and refused share frames. The peer reopens its local
certified history, reconstructs the same control from every signer pair and
checks the resulting proposal header and execution result. An authenticated
duplicate counts once. A changed signer index or response invalidates that
input. Add `--form-pulse` to the full author comparison above to generate
each mandatory pulse from two public shares.

## Sign both pulses locally

Build the checked peer with the private blst host operations. The Rust
example requires both `dev-tools` and `iroha-core-tests`. Use a fresh
private scratch directory for this synthetic chain. The explicit fixture
mode consumes its four test providers after H21 and writes owner-only
component files. These test credentials belong solely to that fixture.

```sh
(cd "$RUST_CHECKOUT" && cargo run --offline -j2 -p iroha_core \
    --features dev-tools,iroha-core-tests --example makoto_epoch_execution \
    -- "$CAPTURE" --fixture-shares)
python3 tools/epoch_execution/author.py "$PEER" "$CAPTURE" \
    --iroha "$RUST_CHECKOUT" --core "$CORE_RLIB" --sign-pulses "$EPOCH_EXPORTER"
```

Set `EPOCH_EXPORTER` to that example executable. For staged packages pass
`--libraries` and `--package` as above. The test provisions the four owners
from the H8 public session, calls the normal signing command and gives only
local partials to the pulse reducer. It simulates interruption at the
reservation and after durable signing, checks replay with both keys offline,
and exercises a busy writer, missing journal, mismatched opening, public
permissions, wrong seat, different statement, altered proof and height
regression. Seat four retains an interrupted H9 reservation while seats one and three form the pulse. It advances directly to H19. The stock Rust aggregator verifies two salts per seat at each height, rejects a reordered committee and a different parent at the same height, compares
the deterministic G1 signature shares and reconstructs both exact pulses
from every pair. Proof commitments and responses carry fresh randomness.

The ordinary Rust signer draws three independent nonzero scalars from the
OS for its proof. Makoto uses a fresh OS salt per reservation and expands
three masks with the private triple and complete statement so recovery can reproduce the proof
without persisting raw masks. Both implementations hash the full typed
message for H0 and prefix that message with the Global role byte for H1.
