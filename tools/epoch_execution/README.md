# Retained NPoS execution

Use the stock in-process `makoto_epoch_execution` captures with the checked peer.

```sh
python3 tools/epoch_execution/check.py "$PEER" "$SIGNED_GENESIS_CAPTURE"
python3 tools/epoch_execution/check.py "$PEER" "$FREE_TRANSFER_CAPTURE" --free-transfer
```

The fixture supplies the genesis checkpoint and the original proposals and commit
certificates. Every successor from height 2 through 21 must independently reproduce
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
both original values against the current parent World. If a pair of original files
is supplied, those files must authenticate too. The fixture exercises Retain with
the empty eligible pool. It does not exercise key rotation or private-share generation.
