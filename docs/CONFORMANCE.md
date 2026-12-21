# Current Rust conformance

The [reference manifest](../fixtures/rust-reference.json) records the Rust commit and SHA-256 digests for the inputs used by these checks. The [current history](../fixtures/native-finality/manifest.json) comes from Rust’s deterministic `NativeFinalityFixture`. Its public test keys sign real transactions, availability rows and certificates. Its execution results are synthetic. The four carriers also occur byte for byte in the Rust native-finality proof corpus. The earlier first-release history uses a different aggregate signature format.

Use the historical comparison only with matching files from Rust `f852713cfd`. At `a1fce15b31`, `fixtures/core/first_release_history/manifest.json` starts at genesis `6428032e…` while `tests/interop/makoto/observer_checkpoint.json` still pins `b6fbb15d…`. A peer must refuse that combination. Its successor certificates also predate the counted signature format. Current Rust captures include `observer_checkpoint` in the history manifest. The comparator binds it to the chain label, genesis, profile and Rust genesis receipt. It refuses a conflicting standalone checkpoint.

## Four-validator history

Rust `be6472948c` contains the new four-validator capture, with history SHA-256 `6aea495c9c5e749d37c8fbe1ee244b32eab4a8b4d865bbe6136a312e533f5fac`. The generator used the local Rust node test build. The data model at `5d90ffc3d3` independently verified its genesis and both successors. Rust's Kura reader reconstructed the same checkpoint, World root and execution tip. The signed genesis proposal retained its hash while its execution result changed. Comparing only the proposal hash would miss that change.

With that Rust revision or a descendant checked out in `$capture`, the checked peer in `$peer`, and the BLS-enabled model in `$model`, run the following offline.

```sh
python3 -B tools/check_first_release_replay.py --peer "$peer" --rust-model-lib "$model" \
    --fixture "$capture/fixtures/core/first_release_history"
```

The Rust interop check `tests/interop/makoto/check_peer.py` also tests authenticated loopback transport and a restart from disk. Rebuild `makoto_peer_loopback` after recapture because it embeds the frames.

## Replay without a Rust build

Run the [node build](../README.md#build) with the listed library revisions. The checks below use temporary copies of the fixtures. They need neither a network nor a validator key.

```sh
peer=target/check/bins/iroha3_peer/target/debug/iroha3_peer
shadow=target/check/bins/iroha3_shadow/target/debug/iroha3_shadow
python3 -B tools/check_native_finality.py --recorded --peer "$peer"
python3 -B tools/check_native_sync.py --peer "$peer"
python3 -B bins/iroha3_peer/tests/check_sync.py --binary "$peer"
python3 -B tools/check_network_decisions.py --recorded --peer "$peer"
python3 -B tools/check_log_replay.py --recorded --peer "$peer"
python3 -B tools/check_current_world.py --recorded --peer "$peer"
python3 -B tools/check_current_deployment.py --recorded --sequential --peer "$peer"
python3 -B tools/check_current_contract.py --recorded --peer "$peer"
python3 -B tools/check_current_bool.py --recorded --peer "$peer"
python3 -B tools/check_current_pair.py --recorded --peer "$peer"
python3 -B tools/check_current_conjunction.py --recorded --peer "$peer"
python3 -B tools/check_current_integer.py --recorded --peer "$peer"
python3 -B tools/check_current_addition.py --recorded --peer "$peer"
python3 -B tools/check_current_denied.py --recorded --peer "$peer"
python3 -B tools/check_current_outputs.py --recorded --peer "$peer"
python3 -B tools/check_current_result.py --recorded --peer "$peer"
python3 -B tools/check_current_certified.py --recorded --peer "$peer"
python3 -B tools/c10/compare.py --peer "$peer"
python3 -B tools/c10/compare.py --peer "$peer" --values
python3 -B tools/c10/compare.py --peer "$peer" --host
python3 -B tools/c10/unit.py --peer "$peer"
python3 -B tools/c10/unit_arguments.py --peer "$peer"
python3 -B tools/c10/mixed.py --peer "$peer"
python3 -B tools/check_current_review.py --recorded --peer "$peer"
python3 -B tools/c10/bool_call.py --peer "$peer"
python3 -B tools/c10/multi_bool.py --peer "$peer"
python3 -B tools/c10/int_call.py --peer "$peer"
python3 -B tools/c10/int_math.py --peer "$peer"
python3 -B tools/check_native_shadow.py --shadow "$shadow"
```

The first check builds an observer checkpoint from authenticated genesis, compares its roster and epoch with Rust, then checks three successor receipts, checkpoint export and restart. It exercises invalid genesis signatures and witnesses, transaction damage, invalid certificate encodings, changed signatures, truncation and order. For a fault at height 3 the last receipt must be height 2. The network decision check compares each network input with its own output position and outcome. In the [mixed C10 block](../fixtures/native-finality/c10-mixed/decisions.json) a governance row precedes the transaction rows. Rust verifies the individual input and output membership proofs. Makoto reads the whole certified block and checks the ordered source indices. Both refuse four altered histories.

The [stdio comparison](../tools/check_native_sync.py) uses the Rust peer's original proposal rows. At each height it starts a new worker, checks both outgoing requests byte for byte, compares the reconstructed proposal and verifies the resulting receipt. The worker must refuse an incomplete final row. A separate test checks that the old and current checkpoint formats each select exactly one certificate reader, including when the profile is truncated or unknown.

The [supply comparison](../tools/check_log_replay.py) starts each case with 1,000 units held by the sole issuer. Rust runs the signed instructions in a transaction overlay and burns the fee in a second overlay, including after rejection. Makoto authenticates the proposal and charge and derives the outcome and closing balance. The charge includes one unit per instruction and gas unit. One case also charges one unit per byte. The comparison covers zero mint and a failed burn after a provisional mint. Two reserved retail messages and a domain registration are outside this projection. Each of the ten supported batches is also checked against a missing receipt and four mutations affecting the charge, gas, metered length or payer.

The [World comparison](../tools/check_current_world.py) passes only the eight opening inputs and independent pins to the peer. Each of the eleven signed Rust cases must match its transaction decision, exact closing World bytes, World root, event count and ordered event commitment. The events cover instructions and the direct fee before scheduling. Rollback discards provisional business events. The check also tries altered and missing inputs, a historical reader and a repeated publication into an occupied directory. The [archive](../fixtures/current-world/world.zip) records the Rust revisions, file lengths and SHA-256 digests and shares identical inputs across cases.

The [deployment comparison](../tools/check_current_deployment.py) starts with the genesis World, a signed transaction and its permission and fee originals. It compares all eleven World changes and seven events, then replays heights 3 and 4 from Makoto's published snapshots. Deployment costs 576 instruction gas and 143 gas for the first controller record. With the base fee and three instruction fees, Rust charges 724 units.

The [deployed contract comparison](../tools/check_current_contract.py) replays a signed Unit call and a paid out-of-gas call against the Rust single-process chain. It checks both complete World snapshots, ordered fee and Time events, gas and verdicts. A separate signed fee cap covers the actual charge but fails Rust's admission quote. The script documents how to regenerate the evidence with the test-only [driver patch](../tools/current_contract.patch). This check does not start validators.

The [Boolean deployment and calls](../tools/check_current_bool.py) bind both Boolean values to the signed schema. Four signed refusals cover missing arguments, the wrong schema or atom and one gas less than the required preparation bound. The [denied deployment](../tools/check_current_denied.py) retains the first controller record and fee, rolls back the contract, and advances the schedule. Use the same patched example for these comparisons.

The [signed addition comparison](../tools/check_current_addition.py) executes the first signed Int arithmetic binding. It passes one at height 3 and the largest signed 512-bit value at height 4. The last addition produces a paid overflow. The checker reconstructs the IVM failure from its nested tag and program offset and compares the fee receipt, original execution output and certificate. Use the same driver and regeneration flags as for the Int identity.

The two StateProbe histories run the Rust example’s assembled image. The [first history](../tools/check_current_state_reads.py) proves the declared balance key absent. The [second history](../tools/check_current_state_present.py) starts with a canonical 88-byte Boolean record and a different trusted genesis result. The peer derives the scoped key and checks the supplied vector against the World value hash before using its length. Replay with `python3 -B tools/check_current_state_reads.py --recorded --peer "$peer"` and `python3 -B tools/check_current_state_present.py --recorded --peer "$peer"`. For the second history apply [the seed patch](../tools/current_state_seed.patch) to a clean archive of `431517d743` before building the example. Use `--regenerate --oracle "$driver"` in place of `--recorded` to refresh either case. Both initial captures used the same cached core described below.

The [writer comparison](../tools/check_current_state_write.py) replays six signed histories. Build the Rust example from a clean archive of `431517d743` with [the output decision correction](../tools/current_writer.patch). The full fix in Iroha commit `e89023bece` gives both item and byte limits the contract trap decision 183. Older exporters reused the ledger labels 184 and 190. A repeat byte-limit capture changed only the height-3 manifest among 161 files. The signed receipt still records `HostOutputBytesExceeded` (26) at byte 40. A numeric failure with the same decision is rejected.

```sh
for mode in write clear reserved output-short output-exact output-above
do
    python3 -B tools/check_current_state_write.py --case "$mode" --recorded --peer "$peer" || exit 1
done
```

For fresh evidence replace `--recorded` with `--regenerate --oracle "$driver" --rust-verifier "$verifier"`. Retain both existing write and clear histories for cross-checking the fifth certificate. The first captures used the cached core described below. The three limits use separate signed genesis configurations. The test driver exported their permission rows, refreshed each affected opening entry and checked the opening and applied roots against the signed successor headers.

The [typed Boolean comparisons](../tools/check_current_state_count.py) use the `--contract-typed bool` guests at Iroha `e89023bece`. Rebuild the example with dev-tools at that revision for regeneration. The first captures used those guest modules with the earlier single-process driver and cached core described below. The driver required each applied root to match the next header, including a final empty successor. The populated guest seeds `a`, `balance` and `balance_extra` under the deployed address. The validator authenticates the complete key inventory. Only `balance` is a live match, while `balance_extra` is examined on both counts. Missing, duplicated and reversed keys must prevent publication.

```sh
for mode in write exact clear gas remove remove-gas
do
    python3 -B tools/check_current_state_count.py --case "$mode" --recorded --peer "$peer" || exit 1
done
```

Use the same fresh export options as the writer histories. The 635-gas exact case succeeds. The 632-gas case spends 627 before return validation. A 550-gas failure occurs during COUNT. With a populated opening the guest exhausts 650 gas before deletion and 1,050 after provisional deletion. Both subsequent proposals must use the unchanged original published by the peer.

The [paid failure histories](../tools/check_current_state_fault.py) use the same driver with the guest and exporter correction at Iroha `07ff34887b`. An unwritten protected result produces an admission error for a control-flow violation. The previous Rust exporter expected an assertion even though only ABORT produces that receipt here. The checker verifies each complete rejection, fee, rollback and successor header. Use the writer regeneration options above or replay the archives offline.

```sh
for mode in cycle abort no-result bad-result divide-word wrong bad-record bad-path native
do
    python3 -B tools/check_current_state_fault.py --recorded --case "$mode" --peer "$peer" || exit 1
done
```

The [typed record cases](../tools/check_current_state_record.py) use the same Iroha `07ff34887b` exporter. The checker takes the first and second canonical records from the literal table in each pinned signed deployment. It requires the full closing value and its World hash to match, including when a second Unit write leaves the value unchanged. Int and Decimal division by zero at byte 92 must roll back the preceding SET. Use the same regeneration options as the other writers.

```sh
for mode in string-write bytes-write name-write unit-write quantity-write \
            int-write decimal-write int-divide decimal-divide int-arithmetic decimal-arithmetic
do
    python3 -B tools/check_current_state_record.py --case "$mode" --recorded --peer "$peer" || exit 1
done
```

The [numeric failures](../tools/check_current_state_math.py) exercise every numeric tag besides division by zero, covered above, and three pointer faults. The [grouped writers](../tools/check_current_state_group.py) share an output limit between physical keys. Use `07ff34887b` for the original math and group probes. The [group fault histories](../tools/check_current_state_group_fault.py) check two-key rollback, a read of the reserved fee key and the difference between an authenticated malformed value and corrupt evidence. The two populated openings have identical genesis proposals and different signed execution results. These histories and the two wrong-type pointer fixtures use Iroha `f97cf37652`. This exporter rejects an unsupported scalar for arithmetic, divide or pointer before it can emit an unrelated successful write. The captures use the same cached core and applied-root check described above.

Use `--oracle "$EXAMPLE" --regenerate` in place of `--recorded` for fresh histories. For each item limit and populated group also append `--genesis-anchor` to the corresponding Rust command in a separate directory. Check `genesis.sha256`, `header_hash.hex` and `result.hex` against the independent pins in [the certified replay](../tools/check_current_certified.py). HAS and GET share a genesis at the same limit.

```sh
for mode in math-mantissa math-scale math-repeat math-exact-scale math-bad-scale \
            math-inexact math-negative-quantity math-underflow math-rounding \
            math-mode math-reserved math-root math-address int-pointer decimal-pointer; do
    python3 -B tools/check_current_state_math.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for mode in items-1 items-2 items-get-1 items-get-2 multi-slots-3 \
            multi-slots-8 multi-slots-9 multi-slots-16 multi-delete-2 multi-delete-8; do
    python3 -B tools/check_current_state_group.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for mode in multi-hints multi-hints-gas multi-cycle multi-contract-abort \
            multi-fee-read multi-foreign-get multi-malformed-open; do
    python3 -B tools/check_current_state_group_fault.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for ty in bool int decimal quantity bytes name string unit; do
    python3 -B tools/check_current_state_group_record.py --recorded --case "$ty" --peer "$peer" || exit 1
    python3 -B tools/check_current_state_map.py --recorded --case "$ty" --peer "$peer" || exit 1
done
for mode in batch-items-1 batch-items-2 batch-fail; do
    python3 -B tools/check_current_state_batch.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for mode in count empty full-page scan exact scan-gas zero-limit bad-limit bad-cursor wrong-scope; do
    python3 -B tools/check_current_state_range.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for mode in block-calls block-rollback; do
    python3 -B tools/check_current_state_block.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for mode in multi-large-open multi-large-set large-write; do
    python3 -B tools/check_current_state_large.py --recorded --case "$mode" --peer "$peer" || exit 1
done
```

The [paired-record](../tools/check_current_state_group_record.py) and [Boolean-key map](../tools/check_current_state_map.py) comparisons use `--contract-typed TYPE multi-slots 2` and `--contract-typed TYPE map-write` from Rust `f97cf37652`. They reuse the signed guest literals to reconstruct all eight scalar record types. The check includes both physical keys even when their values have identical hashes. The map also tests a changed key and an extra supplied original.

Rust `9eee2b778e` extends `multi-slots` through 16. The [batch comparison](../tools/check_current_state_batch.py) uses that same exporter with `--contract-typed bool batch-items N` for N equal to one or two, and `--contract-typed bool batch-fail`. Regenerate the paired Bool and items-get archives first. Their signed height-three blocks supply different proposals extending the same deployments. The first batch hits its one-item cap at the first invocation’s second SET. A two-item cap lets each invocation write twice. All three captures use one signed source and one receipt per batch.

The [multi-transaction comparison](../tools/check_current_state_block.py) uses the same Rust revision and driver with `--contract-typed bool block-calls` and `--contract-typed bool block-rollback`. Regenerate the paired Bool archive first. It provides the separately signed sibling with a single transaction. Each height-three proposal has three separately signed calls. The middle call exhausts its gas at byte 68 or, after a provisional delete, byte 44. Both closing records must survive for the third call to replace them. Height four reopens the result. The checker reconstructs every receipt, the input and output trees, intermediate fee and supply changes, the FASTPQ statements and the complete block. Pass `--rust-verifier PATH` to check finality independently, including a separate change to each receipt. The initial runs used the cached core and signed-successor check described above.

The [clock and identity cases](../tools/check_current_context.py) use `--contract-typed bool` from Iroha `2426856b92`. Replace `--recorded` with `--oracle "$EXAMPLE" --regenerate` for a fresh comparison. The cached-core exports verify applied roots against signed successors. The clock guest sees heights 3 and 4 at transaction times 1,007 and 1,009 ms. The same guest predicts height 4 again when it reopens an existing value. At height 5 it returns an invalid Unit word and restores the original. The identity comparison derives the four literal values from the authenticated deployment. Both the expected and deliberately wrong subjects use valid canonical account records. Their execution outcomes differ.

```sh
for mode in block-clock block-identity block-identity-wrong; do
    python3 -B tools/check_current_context.py --recorded --case "$mode" --peer "$peer" || exit 1
done
```

Iroha `2426856b92` also corrects the per-block diagnostic in the multi-transaction exporter. `call-limit.txt` now lists every signed cap on its own line. Only that file at height three changed out of 239 files in each of the two regenerated histories. All prior signed bytes matched. The comparison derives the gas allowance from each transaction.

The [balance query](../tools/check_current_context.py) uses `--contract-typed bool` in Iroha `ca0cf479d4` for the first two histories and `c1ae1d6d06` for the meter boundaries. For a live comparison replace `--recorded` with `--oracle "$EXAMPLE" --regenerate`. Keep the successful read first so the altered-input checks can reuse its original records.

```sh
for mode in balance-read balance-gas balance-meter; do
    python3 -B tools/check_current_context.py --recorded --case "$mode" --peer "$peer" || exit 1
done
```

The first read compares the holding against 999,276 after a deployment fee of 724. Its call spends 2,432 gas and pays 2,434. The repeat sees 996,842 and returns an invalid Unit word after 2,520 gas. The five meter probes use signed caps of 1,625, 1,626, 1,875, 1,876 and 2,295. The query starts after 626 gas. An allowance below 1,000 leaves that remainder unspent. Once the minimum reservation succeeds, these short budgets exhaust the allowance. All six out-of-gas calls, including the 700 cap, restore the absent state.

To compare [balances across calls](../tools/check_current_context.py), use the same command with these cases. The first two were captured with Iroha `267f6ee74d31`, the next three with `6c6a61123d` and the last with `41a907f89f`. Use the latter to regenerate all six with `--oracle "$EXAMPLE" --regenerate`. Keep `balance-read` available as the competing certified proposal.

```sh
for mode in balance-block balance-batch balance-keys balance-batch-gas balance-after-gas balance-faults; do
    python3 -B tools/check_current_context.py --recorded --case "$mode" --peer "$peer" || exit 1
done
```

The named `asset:balance` ledger hint and the State write hint cover independent access classes. The signer must still be authorized to read that holding. The batch spends 4,952 gas under one signature. A 3,200 cap instead stops its second item at the balance query after 3,146 gas, and the first SET disappears. Under separate signatures the first call pays its own fee, including when it fails. The final history inserts a value, runs out of gas at PC 72 and then fails the stale comparison at PC 100. Iroha previously overwrote the first fault diagnostic with the second. Its exporter now writes `fault-1.bare` and `fault-2.bare` at the corresponding network input positions. The checker reconstructs both positions independently from their signed outputs.

The [contract ledger comparison](../tools/check_current_ledger.py) starts from the signed deployment. For authorized transfers the peer executes the height-three grant and carries the published permission original forward. The two-transfer guest sends 30 and 17 in order. The repeat-overdraw guest sends 300,000 and 200,000 at height four. At height five the second debit fails and the original Boolean survives. The fee-shortfall guest can transfer 999,000 but would have only 177 left for the 830 fee. Both rejections roll back all guest effects. The checker verifies the full sequence of quantities, raw events, exact transfer transcripts, fee receipts, FASTPQ source effects, World rows and certificate bytes.

```sh
for mode in ledger-transfer ledger-transfer-ds ledger-transfer-denied ledger-transfer-fail ledger-transfer-items ledger-transfer-bytes \
        ledger-transfer-return ledger-pair ledger-pair-bytes ledger-overdraw ledger-repeat ledger-short \
        ledger-mint ledger-burn ledger-mint-denied ledger-burn-denied ledger-mint-bytes ledger-burn-bytes \
        ledger-mint-pair ledger-burn-pair ledger-mint-pair-bytes ledger-burn-pair-bytes ledger-burn-short ledger-burn-overdraw \
        ledger-burn-read ledger-burn-wrong-grant ledger-mint-wrong-grant ledger-transfer-wrong-grant \
        ledger-mixed ledger-mixed-reverse ledger-mixed-denied ledger-mixed-bytes \
        ledger-other ledger-other-reverse ledger-other-denied ledger-other-overdraw ledger-other-funded \
        ledger-dual ledger-dual-short ledger-dual-reverse ledger-dual-denied \
        ledger-routes ledger-routes-one ledger-routes-reverse ledger-routes-denied \
        ledger-routes-overdraw ledger-routes-repeat ledger-recipients ledger-recipients-overdraw \
        ledger-routes-additional ledger-routes-self ledger-routes-drain ledger-routes-missing \
        ledger-routes-create ledger-routes-create-rollback \
        ledger-cross ledger-cross-reverse ledger-cross-primary ledger-cross-net ledger-cross-reopen \
        ledger-cross-mint-denied ledger-cross-burn-denied ledger-cross-transfer-denied \
        ledger-cross-overdraw ledger-cross-funded ledger-cross-short \
        ledger-cross-recredit ledger-cross-depleted ledger-cross-fee ledger-cross-fee-denied \
        ledger-cross-fee-short ledger-cross-fee-primary \
        ledger-cross-batch ledger-cross-batch-funded ledger-cross-batch-fee \
        ledger-cross-batch-denied ledger-cross-batch-missing ledger-cross-batch-gas \
        ledger-cross-block ledger-cross-block-reverse ledger-cross-block-three \
        ledger-cross-block-gas ledger-cross-block-fee ledger-cross-block-funded \
        ledger-cross-block-denied ledger-cross-block-missing \
        ledger-cross-block-fee-short ledger-cross-block-gas-first \
        ledger-cross-payers ledger-cross-payers-three ledger-cross-payers-gas \
        ledger-cross-payers-reuse ledger-cross-payers-funded \
        ledger-cross-payers-denied ledger-cross-payers-missing; do
    python3 -B tools/check_current_ledger.py --recorded --case "$mode" --peer "$peer" || exit 1
done
for mode in ledger-cross-targets ledger-cross-targets-same ledger-cross-targets-reverse \
        ledger-cross-targets-gas ledger-cross-targets-denied ledger-cross-targets-return \
        ledger-cross-targets-reopen; do
    python3 -B tools/check_current_targets.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners ledger-cross-owners-reverse ledger-cross-owners-payer \
        ledger-cross-owners-gas ledger-cross-owners-denied ledger-cross-owners-missing \
        ledger-cross-owners-sponsor ledger-cross-owners-sponsor-gas; do
    python3 -B tools/check_current_owners.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-batch ledger-cross-owners-batch-reverse \
        ledger-cross-owners-batch-payer ledger-cross-owners-batch-gas \
        ledger-cross-owners-batch-denied ledger-cross-owners-batch-missing \
        ledger-cross-owners-batch-return ledger-cross-owners-batch-reopen; do
    python3 -B tools/check_current_owner_batch.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-combined ledger-cross-owners-combined-gas \
        ledger-cross-owners-combined-missing; do
    python3 -B tools/check_current_owner_combined.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-typed ledger-cross-owners-typed-changed \
        ledger-cross-owners-typed-reverse ledger-cross-owners-typed-payer \
        ledger-cross-owners-typed-denied ledger-cross-owners-typed-gas \
        ledger-cross-owners-typed-reopen ledger-cross-owners-typed-first \
        ledger-cross-owners-typed-missing ledger-cross-owners-typed-schema \
        ledger-cross-owners-typed-atom ledger-cross-owners-typed-prepare; do
    python3 -B tools/check_current_owner_typed.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-optional ledger-cross-owners-optional-reverse \
        ledger-cross-owners-optional-return ledger-cross-owners-optional-extra \
        ledger-cross-owners-optional-late; do
    python3 -B tools/check_current_owner_optional.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-group ledger-cross-owners-group-reverse \
        ledger-cross-owners-group-payer ledger-cross-owners-group-denied \
        ledger-cross-owners-group-missing ledger-cross-owners-group-extra \
        ledger-cross-owners-group-gas ledger-cross-owners-group-replace \
        ledger-cross-owners-group-reopen ledger-cross-owners-group-mixed \
        ledger-cross-owners-group-mixed-forward ledger-cross-owners-group-mixed-typed; do
    python3 -B tools/check_current_owner_group.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-group-state ledger-cross-owners-group-state-reverse \
        ledger-cross-owners-group-state-mixed ledger-cross-owners-group-state-gas \
        ledger-cross-owners-group-state-wide ledger-cross-owners-group-state-wide-reopen \
        ledger-cross-owners-group-state-bytes ledger-cross-owners-group-state-bytes-reopen; do
    python3 -B tools/check_current_owner_group_state.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for mode in ledger-cross-owners-group-block ledger-cross-owners-group-block-gas \
        ledger-cross-owners-group-block-reverse ledger-cross-owners-group-block-reverse-gas; do
    python3 -B tools/check_current_owner_group_block.py --case "$mode" --recorded --peer "$peer" || exit 1
done
for suffix in '' -reverse -payer -sponsor -one -literal -denied -burn-denied \
        -gas -meter -reopen -block -block-switch -block-exact -business \
        -business-reverse -additional -dual -dual-stale -absent \
        -sponsor-reopen -sponsor-denied -before-permission -at-permission \
        -account -global -other-account -account-dual -global-dual -other-account-dual \
        -account-stale -account-return -account-all -account-burn-denied -other-account-additional \
        -recipient -recipient-global -recipient-stale -recipient-denied \
        -recipient-return -recipients -recipients-denied \
        -role-account -role-global -role-wrong -role-assignee -role-partial \
        -role-combined -role-pair -role-many -role-return -role-burn-denied \
        -role-sponsor -role-switch; do
    python3 -B tools/check_current_owner_balance.py --case "ledger-cross-owners-balance$suffix" \
        --recorded --peer "$peer" || exit 1
done
for suffix in '' -reverse -only -split -mint-denied -burn-denied -transfer-denied \
        -unassigned -definition -definition-denied -late -late-denied -foreign -foreign-denied; do
    python3 -B tools/check_current_owner_movement.py --case "ledger-cross-owners-movement$suffix" \
        --recorded --peer "$peer" || exit 1
done
```

The [range cases](../tools/check_current_state_range.py) use Rust `f97cf37652` with `--contract-typed bool`. For a fresh export select each case in the loop above and replace `--recorded` with `--regenerate --oracle "$EXAMPLE"`. The populated genesis contains both canonical Boolean keys plus a lexical neighbour. The checker removes each position separately from the inventory. The five short-budget calls followed by the separate exact-boundary case check the reservation and actual charge independently.

The [single-key boundary](../tools/check_current_state_large.py) uses `--contract-typed bytes large-write` at Iroha `7c60ceff30`. A 1,918-byte Blob fills the 2,048-byte KRV1. The second call fails under a ten-gas cap, preserving the insertion. The third replaces it with the two bytes `00 ff`. The comparison rebuilds both records and checks the submitted World originals, including substitutions of 1,917, 1,918 and 1,919 bytes. The signed deployment also appears in the Rust admission stream.

The context, balance, full-size scalar, mixed block and reviewed writer histories used the cached Rust core and a single-process test chain. The local driver compared each closing root with the signed successor header, including an empty successor after the final call. The cache lacks the dev-tools publication scan, so these histories do not establish an independent snapshot scan for the current Rust workspace. The pinned VM and the VM built with the `521bc2adef` sources produced identical admission streams.

The [large records](../tools/check_current_state_large.py) use `--contract-typed bytes multi-large-open` and `multi-large-set` at Iroha `20cf7f37cf`. The previous exporter asserted that only the first empty slot used the large literal. Both slots take that literal. The corrected driver reproduced 154 files including all signed bytes from the interrupted run. It completed both applied-root fields and emitted the missing original. The read-only case reproduced all 223 files, including the two different initial records. As with the earlier typed runs, this comparison used the cached core and verified signed successors.

The [Unit input comparison](../tools/check_current_review.py) uses `--contract-typed bool argument` at Iroha `f97cf37652`. Regenerate with `--oracle "$EXAMPLE" --regenerate`. The first capture used the same single-process driver and cached core described above with the transaction builder from that revision. It signs contract address, code hash, entrypoint and payload. The checker derives both the metadata and the canonical entrypoint record from the expected Boolean. Omitting the metadata changes the signed proposal and fails this comparison.

Iroha `edd45fa2f0` adds `--contract-typed bool block-argument`. Run the original reviewed Boolean history first. The comparison uses that certificate as a different proposal on the same parent. The new block signs three distinct intents. They approve, decline and approve the call. Each review must name the deployed address, code hash and entrypoint and reproduce the corresponding argument record. The exporter reproduced the 80 files of the original history byte for byte.

```sh
python3 -B tools/check_current_review.py --case block-argument --recorded --peer "$peer"
```

A source comparison from `521bc2adef` to `b87098e6cd` found no changes in the VM, ABI or example guests. The later commit changes prepared parent comparison and witness processing. The prepared result comparison in `crates/iroha_data_model/src/block/prepared_signatures/parent_result.rs` starts at 512 KiB for eligible successes. These C10 cases use smaller results. The source review does not substitute for running a full node built at the later revision.

The [certificate checker](../tools/check_current_certified.py) verifies one committed fragment per signed transaction. For a block with several sources, it reduces the count by one while preserving all receipts. For a single signed batch, it substitutes the number of calls. Each changed result retains its original width and a valid outer checksum. Running with `--rust-verifier` checks that Rust stops at the preceding height. The peer must refuse publication.

The [Boolean writer](../tools/check_current_review.py) stores the submitted approval before returning Unit. Use the Rust example at `21e0223ace` for `block-argument-write` and `eda87e0c1b` for `batch-argument-write`. Both use `--contract-typed bool` with the case name and the same 944-byte image. To regenerate, replace `--recorded` with `--oracle "$EXAMPLE" --regenerate`. Keep the order below so the batch check can try the independently signed competing block at height three.

```sh
python3 -B tools/check_current_review.py --case block-argument-write --recorded --peer "$peer"
python3 -B tools/check_current_review.py --case batch-argument-write --recorded --peer "$peer"
```

A true approval returns Unit. A false one stages a different value and fails at byte 56. Separate signatures give independent receipts. A batch signs both records together and has a single receipt. Its second call reads the provisional 88-byte record, even if the previous World had no such row. The failed insert at height three and successful insert at height four each cost 1,054 gas. The failed replacement at height five costs 1,142. The peer must reproduce the opening and closing Worlds, fees, fault position and executed block in every case.

The [longer batch](../fixtures/current-world/review-batch-many.zip) uses `--contract-typed bool batch-argument-many` at Iroha `c6a8ebabec`. Regenerate after the two-item batch so its certificate is available for the competing proposal test. The opening permits 100,000 instructions in a transaction. The first transaction carries 129 true approvals and spends 483 plus 128 times 571 gas. The second carries true, false and 127 more true approvals. Rust and Makoto validate the signed suffix, stop executing on the second return and charge just 1,142. The 128-entry payment table counts separate signed transactions.

```sh
python3 -B tools/check_current_review.py --case batch-argument-many --recorded --peer "$peer"
```

The [mixed comparison](../tools/check_current_mixed.py) executes a Boolean choice between two signed integers. The 84-byte and 100-byte envelopes occupy separate aligned allocations. The first branch returns −2 for 1,064 gas and the other returns 2¹²⁸ for 1,082 gas. The record needs at least 798 gas to prepare. The nine signed refusals include a wrong kind in each position and a cap of 797. Run `python3 -B tools/check_current_mixed.py --recorded --peer "$peer"` or replace `--recorded` with `--regenerate --oracle "$driver"`. A second run reproduced all 111 Rust files.

The [mixed block](../fixtures/current-world/mixed-block.zip) uses the same image in three transactions. The first chooses −2, the second runs out of gas on the wide result and the third chooses 2¹²⁸ after exchanging the two integer arguments. The signed limits are 2,000, 1,081 and 2,000. Rust charges 1,064, 966 and 1,080. The middle fault is at byte 56. To regenerate, use the unpatched example at Iroha `cf3c10d80e` and replace `--recorded` below with `--regenerate --oracle "$driver"`. The checker extracts `C10_INT_IMAGE` from the second signed mixed binding and invokes `--contract-typed int block-mixed`.

```sh
python3 -B tools/check_current_mixed.py --case block-mixed --recorded --peer "$peer"
```

The [16-argument comparison](../tools/check_current_conjunction.py) executes a conjunction of the first, ninth and last Boolean values. The 194-byte signed record overlaps the size range of single-Int records. At a gas cap of 1,052 Rust finishes preparation but cannot pay the last result validation charge. The trap at byte 72 leaves five gas unused. A limit of 1,051 refuses preparation and creates no fee receipt.

The [two-argument comparison](../tools/check_current_pair.py) covers an ordered pair of Boolean arguments in two calls with opposite values. Use the same example driver as the Int comparison. The initial capture used the same cached core and successor-header checks described below.

The [signed Int comparison](../tools/check_current_integer.py) checks deployment and two successive calls, including every output, witness, result and certificate described below. Run `python3 -B tools/check_current_integer.py --regenerate --oracle "$driver" --peer "$peer" --rust-verifier "$verifier"` with the patched example or substitute `--fixtures DIR` for an existing export. The initial Int, pair, conjunction, addition and mixed captures used a single-process test driver based on `431517d743` and cached `libiroha_core-962447021a158cfc.rlib`. This cache lacks the dev-tools publication diagnostics. We reused the Boolean opening permissions after matching the signed genesis and parent certificate, and verified each applied root against the next signed header. A second run matched all Int files. A control run reproduced the pinned Boolean carriers, Worlds and results. The three Boolean manifests lacked only the publication change lists. The cached core’s exact source revision is unverified.

The account cases in the [value suite](../tools/c10/account_values.py) check eight complete returned Blobs and both sides of the gas boundary. Before the fix, Makoto deferred current accounts and accepted the retired 119-byte controller at 647 gas. On the corrected peer and Rust the same retired frame traps after 390 gas, a truncated current frame traps after 368, and a valid commitment completes after 605. The historical profile retains its original decoder.

The [output comparison](../tools/check_current_outputs.py) uses the Unit, single-Boolean and denied deployment histories. The signed Int, pair, conjunction, addition and mixed checks reuse this output verification at every height. It checks the fee receipt, complete typed Network output, transaction input and output roots and the executed block before certification for every height. This includes the final alias denial and the Unit out-of-gas result. Regenerate with the same patched example and `--regenerate --oracle "$driver" --peer "$peer"`. The peer receives proposal and parent inputs only. The checker retains the expected bytes separately.

The [consensus result comparison](../tools/check_current_result.py) additionally supplies the lane configuration and asset incarnation. The peer derives the fee burn from physical balances and total supply. The checker independently reconstructs the FASTPQ source manifest, sparse witness and execution projection. It reads the original result preimage from Rust’s certified block. Regenerate this archive with the same arguments as the output comparison.

The [certified comparison](../tools/check_current_certified.py) derives a checkpoint from each independently pinned signed genesis and advances the checkpoint through these original Rust histories. The local execution must agree with the full preimage of the certified result. The comparison also substitutes a different valid block for the same height. Supply `--rust-verifier "$verifier"` to check each valid and damaged history against [the Rust receipt verifier](../tools/first_release_receipts.rs) as well. The signed examples run in a single process. They exercise stored certificates without testing live validator participation.

The [C10 execution suites](../tools/c10/README.md) compare whole-program admission, terminal state, gas, cycles and registers, including protected Unit and Boolean result words and every limb of a 512-bit Int result. Their Rust adapters also check every public standalone syscall number against the pinned profile. The signed fixtures require the specified admission-library revision.

The final check feeds the shadow each durable marker from Rust’s Kura writer with the later bytes already in the store. The follower must report just the published tip. It separately checks three damaged transactions and use of the wrong profile.

## Rebuild the Rust reference

From the node root, use an empty directory for the Rust archive and a separate Cargo target. The archive leaves the sibling checkout available for other work. Rust is only used for tests.

```sh
revision=$(python3 -c 'import json; print(json.load(open("fixtures/rust-reference.json"))["revision"])')
work="$PWD/.toolchain/conformance-$revision"
rust="$work/rust"
target="$work/target"
mkdir -p "$work"
mkdir "$rust"
git -C ../iroha archive "$revision" | tar -xf - -C "$rust"
(cd "$rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 \
    -p iroha_data_model --features test-fixtures,transparent_api -p ivm_abi)
model=$(find "$target/debug/deps" -name 'libiroha_data_model-*.rlib')
k="$PWD/.toolchain/target-observer/release/kamotsu"
export MAKOTO_BLST_PREFIX="$PWD/.toolchain/blst-c/stage"
export RUSTUP_TOOLCHAIN=1.99.1
```

Use one model library from the isolated build. Run these commands in the same shell, with the peer and shadow paths above.

```sh
python3 -B tools/check_native_finality.py --rust "$rust" --rust-model-lib "$model" --peer "$peer"
python3 -B tools/check_network_decisions.py --rust "$rust" --rust-model-lib "$model" --peer "$peer"
python3 -B libraries/iroha_data_model/conformance/account_commitment/compare.py \
    --kamotsu "$k" --model-rlib "$model" --blocks fixtures/native-finality
"$k" --package tools/typed_payload/checker build
python3 -B tools/typed_payload/current.py --rust "$rust" --rust-model-lib "$model" \
    --checker tools/typed_payload/checker/target/debug/typed_payload_checker --check --scan-fields
python3 -B tools/typed_payload/table.py --current --check
python3 -B tools/instruction_inventory.py "$rust" --check
python3 -B libraries/ivm_abi/conformance/compare.py --kamotsu "$k" \
    --ivm-abi-rlib "$target"/debug/deps/libivm_abi-*.rlib
```

### Check the later Rust model

The [reference manifest](../fixtures/rust-reference.json) also records model comparisons at `5d90ffc3d3` and `431517d743`. For each one, repeat the archive and model build with the full revision from `model_comparisons` and a fresh `work` directory. Run the commands above for `check_native_finality.py`, `check_network_decisions.py` and `typed_payload/current.py --check --scan-fields`. For `431517d743` also repeat the account commitment and IVM ABI checks with the new libraries, then replay the four-validator history using that model. The comparison checks all 42 source digests as a set. It accepts the exact recorded combinations of Cargo.lock, Kura and the account commitment specification. Fixture generation and the core comparisons still require the original source profile.

### Rebuild the Rust core

For fresh supply execution and Kura publication, supply the matching full `iroha_core` library with its Cargo dependencies and fingerprints. This is the heavier Rust node build. Use the original `a1fce15b31` archive and a separate target so its feature set does not change the model build above.

```sh
(cd "$rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$work/core" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 -p iroha_core --features iroha-core-tests)
python3 -B tools/check_log_replay.py --rust "$rust" --peer "$peer" \
    --rust-core-lib "$work"/core/debug/deps/libiroha_core-*.rlib
python3 -B tools/check_native_sync.py --rust "$rust" --peer "$peer" \
    --rust-core-lib "$work"/core/debug/deps/libiroha_core-*.rlib
python3 -B tools/check_native_shadow.py --rust "$rust" --shadow "$shadow" \
    --rust-core-lib "$work"/core/debug/deps/libiroha_core-*.rlib
```

### Regenerate the signed contract ledger histories

Use Iroha `10f26b14a44110c22fb6f56fb9376b37d0ab6510` for the first twelve transfer cases through `ledger-short`. For the sixteen cases starting at `ledger-mint`, including `ledger-transfer-wrong-grant`, use Iroha `8bdcfffc2cb081915429bf62f357229eb7a6dd7d`. The nine `ledger-mixed` and `ledger-other` cases use Iroha `ade996001d9c83255681899d9514b9a8a168dc52`. The four `ledger-dual` cases use Iroha `91d9084b1d6d140aa089f205c19c37d56ae213ac`. The first eight cases starting at `ledger-routes` use Iroha `1623ab78524468957d11cd382fb878502dbc6168`. For the four starting at `ledger-routes-additional`, use `7a791a2b90dac8fc8fed2e0c0ff2e4d5b411f5ca`. The two `ledger-routes-create` cases use `e30b2f1acbcdd626da92350f6239f257f6c7c596`. Use `aa32bfdebfe86bf30bf6778cefb75b977e90b04f` for the first eleven `ledger-cross` histories through `ledger-cross-short`. The six cases starting with `ledger-cross-recredit` use Iroha `791eaf88cd68d74c2b66ac703781625882fbd17b`, including the changes at `0aa214ae7e`. For the six `ledger-cross-batch` histories use `ee78441d0ecc7cefc064327ce800d21f61cdd587`. The ten `ledger-cross-block` histories use `df52d73d859691862fe06f9854e3e20442750a4c`. For the seven `ledger-cross-payers` histories use Iroha `fa603158ee1c4f6937be9f3f62299f820e88106f`. Set `$ledger_rust` to a separate checkout of the selected revision. The exporter uses a single-process certified test chain.

```sh
(cd "$ledger_rust" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$work/ledger-build" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 -p iroha_core --features dev-tools,iroha-core-tests \
    --example makoto_certified_world_execution)
exporter="$work/ledger-build/debug/examples/makoto_certified_world_execution"
(ulimit -s hard && python3 -B tools/check_current_ledger.py --case ledger-pair --peer "$peer" \
    --oracle "$exporter" --regenerate)
```

Select each case from the ledger loop above. To reuse a single captured directory, replace `--oracle "$exporter"` with `--fixtures "$directory"`. Without `--regenerate`, the checker compares the fresh export with the recorded archive. Repeating the first six captures with the corrected host reproduced all 1,620 original files. The additional return probe copies `r10` directly into the Unit result slot.

Regenerate the supply, mixed and three-currency genesis anchors with the last exporter.

```sh
for mode in ledger-mint ledger-mint-bytes ledger-mint-pair-bytes ledger-other ledger-mixed-bytes ledger-routes ledger-routes-create ledger-cross; do
    (ulimit -s hard && "$exporter" "$work/genesis-$mode" --contract-typed bool "$mode" --genesis-anchor) || exit 1
done
```

Compare `genesis.sha256`, `header_hash.hex` and `result.hex` to `OUTPUT_PINS` in [the certificate checker](../tools/check_current_certified.py). The mint and mint-pair histories transfer ownership of the definition to the signer at genesis. The two byte policies apply to mint and burn alike. The other supply cases use the Unit genesis.

The direct grant is a separate signed transaction. Check its exact signed entry and the published `subject-permissions.bare` original before reusing the latter. The three `wrong-grant` cases supply genuine permissions for a different operation on the same holding. A missing or altered permission original stops an operation that reaches authorization. A protected return fault discards the queue before this check. In that case all four mutations of the unused permission original must preserve the published World, fee and prior State. The `ledger-burn-read` contract compares its balance with the H4 opening after asking to burn 30. H5 observes the settled H4 holding, so the old comparison fails. The checker verifies the prior State is preserved and that only the new fee changes custody.

For mixed calls the signer grants mint, burn and transfer in that order. The canonical permission set sorts burn before mint. The denial cases omit burn. The checker reconstructs each provisional balance and supply, the transfer transcript and each effect ordinal. The reverse guests burn before transferring. A 1,013-byte cap traps on the final queued instruction at byte 120.

The `ledger-other` histories add a second definition at genesis, with 1,000 units for the caller and 100 for the recipient. Starting at H3 the opening selects these holdings, while `fee-holdings.json` still names the original currency balances. Supply both `asset-incarnation.bare` and `fee-asset-incarnation.bare` to verify the result. In `ledger-other-funded`, minting 30 funds a transfer of 1,017 and a burn of 9. Repeating this call with 4 units rolls back all business effects and preserves the previously published State.

The `ledger-dual` histories reuse the two-definition genesis. The guest mints and transfers the business currency but burns the fee currency. Verify that the signed burn and the automatic charge have distinct authorities and effect ordinals. The reverse case starts with the explicit burn. The denied case grants a burn on the wrong asset. In the short case the second burn of 498,500 would leave 838 units to cover a fee of 1,233. Both holdings revert before the ordinary charge and the prior State survives.

The `ledger-recipients` cases use one business definition and two recipients. The `ledger-routes` cases add a second business definition. All fourteen have three registered accounts and pay fees in a third currency. The first twelve start from the same genesis. From H3 on, use `additional-opening.json` and `additional-definition.bare` for the second business asset. Supply `additional-asset-incarnation.bare` for result and certified execution. The order of accounts must match `opening.json`. These transfer histories grant only transfer permissions on the additional asset.

The [independent transfer checks](../tools/current_routes.py) replay each debit and credit in guest order. In `ledger-routes`, H4 leaves the first asset at 956, 135 and 59 and the second at 222, 91 and 57. In `ledger-routes-repeat`, the first call leaves 95 of the second currency. A new transfer of 80 fits but the subsequent 75 does not. Check that only the H5 fee survives and H4 State and business balances are preserved.

The second business holding may be the only one spent. In `ledger-routes-self` the credit reopens the intermediate debit on the same physical row. In `ledger-routes-drain`, the H4 debit of 250 removes the source row. The H5 opening must contain JSON `null` for it. The next debit fails with `Find::Asset` (144) and names that exact committed Global AssetId. In `ledger-routes-missing` the deletion is provisional and the same error restores both currencies. Compare with a debit exceeding a present holding, which returns `Math::NotEnoughQuantity` (0).

In `ledger-routes-create` the second recipient starts without a holding of the additional asset. The first credit of 17 emits one zero-valued `Created` event before the transfer events. A later credit of 9 reopens the holding at 17. H4 has 13 events, H5 has 12. The rollback case instead tries to credit 234 after spending 17 of 250. The source remains at 250 and the new holding stays absent. Only the fee and time events survive.

The [mixed histories](../tools/current_cross.py) start with the signer owning both business definitions. Genesis supplies are 1,150 and 370. The three accounts hold 1,000, 100 and 50 on the first definition and 250, 80 and 40 on the second. A separate currency pays fees. At H3 the signer grants mint, burn and transfer for each business definition, charging 96 gas per instruction. The permission set sorts by class and payload. The six events retain the signed order.

At H4 `ledger-cross` interleaves eight instructions. The first asset closes at 993, 117 and 61 with supply 1,171. The second closes at 262, 85 and 59 with supply 406. The checker derives every provisional balance and supply, rebuilds eight effects in guest order and checks four transfer transcripts in one transaction group. It checks the fee at the next ordinal. `ledger-cross-primary` leaves the second asset untouched. `ledger-cross-reverse` burns first. `ledger-cross-net` restores both supplies and includes a self-transfer. `ledger-cross-reopen` transfers the full second holding before a mint recreates it.

The three permission failures omit just the named right on the second definition. The funded example transfers 267 after minting 30 into a holding of 250 and burns 9, leaving 4. Repeating the queue fails on the transfer. The overdraw case requests 281 at the first call. The short case tries to burn 14 with 13 left. In all six of these refusals verify both business definitions and all holdings against the pre-call World. The previous State survives and only the direct charge and time events remain.

In `ledger-cross-recredit` the signer sends 17 of the second asset and burns the remaining 233. A mint of 255 recreates the holding, then another transfer of 5 to the same recipient restores the source to 250. The recipient gains 22, the supply increases by 22, and the other recipient gains 18 of the first asset. A transfer from the depleted holding without that mint in `ledger-cross-depleted` returns the exact missing AssetId (144) and rolls back the entire queue.

The `ledger-cross-fee` series adds explicit burns on a third asset. The complete grant costs 672 gas for seven independently scoped permissions. The guest burns 3 and 13 of the fee currency between business movements. Both burns use the contract subject. The final fee uses the signer. `ledger-cross-fee-denied` has both business burn grants and lacks just the fee burn right. `ledger-cross-fee-short` burns 3 and 497,500 and leaves too little for the automatic fee on the repeat call. `ledger-cross-fee-primary` places the fee permission first and exercises two recipients on a single business definition alongside that explicit burn.

Each `ledger-cross-batch` transaction signs two calls together. In the two successful histories, each item mints 30 on A, sends 17 to the first recipient, mints 43 on B, sends 19 to the second recipient and burns 9 on A and 7 on B. The fee variant adds an explicit burn of 3 after the first transfer in each item. Check the one automatic fee after all 12 or 14 guest effects. The first call toggles a new Boolean to true and the second leaves it false. At H5 the record starts and ends at false. At H4 the regular batch uses 3,386 gas and the fee variant uses 3,702. Repeating either costs 88 more.

The funded batch spends more than the remaining holding on its second call. The missing case exhausts B on the first call and tries to spend it again after a transfer on A. Check that the rejection names B and that neither transfer on A survives. The denied case stops at the first missing burn grant. The gas case exhausts its 2,000 limit in the second guest at offset 44, consumes 1,900 gas and pays 1,902. In each case verify the original business holdings, both supplies, absence of the new State record and the single fee. Change the signed item count and the final selector independently, including for the case where the first item already fails.

The Rust bootstrap policy retains at most 16 quantity effects per entry for the optional FASTPQ archive, including the automatic burn. Two eight-operation items plus the fee exceed this limit. Rust can commit the mandatory journal while the exporter cannot retrieve the optional tape. The successful batch histories stay within the limit to compare the complete tape and witness.

At H4 the `ledger-cross-block` histories put two or three separate signatures in one proposal. The normal and reverse cases use the same two calls with distinct signed gas limits. Both execute one six-operation queue per transaction. Compare the ordered receipts, seven FASTPQ effects per signature and two transfer groups. Only the transfer map sorts by input hash. Reversing the same two signatures changes both transfers’ opening balances, while each signed intent retains its original Poseidon value. The three-call case checks all three openings. The first successful call inserts true. Each later call finds the existing key and writes false, leaving the record false after three successes. In the fee variant each call explicitly burns 3 of the fee asset before the automatic charge. The closing payer holding is 994,883.

The gas case uses 1,649, 876 and 1,737 gas. The second call runs out at offset 104, pays 878 and leaves the earlier State, both supplies and business holdings intact. The third call sees the first call’s changes. In the funded case the first call leaves 4 of the second business asset. The second transfer overdraws and its earlier mint rolls back. In the missing case the first transfer of 250 removes that holding. The second signature reports the exact absent asset even after its provisional transfer on the first definition. Both denied calls pay for their own execution and neither contributes any transfer or State write. In the gas-first variant the first signature traps at offset 120 for 976 gas. The next call still inserts the Boolean for 1,649 gas. In the fee-short variant the first call leaves 498,935 fee units. The second call can cover its explicit burns but would then have too little for the automatic charge. Discard all its guest effects, charge 2,245 and close at 496,690.

The seven `ledger-cross-payers` histories keep the program, grants and business source fixed. The second account starts with 1,000,000 fee units and signs the second transaction at H4. Check the opening and closing fee holdings of all three accounts independently. In the two-success case the first payer spends 1,651 and the second spends 1,882. The latter records its Ed25519 controller for the first time. Both calls act on the deployer’s business holdings using the contract subject’s grants. In the missing case the rejection must name the deployer’s absent holding.

Under Iroha `specs/account_id_commitment.md` section 7.1 the first controller insert costs 64 plus 79 gas. Reserve it against the block and quote it separately from VM work. In the gas case, work uses 876 of the 1,000 signed allowance, but the receipt bills 1,019 gas and the fee is 1,021. A paid failure keeps the controller. The third signature in the reuse case pays for 1,737 gas without a second controller charge. The gas case instead returns to the first payer. In both cases reconstruct the same retained State and business holdings.

For each signature check the original external input, signed limit, transaction gas and verdict, then reconstruct that source’s settlement before opening the next. Compare the net World once, after the last signature. Reject an earlier opening reused for a later debit, a changed transfer group, and a reversal of the signed proposal order.

### Interleaved ledger contracts

Build the ledger exporter as above at Iroha `84ac1c57eba58f59b701c8b640cf8423fcb59fe3` for the first six histories. Use `8be7243fb92d4f0c08d1082c5b97b6cbd9559a83` for `ledger-cross-targets-reopen`. Set `exporter` and `reopen_exporter` to the corresponding executables. Both use a local certified test chain.

```sh
for mode in ledger-cross-targets ledger-cross-targets-same ledger-cross-targets-reverse \
        ledger-cross-targets-gas ledger-cross-targets-denied ledger-cross-targets-return \
        ledger-cross-targets-reopen; do
    driver="$exporter"
    if [ "$mode" = ledger-cross-targets-reopen ]; then driver="$reopen_exporter"; fi
    (ulimit -s hard && python3 -B tools/check_current_targets.py --case "$mode" \
        --peer "$peer" --rust-verifier "$verifier" --oracle "$driver" --regenerate) || exit 1
done
```

To use an existing export, replace `--oracle "$driver"` with `--fixtures "$directory"`, where the directory contains `genesis.wire`, `genesis-originals` and the `fresh-height-*` directories from that export.

The [checker](../tools/check_current_targets.py) starts at the signed genesis and runs each block against the preceding publication. At H2 the owner activates two addresses with nonces zero and one using the original genesis permission set. Separate registrations cost 1,295 gas and produce eight contract events. Shared code costs 847 gas and produces seven. Check the single controller record, both subjects, both aliases, the owner nonce and all lifecycle entries. Each subject has its own activation and permission row even when the code is identical.

At H3 the owner signs twelve grants in deployment order, or eleven when B lacks a burn grant. Match the 96 gas per instruction, one automatic fee, the ordered event leaves and the two sorted permission sets. Reopen the published sets in H4 proposal order. The deployment and the grants each produce one fee witness for the entire signed batch.

Each H4 transaction has one signature and one target. In A, B, A the calls cost 1,649, 1,839 and 1,737 gas. Only the last call finds an existing key. A finishes with false and B with true. The shared-image case uses 1,649 gas for B. In B, A, B the first two calls insert in the opposite order and the final B costs 1,927 gas. Match the ordered fees, supply changes, receipts, transaction outputs, State originals, complete World and certified result. Supply the evidence in order of first use as described in the [peer guide](../bins/iroha3_peer/README.md).

| Case | Rust outcome at H4 |
| --- | --- |
| `-gas` | B exhausts gas at offset 120 and pays 978. Only A has a closing key. |
| `-denied` | B lacks a burn grant. Its rejection (138) costs 1,841 and leaves A's previously committed work intact. |
| `-return` | A exhausts gas at offset 104 on its second call and pays 878. Both earlier insertions survive. |

In `-reopen`, H4 calls A, B, B and closes with A true and B false. Use the published State in reversed address order for H5. B, A, B costs 1,927, 876 and 1,927 gas. A encounters an out-of-gas trap at offset 104 after a provisional replacement. Its fee is 878. Both addresses retain their H4 values, so the State inventory and values stay unchanged while the ledger changes. Compare the two original records again in the new publication order.

For each address check the code, binding, manifest, provenance and direct grants against the parent. Refuse a redirected signature, exchanged bindings, the other target's code or a damaged inventory before publishing.

### Interleaved contracts with different deployers

Set `exporter` to the Rust example built at `2fdcf7a0fe4a839acc671a676cd042c3ecdbc389`. For the two cases with a third payer set `sponsor_exporter` to the same example built at `4642764801b00c411dac54ecfd083e1cfbba51e7`. The [comparison](../tools/check_current_owners.py) runs each of five certified successors against the preceding publication. To reuse the corresponding export substitute `--fixtures "$directory"` for `--oracle "$driver"`.

```sh
for mode in ledger-cross-owners ledger-cross-owners-reverse ledger-cross-owners-payer \
        ledger-cross-owners-gas ledger-cross-owners-denied ledger-cross-owners-missing \
        ledger-cross-owners-sponsor ledger-cross-owners-sponsor-gas; do
    driver="$exporter"
    case "$mode" in *-sponsor|*-sponsor-gas) driver="$sponsor_exporter" ;; esac
    (ulimit -s hard && python3 -B tools/check_current_owners.py --case "$mode" \
        --peer "$peer" --rust-verifier "$verifier" --oracle "$driver" --regenerate) || exit 1
done
```

A deploys at H2 and B at H3. Both use nonce zero and each pays 724 for 719 gas, three instructions and the fixed charge. Compare the entire H3 `contract-aliases.bare` from Rust with A's binding and the parent World. Reusing the name, omitting a binding or repeating the same address must fail the check. Each owner signs its own grants. At H4 A grants mint, transfer and burn on both business assets. At H5 B grants transfer and burn on both. The grants cost 96 gas each.

At H6 each transaction selects one address. Reopen the grant sets in order of first use. Follow the holder named by the deployment when reconstructing each AssetId, permission and transfer journal. Track fee balances by signer. A sends assets to B, and B can spend them in the same block. B sends 11 primary units to A, burns 9 primary units, sends 17 secondary units to the third account and burns 7 secondary units.

| Case | H6 check |
| --- | --- |
| Base | A, B, A costs 1,649, 1,333 and 1,737 gas. A finishes false and B true. |
| `-reverse` | B, A, B costs 1,333, 1,649 and 1,421 gas. B's second signature reopens its own State. |
| `-payer` | B, A, B pay for A, B, A. The fee balances for A and B change from 995,302 and 997,551 in the base case to 997,357 and 995,496. The business balances and State match the base case. |
| `-gas` | B exhausts its limit at offset 128 and pays 980. A's earlier changes survive and its second call succeeds. |
| `-denied` | B has only three grants. Its missing burn permission causes rejection 138. Check both business holdings and supplies after rollback. |
| `-missing` | B burns its full secondary holding before trying to transfer more. A pays for B's two failed calls around a successful A call. Both results must contain the same 97-byte AssetId for B, and both fees must name A. Only A publishes State. |
| `-sponsor` | Fund the third account C with 1,000,000 fee units. C pays for A twice around B's own call. Gas is 1,792, 1,333 and 1,737. The first fee includes 143 gas for recording C. |
| `-sponsor-gas` | The first call traps at offset 120. The VM spends 976 of its 1,000 allowance. C pays 1,121 including 143 controller gas and the fixed charge of two. Verify the single retained controller, B's success and A's first successful insertion for 1,649 gas. Moving the controller charge to the last receipt must fail even though every closing balance would match. |

### One signed batch across deployers

Build the Rust exporter at `f39f599f9869816a162ca5e37949e3cf5fc733ce`. Use the same two deployments and direct grants described above. At H6 supply just one External containing the ordered ContractCall items. The original signed bytes determine a single gas limit, receipt, result and ordered group of successful transfer transcripts.

```sh
for mode in ledger-cross-owners-batch ledger-cross-owners-batch-reverse \
        ledger-cross-owners-batch-payer ledger-cross-owners-batch-gas \
        ledger-cross-owners-batch-denied ledger-cross-owners-batch-missing \
        ledger-cross-owners-batch-return ledger-cross-owners-batch-reopen; do
    (ulimit -s hard && python3 -B tools/check_current_owner_batch.py --case "$mode" \
        --peer "$peer" --rust-verifier "$verifier" --oracle "$exporter" --regenerate) || exit 1
done
```

| Case | What to compare |
| --- | --- |
| Base | A signs A, B. Ten ledger operations cost 2,982 gas. Both State values become true. |
| `-reverse` | B signs B, A, B. Fourteen operations cost 4,403 gas. The last call sees B's provisional write and closes B false. |
| `-payer` | B signs A, B. Compare the business balances and supplies with the base case. The single fee of 2,984 moves to B. |
| `-gas` | B traps at byte 128. The signer pays for 2,627 gas. Neither contract publishes its provisional changes. |
| `-denied` | B lacks a burn grant. Rejection 138 discards the successful prefix, including A's State. |
| `-missing` | The single rejection 144 names B's depleted secondary holding. A pays the fee. |
| `-return` | B traps at byte 104 on its second invocation after both addresses have written State. Both insertions roll back. The batch spends 3,888 gas. |
| `-reopen` | Feed the H6 closing World and both State values into H7 in B, A order. A failed third item must retain both originals. B pays 4,066 for 4,064 gas and the fixed charge. |

### A mixed batch and a separately signed call

Use Rust `f55347f9516f44a12a7478bcf9280a90fc4f0154` for these three histories. At H6 compare both independently signed inputs, both fee receipts and each ordered transaction group. Each signature starts with the State and holdings retained by the previous one. Keep the opening inventory in first-appearance order across both signatures.

```sh
for mode in ledger-cross-owners-combined ledger-cross-owners-combined-gas \
        ledger-cross-owners-combined-missing; do
    (ulimit -s hard && python3 -B tools/check_current_owner_combined.py --case "$mode" \
        --peer "$peer" --rust-verifier "$verifier" --oracle "$exporter" --regenerate) || exit 1
done
```

| Case | H6 check |
| --- | --- |
| Base | B spends 1,333 gas on its writer, then A spends 3,070 gas on a batch calling A and B. B's second invocation replaces the first signature's insertion. |
| `-gas` | B's second invocation traps at byte 104. Roll back only the batch and keep B's first committed write and business effects. B pays 1,335 and A pays 2,557. |
| `-missing` | The batch fails with 144 on B's depleted secondary holding. A's separate call then succeeds. A pays 2,984 for the batch and 1,651 for the separate call. |

### Different argument schemas in one signed batch

Build the Rust exporter at `4c2ad88c143dddc154289dc5d0ef791d58e9bd26`. The first two deployments both declare a Boolean slot named `balance`. A accepts `(approved: Bool, n: Int)` and B accepts `(n: Int, approved: Bool)`. Each stores whether the submitted flag agrees with a comparison of the Int against its own constant. Reconstruct both schemas and every record from the signed declarations and input values, then check the exact deployed bytes and the corresponding argument originals.

```sh
for mode in ledger-cross-owners-typed ledger-cross-owners-typed-changed \
        ledger-cross-owners-typed-reverse ledger-cross-owners-typed-payer \
        ledger-cross-owners-typed-denied ledger-cross-owners-typed-gas \
        ledger-cross-owners-typed-reopen ledger-cross-owners-typed-first \
        ledger-cross-owners-typed-missing ledger-cross-owners-typed-schema \
        ledger-cross-owners-typed-atom ledger-cross-owners-typed-prepare; do
    (ulimit -s hard && python3 -B tools/check_current_owner_typed.py --case "$mode" \
        --peer "$peer" --rust-verifier "$verifier" --oracle "$exporter" --regenerate) || exit 1
done
```

| Case | Expected result |
| --- | --- |
| Base | A signs A(true, −2), B(2¹²⁸, true). Both records become true. Ten business movements and both writes share one receipt for 4,907 gas. |
| `-changed` | Changing the Int in A and the Bool in B closes both records false for 5,012 gas. |
| `-reverse` | B signs B, A, B. The last B receives −2 in place of 2¹²⁸. Its replacement closes false for a total of 7,270 gas. |
| `-payer` | B pays 4,909 for the same calls and effects as the base case. |
| `-denied` | The missing burn grant produces rejection 138 after 4,907 gas. Roll back both writers and all business movements. |
| `-gas` | With a 4,600 limit, B traps at byte 120. Charge 4,552 gas plus two fee units. |
| `-reopen` | Reopen both true records at H7. B traps at byte 80 during the replacement batch. Preserve both originals and charge 4,485 gas. |
| `-first` | Execute only A in a one-item batch. Its 2,535 gas establishes the exact charge before attempting B. |
| `-missing` | The signed first call omits its record. No VM runs. Only the fixed fee of two remains. |
| `-schema`, `-atom` | B receives A’s record or a Bool in the Int position. Each signed batch pays 2,537 and discards A’s work. |
| `-prepare` | A spends 2,535 of 3,101 gas. B needs at least 567 to prepare its arguments. The remaining 566 produces a paid refusal with the same fee as the schema rejection. |

The Rust executor checks the reservation before decoding. The records containing −2 and 2¹²⁸ need reservations of 533 and 567 gas, respectively. Successful preparation charges 427 and 460. A failed preparation consumes no additional gas. Compare the exact `Validation::NotPermitted` message in the execution output and verify that the transaction has no VM fault site. The signed negative proposals have genuine receipts. Altering an existing proposal without signing again must fail authentication and publish nothing.

### Switching between typed and argument-free writers

Use Rust `4a3543bc0f59cd76eb3fa4f59f033e46755279ee`. A keeps the signed Bool and Int interface. B uses the earlier writer with no arguments. In the no-record case the signed bytes encode an absent option. The peer must never reuse the preceding record.

```sh
for mode in ledger-cross-owners-optional ledger-cross-owners-optional-reverse \
        ledger-cross-owners-optional-return ledger-cross-owners-optional-extra \
        ledger-cross-owners-optional-late; do
    (ulimit -s hard && python3 -B tools/check_current_owner_optional.py --case "$mode" \
        --peer "$peer" --rust-verifier "$verifier" --oracle "$exporter" --regenerate) || exit 1
done
```

| Case | H6 check |
| --- | --- |
| Base | A signs A(true, −2), B(). Both State records close true for 3,868 gas. |
| `-reverse` | B signs B(), A(true, −2), B(). The last B sees its provisional insertion. A closes true and B false for 5,289 gas. |
| `-return` | A limit of 4,868 traps the returning B at byte 104. Both insertions roll back. Gas is 4,774 and the fee is 4,776. |
| `-extra` | A pays 2,537 after its valid record is also supplied to B. The extra record rejects the signature before B enters the VM. |
| `-late` | Only the final B in B, A, B receives the extra record. B pays 3,870 for the completed prefix and the fixed charge. All business effects roll back. |

### Grouped State writers from different deployers

Use the same single-process Rust exporter and verifier as above. Build the exporter at each of the following Iroha commits and set the indicated shell variables to the corresponding executables.

| Variable | Rust revision | Histories |
| --- | --- | --- |
| `groups` | `c8f009b896826b4a412d2d13bdaaaefdcd67f35f` | Grouped ledger calls except the depleted holding |
| `state_groups` | `8bd8f51cd7b92f0c3a269b168d89edfeec6eb769` | Boolean groups with one or both writers restricted to State |
| `group_block` | `cd5ce8e3df164ed6e82f31cedac6ce93318cec81` | Depleted holding, Bytes records and independent signatures |

```sh
regenerate_group() {
    (ulimit -s hard && python3 -B "tools/check_current_owner_group$1.py" \
        --case "ledger-cross-owners-group$2" --peer "$peer" \
        --rust-verifier "$verifier" --oracle "$3" --regenerate) || exit 1
}
for suffix in '' -reverse -payer -denied -extra -gas -replace -reopen \
        -mixed -mixed-forward -mixed-typed; do
    regenerate_group '' "$suffix" "$groups"
done
regenerate_group '' -missing "$group_block"
for suffix in '' -reverse -gas -mixed -wide -wide-reopen; do
    regenerate_group _state "-state$suffix" "$state_groups"
done
for suffix in -bytes -bytes-reopen; do
    regenerate_group _state "-state$suffix" "$group_block"
done
for suffix in '' -gas -reverse -reverse-gas; do
    regenerate_group _block "-block$suffix" "$group_block"
done
```

H2 and H3 deploy A and B under separate owners. H4 and H5 supply the grants. At H6 each guest reads and writes its own keys. A declares `balance`, `slot2`, `slot1`. B declares `balance`, `reserve`. The peer derives the scope from each contract address. Check the signed declarations against the Rust path originals and the authenticated World. For each address, sort by physical path without the compact length prefix. Publish only present values. To replay H7, split the previous publication at its vector lengths and remap the groups by address, since B now appears first.

| Case suffix | Expected outcome |
| --- | --- |
| Base, `-payer` | A, B costs 2,939 gas. The signer pays 2,941. Changing the signer leaves five insertions and ten business operations under the same contract subjects. |
| `-reverse` | B, A, B costs 4,312 gas. The returning B reads its two provisional insertions and replaces them. |
| `-replace`, `-reopen` | After A, B succeeds, B, A, B costs 4,752 gas at H7. A 4,379 limit traps the returning B at byte 120 after 4,237 gas. Keep all five H6 originals and discard the business movements. |
| `-gas`, `-extra` | A late VM fault in B costs 2,584 gas. Supplying an argument record to B instead fails before B starts, retaining only A’s 1,742 gas. Neither batch publishes State. |
| `-denied`, `-missing` | Missing burn permission gives rejection 138. A missing holding gives 144. Both consume 2,939 gas. Compare the 97-byte `missing-0.bare` to B’s additional asset ID. The corrected Rust exporter records the asset directly from the execution error. |
| `-mixed`, `-mixed-forward`, `-mixed-typed` | A single-key A between grouped calls to B gives 4,219 gas. A followed by B costs 2,846. Passing (true, −2) to the typed version of A costs 3,732 for the batch. |

With `-state`, both guests leave the business assets untouched. A, B costs 1,227 gas and B, A, B costs 1,902. The `-state-mixed` variant gives only A access to ledger movements and costs 2,241. The `-state-gas` trap at byte 68 costs 1,725 gas and discards both groups. The `-state-wide` and `-state-wide-reopen` histories fill all sixteen slots with twelve keys on A and four on B. The insertion costs 3,790 gas. Check the ordering of `slot10` before `slot2` and verify that all sixteen originals survive a trap at byte 76 after 5,698 gas.

The `-state-bytes` pair keeps A’s Booleans and changes B’s two records to Bytes. B stores `old` and the bytes `00 ff` on insertion and exchanges them on replacement. Check both lengths (141 and 140 bytes), each slot’s tag and all 569 published bytes. The insertion costs 1,316 gas. At H7 the replacement succeeds for 2,698 gas or rolls back after 2,485 gas.

The four `-block` cases place a separately signed State-only B call before or after A’s mixed batch. Compare both fees and the two rollback points. If the batch traps, B’s independent signature still inserts its two values in either order. A’s three values and ledger movements are absent.

| Case suffix | Gas in signature order | Result |
| --- | --- | --- |
| `-block` | 499, 2,417 | B inserts. A, B replaces B’s two records. |
| `-block-gas` | 499, 2,240 | B inserts. The batch traps in B at byte 68. |
| `-block-reverse` | 2,241, 675 | A, B inserts. B replaces both of its records. |
| `-block-reverse-gas` | 2,233, 499 | The batch traps in B at byte 92. B sees no prior records and inserts both. |

### Compare balance reads across deployers

Use the single-process Rust exporter at the revision recorded for each fixture family. Set the following shell variables to the corresponding executable paths.

| Variable | Rust exporter revision |
| --- | --- |
| `balances` | `dde8340932f00ecca4e809947113ba30f88f47d5` |
| `boundaries` | `6eaac617dba6f89a3530f0d51b451dedf368aaeb` |
| `read_grants` | `9bd2a6a903f77fdc075cfecd4b8da65495793a94` |
| `business_reads` | `1831ce3af72ec635860e4a1c603e54c3d27cb2dc` |
| `recipient_reads` | `c996313ca44a00cbc149d41272661dd57019f5bf` |
| `role_reads` | `44ef00678d29727e2a074a29c6f85a3e2a17c850` |
| `role_signers` | `6ef3b4ea431dc3a96ddf963e3d4613103e1d15b4` |

The [balance checker](../tools/check_current_owner_balance.py) checks the signed guest's account and definition operands, computes the query charges from the encoded quantities and checks the resulting Boolean records in each address's State.

```sh
regenerate_balance() {
    (ulimit -s hard && python3 -B tools/check_current_owner_balance.py \
        --case "ledger-cross-owners-balance$1" --peer "$peer" \
        --rust-verifier "$verifier" --oracle "$2" --regenerate) || exit 1
}
for suffix in '' -reverse -payer -sponsor -one -literal -denied -burn-denied \
        -gas -meter -reopen -block -block-switch -block-exact -business \
        -business-reverse -additional -dual -dual-stale -absent; do
    regenerate_balance "$suffix" "$balances"
done
for suffix in -sponsor-reopen -sponsor-denied -before-permission -at-permission; do
    regenerate_balance "$suffix" "$boundaries"
done
for suffix in -account -global -other-account; do
    regenerate_balance "$suffix" "$read_grants"
done
for suffix in -account-dual -global-dual -other-account-dual -account-stale \
        -account-return -account-all -account-burn-denied -other-account-additional; do
    regenerate_balance "$suffix" "$business_reads"
done
for suffix in -recipient -recipient-global -recipient-stale -recipient-denied \
        -recipient-return -recipients -recipients-denied; do
    regenerate_balance "$suffix" "$recipient_reads"
done
for suffix in -role-account -role-global -role-wrong -role-assignee -role-partial \
        -role-combined -role-pair -role-many -role-return -role-burn-denied; do
    regenerate_balance "$suffix" "$role_reads"
done
for suffix in -role-sponsor -role-switch; do
    regenerate_balance "$suffix" "$role_signers"
done
```

A and B deploy separately at H2 and H3. Their grants at H4 and H5 leave 998,692 and 998,886 fee units respectively. At H6 each reading guest queues its deployer’s movements, queries the signer or a literal account, writes its comparison result and returns. Apply each mint, burn or transfer only after the guest returns. A later rejection restores both guests' holdings and State while retaining one automatic fee per signature.

| Case suffix | Expected result |
| --- | --- |
| Base, `-payer`, `-reverse`, `-one` | A signing A, B gives true, false. B signing gives false, true. Each costs 6,060 gas. B, A, B costs 9,020 because B replaces its provisional record. A writer with no read followed by B costs 4,521. |
| `-business`, `-business-reverse`, `-additional` | A reads 1,000 before its own queue settles. B then reads 1,004. On the second definition the amounts are 250 and 267. With B signing B, A, B the primary holding changes from 100 to 80 to 97 before B reads again. |
| `-dual`, `-dual-stale`, `-absent` | Compare both definitions in each invocation. Checking the old 250 in B changes its result to false at the same 9,856 gas. Fully debiting B's 80 units removes the second holding. A then reads zero and pays for the absence lookup. The batch costs 9,876. |
| `-block`, `-block-switch`, `-block-exact`, `-reopen` | A separate B signature pays 2,874 before the batch. Check B's remaining 996,012 or the unchanged A holding when the signer changes. Reopening at H7 replaces both records for 6,236 gas. |
| `-literal`, `-denied`, `-burn-denied` | A literal B account works with B signing. With A signing, supply A's H2 permissions as `1.reader-permissions.bare`. Rejection 182 at byte 96 costs the full 200,000. A missing burn grant gives 138 after guest return and costs 6,060. |
| `-gas`, `-meter` | The second read cannot reserve 1,000 with a 4,188 limit. Charge 4,020. A 5,020 limit covers the reservation but falls short of the response. Charge 5,020. Both reject with 180. |
| `-account`, `-global`, `-other-account` | A signs the same A, B batch with B’s account literal in the second guest. Supply A’s genesis permissions. A direct grant to read B or a ledger-wide grant gives two true records for 5,942 gas. A grant to read C gives 182 at byte 96. Each variant has its own certified genesis. |
| `-account-dual`, `-global-dual`, `-account-stale` | A reads its own 1,000 and 250. B then reads its deployer’s 117 and 80. Both direct grants permit these reads. Comparing the old 100 instead of 117 changes only B’s outcome. Each batch costs 9,604 gas. |
| `-account-all`, `-account-return` | Reading both business holdings and the fee holding in each guest costs 13,314. In B, A, B the signer remains A. A sees 1,011 and 250. B revisits its own holdings at 97 and 56 and replaces false with true. The batch costs 14,210. |
| `-other-account-dual`, `-other-account-additional`, `-account-burn-denied` | Reading either of B’s business holdings with a grant naming C gives 182 at byte 96. With a read grant naming B and a missing burn grant, both comparisons succeed but settlement gives 138. Restore both guests’ State and holdings. |
| `-recipient`, `-recipient-global`, `-recipient-stale` | A and B read C under an account or ledger-wide grant. A sees 50 and 40. After A returns, B sees 50 and 59 plus 50 fee units. Comparing the old 40 only changes B’s result. Each batch costs 11,132 gas. |
| `-recipient-return` | In B, A, B order, C’s second holding starts at 40. Each guest sees the previous credit. The reads observe 40, 57 and 76. B replaces false with true and its last transfer leaves C with 93. The batch costs 17,518 gas. |
| `-recipients` | A single invocation of B reads B’s 117, C’s 59 and signer A’s 998,692 fee units. The entire batch costs 11,518 gas. |
| `-recipient-denied`, `-recipients-denied` | A’s direct grant for B cannot authorize a read of C. An immediate read of C fails at byte 96. A successful read of B moves the denial to byte 120. Both give 182, spend 200,000 gas and roll back both contracts’ writes and movements. |
| `-role-account`, `-role-return` | A inherits access to B for the three-definition read, or to C in B, A, B order. The batches cost 13,314 and 17,518 gas respectively. |
| `-role-global`, `-role-pair`, `-role-many`, `-role-combined` | A reads B and C with a ledger-wide role, two separate roles, two account grants on one role, or a direct B grant plus a C role. All four cost 11,518 gas. |
| `-role-wrong`, `-role-assignee`, `-role-partial` | A has access to C alone, B has global access, or A has access to B alone. The first two fail at byte 96 on B. The last fails at byte 120 on C. Rejection 182 discards the provisional writes and charges 200,000 gas. |
| `-role-burn-denied` | A inherits access to B and both balance comparisons succeed. The subject lacks the burn grant. Reject with 138, charge 9,604 gas and discard the provisional ledger and State changes. |
| `-role-sponsor` | C signs A, B. C has no direct grant row and inherits access to B. Both comparisons execute. The first is false and the second true. The 6,085 gas includes C’s first controller. |
| `-role-switch` | C signs B and spends 2,897 gas. A then signs A, B without C’s role. A’s read of B fails at byte 96 and costs 199,999 gas. C’s earlier State write, movements and controller survive. |
| `-before-permission`, `-at-permission` | The literal read has 1,249 or 1,250 remaining. Before one item fits, return 180. Once one item fits, check A's grants and return 182. Both faults occur at byte 96. |
| `-sponsor`, `-sponsor-reopen`, `-sponsor-denied` | C pays 143 once to record its controller. The first success costs 6,203 gas. At H7 the guests read 993,795. A paid denial also preserves the controller and fee, with no State file to reopen. Check 200,143 gas at H6 and 199,999 at H7. |

The role histories derive `roles.bare` from the Rust genesis originals, checking each key and retaining every role in World key order. The [checker](../tools/current_role_seal.py) compares the complete inventory with each closing World. It independently rebuilds the FASTPQ permission commitment from the bare role and token hashes and little-endian grant epochs. The signer's access depends on its exact assignments in the opening World. The checker also compares successful role-only reads with the direct permission file withheld. For a denial or mixed grant, withholding a required original must prevent publication.

### Compare finality across the complete current corpus

Use [the replay comparison](../tools/check_current_replay.py) with a checked peer and the Rust finality verifier. It reads the original chains from the archives, recomputes their expected header hashes and checks each receipt. It then damages the commit and availability signatures independently. Both Makoto commands and the Rust verifier must return all receipts before the altered tip and stop at the same height. The one-process replay starts with the signed genesis and emits H1. Checkpoint replay emits only its successors. The current corpus contains 1,327 successors across 356 histories and 712 independently altered tips. The individual checks above also verify the genesis pins independently and re-execute each transaction.

```sh
ulimit -s hard
python3 -B tools/check_current_replay.py --peer "$peer" --rust-verifier "$verifier"
```

### Regenerate inherited movement permissions

Build the single-process Rust exporter at each revision below. Assign the executable paths to the listed shell variables. The [movement checker](../tools/check_current_owner_movement.py) authenticates each genesis, reconstructs direct grants and role memberships independently, and checks settlement against the signed blocks.

| Variable | Rust exporter revision |
| --- | --- |
| `movement` | `7e4c5018d876516746b4dc3b7591e27aa8dd29a5` |
| `definition_roles` | `677fbcb9d6cd6a7d393fafa02440054a22e48a0d` |
| `later_roles` | `24d6a9103fc1c8bb0719b44dbf0c603ee5dcd15c` |
| `foreign_roles` | `c18b8ed3ccada3b94b74f6d6e9fb549b1b232393` |

```sh
regenerate_movement() {
    (ulimit -s hard && python3 -B tools/check_current_owner_movement.py \
        --case "ledger-cross-owners-movement$1" --peer "$peer" \
        --rust-verifier "$verifier" --oracle "$2" --regenerate) || exit 1
}
for suffix in '' -reverse -only -split -mint-denied -burn-denied -transfer-denied -unassigned; do
    regenerate_movement "$suffix" "$movement"
done
for suffix in -definition -definition-denied; do
    regenerate_movement "$suffix" "$definition_roles"
done
for suffix in -late -late-denied; do
    regenerate_movement "$suffix" "$later_roles"
done
for suffix in -foreign -foreign-denied; do
    regenerate_movement "$suffix" "$foreign_roles"
done
```

To compare against Rust `d987188896`, use its integration revision `789fbd25c5a646a16ba816f6a365e06cfc112ba0` for all four exporters. It carries the same example and the two native host fixes described in [PARITY.md](PARITY.md#defects-found-in-the-rust-ivm). The 14 histories, including 10 distinct genesis files, matched the pinned exports byte for byte across 6,895 files.

A and B deploy their first contracts at H2 and H3. At H4 and H5 each grants authority to its own subject. Check 96 gas per instruction, the ordered account events, the sorted direct sets and the assignment keys separately. Each role membership maps the compact pair of current AccountId and RoleId to bare unit. Assignment leaves the FASTPQ role inventory and epochs unchanged.

| Suffix | Evidence to check |
| --- | --- |
| Empty, `-reverse` | Direct grants for the primary asset and a role for the other asset. Reversing the order of grants changes the event order. A, B costs 2,982 gas and B, A, B costs 4,403. |
| `-only`, `-split` | All permissions arrive via one role or two roles per subject. There is no direct set to publish or reopen. |
| `-mint-denied`, `-burn-denied`, `-transfer-denied`, `-unassigned` | Omit one right or leave B’s role assigned only to the signer. The failed operation gives 137, 138, 142 or 142. Revert the earlier guest effects and retain the fee. |
| `-definition`, `-definition-denied` | B signs B, A. A delegates definition-wide rights. Omitting the second definition’s burn rolls back all nine preceding movements. |
| `-late`, `-late-denied` | Grant direct rights at H4 and H5, then roles at H6 and H7. The later grants must preserve the earlier direct rows. At H8 reopen the earlier originals and test the combined rights. |
| `-foreign`, `-foreign-denied` | A’s role also names B’s first holding for all three operations. B’s role names A’s first holding for burn. Initial allows assignment through the held role. Omit B’s own first burn in the second case. Neither A’s role nor the burn naming A lets B spend. Check 138 and rollback of the full batch. |

### Regenerate the instruction and fee Worlds

Use the original pinned revision and apply just the corrected exporter and its shared decision classifier from Rust `431517d743` in a separate copy. That revision distinguishes a zero mint (145), an account registered twice (131) and insufficient fee custody (130). Use the same Rust core as the supply comparison with the snapshot accessors enabled.

```sh
revision=$(python3 -c 'import json; print(json.load(open("fixtures/rust-reference.json"))["revision"])')
world="$work/world"
mkdir "$world"
git -C ../iroha archive "$revision" | tar -xf - -C "$world"
git -C ../iroha archive 431517d7432cce8ce86b9539fd0f92e5c831c5df \
    crates/iroha_core/examples/makoto_world_execution.rs \
    crates/iroha_core/examples/makoto_world_support/decision.rs | tar -xf - -C "$world"
(cd "$world" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$work/world-build" CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -j 4 -p iroha_core --no-default-features \
    --features app_api,gost,runtime,sm,telemetry,dev-tools,iroha-core-tests \
    --example makoto_world_execution)
python3 -B tools/check_current_world.py --peer "$peer" --regenerate \
    --oracle "$work/world-build/debug/examples/makoto_world_execution"
```

Omit `--regenerate` to compare the freshly exported files with the saved archive. To use an already captured exporter directory, replace `--oracle PATH` with `--fixtures DIR`.

## Regenerate the fixtures

1. Add `--regenerate` to the Rust-backed `check_native_finality.py`, `check_network_decisions.py`, `check_log_replay.py`, `check_native_sync.py` and `check_native_shadow.py` commands in that order. They compare the newly generated data with the Makoto binaries before writing it. The Kura fixtures retain the index, hash journal and four markers. They share the numbered block wires with the finality check.
2. Follow the [transaction schema instructions](../tools/typed_payload/README.md) to regenerate the type table, templates and verdicts. Rebuild the checker after any table change. Run the inventory command without `--check` to update the [coverage report](INSTRUCTIONS.md).
3. The independent [IVM ABI](../libraries/ivm_abi/README.md), [literal admission](../libraries/ivm_artifact_admission/README.md) and [scalar execution](../libraries/ivm/README.md) repositories own their fixture streams. Each comparison accepts `--write-fixture` with its Rust inputs. These commands run the saved comparisons without Rust.

```sh
for lib in ivm_abi ivm_artifact_admission ivm; do
    python3 -B "libraries/$lib/conformance/compare.py" --kamotsu "$k"
done
```

4. [Regenerate the C10 images and execution rows](../tools/c10/README.md#regenerate-from-rust) using the matching Rust IVM and Kotodama compiler. Compare with the peer after regenerating the signed bindings.

When advancing the reference, review the protocol changes and update the source digests, Rust-generated outputs, library specifications and tests together. Keep the historical readers and captures available for regression checks. A profile is selected from trusted configuration before any block is read.
