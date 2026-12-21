#!/bin/sh
# Verify the library pins, then format-check, build and test the node packages against them.
#
# usage: tools/check.sh [--revision LIBRARY=SIGNED_REVISION ...]
#
# The libraries are staged from their pinned or explicitly selected revisions (see tools/stage_pinned.py), so
# uncommitted or branched work in libraries/<name> does not affect the result. The packages
# are copied from the working tree of bins/. Everything is written under target/check.
#
# Environment:
#   MAKOTO_BLST_PREFIX  staged blst C library (required; kotowari/01-language.md section 6.4)
#   KAMOTSU             compiler to use (default .toolchain/target-observer/release/kamotsu)
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
kamotsu=${KAMOTSU:-$root/.toolchain/target-observer/release/kamotsu}
stage=target/check
logs=$stage/logs

if [ -z "${MAKOTO_BLST_PREFIX:-}" ] || [ ! -f "$MAKOTO_BLST_PREFIX/lib/libblst.a" ]; then
    echo "check: set MAKOTO_BLST_PREFIX to a directory containing include/blst.h and lib/libblst.a" >&2
    exit 2
fi
if [ ! -x "$kamotsu" ]; then
    echo "check: no compiler at $kamotsu" >&2
    exit 2
fi

step() {
    printf '%s %s\n' "$(date +%H:%M:%S)" "$*"
}

step "compiler $kamotsu"
python3 tools/stage_pinned.py "$stage" "$@"
python3 tools/stage_pinned.py --live
mkdir -p "$logs"

status=0
for package in iroha3_peer iroha3_shadow; do
    dir=$stage/bins/$package
    step "fmt --check $package"
    if ! "$kamotsu" --package "$dir" fmt --check > "$logs/$package-fmt.log" 2>&1; then
        tail -20 "$logs/$package-fmt.log"
        echo "check: $package is not formatted" >&2
        status=1
    fi
    step "build $package"
    if ! "$kamotsu" --package "$dir" build > "$logs/$package-build.log" 2>&1; then
        tail -40 "$logs/$package-build.log"
        echo "check: $package did not build" >&2
        exit 1
    fi
    grep ' linked ' "$logs/$package-build.log" || true
done

step "replay current Rust fixtures"
peer="$stage/bins/iroha3_peer/target/debug/iroha3_peer"
bindings="$stage/libraries/ivm_artifact_admission/conformance/executable"
python3 -B tools/check_native_finality.py --recorded --peer "$peer"
python3 -B tools/check_network_decisions.py --recorded --peer "$peer"
python3 -B tools/check_log_replay.py --recorded --peer "$peer"
python3 -B tools/check_current_world.py --recorded --peer "$peer"
python3 -B tools/check_current_deployment.py --recorded --sequential --peer "$peer" --bindings "$bindings/unit-a1fce15b31.bin.gz"
python3 -B tools/check_current_contract.py --recorded --peer "$peer" --bindings "$bindings/unit-a1fce15b31.bin.gz"
python3 -B tools/check_current_bool.py --recorded --peer "$peer" --bindings "$bindings/bool-a1fce15b31.bin.gz"
python3 -B tools/check_current_integer.py --recorded --peer "$peer" --bindings "$bindings/int-a1fce15b31.bin.gz"
python3 -B tools/check_current_addition.py --recorded --peer "$peer" --bindings "$bindings/int-math-a1fce15b31.bin.gz"
python3 -B tools/check_current_review.py --recorded --peer "$peer"
python3 -B tools/check_current_review.py --case block-argument --recorded --peer "$peer"
python3 -B tools/check_current_review.py --case block-argument-write --recorded --peer "$peer"
python3 -B tools/check_current_review.py --case batch-argument-write --recorded --peer "$peer"
python3 -B tools/check_current_review.py --case batch-argument-many --recorded --peer "$peer"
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
    python3 -B tools/check_current_ledger.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-targets ledger-cross-targets-same ledger-cross-targets-reverse \
        ledger-cross-targets-gas ledger-cross-targets-denied ledger-cross-targets-return \
        ledger-cross-targets-reopen; do
    python3 -B tools/check_current_targets.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners ledger-cross-owners-reverse ledger-cross-owners-payer \
        ledger-cross-owners-gas ledger-cross-owners-denied ledger-cross-owners-missing \
        ledger-cross-owners-sponsor ledger-cross-owners-sponsor-gas; do
    python3 -B tools/check_current_owners.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-batch ledger-cross-owners-batch-reverse \
        ledger-cross-owners-batch-payer ledger-cross-owners-batch-gas \
        ledger-cross-owners-batch-denied ledger-cross-owners-batch-missing \
        ledger-cross-owners-batch-return ledger-cross-owners-batch-reopen; do
    python3 -B tools/check_current_owner_batch.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-combined ledger-cross-owners-combined-gas \
        ledger-cross-owners-combined-missing; do
    python3 -B tools/check_current_owner_combined.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-typed ledger-cross-owners-typed-changed \
        ledger-cross-owners-typed-reverse ledger-cross-owners-typed-payer \
        ledger-cross-owners-typed-denied ledger-cross-owners-typed-gas \
        ledger-cross-owners-typed-reopen ledger-cross-owners-typed-first \
        ledger-cross-owners-typed-missing ledger-cross-owners-typed-schema \
        ledger-cross-owners-typed-atom ledger-cross-owners-typed-prepare; do
    python3 -B tools/check_current_owner_typed.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-optional ledger-cross-owners-optional-reverse \
        ledger-cross-owners-optional-return ledger-cross-owners-optional-extra \
        ledger-cross-owners-optional-late; do
    python3 -B tools/check_current_owner_optional.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-group ledger-cross-owners-group-reverse \
        ledger-cross-owners-group-payer ledger-cross-owners-group-denied \
        ledger-cross-owners-group-missing ledger-cross-owners-group-extra \
        ledger-cross-owners-group-gas ledger-cross-owners-group-replace \
        ledger-cross-owners-group-reopen ledger-cross-owners-group-mixed \
        ledger-cross-owners-group-mixed-forward ledger-cross-owners-group-mixed-typed; do
    python3 -B tools/check_current_owner_group.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-group-state ledger-cross-owners-group-state-reverse \
        ledger-cross-owners-group-state-mixed ledger-cross-owners-group-state-gas \
        ledger-cross-owners-group-state-wide ledger-cross-owners-group-state-wide-reopen \
        ledger-cross-owners-group-state-bytes ledger-cross-owners-group-state-bytes-reopen; do
    python3 -B tools/check_current_owner_group_state.py --case "$mode" --recorded --peer "$peer"
done
for mode in ledger-cross-owners-group-block ledger-cross-owners-group-block-gas \
        ledger-cross-owners-group-block-reverse ledger-cross-owners-group-block-reverse-gas; do
    python3 -B tools/check_current_owner_group_block.py --case "$mode" --recorded --peer "$peer"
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
        --recorded --peer "$peer"
done
for suffix in '' -reverse -only -split -mint-denied -burn-denied -transfer-denied \
        -unassigned -definition -definition-denied -late -late-denied -foreign -foreign-denied; do
    python3 -B tools/check_current_owner_movement.py --case "ledger-cross-owners-movement$suffix" \
        --recorded --peer "$peer"
done
python3 -B tools/check_current_mixed.py --recorded --peer "$peer" --bindings "$bindings/mixed-a1fce15b31.bin.gz"
python3 -B tools/check_current_mixed.py --case block-mixed --recorded --peer "$peer" --bindings "$bindings/mixed-a1fce15b31.bin.gz"
python3 -B tools/check_current_pair.py --recorded --peer "$peer" --bindings "$bindings/multi-bool-a1fce15b31.bin.gz"
python3 -B tools/check_current_conjunction.py --recorded --peer "$peer" --bindings "$bindings/multi-bool-a1fce15b31.bin.gz"
python3 -B tools/check_current_state_reads.py --recorded --peer "$peer"
python3 -B tools/check_current_state_present.py --recorded --peer "$peer"
for mode in write clear reserved output-short output-exact output-above; do
    python3 -B tools/check_current_state_write.py --recorded --case "$mode" --peer "$peer"
done
for mode in write exact clear gas remove remove-gas; do
    python3 -B tools/check_current_state_count.py --recorded --case "$mode" --peer "$peer"
done
for mode in cycle abort no-result bad-result divide-word wrong bad-record bad-path native; do
    python3 -B tools/check_current_state_fault.py --recorded --case "$mode" --peer "$peer"
done
for mode in string-write bytes-write name-write unit-write quantity-write \
            int-write decimal-write int-divide decimal-divide int-arithmetic decimal-arithmetic; do
    python3 -B tools/check_current_state_record.py --recorded --case "$mode" --peer "$peer"
done
for mode in math-mantissa math-scale math-repeat math-exact-scale math-bad-scale \
            math-inexact math-negative-quantity math-underflow math-rounding \
            math-mode math-reserved math-root math-address int-pointer decimal-pointer; do
    python3 -B tools/check_current_state_math.py --recorded --case "$mode" --peer "$peer"
done
for mode in items-1 items-2 items-get-1 items-get-2 multi-slots-3 \
            multi-slots-8 multi-slots-9 multi-slots-16 multi-delete-2 multi-delete-8; do
    python3 -B tools/check_current_state_group.py --recorded --case "$mode" --peer "$peer"
done
for mode in multi-hints multi-hints-gas multi-cycle multi-contract-abort \
            multi-fee-read multi-foreign-get multi-malformed-open; do
    python3 -B tools/check_current_state_group_fault.py --recorded --case "$mode" --peer "$peer"
done
for ty in bool int decimal quantity bytes name string unit; do
    python3 -B tools/check_current_state_group_record.py --recorded --case "$ty" --peer "$peer"
    python3 -B tools/check_current_state_map.py --recorded --case "$ty" --peer "$peer"
done
for mode in batch-items-1 batch-items-2 batch-fail; do
    python3 -B tools/check_current_state_batch.py --recorded --case "$mode" --peer "$peer"
done
for mode in count empty full-page scan exact scan-gas zero-limit bad-limit bad-cursor wrong-scope; do
    python3 -B tools/check_current_state_range.py --recorded --case "$mode" --peer "$peer"
done
for mode in multi-large-open multi-large-set large-write; do
    python3 -B tools/check_current_state_large.py --recorded --case "$mode" --peer "$peer"
done
for mode in block-calls block-rollback; do
    python3 -B tools/check_current_state_block.py --recorded --case "$mode" --peer "$peer"
done
for mode in block-clock block-identity block-identity-wrong balance-read \
            balance-gas balance-meter balance-block balance-batch \
            balance-keys balance-batch-gas balance-after-gas balance-faults; do
    python3 -B tools/check_current_context.py --recorded --case "$mode" --peer "$peer"
done
python3 -B tools/check_current_denied.py --recorded --peer "$peer" --bindings "$bindings/unit-a1fce15b31.bin.gz"
python3 -B tools/check_current_outputs.py --recorded --peer "$peer" --unit-bindings "$bindings/unit-a1fce15b31.bin.gz" --bool-bindings "$bindings/bool-a1fce15b31.bin.gz"
python3 -B tools/check_current_result.py --recorded --peer "$peer" --unit-bindings "$bindings/unit-a1fce15b31.bin.gz" --bool-bindings "$bindings/bool-a1fce15b31.bin.gz"
python3 -B tools/check_current_certified.py --recorded --peer "$peer" --unit-bindings "$bindings/unit-a1fce15b31.bin.gz" --bool-bindings "$bindings/bool-a1fce15b31.bin.gz"
python3 -B tools/check_native_sync.py --peer "$peer"
python3 -B bins/iroha3_peer/tests/check_sync.py --binary "$peer"
step "compare C10 guest execution with Rust"
python3 -B tools/c10/compare.py --peer "$peer"
python3 -B tools/c10/compare.py --values --peer "$peer"
python3 -B tools/c10/compare.py --host --peer "$peer"
python3 -B tools/c10/unit_arguments.py --peer "$peer" --bindings "$bindings/unit-args-a1fce15b31.bin.gz"
python3 -B tools/c10/unit.py --peer "$peer" --bindings "$bindings/unit-a1fce15b31.bin.gz"
python3 -B tools/c10/bool_call.py --peer "$peer" --bindings "$bindings/bool-a1fce15b31.bin.gz"
python3 -B tools/c10/multi_bool.py --peer "$peer" --bindings "$bindings/multi-bool-a1fce15b31.bin.gz"
python3 -B tools/c10/int_call.py --peer "$peer" --bindings "$bindings/int-a1fce15b31.bin.gz"
python3 -B tools/c10/int_math.py --peer "$peer" --bindings "$bindings/int-math-a1fce15b31.bin.gz"
python3 -B tools/c10/mixed.py --peer "$peer" --bindings "$bindings/mixed-a1fce15b31.bin.gz"

step "check Kura shadow"
python3 -B tools/check_native_shadow.py --shadow "$stage/bins/iroha3_shadow/target/debug/iroha3_shadow"

step "test --native iroha3_peer"
if ! "$kamotsu" --package "$stage/bins/iroha3_peer" test --native > "$logs/iroha3_peer-test.log" 2>&1; then
    grep -v ' \.\.\. ok$\| agrees with the interpreter$' "$logs/iroha3_peer-test.log" | tail -40
    echo "check: the peer suite failed (log: $logs/iroha3_peer-test.log)" >&2
    exit 1
fi
grep 'tests and examples passed\|agree with the interpreter' "$logs/iroha3_peer-test.log" | sed 's/^ *//'
if ! grep -q ' 0 disagree, 0 not run natively' "$logs/iroha3_peer-test.log"; then
    echo "check: some native results disagree or did not run" >&2
    exit 1
fi

if [ "$status" -ne 0 ]; then
    echo "check: failed" >&2
    exit "$status"
fi
step "check passed (logs in $logs)"
