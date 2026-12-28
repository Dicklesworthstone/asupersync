#!/usr/bin/env bash
# shellcheck disable=SC2317,SC2329 # run_check invokes named function callbacks indirectly.
# Run formal proof verification checks through required remote Cargo lanes
# (bd-2rhiq). Non-Cargo model/proof tools still run on the invoking host.
# Mirrors and extends the proof-checks CI job in .github/workflows/ci.yml.
#
# Usage:
#   scripts/run_proof_checks.sh [--json] [--artifacts-dir DIR]
#
# Options:
#   --json           Emit structured JSON manifest to stdout (plus artifacts dir)
#   --artifacts-dir  Directory for proof artifacts (default: target/proof-artifacts)
#
# Exit 0 = all checks passed, non-zero = at least one failed.
#
# A test lane passes only if the target it names passed at least one test, with none
# failed, ignored or filtered beyond what the lane declares
# (scripts/main_watchdog.py tests-ran, br-asupersync-bi2462.184). The manifest carries
# those counts, and `not_attempted` names the checks a failed prerequisite left out.
#
# Cross-references:
#   CI workflow: .github/workflows/ci.yml (proof-checks job)
#   TLA+ model: formal/tla/Asupersync.tla
#   Lean spec:  formal/lean/Asupersync.lean
#   Lease tests: tests/lease_semantics.rs

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RCH_BIN="${RCH_BIN:-rch}"
RCH_CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rch_target_proof_checks}"
cd "$PROJECT_DIR"

# Parse args
JSON_MODE=false
ARTIFACTS_DIR="target/proof-artifacts"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --json) JSON_MODE=true; shift ;;
        --artifacts-dir) ARTIFACTS_DIR="$2"; shift 2 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

mkdir -p "$ARTIFACTS_DIR"

FAILED=0
TOTAL=0
PASSED=0
RESULTS=()
ATTEMPTED=()
TEST_REPORT=""    # set by count_tests: one JSON object with the counts of the current lane
TOOL_MISSING=77   # exit code of an optional check whose tool is not installed
START_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)

validate_remote_rch_binary() {
    local resolved_rch=""
    local resolved_fallback=""

    resolved_rch=$(command -v -- "$RCH_BIN") || {
        printf '%s\n' "FATAL: canonical rch executable not found: $RCH_BIN" >&2
        return 86
    }
    if [[ $(basename -- "$resolved_rch") != "rch" ]]; then
        printf '%s\n' \
            "FATAL: RCH_BIN must resolve to an executable named rch for remote proof: $resolved_rch" >&2
        return 86
    fi
    resolved_rch=$(realpath -- "$resolved_rch") || return 86
    resolved_fallback=$(realpath -- "$PROJECT_DIR/scripts/rch_ci_fallback.sh") || return 86
    if [[ $resolved_rch == "$resolved_fallback" ]]; then
        printf '%s\n' \
            "FATAL: scripts/rch_ci_fallback.sh can execute Cargo locally and is forbidden for remote proof" >&2
        return 86
    fi
}

run_check() {
    local name="$1"
    local category="$2"
    shift 2
    TOTAL=$((TOTAL + 1))

    local logfile
    logfile="$ARTIFACTS_DIR/$(echo "$name" | tr ' ' '_' | tr '[:upper:]' '[:lower:]').log"
    local status="pass"
    local start_s=$SECONDS
    TEST_REPORT=""
    ATTEMPTED+=("$name")

    echo "=== [$TOTAL] $name ==="
    if "$@" > "$logfile" 2>&1; then
        echo "  PASS"
        PASSED=$((PASSED + 1))
    else
        echo "  FAIL (see $logfile)"
        status="fail"
        FAILED=$((FAILED + 1))
        # Show last 10 lines for diagnostics
        tail -10 "$logfile" | sed 's/^/  | /'
    fi
    local elapsed=$((SECONDS - start_s))
    echo "  (${elapsed}s)"
    echo

    RESULTS+=("{\"name\":\"$name\",\"category\":\"$category\",\"status\":\"$status\",\"elapsed_s\":$elapsed,\"log\":\"$(basename "$logfile")\"${TEST_REPORT:+,\"tests\":$TEST_REPORT}}")
}

# Optional means that the tool may be missing (exit $TOOL_MISSING), which is a skip. Any
# other nonzero exit is a failed check like all others.
run_check_optional() {
    local name="$1"
    local category="$2"
    local exit_code=0
    shift 2
    TOTAL=$((TOTAL + 1))
    ATTEMPTED+=("$name")

    local logfile
    logfile="$ARTIFACTS_DIR/$(echo "$name" | tr ' ' '_' | tr '[:upper:]' '[:lower:]').log"
    local status="pass"
    local start_s=$SECONDS

    echo "=== [$TOTAL] $name (optional) ==="
    "$@" > "$logfile" 2>&1 || exit_code=$?
    if (( exit_code == 0 )); then
        echo "  PASS"
        PASSED=$((PASSED + 1))
    elif (( exit_code == TOOL_MISSING )); then
        echo "  SKIPPED: the tool is not installed, nothing was checked (see $logfile)"
        status="skip"
    else
        echo "  FAIL (see $logfile)"
        status="fail"
        FAILED=$((FAILED + 1))
        tail -10 "$logfile" | sed 's/^/  | /'
    fi
    local elapsed=$((SECONDS - start_s))
    echo "  (${elapsed}s)"
    echo

    RESULTS+=("{\"name\":\"$name\",\"category\":\"$category\",\"status\":\"$status\",\"elapsed_s\":$elapsed,\"log\":\"$(basename "$logfile")\"}")
}

run_cargo() {
    local output=""
    local status=0

    validate_remote_rch_binary || return $?

    set +e
    output=$(RCH_REQUIRE_REMOTE=1 "$RCH_BIN" exec -- env CARGO_TARGET_DIR="$RCH_CARGO_TARGET_DIR" cargo "$@" 2>&1)
    status=$?
    set -e

    printf '%s\n' "$output"
    if grep -Eq '^\[RCH\] local \(|falling back to local|^\[rch-ci-fallback\] executing locally:' <<<"$output"; then
        printf '%s\n' "FATAL: rch local fallback detected; refusing local cargo execution" >&2
        return 86
    fi
    return "$status"
}

# Did the cargo command behind OUTPUT run TARGET, and pass all of it? Cargo exits 0 for a
# filter that matches nothing and for a target whose code is compiled out. Prints the
# counts and leaves them in TEST_REPORT for the manifest.
# usage: count_tests TARGET FILTER EXIT_CODE OUTPUT     (FILTER is empty if none was passed)
count_tests() {
    local target="$1" filter="$2" exit_code="$3" output="$4"
    local verdict=0
    local -a declared=(--exit-code "$exit_code" --target "$target")

    if [[ -n $filter ]]; then declared+=(--filter "$filter"); fi
    TEST_REPORT=$(printf '%s\n' "$output" \
        | python3 "$SCRIPT_DIR/main_watchdog.py" tests-ran --log /dev/stdin "${declared[@]}") || verdict=$?
    printf 'TESTS_RAN %s\n' "${TEST_REPORT:-no report}"
    return "$verdict"
}

# usage: run_test_lane TARGET FILTER CARGO_TEST_ARGS...
run_test_lane() {
    local target="$1" filter="$2" output=""
    local status=0
    shift 2

    set +e
    output=$(run_cargo test "$@")
    status=$?
    set -e

    printf '%s\n' "$output"
    count_tests "$target" "$filter" "$status" "$output" || return 1
    return "$status"
}

# run_model_check.sh exits 0 when TLC is not installed. Only its result file tells that
# apart from a passed check, so anything but an explicit "pass" is not a pass.
run_tla_model_check() {
    local result=formal/tla/output/result.json

    bash scripts/run_model_check.sh --ci || return 1
    if grep -Fq '"status": "skipped"' "$result"; then return "$TOOL_MISSING"; fi
    grep -Fq '"status": "pass"' "$result"
}

run_native_parked_task_cancellation() {
    local output=""
    local status=0

    validate_remote_rch_binary || return $?

    set +e
    output=$(RCH_REQUIRE_REMOTE=1 "$RCH_BIN" exec -- env \
        CARGO_TARGET_DIR="$RCH_CARGO_TARGET_DIR" \
        CARGO_INCREMENTAL=0 \
        CARGO_PROFILE_TEST_DEBUG=0 \
        RUSTFLAGS='-D warnings -C debuginfo=0' \
        cargo test -p asupersync --locked --test runtime_abort_vs_cancel_semantics_audit -- --nocapture 2>&1)
    status=$?
    set -e

    printf '%s\n' "$output"
    # In addition to the checks below: the counts of a red run belong in the manifest too.
    local counted=0
    count_tests runtime_abort_vs_cancel_semantics_audit "" "$status" "$output" || counted=$?
    if [[ $status -ne 0 ]]; then
        return "$status"
    fi
    if grep -Eq '^\[RCH\] local \(|falling back to local|^\[rch-ci-fallback\] executing locally:' <<<"$output"; then
        printf '%s\n' \
            "FATAL: native parked-task cancellation proof used local fallback while RCH is required" >&2
        return 86
    fi
    if ! grep -Eq \
        'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; 0 measured; 0 filtered out' \
        <<<"$output"; then
        printf '%s\n' \
            "FATAL: native parked-task cancellation proof must run a nonzero, completely unfiltered test matrix" >&2
        return 87
    fi
    # libtest writes a test's name and its result apart. With --nocapture the output of another thread
    # can stand in between, and the result is then a line of its own, before the next test's name.
    local rejoined=""
    rejoined=$(awk '
        /^test [^ ]+ \.\.\. (ok|FAILED|ignored)$/ { name = ""; next }
        /^test [^ ]+ \.\.\. / { name = $2; next }
        name != "" && /^(ok|FAILED|ignored)$/ { print "test " name " ... " $0; name = "" }
    ' <<<"$output")
    for required_test in \
        run_test_preserves_typed_cancellation_from_a_parked_spawn \
        abort_repolls_a_mutex_parked_operation_to_graceful_cancellation \
        abort_repolls_an_explicit_cx_websocket_close_write_to_typed_cancellation \
        abort_repolls_a_capacity_parked_send_to_graceful_cancellation \
        abort_repolls_a_semaphore_parked_acquire_to_graceful_cancellation \
        local_spawn_abort_preserves_mutex_cancellation_and_waiter_cleanup \
        cross_thread_abort_on_multi_worker_runtime_preserves_mutex_cancellation_and_waiter_cleanup \
        cross_thread_cx_cancel_wakes_a_timer_parked_native_task \
        abort_and_join_complete_promptly_for_a_timer_parked_native_child \
        abort_before_first_poll_keeps_task_level_cancellation_attribution \
        local_abort_before_first_poll_keeps_task_level_cancellation_attribution \
        bi2462_271_abort_before_first_poll_masked_then_pending_repolls \
        bi2462_271_stronger_cancel_during_masked_first_poll_is_observed \
        bi2462_271_abort_before_first_poll_commit_section_completes_oneshot_recv \
        bi2462_271_spawn_batch_wakes_idle_workers \
        cancellation_published_at_the_end_of_pending_repolls_user_code \
        acknowledged_cancellation_can_finish_async_cleanup_before_join_completes \
        ordinary_spawn_keeps_cancellation_dominant_for_cancellation_blind_late_values \
        read_only_cancellation_observation_does_not_reclassify_a_late_value \
        spawn_blocking_discards_a_late_value_after_wrapper_cancellation \
        spawn_blocking_in_discards_a_late_value_after_wrapper_cancellation \
        legacy_state_task_panic_after_abort_remains_panicked \
        legacy_state_ready_future_drop_panic_is_published_as_join_error \
        legacy_state_task_keeps_cancellation_dominant_result_attribution \
        terminal_publication_boundary_preserves_panics_as_join_errors \
        panic_during_cancel_cleanup_outranks_task_cancellation \
        mailbox_and_scope_spawn_paths_classify_before_terminal_publication \
        sibling_terminal_handle_publishers_are_cx_independent \
        task_handle_abort_publishes_via_same_stable_envelope_as_cancel \
        task_handle_abort_strengthens_existing_cancel_reason \
        task_handle_abort_defers_panic_isolated_wakers_to_runtime_publication \
        task_handle_abort_default_reason_is_user_kind_not_force_kill \
        cx_cancel_with_publishes_via_same_stable_envelope_as_abort \
        cx_cancel_fast_uses_same_publish_mechanism_minimal_attribution \
        no_unsafe_thread_termination_in_abort_or_cancel_paths \
        abort_path_uses_weak_handle_to_avoid_keeping_task_alive \
        cancel_handlers_run_on_both_abort_and_cancel_via_same_checkpoint_path \
        abort_does_not_have_separate_force_kill_method \
        abort_with_reason_does_not_call_drop_guard_bypass_machinery \
        cross_reference_to_prior_audits \
        checked_zero_quota_refuses_before_publication_on_native_current_thread \
        checked_zero_quota_refuses_before_publication_on_native_sharded_workers \
        checked_owned_permit_cancellation_and_same_poll_reuse_on_native_current_thread \
        checked_owned_permit_cancellation_and_same_poll_reuse_on_native_sharded_workers \
        checked_other_primitives_refuse_cancel_and_reuse_on_native_current_thread \
        checked_other_primitives_refuse_cancel_and_reuse_on_native_sharded_workers \
        a_cancelled_loop_of_sleeps_returns_to_the_scheduler_every_turn \
        cancellable_join_releases_region_cancelled_blocking_caller_before_pool_retirement \
        cancellable_join_forwards_cross_thread_owner_cancel_to_blocking_task \
        crate_atomic_ordering_is_the_core_ordering_the_publication_pins_name \
        stable_publication_pins_reject_relaxed_orderings \
        watch_and_broadcast_cancel_without_producer_on_native_current_thread \
        watch_and_broadcast_cancel_without_producer_on_native_sharded_workers \
        native_nested_masks_preserve_checkpoint_deferral_and_unwind_restoration \
        stream_cancellation::channel_streams_cancel_without_producer_on_native_current_thread \
        stream_cancellation::channel_streams_cancel_without_producer_on_native_sharded_workers
    do
        if ! grep -Fq "test ${required_test} ... ok" <<<"$output"$'\n'"$rejoined"; then
            printf '%s\n' \
                "FATAL: native parked-task cancellation proof did not pass required sentinel ${required_test}" >&2
            return 88
        fi
    done
    return "$counted"
}

run_v044_downstream_cancel_compatibility() {
    local output=""
    local status=0

    validate_remote_rch_binary || return $?

    set +e
    output=$(RCH_REQUIRE_REMOTE=1 "$RCH_BIN" exec -- env \
        CARGO_TARGET_DIR="$RCH_CARGO_TARGET_DIR" \
        CARGO_INCREMENTAL=0 \
        CARGO_PROFILE_DEV_DEBUG=0 \
        RUSTFLAGS='-D warnings -C debuginfo=0' \
        cargo run --manifest-path \
        tests/fixtures/downstream-consumer-proof/Cargo.toml \
        --bin v044_cancel_compat_consumer 2>&1)
    status=$?
    set -e

    printf '%s\n' "$output"
    if [[ $status -ne 0 ]]; then
        return "$status"
    fi
    if grep -Eq '^\[RCH\] local \(|falling back to local|^\[rch-ci-fallback\] executing locally:' <<<"$output"; then
        printf '%s\n' \
            "FATAL: published v0.4.4 cancellation canary used local fallback while RCH is required" >&2
        return 86
    fi
    for required_signal in \
        V044_CANCEL_COMPAT_NEGATIVE_RED \
        V044_CANCEL_COMPAT_POSITIVE_GREEN \
        V044_CANCEL_COMPAT_CASES=3
    do
        if ! grep -Fq "$required_signal" <<<"$output"; then
            printf '%s\n' \
                "FATAL: published v0.4.4 cancellation canary did not emit ${required_signal}" >&2
            return 88
        fi
    done
    if grep -Eq '(^|[^0-9])0 passed|filtered out|ignored|skipped' <<<"$output"; then
        printf '%s\n' \
            "FATAL: published v0.4.4 cancellation canary emitted a zero, filtered, ignored, or skipped result" >&2
        return 87
    fi
}

run_suite() {
echo "=== Asupersync Proof Verification Suite (bd-2rhiq) ==="
echo "Artifacts: $ARTIFACTS_DIR"
echo ""

# ---- Category: Escaped-Defect Release Blockers ----

run_check "Native parked-task cancellation boundary" "integration-proofs" \
    run_native_parked_task_cancellation
if (( FAILED != 0 )); then
    echo "Stopping: native cancellation prerequisite failed; later checks were not attempted." >&2
    return 0 # Generate the failure manifest before exiting nonzero below.
fi

run_check "Published v0.4.4 downstream cancellation compatibility" "integration-proofs" \
    run_v044_downstream_cancel_compatibility
if (( FAILED != 0 )); then
    echo "Stopping: downstream cancellation prerequisite failed; later checks were not attempted." >&2
    return 0
fi

# ---- Category: Rust Proof Tests ----

run_check "Certificate verification" "rust-proofs" \
    run_test_lane lib plan::certificate --lib plan::certificate --all-features -- --nocapture

run_check "Obligation formal checks" "rust-proofs" \
    run_test_lane lib obligation --lib obligation --all-features -- --nocapture

run_check "Lab oracle invariant checks" "rust-proofs" \
    run_test_lane lib lab::oracle --lib lab::oracle --all-features -- --nocapture

run_check "Cancellation protocol tests" "rust-proofs" \
    run_test_lane lib types::cancel --lib types::cancel --all-features -- --nocapture

run_check "Combinator algebraic laws" "rust-proofs" \
    run_test_lane lib combinator::laws --lib combinator::laws --all-features -- --nocapture

run_check "TLA+ export smoke test" "rust-proofs" \
    run_test_lane lib trace::tla_export --lib trace::tla_export --all-features -- --nocapture

run_check "Trace canonicalization" "rust-proofs" \
    run_test_lane lib trace::canonicalize --lib trace::canonicalize --all-features -- --nocapture

# ---- Category: Integration Proof Tests ----

run_check "Lease semantics and liveness" "integration-proofs" \
    run_test_lane lease_semantics "" --test lease_semantics -- --nocapture

run_check "Close quiescence regression" "integration-proofs" \
    run_test_lane close_quiescence_regression "" --test close_quiescence_regression -- --nocapture

run_check "Refinement conformance" "integration-proofs" \
    run_test_lane refinement_conformance "" --test refinement_conformance -- --nocapture

# ---- Category: DPOR ----

run_check "DPOR exploration" "dpor" \
    run_test_lane dpor_exploration "" --test dpor_exploration --all-features -- --nocapture

# ---- Category: TLA+ Model Checking (optional, requires TLC) ----

run_check_optional "TLA+ bounded model check" "tla-model" \
    run_tla_model_check

# ---- Category: Lean Proof Build (optional, requires lake) ----

if command -v lake &>/dev/null; then
    run_check "Lean proof build" "lean-proofs" \
        lake --dir formal/lean build
else
    TOTAL=$((TOTAL + 1))
    ATTEMPTED+=("Lean proof build")
    echo "=== [skip] Lean proof build (lake not installed) ==="
    echo "  Install elan/lean4 to enable: curl -sSf https://raw.githubusercontent.com/leanprover/elan/main/elan-init.sh | sh"
    echo
    RESULTS+=("{\"name\":\"Lean proof build\",\"category\":\"lean-proofs\",\"status\":\"skip\",\"elapsed_s\":0,\"log\":\"\"}")
fi

}

run_suite

# ---- Generate manifest ----

END_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
GIT_SHA=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
GIT_BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")

# Build JSON array from results
RESULTS_JSON="["
for i in "${!RESULTS[@]}"; do
    if [ "$i" -gt 0 ]; then RESULTS_JSON+=","; fi
    RESULTS_JSON+="${RESULTS[$i]}"
done
RESULTS_JSON+="]"

# A failed prerequisite ends the suite early. Name what it left out, from the calls above.
ATTEMPTED_LINES=$(printf '%s\n' "${ATTEMPTED[@]}")
NOT_ATTEMPTED_JSON=""
while IFS= read -r name; do
    grep -Fxq -- "$name" <<<"$ATTEMPTED_LINES" || NOT_ATTEMPTED_JSON+="${NOT_ATTEMPTED_JSON:+,}\"$name\""
done < <(sed -nE 's/^[[:space:]]*run_check(_optional)? "([^"]+)".*/\2/p' "$SCRIPT_DIR/run_proof_checks.sh")

MANIFEST=$(cat <<ENDJSON
{
    "version": "1.0.0",
    "bead": "bd-2rhiq",
    "started_at": "$START_TS",
    "finished_at": "$END_TS",
    "git_sha": "$GIT_SHA",
    "git_branch": "$GIT_BRANCH",
    "total": $TOTAL,
    "passed": $PASSED,
    "failed": $FAILED,
    "skipped": $((TOTAL - PASSED - FAILED)),
    "status": "$([ "$FAILED" -eq 0 ] && echo "pass" || echo "fail")",
    "not_attempted": [$NOT_ATTEMPTED_JSON],
    "checks": $RESULTS_JSON
}
ENDJSON
)

echo "$MANIFEST" > "$ARTIFACTS_DIR/manifest.json"

echo "========================================"
echo "Results: $PASSED/$TOTAL passed, $FAILED failed, $((TOTAL - PASSED - FAILED)) skipped"
if [[ -n $NOT_ATTEMPTED_JSON ]]; then echo "Not attempted: $NOT_ATTEMPTED_JSON"; fi
echo "Manifest: $ARTIFACTS_DIR/manifest.json"

if $JSON_MODE; then
    echo "$MANIFEST"
fi

exit "$FAILED"
