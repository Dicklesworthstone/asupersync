#!/usr/bin/env bash
# Distributed E2E Test Runner (bd-26l3)
#
# Runs the distributed subsystem E2E tests (RaptorQ encode/distribute/recover,
# snapshot serialization, bridge state machine, hash ring, region recovery)
# with deterministic settings and artifact capture on failure, then the
# scenarios with real sockets and with replicas and workers that are processes of
# their own.
#
# Usage:
#   ./scripts/test_distributed_e2e.sh [test_filter]
#
# Environment Variables:
#   TEST_LOG_LEVEL - error|warn|info|debug|trace (default: trace)
#   RUST_LOG       - tracing filter (default: asupersync=debug)
#   RUST_BACKTRACE - 1 to enable backtraces (default: 1)
#   TEST_SEED      - deterministic seed override (default: 0xDEADBEEF)
#   SUITE_TIMEOUT  - seconds for build and run together (the runner sets it)
#   E2E_BASE       - commit under test (default: HEAD)
#   E2E_OVERLAY_PATHS - own files on top of it while developing, separated by colons
#   RCH_BIN        - rch executable used for all Cargo commands (default: rch)
#   RCH_TARGET_DIR - remote Cargo target directory

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "${SCRIPT_DIR}/e2e_suite_lib.sh"
OUTPUT_DIR="${PROJECT_ROOT}/target/e2e-results/distributed"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
RUN_STARTED_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LOG_FILE="${OUTPUT_DIR}/distributed_e2e_${TIMESTAMP}.log"
INVARIANT_LOG="${OUTPUT_DIR}/distributed_invariants_${TIMESTAMP}.log"
PROCESS_LOG="${OUTPUT_DIR}/distributed_processes_${TIMESTAMP}.log"
ARTIFACT_DIR="${OUTPUT_DIR}/artifacts_${TIMESTAMP}"
TEST_FILTER="${1:-}"
RCH_BIN="${RCH_BIN:-rch}"
RCH_TARGET_DIR="${RCH_TARGET_DIR:-${TMPDIR:-/tmp}/rch-target-distributed-e2e-${USER:-unknown}-${TIMESTAMP}-$$}"
WORKLOAD_ID="${WORKLOAD_ID:-AA01-WL-DIST-001}"
RUNTIME_PROFILE="${RUNTIME_PROFILE:-distributed-shadow}"
WORKLOAD_CONFIG_REF="${WORKLOAD_CONFIG_REF:-scripts/test_distributed_e2e.sh::e2e_distributed+distributed_trace_remote_invariants}"

export TEST_LOG_LEVEL="${TEST_LOG_LEVEL:-trace}"
export RUST_LOG="${RUST_LOG:-asupersync=debug}"
export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"
export TEST_SEED="${TEST_SEED:-0xDEADBEEF}"

if ! command -v "$RCH_BIN" >/dev/null 2>&1; then
    echo "FATAL: rch is required and was not found/executable at: ${RCH_BIN}" >&2
    exit 1
fi
RUN_WITH_RCH_BOOL="true"

suite_select_commit "$PROJECT_ROOT"

# All stages build the same commit and share one time limit.
run_cargo() {
    run_in_time "$RCH_BIN" exec "${SUITE_SOURCE[@]}" -- \
        env CARGO_TARGET_DIR="$RCH_TARGET_DIR" cargo "$@"
}

mkdir -p "$OUTPUT_DIR" "$ARTIFACT_DIR"

echo "==================================================================="
echo "              Asupersync Distributed E2E Tests                     "
echo "==================================================================="
echo ""
echo "Config:"
echo "  TEST_LOG_LEVEL:  ${TEST_LOG_LEVEL}"
echo "  RUST_LOG:        ${RUST_LOG}"
echo "  TEST_SEED:       ${TEST_SEED}"
echo "  Timeout:         ${SUITE_TIMEOUT}s"
echo "  Commit:          ${SUITE_COMMIT:-unknown}"
echo "  Timestamp:       ${TIMESTAMP}"
echo "  Output:          ${LOG_FILE}"
echo "  Invariants:      ${INVARIANT_LOG}"
echo "  Artifacts:       ${ARTIFACT_DIR}"
echo "  Workload:        ${WORKLOAD_ID}"
echo "  Profile:         ${RUNTIME_PROFILE}"
echo "  RCH_BIN:         ${RCH_BIN}"
echo "  RCH target dir:  ${RCH_TARGET_DIR}"
echo "  RCH mode:        enabled"
echo ""

# --- Section: Run E2E tests ---
echo ""
echo ">>> [1/4] Running distributed E2E tests..."

TEST_RESULT=0
CARGO_ARGS=(--test e2e_distributed --all-features)
RUN_ARGS=(--nocapture --test-threads=1)

if [ -n "$TEST_FILTER" ]; then
    RUN_ARGS+=("$TEST_FILTER")
fi

pushd "$PROJECT_ROOT" >/dev/null
if run_cargo test "${CARGO_ARGS[@]}" -- "${RUN_ARGS[@]}" 2>&1 | tee "$LOG_FILE"; then
    TEST_RESULT=0
else
    TEST_RESULT=$?
fi

# --- Section: Run invariant tests ---
echo ""
echo ">>> [2/4] Running distributed/trace/remote invariant tests..."

INVARIANT_RESULT=0
if run_cargo test --test distributed_trace_remote_invariants --all-features -- --nocapture --test-threads=1 2>&1 | tee "$INVARIANT_LOG"; then
    INVARIANT_RESULT=0
else
    INVARIANT_RESULT=$?
fi

# Real sockets (E2E-DIST-01), separate replica processes (E2E-DIST-02, E2E-DIST-03), a PBFT
# group with a faulty replica (E2E-DIST-04) and a separate worker process (E2E-DIST-05)
PROCESS_RESULT=0
if run_cargo test --test distributed_process_e2e --features test-internals,tls -- --nocapture --test-threads=1 2>&1 | tee "$PROCESS_LOG"; then
    PROCESS_RESULT=0
else
    PROCESS_RESULT=$?
fi
popd >/dev/null

# --- Section: Failure Pattern Analysis ---
echo ""
echo ">>> [3/4] Checking output for failure patterns..."

PATTERN_FAILURES=0

check_pattern() {
    local pattern="$1"
    local label="$2"
    local found=0
    for f in "$LOG_FILE" "$INVARIANT_LOG" "$PROCESS_LOG"; do
        if grep -q "$pattern" "$f" 2>/dev/null; then
            found=1
        fi
    done
    if [ "$found" -eq 1 ]; then
        echo "  ERROR: ${label}"
        grep -hn "$pattern" "$LOG_FILE" "$INVARIANT_LOG" "$PROCESS_LOG" | head -5 > "${ARTIFACT_DIR}/${label// /_}.txt" 2>/dev/null || true
        ((PATTERN_FAILURES++)) || true
    fi
}

check_pattern "panicked at"         "panic detected"
check_pattern "assertion failed"    "assertion failure"
check_pattern "test result: FAILED" "cargo reported failures"
check_pattern "Busy loop detected"  "busy loop detected"
check_pattern "SnapshotError"       "snapshot error"
check_pattern "RecoveryError"       "recovery error"
check_pattern "obligation.*leak"    "obligation leak"
check_pattern "causality.*violation" "causality violation"

if grep -Eq '^\[RCH\] local \(|falling back to local' "$LOG_FILE" "$INVARIANT_LOG" "$PROCESS_LOG" 2>/dev/null; then
    echo "  ERROR: rch local fallback detected"
    echo "rch local fallback detected; refusing local cargo execution" > "${ARTIFACT_DIR}/rch_local_fallback.txt"
    ((PATTERN_FAILURES++)) || true
fi

if ! suite_bind_commit "$LOG_FILE" "$INVARIANT_LOG" "$PROCESS_LOG"; then
    ((PATTERN_FAILURES++)) || true
fi

if [ "$PATTERN_FAILURES" -eq 0 ]; then
    echo "  No failure patterns found"
fi

# --- Section: Artifact Collection ---
echo ""
echo ">>> [4/4] Collecting artifacts..."

read -r E2E_PASSED E2E_FAILED <<< "$(suite_test_counts "$LOG_FILE")"
read -r INV_PASSED INV_FAILED <<< "$(suite_test_counts "$INVARIANT_LOG")"
read -r PROCESS_PASSED PROCESS_FAILED <<< "$(suite_test_counts "$PROCESS_LOG")"
if [ "$PROCESS_RESULT" -eq 0 ] && [ "$PROCESS_PASSED" -ne 6 ]; then
    echo "  ERROR: the six process tests did not all run and pass"
    PROCESS_RESULT=1
fi

TOTAL_PASSED=$((E2E_PASSED + INV_PASSED + PROCESS_PASSED))
TOTAL_FAILED=$((E2E_FAILED + INV_FAILED + PROCESS_FAILED))
SUITE_ID="distributed_e2e"
SCENARIO_ID="E2E-SUITE-DISTRIBUTED"
SUMMARY_FILE="${ARTIFACT_DIR}/summary.json"
REPRO_COMMAND="${SUITE_COMMIT:+E2E_BASE=${SUITE_COMMIT} }WORKLOAD_ID=${WORKLOAD_ID} RUNTIME_PROFILE=${RUNTIME_PROFILE} WORKLOAD_CONFIG_REF='${WORKLOAD_CONFIG_REF}' TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} RCH_BIN=${RCH_BIN} RCH_TARGET_DIR='${RCH_TARGET_DIR}' bash ${SCRIPT_DIR}/$(basename "$0")${TEST_FILTER:+ ${TEST_FILTER}}"
RUN_ENDED_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SUITE_STATUS="failed"
if [ "$TEST_RESULT" -eq 0 ] && [ "$INVARIANT_RESULT" -eq 0 ] && [ "$PROCESS_RESULT" -eq 0 ] && [ "$PATTERN_FAILURES" -eq 0 ]; then
    SUITE_STATUS="passed"
fi
FAILURE_CLASS="test_or_pattern_failure"
if [ "$SUITE_STATUS" = "passed" ]; then
    FAILURE_CLASS="none"
fi
if [ "$TEST_RESULT" -eq 124 ] || [ "$INVARIANT_RESULT" -eq 124 ] || [ "$PROCESS_RESULT" -eq 124 ]; then
    FAILURE_CLASS="time_limit"
fi

cat > "${SUMMARY_FILE}" << ENDJSON
{
  "schema_version": "e2e-suite-summary-v3",
  "suite_id": "${SUITE_ID}",
  "scenario_id": "${SCENARIO_ID}",
  "workload_id": "${WORKLOAD_ID}",
  "runtime_profile": "${RUNTIME_PROFILE}",
  "workload_config_ref": "${WORKLOAD_CONFIG_REF}",
  "seed": "${TEST_SEED}",
  "started_ts": "${RUN_STARTED_TS}",
  "ended_ts": "${RUN_ENDED_TS}",
  "status": "${SUITE_STATUS}",
  "failure_class": "${FAILURE_CLASS}",
  "repro_command": "${REPRO_COMMAND}",
  "artifact_path": "${SUMMARY_FILE}",
  "suite": "${SUITE_ID}",
  "timestamp": "${TIMESTAMP}",
  "test_log_level": "${TEST_LOG_LEVEL}",
  "test_filter": "${TEST_FILTER}",
  "rch_bin": "${RCH_BIN}",
  "rch_target_dir": "${RCH_TARGET_DIR}",
  "run_with_rch": ${RUN_WITH_RCH_BOOL},
  "suites": {
    "e2e": { "passed": ${E2E_PASSED}, "failed": ${E2E_FAILED}, "exit_code": ${TEST_RESULT} },
    "invariants": { "passed": ${INV_PASSED}, "failed": ${INV_FAILED}, "exit_code": ${INVARIANT_RESULT} },
    "processes": { "passed": ${PROCESS_PASSED}, "failed": ${PROCESS_FAILED}, "exit_code": ${PROCESS_RESULT} }
  },
  "tests_passed": ${TOTAL_PASSED},
  "tests_failed": ${TOTAL_FAILED},
  "total_passed": ${TOTAL_PASSED},
  "total_failed": ${TOTAL_FAILED},
  "pattern_failures": ${PATTERN_FAILURES},
  "log_file": "${LOG_FILE}",
  "invariant_log": "${INVARIANT_LOG}",
  "process_log": "${PROCESS_LOG}",
  "artifact_dir": "${ARTIFACT_DIR}"
}
ENDJSON
suite_add_fields "$SUMMARY_FILE"

for f in "$LOG_FILE" "$INVARIANT_LOG" "$PROCESS_LOG"; do
    grep -oE "seed[= ]+0x[0-9a-fA-F]+" "$f" >> "${ARTIFACT_DIR}/seeds.txt" 2>/dev/null || true
    grep -oE "trace_fingerprint[= ]+[a-f0-9]+" "$f" >> "${ARTIFACT_DIR}/traces.txt" 2>/dev/null || true
    grep -oE "content_hash[= ]+[a-f0-9]+" "$f" >> "${ARTIFACT_DIR}/hashes.txt" 2>/dev/null || true
done

echo "  Summary: ${SUMMARY_FILE}"

# --- Summary ---
echo ""
echo "==================================================================="
echo "                   DISTRIBUTED E2E SUMMARY                         "
echo "==================================================================="
echo "  Seed:       ${TEST_SEED}"
echo "  E2E:        ${E2E_PASSED} passed, ${E2E_FAILED} failed"
echo "  Invariants: ${INV_PASSED} passed, ${INV_FAILED} failed"
echo "  Processes:  ${PROCESS_PASSED} passed, ${PROCESS_FAILED} failed"
echo "  Total:      ${TOTAL_PASSED} passed, ${TOTAL_FAILED} failed"
echo "  Patterns:   ${PATTERN_FAILURES} failure patterns"
echo ""

OVERALL=0
if [ "$TEST_RESULT" -ne 0 ] || [ "$INVARIANT_RESULT" -ne 0 ] || [ "$PROCESS_RESULT" -ne 0 ] || [ "$PATTERN_FAILURES" -ne 0 ]; then
    OVERALL=1
fi

if [ "$OVERALL" -eq 0 ]; then
    echo "  Status: PASSED"
else
    echo "  Status: FAILED"
    echo "  Logs:      ${LOG_FILE}"
    echo "  Invariant: ${INVARIANT_LOG}"
    echo "  Processes: ${PROCESS_LOG}"
    echo "  Artifacts: ${ARTIFACT_DIR}"
fi
echo "==================================================================="

if [ "$TEST_RESULT" -eq 124 ] || [ "$INVARIANT_RESULT" -eq 124 ] || [ "$PROCESS_RESULT" -eq 124 ]; then
    exit 124
fi
exit $OVERALL
