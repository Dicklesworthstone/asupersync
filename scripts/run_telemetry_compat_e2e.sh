#!/usr/bin/env bash
# What an operator sees and relies on: metrics and pressure policies (bi2462.294.8)
#
# Exports the metrics of a busy runtime to the official OpenTelemetry collector, which
# the worker downloads once and checks, counts a million tasks while they are exported,
# puts a program with resource pressure policies under pressure and under a memory
# limit, and asks who may sign in to the agent control plane, and with which priority.
#
# Usage:
#   ./scripts/run_telemetry_compat_e2e.sh [--dry-run] [test_filter]
#
# With a test_filter only the tests of that name run, and only their scenarios count.
#
# Environment Variables:
#   TEST_LOG_LEVEL - error|warn|info|debug|trace (default: trace)
#   RUST_LOG       - tracing filter (default: asupersync=debug)
#   RUST_BACKTRACE - 1 to enable backtraces (default: 1)
#   TEST_SEED      - deterministic seed override (default: 0xDEADBEEF)
#   SUITE_TIMEOUT  - seconds for build and run together (the runner sets it)
#   E2E_BASE       - commit under test (default: HEAD)
#   E2E_OVERLAY_PATHS - own files on top of it while developing, separated by colons
#   RCH_BIN        - remote compilation helper executable (default: rch)
#   CARGO_BIN      - cargo executable passed to rch (default: cargo)
#
# Exit codes: 0 all passed or red as expected, 1 something failed, 3 nothing
# failed but a scenario did not run, 124 the time limit.

set -euo pipefail

SUITE_NAME="telemetry_compat"
TEST_TARGETS=(otlp_metrics_request_golden bi2462_226_otlp_resource_and_gauge_race
    pressure_policy_process_e2e agent_swarm_control_plane_integration)
FEATURES="metrics,test-internals"
# suite_judge in scripts/e2e_suite_lib.sh says how the rows and these lists decide.
SCENARIOS=(E2E-OBS-01 E2E-OBS-02 E2E-OBS-03 E2E-OBS-03-CGROUP E2E-OBS-04 E2E-OBS-05
    E2E-OBS-05-PARTS)
EXPECTED_RED=()                   # ("SCENARIO|BEAD|TEXT of the failure")
NOT_RUN=(                         # ("SCENARIO|REASON|WHAT IT WAITS FOR")
    "E2E-OBS-03-CGROUP|no worker is known to let a job create a cgroup with a memory limit|the owner's decision in asupersync-bi2462.294.8"
    "E2E-OBS-05-PARTS|nothing applies the memory-residency policy, and no call ends the session of one agent|item 3 of asupersync-bi2462.287"
)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "${SCRIPT_DIR}/e2e_suite_lib.sh"
OUTPUT_DIR="${PROJECT_ROOT}/target/e2e-results/${SUITE_NAME}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
RUN_STARTED_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LOG_FILE="${OUTPUT_DIR}/${SUITE_NAME}_e2e_${TIMESTAMP}.log"
ARTIFACT_DIR="${OUTPUT_DIR}/artifacts_${TIMESTAMP}"
RCH_BIN="${RCH_BIN:-rch}"
CARGO_BIN="${CARGO_BIN:-cargo}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rch_target_${SUITE_NAME}_e2e}"
DRY_RUN=0
LOCAL_FALLBACKS=0

if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=1
    shift
fi

if [[ "$#" -gt 1 ]]; then
    echo "usage: $0 [--dry-run] [test_filter]" >&2
    exit 2
fi
TEST_FILTER="${1:-}"
if [[ -n "$TEST_FILTER" ]]; then
    # The number of a scenario stands in the name of its test. Without one, the tests
    # of the older suites are meant, which print no rows.
    number="$(grep -oE 'obs_[0-9]+' <<< "$TEST_FILTER" | tail -n 1)" || true
    SCENARIOS=(${number:+"E2E-OBS-${number#obs_}"})
    NOT_RUN=()
fi

export TEST_LOG_LEVEL="${TEST_LOG_LEVEL:-trace}"
export RUST_LOG="${RUST_LOG:-asupersync=debug}"
export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"
export TEST_SEED="${TEST_SEED:-0xDEADBEEF}"

suite_select_commit "$PROJECT_ROOT"

mkdir -p "$OUTPUT_DIR" "$ARTIFACT_DIR"

format_command() {
    local rendered
    printf -v rendered "%q " "$@"
    printf '%s' "${rendered% }"
}

json_escape() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\n'/\\n}"
    printf '%s' "${value}"
}

local_fallback_pattern='^\[RCH\] local \(|local fallback|fallback to local|falling back to local|executing locally'

record_local_fallbacks() {
    local log_path="$1"
    local label="$2"
    local artifact_path="${ARTIFACT_DIR}/${label// /_}.txt"

    if grep -Eiq "$local_fallback_pattern" "$log_path" 2>/dev/null; then
        echo "  ERROR: rch local fallback detected in ${label}"
        grep -Ein "$local_fallback_pattern" "$log_path" | head -5 > "$artifact_path" 2>/dev/null || true
        ((LOCAL_FALLBACKS++)) || true
    fi
}

echo "==================================================================="
echo "              Asupersync ${SUITE_NAME} E2E Tests"
echo "==================================================================="
echo ""
echo "Config:"
echo "  TEST_LOG_LEVEL:  ${TEST_LOG_LEVEL}"
echo "  RUST_LOG:        ${RUST_LOG}"
echo "  TEST_SEED:       ${TEST_SEED}"
echo "  Timestamp:       ${TIMESTAMP}"
echo "  Timeout:         ${SUITE_TIMEOUT}s"
echo "  Commit:          ${SUITE_COMMIT:-unknown}"
echo "  Output:          ${LOG_FILE}"
echo "  Artifacts:       ${ARTIFACT_DIR}"
echo "  Runner:          ${RCH_BIN} exec"
echo "  Target dir:      ${CARGO_TARGET_DIR}"
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  Mode:            dry-run"
fi
echo ""

# --- [1] Build and run the tests ---
echo ">>> [1/3] Running ${SUITE_NAME} E2E tests..."

TEST_RESULT=0
CARGO_ARGS=(--no-fail-fast --features "$FEATURES")
for target in "${TEST_TARGETS[@]}"; do
    CARGO_ARGS+=(--test "$target")
done
# The tests with the collector are ignored in an ordinary run, because they download it.
# One at a time: some use all cores, and one all the memory it may have.
RUN_ARGS=(--include-ignored --nocapture --test-threads=1)

if [ -n "$TEST_FILTER" ]; then
    RUN_ARGS+=("$TEST_FILTER")
fi

TEST_COMMAND=(
    "${RCH_BIN}" exec "${SUITE_SOURCE[@]}" -- env
    "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
    "TEST_LOG_LEVEL=${TEST_LOG_LEVEL}"
    "RUST_LOG=${RUST_LOG}"
    "RUST_BACKTRACE=${RUST_BACKTRACE}"
    "TEST_SEED=${TEST_SEED}"
    "E2E_COMMIT=${SUITE_COMMIT:-unknown}"
    "$CARGO_BIN"
    test
    "${CARGO_ARGS[@]}"
    --
    "${RUN_ARGS[@]}"
)

pushd "$PROJECT_ROOT" >/dev/null
if [[ "${DRY_RUN}" -eq 1 ]]; then
    format_command "${TEST_COMMAND[@]}" | tee "$LOG_FILE"
    TEST_RESULT=0
elif run_in_time "${TEST_COMMAND[@]}" 2>&1 | tee "$LOG_FILE"; then
    TEST_RESULT=0
else
    TEST_RESULT=$?
fi
popd >/dev/null
record_local_fallbacks "$LOG_FILE" "test local fallback"
if [[ "$LOCAL_FALLBACKS" -ne 0 ]]; then
    TEST_RESULT=86
fi

# --- [2] Failure analysis ---
echo ""
echo ">>> [2/3] Checking rows and output..."

PATTERN_FAILURES=0

check_pattern() {
    local pattern="$1"
    local label="$2"
    if grep -q "$pattern" "$LOG_FILE" 2>/dev/null; then
        echo "  ERROR: ${label}"
        grep -n "$pattern" "$LOG_FILE" | head -5 > "${ARTIFACT_DIR}/${label// /_}.txt" 2>/dev/null || true
        ((PATTERN_FAILURES++)) || true
    fi
}

# An expected red prints these three too, so they decide only where no rows do.
if [[ "${#SCENARIOS[@]}" -eq 0 ]]; then
    check_pattern "panicked at"         "panic detected"
    check_pattern "assertion failed"    "assertion failure"
    check_pattern "test result: FAILED" "cargo reported failures"
fi

# Core invariant violations
check_pattern "Busy loop detected"  "busy loop detected"
check_pattern "Task leak detected"  "task leak detected"
check_pattern "leaked registration" "leaked IO registration"
check_pattern "obligation.*leak"    "obligation leak"

if ! suite_bind_commit "$LOG_FILE"; then
    ((PATTERN_FAILURES++)) || true
fi

if [ "$PATTERN_FAILURES" -eq 0 ] && [ "$LOCAL_FALLBACKS" -eq 0 ]; then
    echo "  No failure patterns found"
fi

SUITE_STATUS="failed"
FAILURE_CLASS="test_or_pattern_failure"
SUITE_EXIT=1
if [[ "${DRY_RUN}" -eq 1 ]]; then
    SUITE_STATUS="planned"
    FAILURE_CLASS="none"
    SUITE_EXIT=0
elif [[ "${#SCENARIOS[@]}" -gt 0 ]]; then
    suite_judge "$LOG_FILE" "$TEST_RESULT" "$ARTIFACT_DIR"
elif [[ "$TEST_RESULT" -eq 0 ]]; then
    SUITE_STATUS="passed"
    FAILURE_CLASS="none"
    SUITE_EXIT=0
elif [[ "$TEST_RESULT" -eq 124 ]]; then
    FAILURE_CLASS="time_limit"
    SUITE_EXIT=124
fi
if [[ "$PATTERN_FAILURES" -ne 0 || "$LOCAL_FALLBACKS" -ne 0 ]] && [[ "$SUITE_EXIT" -ne 124 ]]; then
    SUITE_STATUS="failed"
    FAILURE_CLASS="test_or_pattern_failure"
    SUITE_EXIT=1
fi

# --- [3] Artifact collection ---
echo ""
echo ">>> [3/3] Collecting artifacts..."

read -r PASSED FAILED <<< "$(suite_test_counts "$LOG_FILE")"
SUITE_ID="${SUITE_NAME}_e2e"
SCENARIO_ID="E2E-SUITE-TELEMETRY-COMPAT"
REPRO_COMMAND="${SUITE_COMMIT:+E2E_BASE=${SUITE_COMMIT} }TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} RCH_BIN=${RCH_BIN} CARGO_TARGET_DIR=${CARGO_TARGET_DIR} bash ${SCRIPT_DIR}/$(basename "$0")${TEST_FILTER:+ ${TEST_FILTER}}"
SUMMARY_FILE="${ARTIFACT_DIR}/summary.json"
RUN_ENDED_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
DRY_RUN_JSON=false
if [[ "${DRY_RUN}" -eq 1 ]]; then
    DRY_RUN_JSON=true
fi
RCH_ROUTED_JSON=true
if [[ "$LOCAL_FALLBACKS" -ne 0 ]]; then
    RCH_ROUTED_JSON=false
fi

# Structured summary (machine-readable)
cat > "${SUMMARY_FILE}" << ENDJSON
{
  "schema_version": "e2e-suite-summary-v3",
  "suite_id": "${SUITE_ID}",
  "scenario_id": "${SCENARIO_ID}",
  "seed": "${TEST_SEED}",
  "started_ts": "${RUN_STARTED_TS}",
  "ended_ts": "${RUN_ENDED_TS}",
  "status": "${SUITE_STATUS}",
  "failure_class": "${FAILURE_CLASS}",
  "dry_run": ${DRY_RUN_JSON},
  "runner": "rch exec",
  "all_rch_routed": ${RCH_ROUTED_JSON},
  "rch_local_fallbacks": ${LOCAL_FALLBACKS},
  "repro_command": "$(json_escape "${REPRO_COMMAND}")",
  "artifact_path": "$(json_escape "${SUMMARY_FILE}")",
  "suite": "${SUITE_ID}",
  "timestamp": "${TIMESTAMP}",
  "test_log_level": "$(json_escape "${TEST_LOG_LEVEL}")",
  "tests_passed": ${PASSED},
  "tests_failed": ${FAILED},
  "exit_code": ${TEST_RESULT},
  "pattern_failures": ${PATTERN_FAILURES},
  "suite_script": "$(json_escape "${SCRIPT_DIR}/$(basename "$0")")",
  "replay_command": "$(json_escape "${REPRO_COMMAND}")",
  "log_file": "$(json_escape "${LOG_FILE}")",
  "artifact_dir": "$(json_escape "${ARTIFACT_DIR}")"
}
ENDJSON
suite_add_fields "$SUMMARY_FILE"

# Extract repro seeds and trace fingerprints from log
grep -oE "seed[= ]+0x[0-9a-fA-F]+" "$LOG_FILE" > "${ARTIFACT_DIR}/seeds.txt" 2>/dev/null || true
grep -oE "trace_fingerprint[= ]+[a-f0-9]+" "$LOG_FILE" > "${ARTIFACT_DIR}/traces.txt" 2>/dev/null || true

echo "  Summary: ${SUMMARY_FILE}"

# --- [4] Summary ---
echo ""
echo "==================================================================="
echo "                    ${SUITE_NAME} E2E SUMMARY"
echo "==================================================================="
echo "  Seed:     ${TEST_SEED}"
echo "  Passed:   ${PASSED}"
echo "  Failed:   ${FAILED}"
echo "  Patterns: ${PATTERN_FAILURES} failure patterns"
echo ""

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  Status: PLANNED"
    echo "  Cargo was not executed."
elif [[ "$SUITE_EXIT" -eq 0 ]]; then
    echo "  Status: PASSED"
else
    echo "  Status: FAILED (${FAILURE_CLASS})"
    echo "  Logs:   ${LOG_FILE}"
    echo "  Artifacts: ${ARTIFACT_DIR}"
fi
echo "==================================================================="

echo "  Diagnostic artifacts are retained for auditability, including empty files."

exit "$SUITE_EXIT"
