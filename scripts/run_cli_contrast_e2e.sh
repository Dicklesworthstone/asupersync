#!/usr/bin/env bash
# Does each command look at what it is asked about? (bi2462.262)
#
# Asks every subcommand of asupersync, atp, atpd and frankenlab and the five guardrail
# scripts about a healthy and about a broken subject. Both answers go into one folder
# for each row below artifacts_*/rows. commands.txt beside it lists the subcommands
# that the help texts show; a new one without a row is a failure.
#
# Usage:
#   ./scripts/run_cli_contrast_e2e.sh [--dry-run] [test]
#
# With a test only that test runs, and only its scenario counts.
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

SUITE_NAME="cli_contrast"
# The features that turn the commands of the three programs on.
FEATURES="remote-service,atp-local,atpd-daemon"
# Each test that prints rows, with their scenario.
declare -A SCENARIO_OF=(
    [asupersync_examines_its_subject]=E2E-CONTRAST-ASUPERSYNC
    [asupersync_atp_examines_its_subject]=E2E-CONTRAST-ASUPERSYNC-ATP
    [atp_examines_its_subject]=E2E-CONTRAST-ATP
    [atpd_examines_its_subject]=E2E-CONTRAST-ATPD
    [the_guardrail_scripts_examine_their_subject]=E2E-CONTRAST-GUARDRAILS
    [the_examples_in_the_help_work]=E2E-CONTRAST-EXAMPLES
    [known_gaps_of_asupersync]=E2E-CONTRAST-ASUPERSYNC-GAPS
    [known_gaps_of_atpd]=E2E-CONTRAST-ATPD-GAPS
    [frankenlab_examines_its_subject]=E2E-CONTRAST-FRANKENLAB
    [known_gaps_of_frankenlab]=E2E-CONTRAST-FRANKENLAB-GAPS
)
# suite_judge in scripts/e2e_suite_lib.sh says how the rows and these lists decide.
SCENARIOS=("${SCENARIO_OF[@]}")
# The rows of the known gaps. Without its defect such a row fails with another text.
GAP="asupersync-bi2462.320|known gap asupersync-bi2462.320"
EXPECTED_RED=(                    # ("SCENARIO|BEAD|TEXT of the failure")
    "E2E-CONTRAST-ASUPERSYNC-GAPS|${GAP}"
    "E2E-CONTRAST-ATPD-GAPS|${GAP}"
    "E2E-CONTRAST-FRANKENLAB-GAPS|${GAP}"
)
NOT_RUN=()                        # ("SCENARIO|REASON|WHAT IT WAITS FOR")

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
    echo "usage: $0 [--dry-run] [test]" >&2
    exit 2
fi
TEST_FILTER="${1:-}"
if [[ -n "$TEST_FILTER" ]]; then
    only="${SCENARIO_OF[$TEST_FILTER]:-}"
    SCENARIOS=(${only:+"$only"})
    [[ "$only" == *-GAPS ]] && EXPECTED_RED=("${only}|${GAP}") || EXPECTED_RED=()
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
# Up to eight rows run beside each other in one test, so one test at a time.
RUN_ARGS=(--nocapture --test-threads=1)
[[ -z "$TEST_FILTER" ]] || RUN_ARGS+=(--exact "$TEST_FILTER")

# run_tests LOG CARGO_ARGUMENT...
#
# Runs one test target. The first exit code that is not 0 becomes that of the suite.
run_tests() {
    local log="$1" code=0
    shift
    local command=(
        "${RCH_BIN}" exec "${SUITE_SOURCE[@]}" -- env
        "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
        "TEST_LOG_LEVEL=${TEST_LOG_LEVEL}"
        "RUST_LOG=${RUST_LOG}"
        "RUST_BACKTRACE=${RUST_BACKTRACE}"
        "TEST_SEED=${TEST_SEED}"
        "E2E_COMMIT=${SUITE_COMMIT:-unknown}"
        "$CARGO_BIN" test --no-fail-fast "$@" -- "${RUN_ARGS[@]}"
    )
    LOGS+=("$log")
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        format_command "${command[@]}" | tee "$log"
        echo
    else
        run_in_time "${command[@]}" 2>&1 | tee "$log" || code=$?
    fi
    [[ "$TEST_RESULT" -ne 0 ]] || TEST_RESULT="$code"
}

LOGS=()
pushd "$PROJECT_ROOT" >/dev/null
if [[ "$TEST_FILTER" != *frankenlab* ]]; then
    run_tests "${ARTIFACT_DIR}/asupersync.log" --features "$FEATURES" --test cli_contrast_e2e
fi
if [[ -z "$TEST_FILTER" || "$TEST_FILTER" == *frankenlab* ]]; then
    run_tests "${ARTIFACT_DIR}/frankenlab.log" -p frankenlab --test cli_contrast
fi
popd >/dev/null
cat "${LOGS[@]}" > "$LOG_FILE"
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
    if grep -v 'E2E_ROW ' "$LOG_FILE" | grep -q "$pattern"; then
        echo "  ERROR: ${label}"
        grep -v 'E2E_ROW ' "$LOG_FILE" | grep "$pattern" | head -5 > "${ARTIFACT_DIR}/${label// /_}.txt" 2>/dev/null || true
        ((PATTERN_FAILURES++)) || true
    fi
}

# An expected red prints these three too, so they decide only where no rows do.
if [[ "${#SCENARIOS[@]}" -eq 0 ]]; then
    check_pattern "panicked at"         "panic detected"
    check_pattern "assertion failed"    "assertion failure"
    check_pattern "test result: FAILED" "cargo reported failures"
fi

# Core invariant violations. A row may name them: the lab commands report on such things.
check_pattern "Busy loop detected"  "busy loop detected"
check_pattern "Task leak detected"  "task leak detected"
check_pattern "leaked registration" "leaked IO registration"
check_pattern "obligation.*leak"    "obligation leak"

if ! suite_bind_commit "${LOGS[@]}"; then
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

{ grep -aoE 'CLI_COMMAND .*' "$LOG_FILE" || true; } | cut -d' ' -f2- > "${ARTIFACT_DIR}/commands.txt"
echo "  Commands: $(wc -l < "${ARTIFACT_DIR}/commands.txt")"

if [[ -s "${ARTIFACT_DIR}/scenarios.ndjson" ]]; then
    # One folder for each row, and how many rows there are of each kind.
    python3 - "$ARTIFACT_DIR" << 'PYTHON'
import collections, difflib, json, pathlib, re, sys

folder = pathlib.Path(sys.argv[1])
kinds = collections.Counter()
for number, line in enumerate((folder / "scenarios.ndjson").read_text().splitlines(), 1):
    row = json.loads(line)
    kinds[row["verdict"]] += 1
    place = folder / "rows" / f"{number:03}-{re.sub('[^a-z0-9]+', '-', row['step'])}"
    place.mkdir(parents=True)
    texts = []
    for subject in ("healthy", "broken"):
        run = row.pop(subject, None) or {"command": "not run", "exit_code": None, "stdout": "", "stderr": ""}
        text = "$ {command}\n{stdout}\n--- stderr\n{stderr}\n--- exit code {exit_code}\n".format(**run)
        (place / f"{subject}.txt").write_text(text)
        texts.append(text.splitlines(keepends=True))
    (place / "diff.txt").write_text("".join(difflib.unified_diff(*texts, "healthy", "broken")))
    (place / "row.json").write_text(json.dumps(row, indent=2) + "\n")
(folder / "kinds.json").write_text(json.dumps(kinds) + "\n")
for kind, count in sorted(kinds.items()):
    print(f"  {count:4} {kind}")
PYTHON
    SUITE_FIELDS="$(jq -c --slurpfile kinds "${ARTIFACT_DIR}/kinds.json" \
        '. + {rows_by_kind: $kinds[0]}' <<< "$SUITE_FIELDS")"
fi

read -r PASSED FAILED <<< "$(suite_test_counts "$LOG_FILE")"
SUITE_ID="${SUITE_NAME}_e2e"
SCENARIO_ID="E2E-SUITE-CLI-CONTRAST"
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
