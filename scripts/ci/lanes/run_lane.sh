#!/usr/bin/env bash
# ATP-N7: Proof Lane Runner
#
# Executes individual ATP proof lanes with timeout, logging, and artifact collection
#
# Cargo runs on an RCH worker, on the commit E2E_BASE (default: HEAD), never on this host
# and never on unfinished edits. A test command passes only if every target it names passed
# all of its selected tests, at least one (scripts/main_watchdog.py tests-ran). Cargo alone
# ends with 0 for a filter that matches nothing. metadata.json holds the commit and the counts.
# --timeout limits each command, the wait for a worker included.

set -euo pipefail

# Default values
LANE_ID=""
MODE="smoke"
PLATFORM=""
TIMEOUT="3h"
ARTIFACTS_DIR="artifacts"
ENABLE_EXTENDED_LOGGING=false

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "$REPO_ROOT/scripts/e2e_suite_lib.sh"

# Track required command failures
REQUIRED_FAILURES=0
OPTIONAL_SKIPPED=0

# Function to run required command
run_required() {
    local cmd="$1"
    echo "Running required: $cmd" | tee -a "$LANE_LOG"
    if eval "$cmd"; then
        echo "✓ Required command succeeded" | tee -a "$LANE_LOG"
    else
        echo "✗ Required command failed: $cmd" | tee -a "$LANE_LOG"
        REQUIRED_FAILURES=$((REQUIRED_FAILURES + 1))
    fi
}

# remote COMMAND [ARGUMENT...]: on a worker. Its output goes into the lane's log, and into a
# file of its own, CARGO_LOG, because tests-ran judges one command at a time.
CARGO_RUNS=0
CARGO_LOG=""
remote() {
    CARGO_RUNS=$((CARGO_RUNS + 1))
    CARGO_LOG="${LANE_ARTIFACTS_DIR}/cargo-${CARGO_RUNS}.log"
    RCH_REQUIRE_REMOTE=1 timeout "$TIMEOUT" rch exec "${SUITE_SOURCE[@]}" -- "$@" 2>&1 |
        tee "$CARGO_LOG" | tee -a "$LANE_LOG"
}

cargo_on_platform() {
    local command="$1"
    shift
    remote env CARGO_TARGET_DIR="$RCH_CARGO_TARGET_DIR" cargo "$command" "${CARGO_PLATFORM[@]}" "$@"
}

# run_tests FEATURES TARGETS FILTER [LIBTEST_ARGUMENT...]: required. Each target (`lib` for
# unit tests) has to pass every test that FILTER selects, or simply every test without one.
TEST_REPORTS="[]"
run_tests() {
    local features="$1" filter="$3" target code=0 report
    local -a targets command declared=()
    read -r -a targets <<< "$2"
    shift 3
    command=(--no-fail-fast ${features:+--features "$features"})
    for target in "${targets[@]}"; do
        if [[ "$target" == lib ]]; then command+=(--lib); else command+=(--test "$target"); fi
        declared+=(--target "$target")
    done
    if [[ -n "$filter" ]]; then
        declared+=(--filter "$filter")
        set -- "$filter" "$@"
    fi
    echo "Running required: cargo test ${command[*]} -- $*" | tee -a "$LANE_LOG"
    cargo_on_platform test "${command[@]}" -- "$@" || code=$?
    if report="$(python3 "$REPO_ROOT/scripts/main_watchdog.py" tests-ran \
        --log "$CARGO_LOG" --exit-code "$code" "${declared[@]}")"; then
        echo "✓ Tests passed: $report" | tee -a "$LANE_LOG"
    else
        report="${report:-null}"
        echo "✗ Not proven: $report" | tee -a "$LANE_LOG"
        REQUIRED_FAILURES=$((REQUIRED_FAILURES + 1))
    fi
    TEST_REPORTS="$(jq -c --argjson report "$report" '. + [$report]' <<< "$TEST_REPORTS")"
}

# Function to run optional command
run_optional() {
    local cmd="$1"
    local description="$2"
    echo "Running optional: $description" | tee -a "$LANE_LOG"
    if eval "$cmd"; then
        echo "✓ Optional command succeeded: $description" | tee -a "$LANE_LOG"
    else
        echo "~ Optional command skipped/failed: $description" | tee -a "$LANE_LOG"
        OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
    fi
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --lane)
            LANE_ID="$2"
            shift 2
            ;;
        --mode)
            MODE="$2"
            shift 2
            ;;
        --platform)
            PLATFORM="$2"
            shift 2
            ;;
        --timeout)
            TIMEOUT="$2"
            shift 2
            ;;
        --artifacts-dir)
            ARTIFACTS_DIR="$2"
            shift 2
            ;;
        --enable-extended-logging)
            ENABLE_EXTENDED_LOGGING=true
            shift
            ;;
        *)
            echo "Unknown option $1"
            exit 1
            ;;
    esac
done

# Validate required parameters
if [[ -z "$LANE_ID" ]]; then
    echo "Error: --lane is required"
    exit 1
fi

if [[ -z "$PLATFORM" ]]; then
    echo "Error: --platform is required"
    exit 1
fi

# RCH picks a worker that can build for the target, so the target decides where tests run.
case "$PLATFORM" in
    linux | ubuntu-*) CARGO_PLATFORM=() ;;
    macos | macos-*) CARGO_PLATFORM=(--target aarch64-apple-darwin) ;;
    *)
        echo "Error: RCH has no worker for the platform $PLATFORM"
        exit 1
        ;;
esac
RCH_CARGO_TARGET_DIR="${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}/rch_target_atp_proof_lanes"
suite_select_commit "$REPO_ROOT"
if [[ -z "$SUITE_COMMIT" ]]; then
    echo "Error: needs a Git checkout to name the commit under test"
    exit 1
fi

# Setup directories
mkdir -p "$ARTIFACTS_DIR"
mkdir -p "test-results"
mkdir -p "logs"

if ! command -v timeout >/dev/null 2>&1; then
    if command -v gtimeout >/dev/null 2>&1; then
        timeout() {
            gtimeout "$@"
        }
    else
        timeout() {
            local _duration="$1"
            shift
            "$@"
        }
    fi
fi

# Lane-specific setup
LANE_LOG="logs/${LANE_ID}_${PLATFORM}_${MODE}.log"
LANE_ARTIFACTS_DIR="${ARTIFACTS_DIR}/${LANE_ID}"
mkdir -p "$LANE_ARTIFACTS_DIR"

echo "=== ATP Proof Lane: $LANE_ID ($MODE mode on $PLATFORM) ===" | tee "$LANE_LOG"
echo "Started at: $(date -u '+%Y-%m-%d %H:%M:%S UTC')" | tee -a "$LANE_LOG"
echo "Timeout: $TIMEOUT" | tee -a "$LANE_LOG"
echo "Commit: $SUITE_COMMIT" | tee -a "$LANE_LOG"
echo "Artifacts: $LANE_ARTIFACTS_DIR" | tee -a "$LANE_LOG"

# Start timer
START_TIME=$(date +%s)

# Function to cleanup on exit
cleanup() {
    local exit_code=$?
    local end_time=$(date +%s)
    local duration=$((end_time - START_TIME))

    echo "=== Lane Summary ===" | tee -a "$LANE_LOG"
    echo "Exit code: $exit_code" | tee -a "$LANE_LOG"
    echo "Required failures: $REQUIRED_FAILURES" | tee -a "$LANE_LOG"
    echo "Optional skipped: $OPTIONAL_SKIPPED" | tee -a "$LANE_LOG"
    echo "Duration: ${duration}s" | tee -a "$LANE_LOG"
    echo "Finished at: $(date -u '+%Y-%m-%d %H:%M:%S UTC')" | tee -a "$LANE_LOG"

    # Generate lane metadata
    cat > "${LANE_ARTIFACTS_DIR}/metadata.json" <<EOF
{
    "lane_id": "$LANE_ID",
    "mode": "$MODE",
    "platform": "$PLATFORM",
    "start_time": "$START_TIME",
    "end_time": "$end_time",
    "duration_seconds": $duration,
    "exit_code": $exit_code,
    "required_failures": $REQUIRED_FAILURES,
    "optional_skipped": $OPTIONAL_SKIPPED,
    "timeout": "$TIMEOUT",
    "commit": "$SUITE_COMMIT",
    "tests": $TEST_REPORTS,
    "artifacts_dir": "$LANE_ARTIFACTS_DIR"
}
EOF

    # Collect system information (these are non-critical)
    if command -v uname >/dev/null; then
        uname -a > "${LANE_ARTIFACTS_DIR}/system_info.txt" 2>/dev/null || true
    fi

    if command -v rustc >/dev/null; then
        rustc --version > "${LANE_ARTIFACTS_DIR}/rust_version.txt" 2>/dev/null || true
        cargo --version >> "${LANE_ARTIFACTS_DIR}/rust_version.txt" 2>/dev/null || true
    fi

    return $exit_code
}

trap cleanup EXIT

# Set extended logging if requested
if [[ "$ENABLE_EXTENDED_LOGGING" == "true" ]]; then
    export RUST_LOG="debug"
    export ATP_LOG_LEVEL="debug"
    echo "Extended logging enabled" | tee -a "$LANE_LOG"
else
    export RUST_LOG="info"
    export ATP_LOG_LEVEL="info"
fi

# Set ATP environment variables
export ATP_TEST_MODE="$MODE"
export ATP_TEST_PLATFORM="$PLATFORM"
export ATP_ARTIFACTS_DIR="$LANE_ARTIFACTS_DIR"

# Run the lane with timeout
echo "Executing lane: $LANE_ID" | tee -a "$LANE_LOG"

case "$LANE_ID" in
    "compile")
        echo "Running compile checks..." | tee -a "$LANE_LOG"
        run_required "cargo_on_platform check --all-targets --keep-going"
        run_required "cargo_on_platform clippy --all-targets --keep-going -- -D warnings"
        ;;

    "unit")
        # The whole library suite is the watchdog's lane `lib-all`. These are ATP's own.
        echo "Running unit tests..." | tee -a "$LANE_LOG"
        run_tests test-internals lib atp::
        ;;

    "fmt")
        echo "Running format check..." | tee -a "$LANE_LOG"
        # RCH admits this command only without `env` in front of it (AGENTS.md, "Compiler Checks").
        run_required "CARGO_TARGET_DIR='$RCH_CARGO_TARGET_DIR' remote cargo fmt --check"
        ;;

    "atp_conformance")
        echo "Running ATP conformance tests..." | tee -a "$LANE_LOG"
        run_tests "" atp_e2e_proof_suite conformance --nocapture
        run_tests "" atp_native_quic_endpoint_contract "" --nocapture

        # Collect conformance artifacts
        if [[ -f "conformance_results.json" ]]; then
            cp "conformance_results.json" "$LANE_ARTIFACTS_DIR/"
        fi
        ;;

    "atp_fuzz")
        echo "Running ATP fuzz tests..." | tee -a "$LANE_LOG"
        # The first target feeds the frame decoder of this crate, the second a parser of its own.
        run_tests "" quic_frame_decode_robustness "" --nocapture
        run_tests "" atp_e2e_proof_suite fuzz --nocapture

        # Run extended fuzzing if in full/release mode (this is optional)
        if [[ "$MODE" == "full" || "$MODE" == "release" ]]; then
            echo "Running extended fuzz suite..." | tee -a "$LANE_LOG"
            run_optional "timeout 1800 scripts/ci/run_fuzz_suite.sh 2>&1 | tee -a '$LANE_LOG'" "extended fuzz suite"
        fi
        ;;

    "atp_e2e")
        echo "Running ATP E2E proof suite..." | tee -a "$LANE_LOG"
        run_tests "" atp_e2e_proof_suite "" --nocapture
        run_tests "" atp_object_journal_e2e_proof_suite "" --nocapture
        # Real processes. Those in `resumed` are killed and go on from their own journals.
        # atp_shared_receiver_journal joins them when it no longer depends on the load of the
        # worker (asupersync-kh02d2.1.4).
        run_tests cli audit106_atp_relay_mailbox_swarm "" --nocapture
        resumed="atp_checkpoint_recovery atp_receiver_journal atp_sender_final_proof"
        resumed+=" atpd_receiver_journal atpd_sender_checkpoint atpd_sender_journal"
        run_tests atp-cli,tls,test-internals "$resumed" "" --nocapture --test-threads=2

        # Run E2E scenarios (optional if scripts exist)
        if [[ -f "scripts/ci/run_e2e_scenarios.sh" ]]; then
            run_optional "timeout '$TIMEOUT' scripts/ci/run_e2e_scenarios.sh 2>&1 | tee -a '$LANE_LOG'" "E2E scenarios"
        fi
        ;;

    "atp_packet_lab" | "atp_network")
        echo "Running ATP packet laboratory tests..." | tee -a "$LANE_LOG"
        run_tests "" atp_e2e_proof_suite packet_lab --nocapture

        # Run network scenarios (optional)
        if [[ -f "scripts/ci/run_network_scenarios.sh" ]]; then
            run_optional "timeout '$TIMEOUT' scripts/ci/run_network_scenarios.sh 2>&1 | tee -a '$LANE_LOG'" "network scenarios"
        fi
        ;;

    "dependency_audit")
        echo "Running ATP dependency audit..." | tee -a "$LANE_LOG"
        run_required "timeout '$TIMEOUT' scripts/detect_forbidden_quic_deps.sh --audit-only 2>&1 | tee -a '$LANE_LOG'"
        run_tests "" atp_quic_dependency_audit_gate_contract "" --nocapture
        ;;

    "platform_caps")
        echo "Running ATP platform capability tests..." | tee -a "$LANE_LOG"
        run_tests "" atp_cross_platform_capability "" --nocapture
        ;;

    "atp_security")
        echo "Running ATP security tests..." | tee -a "$LANE_LOG"
        run_optional "timeout '$TIMEOUT' scripts/ci/audit_dependencies.sh 2>&1 | tee -a '$LANE_LOG'" "dependency audit"

        # Run platform feature tests if available (optional)
        if [[ "$MODE" == "full" && -f "scripts/ci/test_platform_features.sh" ]]; then
            run_optional "timeout '$TIMEOUT' scripts/ci/test_platform_features.sh 2>&1 | tee -a '$LANE_LOG'" "platform features"
        fi

        # Run stress tests (optional)
        if [[ "$MODE" == "stress" && -f "scripts/ci/run_stress_tests.sh" ]]; then
            run_optional "timeout '$TIMEOUT' scripts/ci/run_stress_tests.sh 2>&1 | tee -a '$LANE_LOG'" "stress tests"
        fi

        # Security tests are required: real atpd-live processes over mutual TLS
        run_tests atp-cli,tls atpd_live_cli "" --nocapture --test-threads=2
        # An attacker between `atp send` and the QUIC listener of a running atpd
        run_tests atp-cli,tls,atpd-daemon atp_cli_quic_loopback atpd_quic --nocapture --test-threads=2

        # Security audit is optional
        if [[ -f "scripts/ci/run_security_audit.sh" ]]; then
            run_optional "timeout '$TIMEOUT' scripts/ci/run_security_audit.sh 2>&1 | tee -a '$LANE_LOG'" "security audit"
        fi
        ;;

    "atp_benchmark" | "atp_benchmarks")
        echo "Running ATP benchmarks..." | tee -a "$LANE_LOG"
        run_required "cargo_on_platform bench --features benchmark-adapters,criterion-benches --bench atp_lab_benchmarks -- --test"

        # Comparison benchmarks are optional
        if [[ -f "scripts/ci/run_comparison_benchmarks.sh" ]]; then
            run_optional "timeout '$TIMEOUT' scripts/ci/run_comparison_benchmarks.sh 2>&1 | tee -a '$LANE_LOG'" "comparison benchmarks"
        fi
        ;;

    *)
        echo "Error: Unknown lane $LANE_ID" | tee -a "$LANE_LOG"
        exit 1
        ;;
esac

# Copy log to artifacts
cp "$LANE_LOG" "$LANE_ARTIFACTS_DIR/"

# Determine final status based on required command results
if [[ $REQUIRED_FAILURES -eq 0 ]]; then
    echo "Lane $LANE_ID completed successfully" | tee -a "$LANE_LOG"
    echo "SUCCESS" > "${LANE_ARTIFACTS_DIR}/status.txt"
    if [[ $OPTIONAL_SKIPPED -gt 0 ]]; then
        echo "Note: $OPTIONAL_SKIPPED optional commands were skipped" | tee -a "$LANE_LOG"
    fi
else
    echo "Lane $LANE_ID failed: $REQUIRED_FAILURES required commands failed" | tee -a "$LANE_LOG"
    echo "FAILED" > "${LANE_ARTIFACTS_DIR}/status.txt"
    exit 1
fi
