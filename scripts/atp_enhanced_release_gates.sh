#!/usr/bin/env bash
# ATP Enhanced Release Gates: the proof lanes of docs/ATP_PROOF_LANE_MANIFEST.md, by priority.
#
# Only --full can approve a release, and only when every gate ran, passed and counted at
# least one check. scripts/release_gate_lib.sh holds that rule and runs the gates. Dependency
# audit, no-Tokio check, deterministic replay and benchmark are gates of their own.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/e2e_suite_lib.sh"
source "${SCRIPT_DIR}/release_gate_lib.sh"

usage() {
    cat << 'USAGE'
Usage: scripts/atp_enhanced_release_gates.sh [OPTIONS]

Runs the ATP release gates on the commit E2E_BASE (default: HEAD). Cargo runs on RCH workers.

Modes:
  --full               All gates, the only mode that can approve a release
  --high-priority      CRITICAL, HIGH and documentation gates (default)
  --critical-only      CRITICAL gates
  --proof-lanes-only   All gates except the documentation gates
  --dependency-only    Dependency audit
  --performance-only   Benchmarks and stress test
  --documentation-only Documentation gates

Options:
  --dry-run            Print the commands and run nothing
  --parallel           Start all commands at once
  --timeout <seconds>  Limit for each command, the wait for a worker included (default: 10800)
  --verbose            Print the end of the log of each gate that did not pass
  --no-bead            Do not file a bead for gates that did not pass
  --help               Show this help

Gate Priority Levels:
  CRITICAL: Must pass for any commit
  HIGH:     Must pass for daily builds
  MEDIUM:   Must pass for release candidates

Exit code: 0 when all gates of the mode passed, 1 when one did not, 2 for wrong arguments.
--dry-run ends with 0. An approval is the line "Release APPROVED" and "approved": true in
artifacts/atp_enhanced_release_gates/<run>/report.json, which lists command, count, verdict and
duration of each gate.
USAGE
}

FILE_BEAD=true
while [[ $# -gt 0 ]]; do
    case "$1" in
        --critical-only | --high-priority | --full | --proof-lanes-only | --dependency-only | \
            --performance-only | --documentation-only)
            if [[ -n "$GATE_MODE" ]]; then
                echo "Error: Only one mode can be specified" >&2
                exit 2
            fi
            GATE_MODE="${1#--}"
            ;;
        --dry-run) GATE_DRY_RUN=true ;;
        --parallel) GATE_PARALLEL=true ;;
        --timeout)
            if [[ ! "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
                echo "Error: --timeout needs a number of seconds" >&2
                exit 2
            fi
            GATE_TIMEOUT="$2"
            shift
            ;;
        --verbose) GATE_VERBOSE=true ;;
        --no-bead) FILE_BEAD=false ;;
        --help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done
GATE_MODE="${GATE_MODE:-high-priority}"

critical_gates() {
    gate P1 CRITICAL "Native QUIC" unit net::quic_native
    gate P2 CRITICAL "ATP protocol codec" unit atp::protocol
    gate P3 CRITICAL "Manifest integrity" unit atp::manifest
    dependency_gate
    gate S3 CRITICAL "Capability security" unit cx::cap
}

dependency_gate() {
    gate S1 CRITICAL "Dependency audit" script scripts/dependency_audit.sh --atp-core-only
}

high_priority_gates() {
    gate P4 HIGH "Crash safety" unit atp::journal
    gate P5 HIGH "Resume" unit atp::transfer
    # Its tests also start scripts/atp_dogfood_coordinator.sh.
    gate P6 HIGH "Dogfooding" test atp_dogfood_integration
    gate P7 HIGH "Relay protocol" unit atp::relay
    # Ignored: regenerate_goldens, which writes files, and test_performance_regression.
    gate P8 HIGH "RaptorQ repair" unit raptorq 2
    gate A1 HIGH "CLI commands" test atp_cli_journey atp_files_e2e
    gate A2 HIGH "Workflow coordinator" unit cli::atp_workflows
    gate S2 HIGH "Cryptography" unit atp::crypto
    # The transports, the SDK and all else that no gate above names.
    gate P11 HIGH "All unit tests of ATP" unit atp::
}

medium_priority_gates() {
    gate P9 MEDIUM "Swarm coordination" unit atp::swarm
    gate P10 MEDIUM "Cache management" unit atp::cache
    gate A3 MEDIUM "ATPD daemon service" test atp_atpd_appspec atp_daemon_signal_shutdown
    gate A4 MEDIUM "Cross-platform" script scripts/cross_platform_test.sh
    performance_gates
    gate R3 MEDIUM "Deterministic replay" test atp_e2e_proof_suite
}

performance_gates() {
    gate R1 MEDIUM "Benchmarks" bench atp_j5_workflows_bench
    gate R2 MEDIUM "Stress test" script scripts/atp_stress_test.sh --resource-limits
}

documentation_gates() {
    gate D1 HIGH "Architecture documentation" missing "an architecture check in scripts/validate_dod.sh"
    gate D2 HIGH "Proof lane coverage" modules src/atp/mod.rs src/net/atp/mod.rs
    gate D3 HIGH "Definition of Done" script scripts/validate_dod.sh
}

# Files one bead for the gates that did not pass, unless an open one has the same title.
create_failure_bead() {
    local open title
    if ! command -v br >/dev/null 2>&1; then
        echo "No bead: br is not installed"
        return 0
    fi
    open="$(jq -r '[.gates[] | select(.verdict != "pass") | .gate] | join(" ")' "$GATE_REPORT")"
    if [[ -z "$open" ]]; then
        return 0
    fi
    title="ATP release gates do not pass: ${open}"
    if br list --title-contains "$title" --json 2>/dev/null | jq -e '(.issues // .) | length > 0' >/dev/null 2>&1; then
        echo "No new bead: an open one has the title \"${title}\""
        return 0
    fi
    br create --title "$title" --type bug --priority 1 --labels "atp-dml,release-gates,ci" \
        --description "$(jq -r '
            "scripts/atp_enhanced_release_gates.sh --\(.mode) at \(.commit):\n\n"
            + ([.gates[] | select(.verdict != "pass")
                | "- \(.gate) (\(.priority)) \(.title): \(.verdict), \(.reason)\n  \(.command)\n"] | join(""))
            + "\nRun again: E2E_BASE=\(.commit) scripts/atp_enhanced_release_gates.sh --\(.mode)"
        ' "$GATE_REPORT")" || echo "WARNING: br create failed, no bead was filed" >&2
}

case "$GATE_MODE" in
    full) GATE_FULL=true ;;
esac
gates_begin atp_enhanced_release_gates
case "$GATE_MODE" in
    critical-only) critical_gates ;;
    high-priority)
        critical_gates
        high_priority_gates
        documentation_gates
        ;;
    full)
        critical_gates
        high_priority_gates
        medium_priority_gates
        documentation_gates
        ;;
    proof-lanes-only)
        critical_gates
        high_priority_gates
        medium_priority_gates
        ;;
    dependency-only) dependency_gate ;;
    performance-only) performance_gates ;;
    documentation-only) documentation_gates ;;
esac
gates_run
code=0
gates_report || code=$?
if [[ "$code" -ne 0 && "$FILE_BEAD" == true ]]; then
    create_failure_bead
fi
exit "$code"
