#!/usr/bin/env bash
# ATP Release Gates: dependencies, platforms, advisories, documentation, performance and the
# proof lanes, one gate each.
#
# Only a run without a mode can approve a release, and only when every gate ran, passed and
# counted at least one check. scripts/release_gate_lib.sh holds that rule and runs the gates.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/e2e_suite_lib.sh"
source "${SCRIPT_DIR}/release_gate_lib.sh"

usage() {
    cat << 'USAGE'
Usage: scripts/atp_release_gates.sh [OPTIONS]

Runs the ATP release gates on the commit E2E_BASE (default: HEAD). Cargo runs on RCH workers.
Without a mode it runs all gates and can approve a release.

Modes, which leave gates out and never approve:
  --proof-lanes-only    Run only the proof lanes
  --dependency-only     Run only the dependency audit
  --platform-only       Run only the cross-platform test
  --quick               Leave out the two benchmark gates

Options:
  --dry-run             Print the commands and run nothing
  --parallel            Start all commands at once
  --verbose             Print the end of the log of each gate that did not pass
  --help                Show this help

Exit code: 0 when all gates of the mode passed, 1 when one did not. An approval is the line
"Release APPROVED" and "approved": true in artifacts/atp_release_gates/<run>/report.json.
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --proof-lanes-only | --dependency-only | --platform-only | --quick)
            if [[ -n "$GATE_MODE" ]]; then
                echo "Error: Only one mode can be specified" >&2
                exit 2
            fi
            GATE_MODE="${1#--}"
            ;;
        --dry-run) GATE_DRY_RUN=true ;;
        --parallel) GATE_PARALLEL=true ;;
        --verbose) GATE_VERBOSE=true ;;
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
GATE_MODE="${GATE_MODE:-full}"

dependency_gate() {
    gate DEPENDENCY-AUDIT required "" script scripts/dependency_audit.sh
}

platform_gate() {
    gate CROSS-PLATFORM required "" script scripts/cross_platform_test.sh
}

other_gates() {
    # Ends with 75 when cargo-audit or cargo-deny is missing or has another version.
    gate SECURITY required "" script scripts/ci/audit_dependencies.sh run
    gate DOCUMENTS required "" files README.md CONTRIBUTING.md docs/ATP_PROOF_LANE_MANIFEST.md \
        docs/ATP_GOVERNANCE_V2.md
    gate DOCUMENTATION-TESTS required "" doc
}

proof_lanes() {
    # Ignored: two tests that others start as processes of their own.
    gate LANE-quic_conformance required "" test quic_frame_codec_wire_conformance \
        quic_datagram_frame_rfc9221_wire_conformance quic_native_handshake_udp_loopback=1 quic_h3_wire_e2e=1
    gate LANE-atp_protocol_codec required "" unit atp::protocol
    gate LANE-manifest_merkle required "" unit atp::manifest
    gate LANE-crash_safety required "" test atp_checkpoint_recovery atp_receiver_journal
    gate LANE-resume_transfer required "" test atp_live_resume atp_resume_service
    gate LANE-path_graph required "" unit atp::path
    gate LANE-relay_forwarding required "" unit atp::relay
    # Ignored: regenerate_goldens, which writes files, and test_performance_regression.
    gate LANE-raptorq_repair required "" unit raptorq 2
    gate LANE-lab_scenarios required "" unit lab::scenario
    gate LANE-deterministic_replay required "" unit lab::replay
    gate LANE-cli_ux required "" test atp_cli_journey
    gate LANE-daemon_shutdown required "" test atp_daemon_signal_shutdown
    gate LANE-security_validation required "" test atpd_live_cli
    # The transports, the SDK and all else that no lane above names.
    gate LANE-atp_library required "" unit atp::
}

benchmark_lane() {
    gate LANE-benchmarks required "" bench atp_lab_benchmarks --test
}

if [[ "$GATE_MODE" == full ]]; then
    GATE_FULL=true
fi
gates_begin atp_release_gates
case "$GATE_MODE" in
    dependency-only) dependency_gate ;;
    platform-only) platform_gate ;;
    proof-lanes-only)
        proof_lanes
        benchmark_lane
        ;;
    full | quick)
        dependency_gate
        platform_gate
        other_gates
        proof_lanes
        if [[ "$GATE_MODE" == full ]]; then
            benchmark_lane
            gate PERFORMANCE required "" bench atp_j5_workflows_bench
        fi
        ;;
esac
gates_run
code=0
gates_report || code=$?
if [[ "$code" -ne 0 ]]; then
    echo "To record a replay of a failed command: scripts/generate_replay_artifacts.sh proof-lane '<command>'"
fi
exit "$code"
