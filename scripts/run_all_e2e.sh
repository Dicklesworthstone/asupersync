#!/usr/bin/env bash
# Primary E2E Orchestrator (bd-26l3)
#
# Runs all subsystem E2E test suites sequentially, collects per-suite results,
# and produces a unified summary report with deterministic artifact manifests.
#
# Usage:
#   ./scripts/run_all_e2e.sh               # run all suites of the default order
#   ./scripts/run_all_e2e.sh --suite NAME   # run one registered suite, also an on-demand one
#   ./scripts/run_all_e2e.sh --suite dependency-sovereignty --scenario ID
#   ./scripts/run_all_e2e.sh --list         # list available suites
#   ./scripts/run_all_e2e.sh --verify-matrix # validate canonical E2E matrix
#
# Environment Variables:
#   TEST_LOG_LEVEL - error|warn|info|debug|trace (default: info)
#   RUST_LOG       - tracing filter (default: asupersync=info)
#   RUST_BACKTRACE - 1 to enable backtraces (default: 1)
#   TEST_SEED      - deterministic seed (default: 0xDEADBEEF)
#   E2E_TIMEOUT    - per-suite timeout in seconds (default: 300)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
REPORT_DIR="${PROJECT_ROOT}/target/e2e-results/orchestrator_${TIMESTAMP}"
MANIFEST_NDJSON="${REPORT_DIR}/artifact_manifest.ndjson"
MANIFEST_JSON="${REPORT_DIR}/artifact_manifest.json"
REPLAY_VERIFICATION_FILE="${REPORT_DIR}/replay_verification.json"
ARTIFACT_LIFECYCLE_FILE="${REPORT_DIR}/artifact_lifecycle_policy.json"
REPORT_FILE="${REPORT_DIR}/report.json"

export TEST_LOG_LEVEL="${TEST_LOG_LEVEL:-info}"
export RUST_LOG="${RUST_LOG:-asupersync=info}"
export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"
export TEST_SEED="${TEST_SEED:-0xDEADBEEF}"
E2E_TIMEOUT="${E2E_TIMEOUT:-300}"
LOG_QUALITY_MIN_SCORE="${LOG_QUALITY_MIN_SCORE:-80}"
ARTIFACT_RETENTION_DAYS_LOCAL="${ARTIFACT_RETENTION_DAYS_LOCAL:-14}"
ARTIFACT_RETENTION_DAYS_CI="${ARTIFACT_RETENTION_DAYS_CI:-30}"
ARTIFACT_REDACTION_MODE="${ARTIFACT_REDACTION_MODE:-metadata_only}"
WASM_FAULT_MATRIX_MODE="${WASM_FAULT_MATRIX_MODE:-reduced}"

# Helpers
json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

json_bool() {
    if [[ "$1" -eq 1 ]]; then
        printf 'true'
    else
        printf 'false'
    fi
}

trim_string() {
    local value="$1"
    value="$(printf '%s' "$value" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    printf '%s' "$value"
}

normalize_path() {
    local candidate="$1"
    candidate="$(trim_string "$candidate")"
    if [[ -z "$candidate" ]]; then
        printf ''
        return 0
    fi
    candidate="${candidate%/}"
    if [[ "$candidate" = /* ]]; then
        printf '%s' "$candidate"
    else
        printf '%s/%s' "$PROJECT_ROOT" "$candidate"
    fi
}

extract_labeled_path() {
    local log_file="$1"
    local label="$2"
    local extracted
    extracted="$(
        grep -E "^[[:space:]]*${label}[[:space:]]*:" "$log_file" 2>/dev/null \
            | tail -1 \
            | sed -E "s/^[[:space:]]*${label}[[:space:]]*:[[:space:]]*//" || true
    )"
    trim_string "$extracted"
}

# Prints the newest file (kind f) or folder (kind d) below a root whose name
# matches. No `find -printf`: only GNU find knows it.
latest_match() {
    local root="$1"
    local kind="$2"
    local pattern="$3"
    local newest=""
    local candidate
    if [[ ! -d "$root" ]]; then
        return 1
    fi
    while IFS= read -r -d '' candidate; do
        if [[ -z "$newest" || "$candidate" -nt "$newest" ]]; then
            newest="$candidate"
        fi
    done < <(find "$root" -type "$kind" -name "$pattern" -print0 2>/dev/null)
    if [[ -z "$newest" ]]; then
        return 1
    fi
    printf '%s' "$newest"
}

is_json_file() {
    local path="$1"
    [[ "$path" == *.json ]]
}

validate_suite_summary_contract() {
    local summary_file="$1"
    jq -e '
        (.schema_version | type == "string" and . == "e2e-suite-summary-v3") and
        (.suite_id | type == "string" and length > 0) and
        (.scenario_id | type == "string" and length > 0) and
        (
            (.seed | type == "string" and length > 0) or
            (.seed | type == "number")
        ) and
        (.started_ts | type == "string" and length > 0) and
        (.ended_ts | type == "string" and length > 0) and
        (.status | type == "string" and (. == "passed" or . == "failed")) and
        (.repro_command | type == "string" and length > 0) and
        (.artifact_path | type == "string" and length > 0)
    ' "$summary_file" >/dev/null 2>&1
}

artifact_environment_class() {
    if [[ -n "${CI:-}" ]]; then
        printf 'ci'
    else
        printf 'local'
    fi
}

artifact_retention_days() {
    local env_class="$1"
    if [[ "$env_class" == "ci" ]]; then
        printf '%s' "$ARTIFACT_RETENTION_DAYS_CI"
    else
        printf '%s' "$ARTIFACT_RETENTION_DAYS_LOCAL"
    fi
}

validate_artifact_lifecycle_inputs() {
    if [[ ! "$ARTIFACT_RETENTION_DAYS_LOCAL" =~ ^[0-9]+$ ]]; then
        echo "ARTIFACT_RETENTION_DAYS_LOCAL must be numeric" >&2
        return 1
    fi
    if [[ "$ARTIFACT_RETENTION_DAYS_LOCAL" -le 0 ]]; then
        echo "ARTIFACT_RETENTION_DAYS_LOCAL must be greater than 0" >&2
        return 1
    fi
    if [[ ! "$ARTIFACT_RETENTION_DAYS_CI" =~ ^[0-9]+$ ]]; then
        echo "ARTIFACT_RETENTION_DAYS_CI must be numeric" >&2
        return 1
    fi
    if [[ "$ARTIFACT_RETENTION_DAYS_CI" -le 0 ]]; then
        echo "ARTIFACT_RETENTION_DAYS_CI must be greater than 0" >&2
        return 1
    fi
    if [[ ! "$LOG_QUALITY_MIN_SCORE" =~ ^[0-9]+$ ]]; then
        echo "LOG_QUALITY_MIN_SCORE must be numeric (0-100)" >&2
        return 1
    fi
    if [[ "$LOG_QUALITY_MIN_SCORE" -lt 0 || "$LOG_QUALITY_MIN_SCORE" -gt 100 ]]; then
        echo "LOG_QUALITY_MIN_SCORE must be within 0..100" >&2
        return 1
    fi
    case "$ARTIFACT_REDACTION_MODE" in
        metadata_only|none|strict)
            ;;
        *)
            echo "ARTIFACT_REDACTION_MODE must be one of: metadata_only, none, strict" >&2
            return 1
            ;;
    esac
    if [[ -n "${CI:-}" && "$ARTIFACT_REDACTION_MODE" == "none" ]]; then
        echo "ARTIFACT_REDACTION_MODE=none is forbidden in CI (use metadata_only or strict)" >&2
        return 1
    fi
    case "$WASM_FAULT_MATRIX_MODE" in
        reduced|full)
            ;;
        *)
            echo "WASM_FAULT_MATRIX_MODE must be one of: reduced, full" >&2
            return 1
            ;;
    esac
    return 0
}

emit_artifact_lifecycle_policy_from_matrix() {
    local matrix_file="$1"
    local lifecycle_file="$2"
    local env_class="$3"
    local retention_days="$4"
    jq \
        --arg schema_version "e2e-artifact-lifecycle-policy-v1" \
        --arg generated_ts "$TIMESTAMP" \
        --arg env_class "$env_class" \
        --argjson retention_days "$retention_days" \
        --arg redaction_mode "$ARTIFACT_REDACTION_MODE" \
        '
        {
          schema_version: $schema_version,
          generated_ts: $generated_ts,
          source: "run_all_e2e.sh --verify-matrix",
          environment_class: $env_class,
          retention_days: $retention_days,
          redaction_policy: {
            mode: $redaction_mode,
            redacted_fields: ["suite_log"],
            notes: "metadata-only artifact policy; replay command and artifact roots are preserved"
          },
          storage_roots: ([.suite_rows[].artifact_root] | map(select(length > 0)) | unique | sort),
          retrieval_contract: {
            replay_command_required: true,
            command_template: "bash ./scripts/run_all_e2e.sh --suite <suite>"
          },
          suites: (
            .suite_rows
            | map({
                suite,
                scenario_id,
                artifact_root,
                summary_glob,
                artifact_dir_glob,
                artifact_route_configured,
                replay_command,
                replay_route_configured
              })
            | sort_by(.suite)
          )
        }
        ' "$matrix_file" > "$lifecycle_file"
}

emit_artifact_lifecycle_policy_from_manifest() {
    local manifest_file="$1"
    local lifecycle_file="$2"
    local env_class="$3"
    local retention_days="$4"
    jq \
        --arg schema_version "e2e-artifact-lifecycle-policy-v1" \
        --arg generated_ts "$TIMESTAMP" \
        --arg env_class "$env_class" \
        --argjson retention_days "$retention_days" \
        --arg redaction_mode "$ARTIFACT_REDACTION_MODE" \
        '
        {
          schema_version: $schema_version,
          generated_ts: $generated_ts,
          source: "run_all_e2e.sh",
          environment_class: $env_class,
          retention_days: $retention_days,
          redaction_policy: {
            mode: $redaction_mode,
            redacted_fields: ["suite_log"],
            notes: "suite logs remain on filesystem; lifecycle report only exports metadata pointers"
          },
          storage_roots: ([.[].artifact_root] | map(select(length > 0)) | unique | sort),
          retrieval_contract: {
            replay_command_required: true,
            command_template: "bash ./scripts/run_all_e2e.sh --suite <suite>"
          },
          suites: (
            map({
              suite,
              scenario_id,
              result,
              artifact_root,
              artifact_dir,
              summary_file,
              log_quality_score,
              log_quality_threshold,
              log_quality_gate_ok,
              replay_command,
              replay_verified,
              artifact_complete
            })
            | sort_by(.suite)
          )
        }
        ' "$manifest_file" > "$lifecycle_file"
}

# Suite definitions: name -> script path
declare -A SUITES=(
    [websocket]="test_websocket_e2e.sh"
    [http]="test_http_e2e.sh"
    [messaging]="test_messaging_e2e.sh"
    [fabric]="test_fabric_e2e.sh"
    [transport]="test_transport_e2e.sh"
    [database]="test_database_e2e.sh"
    [distributed]="test_distributed_e2e.sh"
    [h2-security]="test_h2_security_e2e.sh"
    [net-hardening]="test_net_hardening_e2e.sh"
    [redis]="test_redis_e2e.sh"
    [combinators]="test_combinators.sh"
    [cancel-attribution]="test_cancel_attribution.sh"
    [scheduler]="test_scheduler_wakeup_e2e.sh"
    [stable-rust-lane]="run_stable_lane_e2e.sh"
    [dependency-sovereignty]="run_dependency_sovereignty_e2e.sh"
    [memory-residency-replay]="run_memory_residency_replay_e2e.sh"
    [wasm-packaged-bootstrap]="test_wasm_packaged_bootstrap_e2e.sh"
    [wasm-packaged-cancellation]="test_wasm_packaged_cancellation_e2e.sh"
    [wasm-cross-framework]="test_wasm_cross_framework_e2e.sh"
    [wasm-incident-forensics]="test_wasm_incident_forensics_e2e.sh"
    [wasm-qa-evidence-smoke]="run_wasm_qa_evidence_smoke.sh"
    [doctor-workspace-scan]="test_doctor_workspace_scan_e2e.sh"
    [doctor-replay-launcher]="test_doctor_replay_launcher_e2e.sh"
    [doctor-orchestration-state-machine]="test_doctor_orchestration_state_machine_e2e.sh"
    [doctor-scenario-coverage-packs]="test_doctor_scenario_coverage_packs_e2e.sh"
    [doctor-stress-soak]="test_doctor_stress_soak_e2e.sh"
    [doctor-frankensuite-export]="test_doctor_frankensuite_export_e2e.sh"
    [doctor-e2e-proof-lane]="run_doctor_e2e.sh"
    [phase6]="run_phase6_e2e.sh"
    # server-stack and agent-dx are registered but DELIBERATELY absent from
    # SUITE_ORDER (br-asupersync-1do8g1): measured 2026-07-27, neither lane is
    # default-run-ready. server-stack wraps its fixture in `timeout 120`
    # THROUGH rch, but a cold dispatch alone costs ~180s (structurally
    # unreachable; same class as br-asupersync-9yr1t8). agent-dx's
    # live_failure_chain stage compiles the full lib-test binary with the
    # `fuzz` feature graph and was OOM-killed (SIGKILL) on a standard fleet
    # worker at 754s wall. Wire them into SUITE_ORDER only after their owners
    # fix the per-lane budget/feature-set; run them standalone until then.
    [server-stack]="run_server_stack_e2e.sh"
    [agent-dx]="run_agent_dx_e2e.sh"
    [api-v2-journey]="run_api_v2_e2e.sh"
    # sched-perf is registered but deliberately absent from SUITE_ORDER
    # (same posture as server-stack/agent-dx, br-asupersync-1do8g1): its
    # S1 regression stage is the full Phase-6 methodology_baselines bench
    # (~20 min via rch when unblocked, and currently blocked fleet-wide by
    # br-asupersync-zqs4bo). Run standalone or with SCHED_PERF_SKIP_S1=1;
    # wire into SUITE_ORDER only after S1 is measured inside the per-suite
    # budget (br-asupersync-sched-hot-path-perf-bt4y5f.8).
    [sched-perf]="run_sched_perf_e2e.sh"
)

# Canonical artifact roots for manifest indexing.
declare -A SUITE_ARTIFACT_ROOTS=(
    [websocket]="target/e2e-results/websocket"
    [http]="target/e2e-results/http"
    [messaging]="target/e2e-results/messaging"
    [fabric]="target/e2e-results/fabric"
    [transport]="target/e2e-results/transport"
    [database]="target/e2e-results/database"
    [distributed]="target/e2e-results/distributed"
    [h2-security]="target/e2e-results/h2_security"
    [net-hardening]="target/e2e-results/net_hardening"
    [redis]="target/e2e-results/redis"
    [combinators]="test_logs"
    [cancel-attribution]="target/test-results/cancel-attribution"
    [scheduler]="target/e2e-results/scheduler"
    [stable-rust-lane]="target/e2e-results/stable_rust_lane_e2e"
    [dependency-sovereignty]="target/e2e-results/dependency-sovereignty"
    [memory-residency-replay]="target/e2e-results/memory_residency_replay_e2e"
    [wasm-packaged-bootstrap]="target/e2e-results/wasm_packaged_bootstrap"
    [wasm-packaged-cancellation]="target/e2e-results/wasm_packaged_cancellation"
    [wasm-cross-framework]="target/e2e-results/wasm_cross_framework"
    [wasm-incident-forensics]="target/e2e-results/wasm_incident_forensics"
    [wasm-qa-evidence-smoke]="target/e2e-results/wasm_qa_evidence_smoke"
    [doctor-workspace-scan]="target/e2e-results/doctor_workspace_scan"
    [doctor-replay-launcher]="target/e2e-results/doctor_replay_launcher"
    [doctor-orchestration-state-machine]="target/e2e-results/doctor_orchestration_state_machine"
    [doctor-scenario-coverage-packs]="target/e2e-results/doctor_scenario_coverage_packs"
    [doctor-stress-soak]="target/e2e-results/doctor_stress_soak"
    [doctor-frankensuite-export]="target/e2e-results/doctor_frankensuite_export"
    [doctor-e2e-proof-lane]="target/e2e-results/doctor_e2e_proof_lane"
    [phase6]="target/phase6-e2e"
    [server-stack]="target/e2e-results/server_stack"
    [agent-dx]="target/e2e-results/agent_dx"
    [api-v2-journey]="target/e2e-results/api_v2"
    [sched-perf]="target/e2e-results/sched_perf"
)

# Summary file patterns used to discover suite artifacts deterministically.
declare -A SUITE_SUMMARY_GLOBS=(
    [websocket]="summary.json"
    [http]="summary.json"
    [messaging]="summary.json"
    [fabric]="summary.json"
    [transport]="summary.json"
    [database]="summary.json"
    [distributed]="summary.json"
    [h2-security]="summary.json"
    [net-hardening]="summary.json"
    [redis]="summary.json"
    [combinators]="summary.json"
    [cancel-attribution]="summary_*.json"
    [scheduler]="summary.json"
    [stable-rust-lane]="summary.json"
    [dependency-sovereignty]="summary.json"
    [memory-residency-replay]="summary.json"
    [wasm-packaged-bootstrap]="summary.json"
    [wasm-packaged-cancellation]="summary.json"
    [wasm-cross-framework]="summary.json"
    [wasm-incident-forensics]="summary.json"
    [wasm-qa-evidence-smoke]="summary.json"
    [doctor-workspace-scan]="summary.json"
    [doctor-replay-launcher]="summary.json"
    [doctor-orchestration-state-machine]="summary.json"
    [doctor-scenario-coverage-packs]="summary.json"
    [doctor-stress-soak]="summary.json"
    [doctor-frankensuite-export]="summary.json"
    [doctor-e2e-proof-lane]="summary.json"
    [phase6]="summary_*.json"
    [server-stack]="summary.json"
    [agent-dx]="summary.json"
    [api-v2-journey]="summary.json"
    [sched-perf]="summary.json"
)

# Artifact directory patterns used when summary path is not emitted.
declare -A SUITE_ARTIFACT_DIR_GLOBS=(
    [websocket]="artifacts_*"
    [http]="artifacts_*"
    [messaging]="artifacts_*"
    [fabric]="artifacts_*"
    [transport]="artifacts_*"
    [database]="artifacts_*"
    [distributed]="artifacts_*"
    [h2-security]="artifacts_*"
    [net-hardening]="20*"
    [redis]="artifacts_*"
    [combinators]="combinators_*"
    [cancel-attribution]=""
    [scheduler]="20*"
    [stable-rust-lane]="20*"
    [dependency-sovereignty]="run-*"
    [memory-residency-replay]="artifacts_*"
    [wasm-packaged-bootstrap]="e2e-runs"
    [wasm-packaged-cancellation]="e2e-runs"
    [wasm-cross-framework]="artifacts_*"
    [wasm-incident-forensics]="artifacts_*"
    [wasm-qa-evidence-smoke]="run_*"
    [doctor-workspace-scan]="artifacts_*"
    [doctor-replay-launcher]="artifacts_*"
    [doctor-orchestration-state-machine]="artifacts_*"
    [doctor-scenario-coverage-packs]="artifacts_*"
    [doctor-stress-soak]="artifacts_*"
    [doctor-frankensuite-export]="artifacts_*"
    [doctor-e2e-proof-lane]="artifacts_*"
    [phase6]=""
    [server-stack]="20*"
    [agent-dx]="20*"
    [api-v2-journey]="run_*"
    [sched-perf]="20*"
)

# Canonical scenario IDs (C1/D4) for suite-level completeness tracking.
declare -A SUITE_CANONICAL_SCENARIO_ID=(
    [websocket]="E2E-SUITE-WEBSOCKET"
    [http]="E2E-SUITE-HTTP"
    [messaging]="E2E-SUITE-MESSAGING"
    [fabric]="E2E-SUITE-FABRIC"
    [transport]="E2E-SUITE-TRANSPORT"
    [database]="E2E-SUITE-DATABASE"
    [distributed]="E2E-SUITE-DISTRIBUTED"
    [h2-security]="E2E-SUITE-H2-SECURITY"
    [net-hardening]="E2E-SUITE-NET-HARDENING"
    [redis]="E2E-SUITE-REDIS"
    [combinators]="E2E-SUITE-COMBINATORS"
    [cancel-attribution]="E2E-SUITE-CANCEL-ATTRIBUTION"
    [scheduler]="E2E-SUITE-SCHEDULER-WAKEUP"
    [stable-rust-lane]="E2E-SUITE-STABLE-RUST-LANE"
    [dependency-sovereignty]="E2E-SUITE-DEPENDENCY-SOVEREIGNTY"
    [memory-residency-replay]="E2E-SUITE-MEMORY-RESIDENCY-REPLAY"
    [wasm-packaged-bootstrap]="E2E-SUITE-WASM-PACKAGED-BOOTSTRAP"
    [wasm-packaged-cancellation]="E2E-SUITE-WASM-PACKAGED-CANCELLATION"
    [wasm-cross-framework]="E2E-SUITE-WASM-CROSS-FRAMEWORK"
    [wasm-incident-forensics]="E2E-SUITE-WASM-INCIDENT-FORENSICS"
    [wasm-qa-evidence-smoke]="E2E-SUITE-WASM-QA-EVIDENCE-SMOKE"
    [doctor-workspace-scan]="E2E-SUITE-DOCTOR-WORKSPACE-SCAN"
    [doctor-replay-launcher]="E2E-SUITE-DOCTOR-REPLAY-LAUNCHER"
    [doctor-orchestration-state-machine]="E2E-SUITE-DOCTOR-ORCHESTRATION-STATE-MACHINE"
    [doctor-scenario-coverage-packs]="E2E-SUITE-DOCTOR-SCENARIO-COVERAGE-PACKS"
    [doctor-stress-soak]="E2E-SUITE-DOCTOR-STRESS-SOAK"
    [doctor-frankensuite-export]="E2E-SUITE-DOCTOR-FRANKENSUITE-EXPORT"
    [doctor-e2e-proof-lane]="E2E-SUITE-DOCTOR-E2E-PROOF-LANE"
    [phase6]="E2E-SUITE-PHASE6"
    [server-stack]="E2E-SUITE-SERVER-STACK"
    [agent-dx]="E2E-SUITE-AGENT-DX-AFFORDANCE"
    [api-v2-journey]="E2E-SUITE-API-V2-USER-JOURNEY"
    [sched-perf]="E2E-SUITE-SCHED-PERF-INVARIANT-FLOOR"
)

RAPTORQ_REQUIRED_SCENARIOS=(
    "RQ-E2E-HAPPY-NO-LOSS"
    "RQ-E2E-HAPPY-RANDOM-LOSS"
    "RQ-E2E-HAPPY-REPAIR-ONLY"
    "RQ-E2E-BOUNDARY-K1"
    "RQ-E2E-BOUNDARY-TINY-SYMBOL"
    "RQ-E2E-BOUNDARY-LARGE-SYMBOL"
    "RQ-E2E-FAILURE-INSUFFICIENT"
    "RQ-E2E-FAILURE-SIZE-MISMATCH"
    "RQ-E2E-REPORT-DETERMINISM"
)

# Ordered suite list (core subsystems first, then extended)
SUITE_ORDER=(
    websocket http messaging fabric transport database distributed
    h2-security net-hardening redis
    combinators cancel-attribution scheduler stable-rust-lane dependency-sovereignty memory-residency-replay wasm-packaged-bootstrap wasm-packaged-cancellation wasm-cross-framework wasm-incident-forensics wasm-qa-evidence-smoke doctor-workspace-scan
    doctor-replay-launcher doctor-orchestration-state-machine doctor-scenario-coverage-packs doctor-stress-soak
    doctor-frankensuite-export doctor-e2e-proof-lane
    phase6
    api-v2-journey
)

# Registered suites that a run without --suite leaves out, with the reason.
# Every name in SUITES stands in SUITE_ORDER or here; --verify-matrix checks it.
declare -A SUITE_ON_DEMAND=(
    [server-stack]="its fixture limit is shorter than a cold remote build (br-asupersync-1do8g1)"
    [agent-dx]="builds the lib tests with the fuzz features, over 12 minutes and killed for memory (br-asupersync-1do8g1)"
    [sched-perf]="its first stage is a benchmark of about 20 minutes (br-asupersync-sched-hot-path-perf-bt4y5f.8)"
)

verify_matrix_gate() {
    local matrix_report_dir="${PROJECT_ROOT}/target/e2e-results/orchestrator_${TIMESTAMP}"
    local matrix_file="${matrix_report_dir}/scenario_matrix_validation.json"
    local lifecycle_file="${matrix_report_dir}/artifact_lifecycle_policy.json"
    local env_class
    local retention_days
    local suite_failures=0
    local raptorq_failures=0
    local total_suite_rows=0
    local total_raptorq_rows=0

    local raptorq_script="${SCRIPT_DIR}/run_raptorq_e2e.sh"
    local raptorq_script_exists=0
    local raptorq_script_executable=0
    local raptorq_artifact_route_configured=0
    local raptorq_list_output=""

    mkdir -p "$matrix_report_dir"
    env_class="$(artifact_environment_class)"
    retention_days="$(artifact_retention_days "$env_class")"

    if [[ -f "$raptorq_script" ]]; then
        raptorq_script_exists=1
    fi
    if [[ -x "$raptorq_script" ]]; then
        raptorq_script_executable=1
    fi
    if [[ "$raptorq_script_exists" -eq 1 ]]; then
        if grep -q 'summary.json' "$raptorq_script" 2>/dev/null && grep -q 'scenarios.ndjson' "$raptorq_script" 2>/dev/null; then
            raptorq_artifact_route_configured=1
        fi
    fi
    if [[ "$raptorq_script_executable" -eq 1 ]]; then
        raptorq_list_output="$(bash "$raptorq_script" --list 2>/dev/null || true)"
    fi

    {
        echo "{"
        echo "  \"schema_version\": \"e2e-scenario-matrix-validation-v1\","
        echo "  \"timestamp\": \"${TIMESTAMP}\","
        echo "  \"matrix_source\": \"scripts/run_all_e2e.sh\","
        echo "  \"suite_rows\": ["
        local first_suite=1
        local name
        local -A times_listed=()
        for name in "${!SUITES[@]}"; do
            times_listed[$name]=0
        done
        for name in "${SUITE_ORDER[@]}" "${!SUITE_ON_DEMAND[@]}"; do
            times_listed[$name]=$((${times_listed[$name]:-0} + 1))
        done
        local -a all_suites=("${SUITE_ORDER[@]}")
        while IFS= read -r name; do
            if [[ " ${SUITE_ORDER[*]} " != *" ${name} "* ]]; then
                all_suites+=("$name")
            fi
        done < <(printf '%s\n' "${!times_listed[@]}" | LC_ALL=C sort)
        for name in "${all_suites[@]}"; do
            total_suite_rows=$((total_suite_rows + 1))
            local listed_once=0
            if [[ "${times_listed[$name]}" -eq 1 ]]; then
                listed_once=1
            fi
            local scenario_id="${SUITE_CANONICAL_SCENARIO_ID[$name]:-}"
            local script="${SUITES[$name]:-}"
            local script_path="${SCRIPT_DIR}/${script}"
            local artifact_root_rel="${SUITE_ARTIFACT_ROOTS[$name]:-}"
            local artifact_root_abs
            artifact_root_abs="$(normalize_path "$artifact_root_rel")"
            local summary_glob="${SUITE_SUMMARY_GLOBS[$name]:-}"
            local artifact_dir_glob="${SUITE_ARTIFACT_DIR_GLOBS[$name]:-}"
            local script_exists=0
            local script_executable=0
            local artifact_route_configured=0
            local replay_route_configured=0
            local row_ok=1
            local replay_command="TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} E2E_TIMEOUT=${E2E_TIMEOUT} bash ${SCRIPT_DIR}/run_all_e2e.sh --suite ${name}"
            local fault_matrix_mode=""

            if [[ -f "$script_path" ]]; then
                script_exists=1
            fi
            if [[ -x "$script_path" ]]; then
                script_executable=1
            fi
            if [[ -n "$artifact_root_rel" && ( -n "$summary_glob" || -n "$artifact_dir_glob" ) &&
                -n "${SUITE_SUMMARY_GLOBS[$name]+x}" && -n "${SUITE_ARTIFACT_DIR_GLOBS[$name]+x}" ]]; then
                artifact_route_configured=1
            fi
            if [[ "$script_executable" -eq 1 ]]; then
                replay_route_configured=1
            fi

            if [[ "$name" == "wasm-cross-framework" ]]; then
                fault_matrix_mode="${WASM_FAULT_MATRIX_MODE}"
                replay_command="TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} E2E_TIMEOUT=${E2E_TIMEOUT} WASM_FAULT_MATRIX_MODE=${WASM_FAULT_MATRIX_MODE} bash ${SCRIPT_DIR}/run_all_e2e.sh --suite ${name}"
            fi

            if [[ "$listed_once" -eq 0 || -z "$scenario_id" || "$script_exists" -eq 0 || "$script_executable" -eq 0 || "$artifact_route_configured" -eq 0 || "$replay_route_configured" -eq 0 ]]; then
                echo "Matrix row not complete: ${name} (listed once: $(json_bool "$listed_once"))" >&2
                row_ok=0
                suite_failures=$((suite_failures + 1))
            fi

            if [[ "$first_suite" -eq 1 ]]; then
                first_suite=0
            else
                echo ","
            fi
            printf '    {"scenario_id":"%s","suite":"%s","on_demand_reason":"%s","listed_once":%s,"script":"%s","script_exists":%s,"script_executable":%s,"artifact_root":"%s","summary_glob":"%s","artifact_dir_glob":"%s","artifact_route_configured":%s,"fault_matrix_mode":"%s","replay_command":"%s","replay_route_configured":%s,"row_ok":%s}' \
                "$(json_escape "$scenario_id")" \
                "$(json_escape "$name")" \
                "$(json_escape "${SUITE_ON_DEMAND[$name]:-}")" \
                "$(json_bool "$listed_once")" \
                "$(json_escape "$script_path")" \
                "$(json_bool "$script_exists")" \
                "$(json_bool "$script_executable")" \
                "$(json_escape "$artifact_root_abs")" \
                "$(json_escape "$summary_glob")" \
                "$(json_escape "$artifact_dir_glob")" \
                "$(json_bool "$artifact_route_configured")" \
                "$(json_escape "$fault_matrix_mode")" \
                "$(json_escape "$replay_command")" \
                "$(json_bool "$replay_route_configured")" \
                "$(json_bool "$row_ok")"
        done
        echo ""
        echo "  ],"
        echo "  \"raptorq_rows\": ["

        local first_raptorq=1
        local rq_id
        for rq_id in "${RAPTORQ_REQUIRED_SCENARIOS[@]}"; do
            total_raptorq_rows=$((total_raptorq_rows + 1))
            local listed=0
            local row_ok=1
            local repro_cmd="NO_PREFLIGHT=1 bash ${raptorq_script} --profile forensics --scenario ${rq_id}"

            if [[ "$raptorq_script_executable" -eq 1 && "$raptorq_list_output" == *"$rq_id"* ]]; then
                listed=1
            fi
            if [[ "$raptorq_script_executable" -eq 0 || "$raptorq_artifact_route_configured" -eq 0 || "$listed" -eq 0 ]]; then
                row_ok=0
                raptorq_failures=$((raptorq_failures + 1))
            fi

            if [[ "$first_raptorq" -eq 1 ]]; then
                first_raptorq=0
            else
                echo ","
            fi
            printf '    {"scenario_id":"%s","runner_script":"%s","script_exists":%s,"script_executable":%s,"listed_in_runner":%s,"artifact_route_configured":%s,"artifacts_expected":"summary.json,scenarios.ndjson","replay_command":"%s","row_ok":%s}' \
                "$(json_escape "$rq_id")" \
                "$(json_escape "$raptorq_script")" \
                "$(json_bool "$raptorq_script_exists")" \
                "$(json_bool "$raptorq_script_executable")" \
                "$(json_bool "$listed")" \
                "$(json_bool "$raptorq_artifact_route_configured")" \
                "$(json_escape "$repro_cmd")" \
                "$(json_bool "$row_ok")"
        done
        echo ""
        echo "  ],"

        local overall_status="pass"
        if [[ "$suite_failures" -gt 0 || "$raptorq_failures" -gt 0 ]]; then
            overall_status="fail"
        fi
        echo "  \"suite_row_count\": ${total_suite_rows},"
        echo "  \"raptorq_row_count\": ${total_raptorq_rows},"
        echo "  \"suite_failures\": ${suite_failures},"
        echo "  \"raptorq_failures\": ${raptorq_failures},"
        echo "  \"status\": \"${overall_status}\""
        echo "}"
    } > "$matrix_file"
    emit_artifact_lifecycle_policy_from_matrix \
        "$matrix_file" \
        "$lifecycle_file" \
        "$env_class" \
        "$retention_days"

    echo "Scenario matrix validation artifact: ${matrix_file}"
    echo "Artifact lifecycle policy: ${lifecycle_file}"
    if [[ "$suite_failures" -gt 0 || "$raptorq_failures" -gt 0 ]]; then
        echo "Scenario matrix completeness: FAILED (suite_failures=${suite_failures}, raptorq_failures=${raptorq_failures})"
        return 1
    fi
    echo "Scenario matrix completeness: PASSED (${total_suite_rows} suite rows, ${total_raptorq_rows} raptorq rows)"
    return 0
}

# --- Argument parsing ---
FILTER=""
SCENARIO_FILTER=""
LIST_ONLY=0
VERIFY_MATRIX_ONLY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --list)
            LIST_ONLY=1
            shift
            ;;
        --suite)
            if [[ -z "${2:-}" ]]; then
                echo "Missing suite name after --suite" >&2
                exit 1
            fi
            FILTER="$2"
            shift 2
            ;;
        --scenario)
            if [[ -z "${2:-}" ]]; then
                echo "Missing scenario ID after --scenario" >&2
                exit 1
            fi
            if [[ -n "$SCENARIO_FILTER" ]]; then
                echo "Only one --scenario value is supported" >&2
                exit 1
            fi
            SCENARIO_FILTER="$2"
            shift 2
            ;;
        --verify-matrix)
            VERIFY_MATRIX_ONLY=1
            shift
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

if [[ -n "$SCENARIO_FILTER" ]]; then
    if [[ "$FILTER" != "dependency-sovereignty" ]]; then
        echo "--scenario is supported only with --suite dependency-sovereignty" >&2
        exit 1
    fi
    if [[ "$VERIFY_MATRIX_ONLY" -eq 1 ]]; then
        echo "--scenario cannot be combined with --verify-matrix" >&2
        exit 1
    fi
    if [[ "$LIST_ONLY" -eq 1 ]]; then
        echo "--scenario cannot be combined with --list" >&2
        exit 1
    fi
    if [[ ! "$SCENARIO_FILTER" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "Invalid scenario ID: use only ASCII letters, digits, dot, underscore, and hyphen" >&2
        exit 1
    fi
fi

if [[ "$LIST_ONLY" -eq 1 ]]; then
    list_suite() {
        local script="${SUITES[$1]}"
        if [ -x "${SCRIPT_DIR}/${script}" ]; then
            echo "  $1  (${script})"
        else
            echo "  $1  (${script}) [not executable]"
        fi
    }
    echo "Available E2E suites:"
    for name in "${SUITE_ORDER[@]}"; do
        list_suite "$name"
    done
    echo ""
    echo "Only with --suite NAME:"
    for name in "${!SUITE_ON_DEMAND[@]}"; do
        list_suite "$name"
        echo "      ${SUITE_ON_DEMAND[$name]}"
    done
    exit 0
fi

if [[ -n "$FILTER" && -z "${SUITES[$FILTER]+x}" ]]; then
    echo "Unknown suite: $FILTER"
    echo "Run with --list to see available suites"
    exit 1
fi

# The suites of this run: the named one, in the default order or not, or all of
# the default order. Everything below walks this list.
SELECTED_SUITES=("${SUITE_ORDER[@]}")
if [[ -n "$FILTER" ]]; then
    SELECTED_SUITES=("$FILTER")
fi
if [[ "${#SELECTED_SUITES[@]}" -eq 0 ]]; then
    echo "No suite selected" >&2
    exit 1
fi

if [[ -n "$SCENARIO_FILTER" ]]; then
    dependency_runner="${SCRIPT_DIR}/${SUITES[dependency-sovereignty]}"
    if ! bash "$dependency_runner" --list | grep -Fqx -- "$SCENARIO_FILTER"; then
        echo "Unknown dependency sovereignty scenario: $SCENARIO_FILTER" >&2
        exit 1
    fi
fi

validate_artifact_lifecycle_inputs

mkdir -p "$REPORT_DIR"
: > "$MANIFEST_NDJSON"

if [[ "$VERIFY_MATRIX_ONLY" -eq 1 ]]; then
    verify_matrix_gate
    exit $?
fi

echo "==================================================================="
echo "           Asupersync Primary E2E Orchestrator                      "
echo "==================================================================="
echo ""
echo "Config:"
echo "  TEST_LOG_LEVEL:  ${TEST_LOG_LEVEL}"
echo "  RUST_LOG:        ${RUST_LOG}"
echo "  TEST_SEED:       ${TEST_SEED}"
echo "  LOG_QUALITY_MIN_SCORE: ${LOG_QUALITY_MIN_SCORE}"
echo "  WASM_FAULT_MATRIX_MODE: ${WASM_FAULT_MATRIX_MODE}"
echo "  Scenario:        ${SCENARIO_FILTER:-suite-default}"
echo "  Timeout:         ${E2E_TIMEOUT}s per suite"
echo "  Timestamp:       ${TIMESTAMP}"
echo "  Report:          ${REPORT_DIR}"
echo ""
echo "-------------------------------------------------------------------"

TOTAL=0
PASS=0
FAIL=0
REPLAY_UNVERIFIED=0
ARTIFACT_INCOMPLETE=0
FAILURE_CONTRACT_VIOLATIONS=0
LOG_QUALITY_VIOLATIONS=0
SELF_SYNTAX_OK=1

declare -A RESULTS
declare -A EXIT_CODES
declare -A DURATION_MS
declare -a FAILURE_VIOLATION_LINES=()
declare -a LOG_QUALITY_VIOLATION_LINES=()

set +e
bash -n "$SCRIPT_DIR/run_all_e2e.sh" >/dev/null 2>&1
self_syntax_rc=$?
set -e
if [[ "$self_syntax_rc" -ne 0 ]]; then
    SELF_SYNTAX_OK=0
fi

for name in "${SELECTED_SUITES[@]}"; do
    script="${SUITES[$name]}"
    script_path="${SCRIPT_DIR}/${script}"
    suite_log="${REPORT_DIR}/${name}.log"
    suite_id="${name}_e2e"
    scenario_id="${SUITE_CANONICAL_SCENARIO_ID[$name]:-}"
    suite_args=()
    replay_command="TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} E2E_TIMEOUT=${E2E_TIMEOUT} bash ${SCRIPT_DIR}/run_all_e2e.sh --suite ${name}"
    if [[ "$name" == "wasm-cross-framework" ]]; then
        replay_command="TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} E2E_TIMEOUT=${E2E_TIMEOUT} WASM_FAULT_MATRIX_MODE=${WASM_FAULT_MATRIX_MODE} bash ${SCRIPT_DIR}/run_all_e2e.sh --suite ${name}"
    fi
    if [[ "$name" == "dependency-sovereignty" && -n "$SCENARIO_FILTER" ]]; then
        scenario_id="$SCENARIO_FILTER"
        suite_args=(--scenario "$SCENARIO_FILTER")
        replay_command="RCH_REQUIRE_REMOTE=1 TEST_LOG_LEVEL=${TEST_LOG_LEVEL} RUST_LOG=${RUST_LOG} TEST_SEED=${TEST_SEED} E2E_TIMEOUT=${E2E_TIMEOUT} bash ${SCRIPT_DIR}/run_all_e2e.sh --suite ${name} --scenario ${SCENARIO_FILTER}"
    fi
    suite_start_s="$(date +%s)"
    suite_exit_code=0

    TOTAL=$((TOTAL + 1))
    printf "\n>>> %-25s" "[${name}]"

    if [ ! -x "$script_path" ]; then
        echo "FAIL (script missing or not executable)"
        FAIL=$((FAIL + 1))
        RESULTS[$name]="FAIL"
        EXIT_CODES[$name]=127
        DURATION_MS[$name]=0
        suite_exit_code=127

        artifact_root_rel="${SUITE_ARTIFACT_ROOTS[$name]:-}"
        artifact_root_abs="$(normalize_path "$artifact_root_rel")"
        printf -v manifest_json '{"schema_version":"e2e-orchestrator-artifact-entry-v1","suite":"%s","suite_id":"%s","scenario_id":"%s","script":"%s","result":"%s","exit_code":%d,"duration_ms":%d,"suite_log":"%s","artifact_root":"%s","artifact_dir":"","summary_file":"","suite_log_found":false,"suite_log_nonempty":false,"artifact_dir_found":false,"summary_found":false,"summary_schema_required":true,"summary_schema_ok":false,"summary_schema_reason":"script_not_executable","artifact_complete":false,"log_quality_score":0,"log_quality_threshold":%d,"log_quality_gate_ok":false,"replay_command":"%s","replay_script_exists":false,"replay_script_executable":false,"replay_script_syntax_ok":false,"replay_verified":false,"failure_contract_ok":false}' \
            "$(json_escape "$name")" \
            "$(json_escape "$suite_id")" \
            "$(json_escape "$scenario_id")" \
            "$(json_escape "$script_path")" \
            "FAIL" \
            127 \
            0 \
            "$(json_escape "$suite_log")" \
            "$(json_escape "$artifact_root_abs")" \
            "$LOG_QUALITY_MIN_SCORE" \
            "$(json_escape "$replay_command")"
        printf '%s\n' "$manifest_json" >> "$MANIFEST_NDJSON"
        continue
    fi

    # Only a summary that is not older than this file belongs to this run.
    run_marker="${REPORT_DIR}/${name}.started"
    : > "$run_marker"

    set +e
    if [[ "$name" == "wasm-cross-framework" ]]; then
        timeout "$E2E_TIMEOUT" env FAULT_MATRIX_MODE="${WASM_FAULT_MATRIX_MODE}" bash "$script_path" "${suite_args[@]}" > "$suite_log" 2>&1
    else
        timeout "$E2E_TIMEOUT" bash "$script_path" "${suite_args[@]}" > "$suite_log" 2>&1
    fi
    rc=$?
    set -e
    suite_exit_code="$rc"
    suite_end_s="$(date +%s)"
    suite_duration_ms=$(((suite_end_s - suite_start_s) * 1000))
    DURATION_MS[$name]="$suite_duration_ms"
    EXIT_CODES[$name]="$suite_exit_code"

    artifact_root_rel="${SUITE_ARTIFACT_ROOTS[$name]:-}"
    artifact_root_abs="$(normalize_path "$artifact_root_rel")"

    summary_path="$(extract_labeled_path "$suite_log" "Summary")"
    if [[ -z "$summary_path" ]]; then
        summary_path="$(extract_labeled_path "$suite_log" "Report")"
    fi
    summary_path="$(normalize_path "$summary_path")"

    if [[ -z "$summary_path" ]]; then
        summary_glob="${SUITE_SUMMARY_GLOBS[$name]:-}"
        if [[ -n "$summary_glob" && -n "$artifact_root_abs" ]]; then
            summary_path="$(latest_match "$artifact_root_abs" f "$summary_glob" || true)"
        fi
    fi
    summary_path="$(trim_string "$summary_path")"
    summary_is_stale=0
    if [[ -n "$summary_path" && -f "$summary_path" && "$summary_path" -ot "$run_marker" ]]; then
        summary_is_stale=1
        summary_path=""
    fi

    artifact_dir=""
    if [[ -n "$summary_path" && -f "$summary_path" ]]; then
        artifact_dir="$(dirname "$summary_path")"
    fi
    if [[ -z "$artifact_dir" ]]; then
        artifacts_label="$(extract_labeled_path "$suite_log" "Artifacts")"
        artifact_dir="$(normalize_path "$artifacts_label")"
    fi
    if [[ -z "$artifact_dir" ]]; then
        logs_saved_label="$(extract_labeled_path "$suite_log" "Logs saved to")"
        artifact_dir="$(normalize_path "$logs_saved_label")"
    fi
    if [[ -z "$artifact_dir" ]]; then
        logs_label="$(extract_labeled_path "$suite_log" "Logs")"
        artifact_dir="$(normalize_path "$logs_label")"
    fi
    if [[ -n "$artifact_dir" && -f "$artifact_dir" ]]; then
        artifact_dir="$(dirname "$artifact_dir")"
    fi
    if [[ -z "$artifact_dir" ]]; then
        artifact_dir_glob="${SUITE_ARTIFACT_DIR_GLOBS[$name]:-}"
        if [[ -n "$artifact_dir_glob" && -n "$artifact_root_abs" ]]; then
            artifact_dir="$(latest_match "$artifact_root_abs" d "$artifact_dir_glob" || true)"
        fi
    fi
    if [[ -z "$artifact_dir" && -n "$artifact_root_abs" && -d "$artifact_root_abs" ]]; then
        artifact_dir="$artifact_root_abs"
    fi
    artifact_dir="$(trim_string "$artifact_dir")"

    suite_log_found=0
    suite_log_nonempty=0
    artifact_dir_found=0
    summary_found=0
    replay_script_exists=0
    replay_script_executable=0
    replay_script_syntax_ok=0
    replay_verified=0
    artifact_complete=0
    summary_schema_required=1
    summary_schema_ok=0
    summary_schema_reason="missing_summary"
    if [[ "$summary_is_stale" -eq 1 ]]; then
        summary_schema_reason="summary_of_an_earlier_run"
    fi
    failure_contract_ok=1

    if [[ -f "$suite_log" ]]; then
        suite_log_found=1
    fi
    if [[ -s "$suite_log" ]]; then
        suite_log_nonempty=1
    fi
    if [[ -n "$artifact_dir" && -d "$artifact_dir" ]]; then
        artifact_dir_found=1
    fi
    if [[ -n "$summary_path" && -f "$summary_path" ]]; then
        summary_found=1
    fi
    if [[ -f "$script_path" ]]; then
        replay_script_exists=1
    fi
    if [[ -x "$script_path" ]]; then
        replay_script_executable=1
    fi

    set +e
    bash -n "$script_path" >/dev/null 2>&1
    script_syntax_rc=$?
    set -e
    if [[ "$script_syntax_rc" -eq 0 && "$SELF_SYNTAX_OK" -eq 1 ]]; then
        replay_script_syntax_ok=1
    fi

    if [[ "$replay_script_exists" -eq 1 && "$replay_script_executable" -eq 1 && "$replay_script_syntax_ok" -eq 1 ]]; then
        replay_verified=1
    fi

    if [[ "$suite_log_found" -eq 1 && "$suite_log_nonempty" -eq 1 && "$artifact_dir_found" -eq 1 && "$summary_found" -eq 1 ]]; then
        artifact_complete=1
    fi

    if [[ "$summary_found" -eq 1 ]]; then
        if is_json_file "$summary_path"; then
            if validate_suite_summary_contract "$summary_path"; then
                summary_schema_ok=1
                summary_schema_reason="ok"
            else
                summary_schema_reason="schema_drift"
            fi
        else
            summary_schema_reason="non_json_summary"
        fi
    fi

    # A suite passes when it exits 0 and its own summary says so and counts at
    # least one passed test. A summary that breaks the contract is judged below.
    if [ "$suite_exit_code" -eq 124 ]; then
        RESULTS[$name]="TIMEOUT"
        echo "TIMEOUT (${E2E_TIMEOUT}s)"
    elif [ "$suite_exit_code" -ne 0 ]; then
        RESULTS[$name]="FAIL"
        echo "FAIL (exit $suite_exit_code)"
    elif [[ "$summary_schema_ok" -eq 1 ]] && ! jq -e '.status == "passed"' "$summary_path" >/dev/null; then
        RESULTS[$name]="FAIL"
        echo "FAIL (exit 0, but its summary says failed)"
    elif [[ "$summary_schema_ok" -eq 1 ]] && ! jq -e '(.tests_passed | type) == "number" and .tests_passed > 0' "$summary_path" >/dev/null; then
        RESULTS[$name]="FAIL"
        echo "FAIL (its summary counts no passed test)"
    else
        RESULTS[$name]="PASS"
        echo "PASS"
    fi
    if [[ "${RESULTS[$name]}" == "PASS" ]]; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
    fi

    contract_violation=0
    if [[ "$summary_schema_ok" -eq 0 ]]; then
        contract_violation=1
    fi
    if [[ "${RESULTS[$name]}" == "FAIL" || "${RESULTS[$name]}" == "TIMEOUT" ]]; then
        if [[ "$replay_verified" -eq 0 || "$artifact_complete" -eq 0 ]]; then
            contract_violation=1
        fi
    fi
    if [[ "$contract_violation" -eq 1 ]]; then
        failure_contract_ok=0
        FAILURE_CONTRACT_VIOLATIONS=$((FAILURE_CONTRACT_VIOLATIONS + 1))
        FAILURE_VIOLATION_LINES+=("$name")
    fi

    log_quality_score=0
    if [[ "$summary_schema_ok" -eq 1 ]]; then
        log_quality_score=$((log_quality_score + 45))
    fi
    if [[ "$replay_verified" -eq 1 ]]; then
        log_quality_score=$((log_quality_score + 25))
    fi
    if [[ "$artifact_complete" -eq 1 ]]; then
        log_quality_score=$((log_quality_score + 20))
    fi
    if [[ "$suite_log_nonempty" -eq 1 ]]; then
        log_quality_score=$((log_quality_score + 10))
    fi

    log_quality_gate_ok=1
    if [[ "$log_quality_score" -lt "$LOG_QUALITY_MIN_SCORE" ]]; then
        log_quality_gate_ok=0
        LOG_QUALITY_VIOLATIONS=$((LOG_QUALITY_VIOLATIONS + 1))
        LOG_QUALITY_VIOLATION_LINES+=("$name")
        if [[ "$failure_contract_ok" -eq 1 ]]; then
            failure_contract_ok=0
            FAILURE_CONTRACT_VIOLATIONS=$((FAILURE_CONTRACT_VIOLATIONS + 1))
            FAILURE_VIOLATION_LINES+=("$name")
        fi
    fi

    if [[ "$replay_verified" -eq 0 ]]; then
        REPLAY_UNVERIFIED=$((REPLAY_UNVERIFIED + 1))
    fi
    if [[ "$artifact_complete" -eq 0 ]]; then
        ARTIFACT_INCOMPLETE=$((ARTIFACT_INCOMPLETE + 1))
    fi

    printf -v manifest_json '{"schema_version":"e2e-orchestrator-artifact-entry-v1","suite":"%s","suite_id":"%s","scenario_id":"%s","script":"%s","result":"%s","exit_code":%d,"duration_ms":%d,"suite_log":"%s","artifact_root":"%s","artifact_dir":"%s","summary_file":"%s","suite_log_found":%s,"suite_log_nonempty":%s,"artifact_dir_found":%s,"summary_found":%s,"summary_schema_required":%s,"summary_schema_ok":%s,"summary_schema_reason":"%s","artifact_complete":%s,"log_quality_score":%d,"log_quality_threshold":%d,"log_quality_gate_ok":%s,"replay_command":"%s","replay_script_exists":%s,"replay_script_executable":%s,"replay_script_syntax_ok":%s,"replay_verified":%s,"failure_contract_ok":%s}' \
        "$(json_escape "$name")" \
        "$(json_escape "$suite_id")" \
        "$(json_escape "$scenario_id")" \
        "$(json_escape "$script_path")" \
        "$(json_escape "${RESULTS[$name]}")" \
        "$suite_exit_code" \
        "$suite_duration_ms" \
        "$(json_escape "$suite_log")" \
        "$(json_escape "$artifact_root_abs")" \
        "$(json_escape "$artifact_dir")" \
        "$(json_escape "$summary_path")" \
        "$(json_bool "$suite_log_found")" \
        "$(json_bool "$suite_log_nonempty")" \
        "$(json_bool "$artifact_dir_found")" \
        "$(json_bool "$summary_found")" \
        "$(json_bool "$summary_schema_required")" \
        "$(json_bool "$summary_schema_ok")" \
        "$(json_escape "$summary_schema_reason")" \
        "$(json_bool "$artifact_complete")" \
        "$log_quality_score" \
        "$LOG_QUALITY_MIN_SCORE" \
        "$(json_bool "$log_quality_gate_ok")" \
        "$(json_escape "$replay_command")" \
        "$(json_bool "$replay_script_exists")" \
        "$(json_bool "$replay_script_executable")" \
        "$(json_bool "$replay_script_syntax_ok")" \
        "$(json_bool "$replay_verified")" \
        "$(json_bool "$failure_contract_ok")"
    printf '%s\n' "$manifest_json" >> "$MANIFEST_NDJSON"
done

# --- Build deterministic manifest/index files ---
{
    echo "["
    first=1
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$first" -eq 1 ]]; then
            first=0
        else
            echo ","
        fi
        printf "  %s" "$line"
    done < "$MANIFEST_NDJSON"
    echo ""
    echo "]"
} > "$MANIFEST_JSON"

env_class="$(artifact_environment_class)"
retention_days="$(artifact_retention_days "$env_class")"
emit_artifact_lifecycle_policy_from_manifest \
    "$MANIFEST_JSON" \
    "$ARTIFACT_LIFECYCLE_FILE" \
    "$env_class" \
    "$retention_days"

verification_status="pass"
if [[ "$FAILURE_CONTRACT_VIOLATIONS" -gt 0 ]]; then
    verification_status="fail"
fi

{
    echo "{"
    echo "  \"schema_version\": \"e2e-replay-verification-v1\","
    echo "  \"timestamp\": \"${TIMESTAMP}\","
    echo "  \"report_dir\": \"$(json_escape "$REPORT_DIR")\","
    echo "  \"total_suites\": ${TOTAL},"
    echo "  \"failed_suites\": ${FAIL},"
    echo "  \"replay_unverified_count\": ${REPLAY_UNVERIFIED},"
    echo "  \"artifact_incomplete_count\": ${ARTIFACT_INCOMPLETE},"
    echo "  \"failure_contract_violations\": ${FAILURE_CONTRACT_VIOLATIONS},"
    echo "  \"log_quality_min_score\": ${LOG_QUALITY_MIN_SCORE},"
    echo "  \"log_quality_violations\": ${LOG_QUALITY_VIOLATIONS},"
    echo "  \"status\": \"${verification_status}\","
    echo "  \"violating_suites\": ["
    if [[ "${#FAILURE_VIOLATION_LINES[@]}" -gt 0 ]]; then
        for idx in "${!FAILURE_VIOLATION_LINES[@]}"; do
            if [[ "$idx" -gt 0 ]]; then
                echo ","
            fi
            printf "    \"%s\"" "$(json_escape "${FAILURE_VIOLATION_LINES[$idx]}")"
        done
        echo ""
    fi
    echo "  ],"
    echo "  \"log_quality_violating_suites\": ["
    if [[ "${#LOG_QUALITY_VIOLATION_LINES[@]}" -gt 0 ]]; then
        for idx in "${!LOG_QUALITY_VIOLATION_LINES[@]}"; do
            if [[ "$idx" -gt 0 ]]; then
                echo ","
            fi
            printf "    \"%s\"" "$(json_escape "${LOG_QUALITY_VIOLATION_LINES[$idx]}")"
        done
        echo ""
    fi
    echo "  ],"
    echo "  \"manifest_ndjson\": \"$(json_escape "$MANIFEST_NDJSON")\","
    echo "  \"manifest_json\": \"$(json_escape "$MANIFEST_JSON")\""
    echo "}"
} > "$REPLAY_VERIFICATION_FILE"

# --- Generate summary report ---
{
    echo "{"
    echo "  \"timestamp\": \"${TIMESTAMP}\","
    echo "  \"seed\": \"${TEST_SEED}\","
    echo "  \"test_log_level\": \"${TEST_LOG_LEVEL}\","
    echo "  \"total\": ${TOTAL},"
    echo "  \"passed\": ${PASS},"
    echo "  \"failed\": ${FAIL},"
    echo "  \"skipped\": 0,"
    echo "  \"log_quality_min_score\": ${LOG_QUALITY_MIN_SCORE},"
    echo "  \"log_quality_violations\": ${LOG_QUALITY_VIOLATIONS},"
    echo "  \"manifest_ndjson\": \"$(json_escape "$MANIFEST_NDJSON")\","
    echo "  \"manifest_json\": \"$(json_escape "$MANIFEST_JSON")\","
    echo "  \"artifact_lifecycle\": \"$(json_escape "$ARTIFACT_LIFECYCLE_FILE")\","
    echo "  \"replay_verification\": \"$(json_escape "$REPLAY_VERIFICATION_FILE")\","
    echo "  \"suites\": {"
    first=true
    for name in "${SELECTED_SUITES[@]}"; do
        result="${RESULTS[$name]}"
        if [ "$first" = true ]; then
            first=false
        else
            echo ","
        fi
        printf "    \"%s\": \"%s\"" "$name" "$result"
    done
    echo ""
    echo "  }"
    echo "}"
} > "$REPORT_FILE"

# --- Summary ---
echo ""
echo "==================================================================="
echo "                   PRIMARY E2E SUMMARY                              "
echo "==================================================================="
echo ""
echo "  Seed:     ${TEST_SEED}"
echo "  Suites:   ${TOTAL} total"
echo "  Passed:   ${PASS}"
echo "  Failed:   ${FAIL}"
echo ""

for name in "${SELECTED_SUITES[@]}"; do
    printf "  %-25s %s\n" "$name" "${RESULTS[$name]}"
done

echo ""
echo "  Report:   ${REPORT_FILE}"
echo "  Logs:     ${REPORT_DIR}/"
echo "  Manifest: ${MANIFEST_JSON}"
echo "  Lifecycle:${ARTIFACT_LIFECYCLE_FILE}"
echo "  Replay:   ${REPLAY_VERIFICATION_FILE}"
echo ""

if [ "$FAILURE_CONTRACT_VIOLATIONS" -gt 0 ]; then
    echo "  Artifact contract: FAILED (${FAILURE_CONTRACT_VIOLATIONS} violating suite(s))"
    echo "==================================================================="
    exit 2
fi

if [ "$FAIL" -gt 0 ] || [ "$PASS" -eq 0 ]; then
    echo "  Status: FAILED"
    echo "==================================================================="
    exit 1
fi

echo "  Status: PASSED"
echo "==================================================================="
