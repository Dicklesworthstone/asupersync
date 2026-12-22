#!/usr/bin/env bash
# Full-lifecycle server-stack E2E runner (asupersync-server-stack-hardening-eeexl1.8).
#
# Drives the production_service fixture (examples/production_service.rs — router +
# default trace middleware + in-memory SQLite handler + request-aware graceful
# drain) through the epic's chaos scenarios. The structured fixture log IS the
# test interface: assertions read its lines, proving log quality at the same time.
#
# All Cargo work is routed through RCH (remote build/run); this script never
# builds locally. The orchestrator's central batch-verify runs it on a healthy
# fleet — write/syntax-check/commit here, run there.
#
# Scenarios (per the bead): S1 baseline, S2 disconnect-storm, S3 deadline-cascade,
# S4 SIGTERM drain, S5 deterministic chaos. The current fixture is self-driving
# (boot -> self-probe /health,/users,/missing -> graceful drain -> exit), which
# fully exercises S1 (baseline traffic + assertions) and S4 (graceful drain). The
# attack scenarios (S2/S3/S5) require a long-running fixture "serve mode" plus
# fault toggles that examples/production_service.rs does not yet expose; they are
# recorded as SKIPPED with the exact missing capability — never silently dropped —
# so the suite lights them up as the fixture grows (stage-gated, per the AC).
#
# Usage:
#   scripts/run_server_stack_e2e.sh                 # run the suite
#   scripts/run_server_stack_e2e.sh --list-stages   # list scenarios
#   scripts/run_server_stack_e2e.sh --dry-run       # plan only, no fixture run
#
# Environment:
#   SERVER_STACK_RUN_ID         Run id under target/e2e-results/server_stack.
#   SERVER_STACK_OUTPUT_ROOT    Output root for summary.json + events.ndjson.
#   SERVER_STACK_CARGO_TARGET_DIR  Optional custom Cargo target dir. Default
#                               EMPTY (RCH shared warm pool; avoids RCH-E309
#                               artifact-retrieval failures — br-asupersync-qj4rmf).
#   RCH_BIN                     RCH executable (default: rch).
#   RCH_REQUIRE_REMOTE          Remote-only RCH policy (default: 1).
#   TEST_SEED                   Deterministic seed (default: 0xDEADBEEF).
#   FIXTURE_TIMEOUT_SECS        Per-fixture-run wall cap (default: 300; must
#                               absorb a cold-worker example build, qj4rmf).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
GENERATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RUN_ID="${SERVER_STACK_RUN_ID:-${TIMESTAMP}}"
OUTPUT_ROOT="${SERVER_STACK_OUTPUT_ROOT:-${PROJECT_ROOT}/target/e2e-results/server_stack}"
OUTPUT_DIR="${OUTPUT_ROOT}/${RUN_ID}"
EVENTS_NDJSON="${OUTPUT_DIR}/events.ndjson"
SUMMARY_JSON="${OUTPUT_DIR}/summary.json"
RCH_BIN="${RCH_BIN:-rch}"
RCH_REQUIRE_REMOTE="${RCH_REQUIRE_REMOTE:-1}"
# br-asupersync-qj4rmf: SERVER_STACK_CARGO_TARGET_DIR is empty by default.
# A custom CARGO_TARGET_DIR makes RCH sync the multi-GB target dir back
# after every remote command; over WAN that retrieval times out (RCH-E309)
# and turns a SUCCESSFUL remote build/run into exit 102 — and on the run
# stage it would mask the fixture's real exit code. This lane never
# consumes local artifacts (both stages execute remotely), so the shared
# warm pool target is correct as well as faster. Set the env only if you
# genuinely need retrieved artifacts and accept the E309 exposure.
SERVER_STACK_TARGET_DIR="${SERVER_STACK_CARGO_TARGET_DIR:-}"
TEST_SEED="${TEST_SEED:-0xDEADBEEF}"
# br-asupersync-qj4rmf: 300s default. The cap bounds the fixture's remote
# wall (boot/self-probe/drain plus a cargo freshness check); the worker
# lottery can still land the run on a colder worker than the build stage
# warmed, and the example+sqlite edge build must fit inside the cap in
# that worst case. 120s could not (cold compile alone ~180s), so the lane
# structurally exited 124 under defaults.
FIXTURE_TIMEOUT_SECS="${FIXTURE_TIMEOUT_SECS:-300}"
DRY_RUN=0

# scenario_id | description | state (run|skip) | skip_reason
SCENARIOS=(
    "S1-baseline|steady self-probe traffic through router+middleware+SQLite, statuses asserted from logs|run|"
    "S2-disconnect-storm|client-disconnect storm -> 499 + DB cancel + zero leaks asserted from logs|skip|needs fixture serve-mode (long-running listener) + an external connect/abort driver"
    "S3-deadline-cascade|request deadline cascade -> budget-expiry path observed|skip|needs fixture serve-mode + a per-request deadline injection toggle"
    "S4-sigterm-drain|graceful request-aware drain to quiescence, clean exit asserted from logs|run|"
    "S5-chaos|deterministic fault injection (resets/slow-DB/endpoint-death) two runs identical|skip|needs fixture serve-mode + lab/chaos fault toggles wired into the fixture"
)

usage() {
    cat <<'USAGE'
Usage:
  scripts/run_server_stack_e2e.sh
  scripts/run_server_stack_e2e.sh --list-stages
  scripts/run_server_stack_e2e.sh --dry-run

Drives examples/production_service.rs through the server-stack chaos scenarios.
S1/S4 run against the current self-driving fixture; S2/S3/S5 are skipped with the
exact missing fixture capability until a long-running serve-mode lands.
USAGE
}

case "${1:-}" in
    --help | -h)
        usage
        exit 0
        ;;
    --list-stages)
        for entry in "${SCENARIOS[@]}"; do
            IFS='|' read -r sid desc state reason <<<"$entry"
            printf '%s\t%s\t%s\n' "$sid" "$state" "$desc"
        done
        exit 0
        ;;
    --dry-run)
        DRY_RUN=1
        shift
        ;;
    "") ;;
    *)
        echo "Unknown argument: $1" >&2
        usage >&2
        exit 2
        ;;
esac

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

command_string() {
    local rendered="" part
    for part in "$@"; do
        if [[ -n "$rendered" ]]; then
            rendered+=" "
        fi
        rendered+="$(printf '%q' "$part")"
    done
    printf '%s' "$rendered"
}

emit_event() {
    local scenario_id="$1" event="$2" status="$3" detail="$4"
    printf '{"schema_version":"server-stack-event-v1","run_id":"%s","scenario_id":"%s","event":"%s","status":"%s","detail":"%s","emitted_at":"%s"}\n' \
        "$(json_escape "$RUN_ID")" \
        "$(json_escape "$scenario_id")" \
        "$(json_escape "$event")" \
        "$(json_escape "$status")" \
        "$(json_escape "$detail")" \
        "$(json_escape "$(utc_now)")" \
        >>"$EVENTS_NDJSON"
}

# br-asupersync-qj4rmf: build the fixture example FIRST, without the fixture
# wall cap. FIXTURE_TIMEOUT_SECS previously wrapped the remote `cargo run`,
# so the cap covered cold compilation of the sqlite-feature example (~180s
# on a cold worker even warm-adjacent) — the lane exited 124 with zero
# artifacts before the fixture ever booted. The build stage rides RCH's own
# build timeout instead; the fixture cap then covers essentially only the
# fixture's boot/self-probe/drain execution (plus a warm no-op cargo check),
# which is what the cap was for.
BUILD_LOG=""
build_fixture() {
    BUILD_LOG="${OUTPUT_DIR}/fixture_build.log"
    local -a cmd=(
        env
        "RCH_REQUIRE_REMOTE=${RCH_REQUIRE_REMOTE}"
        "$RCH_BIN"
        exec
        --
        env
    )
    # Custom target dir only on explicit request (see the E309 note above).
    if [[ -n "$SERVER_STACK_TARGET_DIR" ]]; then
        cmd+=("CARGO_TARGET_DIR=${SERVER_STACK_TARGET_DIR}")
    fi
    cmd+=(
        "CARGO_INCREMENTAL=0"
        cargo build --quiet --example production_service --features sqlite
    )
    local rendered
    rendered="$(command_string "${cmd[@]}")"
    echo "command: ${rendered}" >"$BUILD_LOG"
    emit_event "fixture" "build" "running" "$rendered"
    set +e
    "${cmd[@]}" >>"$BUILD_LOG" 2>&1
    local rc=$?
    set -e
    emit_event "fixture" "build" "exit:${rc}" "$BUILD_LOG"
    return "$rc"
}

# Run the self-driving fixture once via RCH; capture combined output to a log and
# return the fixture exit code. The fixture boots, self-probes, drains, exits.
FIXTURE_LOG=""
run_fixture() {
    FIXTURE_LOG="${OUTPUT_DIR}/fixture_lifecycle.log"
    local -a cmd=(
        env
        "RCH_REQUIRE_REMOTE=${RCH_REQUIRE_REMOTE}"
        "$RCH_BIN"
        exec
        --
        env
    )
    # Custom target dir only on explicit request (see the E309 note above).
    if [[ -n "$SERVER_STACK_TARGET_DIR" ]]; then
        cmd+=("CARGO_TARGET_DIR=${SERVER_STACK_TARGET_DIR}")
    fi
    cmd+=(
        "CARGO_INCREMENTAL=0"
        "TEST_SEED=${TEST_SEED}"
        timeout "${FIXTURE_TIMEOUT_SECS}"
        cargo run --quiet --example production_service --features sqlite
    )
    local rendered
    rendered="$(command_string "${cmd[@]}")"
    echo "command: ${rendered}" >"$FIXTURE_LOG"
    emit_event "fixture" "run" "running" "$rendered"
    set +e
    "${cmd[@]}" >>"$FIXTURE_LOG" 2>&1
    local rc=$?
    set -e
    emit_event "fixture" "run" "exit:${rc}" "$FIXTURE_LOG"
    return "$rc"
}

# Assert a marker line is present in the fixture log; echo a pass/fail token.
assert_log() {
    local pattern="$1"
    if grep -qE "$pattern" "$FIXTURE_LOG" 2>/dev/null; then
        return 0
    fi
    return 1
}

# ── Scenario implementations ─────────────────────────────────────────────────
# Both runnable scenarios read the SAME self-driving fixture run: one boot
# exercises baseline traffic (S1) then graceful drain (S4).
declare -A SCENARIO_STATUS=()
declare -A SCENARIO_DETAIL=()

scenario_s1_baseline() {
    local fails=0 msg=""
    assert_log "production_service listening on http://" || { fails=1; msg+="no-listen;"; }
    assert_log "self-probe GET /health -> HTTP/1\\.1 200" || { fails=1; msg+="health!=200;"; }
    assert_log "self-probe GET /users -> HTTP/1\\.1 200" || { fails=1; msg+="users!=200(sqlite-path);"; }
    assert_log "self-probe GET /missing -> HTTP/1\\.1 404" || { fails=1; msg+="missing!=404;"; }
    if [[ "$fails" -eq 0 ]]; then
        SCENARIO_STATUS[S1-baseline]="passed"
        SCENARIO_DETAIL[S1-baseline]="router+trace-middleware+sqlite handler served /health,/users(200) and /missing(404) through the full path"
    else
        SCENARIO_STATUS[S1-baseline]="failed"
        SCENARIO_DETAIL[S1-baseline]="$msg"
    fi
}

scenario_s4_drain() {
    local fails=0 msg=""
    assert_log "production_service drained cleanly" || { fails=1; msg+="no-clean-drain;"; }
    [[ "${FIXTURE_RC:-1}" -eq 0 ]] || { fails=1; msg+="fixture-exit=${FIXTURE_RC};"; }
    if [[ "$fails" -eq 0 ]]; then
        SCENARIO_STATUS[S4-sigterm-drain]="passed"
        SCENARIO_DETAIL[S4-sigterm-drain]="request-aware graceful drain reached quiescence and the process exited 0 (drain-certificate phase assertions pending richer fixture drain logging)"
    else
        SCENARIO_STATUS[S4-sigterm-drain]="failed"
        SCENARIO_DETAIL[S4-sigterm-drain]="$msg"
    fi
}

# ── Drive ────────────────────────────────────────────────────────────────────
mkdir -p "$OUTPUT_DIR"
: >"$EVENTS_NDJSON"

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] server-stack e2e plan (run_id=${RUN_ID}):"
    for entry in "${SCENARIOS[@]}"; do
        IFS='|' read -r sid desc state reason <<<"$entry"
        if [[ "$state" == "skip" ]]; then
            printf '  %-22s SKIP  (%s)\n' "$sid" "$reason"
        else
            printf '  %-22s RUN   %s\n' "$sid" "$desc"
        fi
    done
    echo "[dry-run] fixture: cargo run --example production_service --features sqlite (via ${RCH_BIN})"
    exit 0
fi

overall_status="passed"
failed_scenario=""

# Record skipped scenarios up front (no silent omission).
for entry in "${SCENARIOS[@]}"; do
    IFS='|' read -r sid desc state reason <<<"$entry"
    if [[ "$state" == "skip" ]]; then
        SCENARIO_STATUS[$sid]="skipped"
        SCENARIO_DETAIL[$sid]="$reason"
        emit_event "$sid" "scenario" "skipped" "$reason"
    fi
done

# One self-driving fixture run powers S1 (baseline) and S4 (drain).
emit_event "S1-baseline" "scenario" "start" "shared lifecycle fixture run"
emit_event "S4-sigterm-drain" "scenario" "start" "shared lifecycle fixture run"
# br-asupersync-qj4rmf: uncapped build first, timed fixture run second. A
# build failure fails both scenarios closed (the run is skipped and the
# scenario asserts read the build log, so the missing-marker details plus
# fixture-exit!=0 name the real cause instead of a misleading 124).
# The calls are if-guarded rather than `set +e`-wrapped: the fixture
# helpers re-enable errexit internally (set is process-global, not
# function-scoped), so a bare nonzero `return` after their internal
# `set -e` killed the script before any fail-closed event was emitted —
# the same latent shape that previously ate the run_fixture exit path.
if build_fixture; then
    BUILD_RC=0
else
    BUILD_RC=$?
fi
if [[ "$BUILD_RC" -eq 0 ]]; then
    if run_fixture; then
        FIXTURE_RC=0
    else
        FIXTURE_RC=$?
    fi
else
    FIXTURE_RC="$BUILD_RC"
    FIXTURE_LOG="${OUTPUT_DIR}/fixture_build.log"
    emit_event "fixture" "run" "skipped" "fixture build failed (rc=${BUILD_RC}); see fixture_build.log"
fi

scenario_s1_baseline
scenario_s4_drain

tests_passed=0
tests_failed=0
for sid in S1-baseline S4-sigterm-drain; do
    emit_event "$sid" "scenario" "${SCENARIO_STATUS[$sid]}" "${SCENARIO_DETAIL[$sid]}"
    if [[ "${SCENARIO_STATUS[$sid]}" == "failed" ]]; then
        overall_status="failed"
        tests_failed=$((tests_failed + 1))
        [[ -n "$failed_scenario" ]] || failed_scenario="$sid"
    elif [[ "${SCENARIO_STATUS[$sid]}" == "passed" ]]; then
        tests_passed=$((tests_passed + 1))
    fi
done

ended_at="$(utc_now)"

# Build the scenarios JSON array for the summary.
scenarios_json=""
for entry in "${SCENARIOS[@]}"; do
    IFS='|' read -r sid desc state reason <<<"$entry"
    local_status="${SCENARIO_STATUS[$sid]:-unknown}"
    local_detail="${SCENARIO_DETAIL[$sid]:-}"
    [[ -n "$scenarios_json" ]] && scenarios_json+=","
    scenarios_json+=$(printf '{"scenario_id":"%s","status":"%s","detail":"%s"}' \
        "$(json_escape "$sid")" "$(json_escape "$local_status")" "$(json_escape "$local_detail")")
done

cat >"$SUMMARY_JSON" <<EOF_SUMMARY
{
  "schema_version": "e2e-suite-summary-v3",
  "suite_id": "server_stack_e2e",
  "scenario_id": "E2E-SUITE-SERVER-STACK",
  "seed": "${TEST_SEED}",
  "started_ts": "${GENERATED_AT}",
  "ended_ts": "${ended_at}",
  "status": "${overall_status}",
  "repro_command": "bash scripts/run_server_stack_e2e.sh",
  "artifact_path": "${OUTPUT_DIR}",
  "run_id": "${RUN_ID}",
  "target_dir": "${SERVER_STACK_TARGET_DIR}",
  "fixture": "examples/production_service.rs",
  "failed_scenario": "${failed_scenario}",
  "tests_passed": ${tests_passed},
  "tests_failed": ${tests_failed},
  "events_ndjson": "${EVENTS_NDJSON}",
  "scenarios": [${scenarios_json}]
}
EOF_SUMMARY

echo "Summary: ${SUMMARY_JSON}"
echo "Artifacts: ${OUTPUT_DIR}"
for entry in "${SCENARIOS[@]}"; do
    IFS='|' read -r sid desc state reason <<<"$entry"
    printf '  %-22s %s\n' "$sid" "${SCENARIO_STATUS[$sid]:-unknown}"
done

[[ "$overall_status" == "passed" ]] || exit 1
exit 0
