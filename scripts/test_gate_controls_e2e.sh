#!/usr/bin/env bash
# Calls the project's own gates as a maintainer calls them. Good input has to end
# with 0, planted input with the right exit code and the name of the culprit
# (asupersync-bi2462.294.4).
#
# This is part A, the scenarios without a Cargo job. So far it holds one:
#   E2E-GATE-03  scripts/run_all_e2e.sh and the suite's side of its contract,
#                scripts/e2e_suite_lib.sh (asupersync-bi2462.291)
#
# The scripts under test come from one commit, not from the working tree. They run
# in a folder of their own, where stubs stand in for all suites.
#
# Usage:
#   ./scripts/test_gate_controls_e2e.sh
#
# Environment Variables:
#   E2E_BASE          - commit under test (default: HEAD)
#   E2E_OVERLAY_PATHS - own files on top of it while developing, separated by colons
#   SUITE_TIMEOUT     - limit in seconds (the runner sets it)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "${SCRIPT_DIR}/e2e_suite_lib.sh"

RUN_ID="$(date +%Y%m%d_%H%M%S)_$$"
ARTIFACT_DIR="${PROJECT_ROOT}/target/e2e-results/gate_controls/gate-controls/${RUN_ID}"
LOG_FILE="${ARTIFACT_DIR}/gate-controls.log"
SUMMARY_FILE="${ARTIFACT_DIR}/summary.json"
RUN_STARTED_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BEAD=asupersync-bi2462.291
mkdir -p "$ARTIFACT_DIR"

suite_select_commit "$PROJECT_ROOT"
if [[ -z "$SUITE_COMMIT" ]]; then
    echo "FATAL: needs a Git checkout, from which it takes the scripts under test" >&2
    exit 1
fi

echo "=== Gate controls, part A ==="
echo "  Commit:    ${SUITE_COMMIT}"
echo "  Overlays:  ${E2E_OVERLAY_PATHS:-none}"
echo "  Artifacts: ${ARTIFACT_DIR}"
echo ""

# ---------------------------------------------------------------------------
# A project with the real runner and a stub for every suite
# ---------------------------------------------------------------------------

STUB="${ARTIFACT_DIR}/stub.sh"
cat > "$STUB" << 'STUB_END'
#!/usr/bin/env bash
# Stands in for a suite: three passed tests, unless plant/<script> says otherwise.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
me="$(basename "$0")"
folder="${root}/target/stub/${me}"
mkdir -p "$folder"
status=passed code=0 write=1
fields="{\"tests_passed\":3,\"commit\":\"${E2E_BASE:-}\"}"
# Judges the rows of a planted log with the real library.
judge() {
    source "${root}/scripts/e2e_suite_lib.sh" || exit 9
    printf '%s\n' "$2" > "${folder}/log"
    suite_judge "${folder}/log" "$1" "$folder"
    status="$SUITE_STATUS" code="$SUITE_EXIT"
    fields="$(jq -c --arg class "$FAILURE_CLASS" --arg commit "${E2E_BASE:-}" \
        '. + {failure_class: $class, commit: $commit, tests_passed: 1}' <<< "$SUITE_FIELDS")"
}
printf '%s %s\n' "$me" "${SUITE_TIMEOUT:-none}" >> "${root}/ran.txt"
if [ -s "${root}/plant/${me}" ]; then
    source "${root}/plant/${me}"
fi
if [ "$write" = 1 ]; then
    jq -n --arg status "$status" --argjson fields "$fields" '{
        schema_version: "e2e-suite-summary-v3", suite_id: "stub", scenario_id: "E2E-SUITE-STUB",
        seed: "1", started_ts: "2026-01-01T00:00:00Z", ended_ts: "2026-01-01T00:00:01Z",
        status: $status, failure_class: "stub", repro_command: "bash stub.sh",
        artifact_path: "summary.json"} + $fields' > "${folder}/summary.json"
    echo "  Summary: ${folder}/summary.json"
fi
exit "$code"
STUB_END

# The suites of a runner, one line "NAME SCRIPT" for each.
suites_of() {
    sed -n '/^declare -A SUITES=(/,/^)/s/^ *\[\([A-Za-z0-9_-]*\)\]="\(.*\.sh\)"$/\1 \2/p' "$1"
}

# from_commit FOLDER PATH...: the files as the commit under test has them, with the
# overlays on top. A path that an older commit does not have is left out.
from_commit() {
    local folder="$1" path overlay
    shift
    for path in "$@"; do
        if git -C "$PROJECT_ROOT" cat-file -e "${SUITE_COMMIT}:${path}" 2>/dev/null; then
            git -C "$PROJECT_ROOT" archive "$SUITE_COMMIT" "$path" | tar -x -C "$folder"
        fi
        for overlay in "${SUITE_OVERLAYS[@]}"; do
            if [[ "$overlay" == "$path" ]]; then
                cp "${PROJECT_ROOT}/${path}" "${folder}/${path}"
            fi
        done
    done
}

# make_project FOLDER [SUITE_ORDER]: optionally with another default order.
make_project() {
    local project="$1" name script
    mkdir -p "${project}/plant" "${project}/scripts"
    from_commit "$project" scripts/run_all_e2e.sh scripts/run_raptorq_e2e.sh scripts/e2e_suite_lib.sh
    if [[ $# -gt 1 ]]; then
        sed -i.orig "s/^SUITE_ORDER=(\$/SUITE_ORDER=($2)\nREPLACED_ORDER=(/" "${project}/scripts/run_all_e2e.sh"
        grep -q '^REPLACED_ORDER=(' "${project}/scripts/run_all_e2e.sh"
    fi
    while read -r name script; do
        cp "$STUB" "${project}/scripts/${script}"
        chmod 755 "${project}/scripts/${script}"
    done < <(suites_of "${project}/scripts/run_all_e2e.sh")
}

PROJECT="${ARTIFACT_DIR}/project"
make_project "$PROJECT"

# plant [SCRIPT]: the stub SCRIPT behaves as the text on stdin says, all others are green.
plant() {
    local file
    for file in "${PROJECT}"/plant/*; do
        [[ -e "$file" ]] && : > "$file"
    done
    if [[ $# -gt 0 ]]; then
        cat > "${PROJECT}/plant/$1"
    fi
}

# step NAME INPUT EXIT SCRIPTS TEXT [ARGUMENT...]
#
# Runs the runner in PROJECT with the arguments and STEP_ENV. It has to end with
# EXIT, to have run exactly the stubs in SCRIPTS (separated by blanks), and to
# print TEXT. INPUT is "good" or "planted".
STEP_ENV=()
OUTPUT=""
step() {
    local name="$1" input="$2" want_exit="$3" want_ran="$4" text="$5"
    local got_exit=0 ran error="" began=$SECONDS
    shift 5
    : > "${PROJECT}/ran.txt"
    OUTPUT="$(cd "$PROJECT" && env -u CI -u E2E_TIMEOUT -u E2E_OVERLAY_PATHS -u SUITE_TIMEOUT \
        "E2E_BASE=${SUITE_COMMIT}" "${STEP_ENV[@]}" \
        bash scripts/run_all_e2e.sh "$@" 2>&1)" || got_exit=$?
    ran="$(cut -d ' ' -f 1 "${PROJECT}/ran.txt" | tr '\n' ' ')"
    if [[ "$got_exit" -ne "$want_exit" ]]; then
        error="exit code ${got_exit} instead of ${want_exit}"
    elif [[ "${ran% }" != "$want_ran" ]]; then
        error="ran '${ran% }' instead of '${want_ran}'"
    elif [[ "$OUTPUT" != *"$text"* ]]; then
        error="does not print: ${text}"
    fi
    record "$name" "$input" "$got_exit" "$text" "$error" $((SECONDS - began))
}

# record NAME INPUT EXIT TEXT ERROR SECONDS: prints the row of a step.
record() {
    local outcome=passed
    if [[ -n "$5" ]]; then
        outcome=failed
        printf '%s\n' "--- output of: $1" "$OUTPUT" "---"
    fi
    echo "E2E_ROW $(jq -cn --arg bead "$BEAD" --arg commit "$SUITE_COMMIT" --arg step "$1" \
        --arg input "$2" --argjson exit "$3" --arg culprit "$4" --arg error "$5" \
        --argjson seconds "$6" --arg outcome "$outcome" '{
            schema_version: 1, bead_id: $bead, scenario_id: "E2E-GATE-03",
            gate: "scripts/run_all_e2e.sh", step: $step, input: $input, commit: $commit,
            exit_code: $exit, named_culprit: $culprit, duration_s: $seconds,
            observed_outcome: $outcome} + if $error == "" then {} else {error: $error} end')"
}

# check NAME VALUE EXPECTED: another fact about the step before.
check() {
    local error=""
    if [[ "$2" != "$3" ]]; then
        error="'$2' instead of '$3'"
    fi
    record "$1" good 0 "$3" "$error" 0
}

# ---------------------------------------------------------------------------
# E2E-GATE-03
# ---------------------------------------------------------------------------

gate_03() {
    local name script rows http=test_http_e2e.sh redis=test_redis_e2e.sh fabric=test_fabric_e2e.sh
    local runner="${PROJECT}/scripts/run_all_e2e.sh"

    # --- which suites run ---
    plant
    while read -r name script; do
        step "--suite ${name}" good 0 "$script" "Status: PASSED" --suite "$name"
    done < <(suites_of "$runner")
    step "complete tables" good 0 "" "Scenario matrix completeness: PASSED" --verify-matrix
    step "unknown name" planted 1 "" "Unknown suite: nonsense" --suite nonsense

    chmod 644 "${PROJECT}/scripts/${http}"
    step "script not executable" planted 1 "" "FAIL (script missing or not executable)" --suite http
    mv "${PROJECT}/scripts/${http}" "${PROJECT}/moved_${http}"
    step "script missing" planted 1 "" "FAIL (script missing or not executable)" --suite http
    mv "${PROJECT}/moved_${http}" "${PROJECT}/scripts/${http}"
    chmod 755 "${PROJECT}/scripts/${http}"

    # --- what counts as passed ---
    plant "$http" <<< 'fields="{\"tests_passed\":0,\"commit\":\"${E2E_BASE}\"}"'
    step "no test ran" planted 1 "$http" "counts no passed test" --suite http
    plant "$http" <<< 'status=failed'
    step "exit 0, summary says failed" planted 1 "$http" "its summary says failed" --suite http
    plant
    step "green, to leave a summary" good 0 "$http" "Status: PASSED" --suite http
    touch -t 202601010000 "${PROJECT}/target/stub/${http}/summary.json"
    mkdir -p "${PROJECT}/target/e2e-results/http"
    cp -p "${PROJECT}/target/stub/${http}/summary.json" "${PROJECT}/target/e2e-results/http/summary.json"
    plant "$http" <<< 'write=0'
    step "exit 0 without a summary, an older green one lies there" planted 2 "$http" \
        "Artifact contract: FAILED" --suite http

    # --- the four groups of scenarios ---
    plant "$http" << 'END'
SCENARIOS=(E2E-X-01 E2E-X-02)
judge 0 'test a ... E2E_ROW {"scenario_id":"E2E-X-01","step":"one","observed_outcome":"passed"}
E2E_ROW {"scenario_id":"E2E-X-02","step":"two","expected_outcome":"42 ms","observed_outcome":"41 ms"}
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'
END
    step "all scenarios passed" good 0 "$http" "Status: PASSED" --suite http

    rows='E2E_ROW {"scenario_id":"E2E-X-01","step":"one","test":"late","observed_outcome":"failed","error":"woke after 2010 ms"}
thread late panicked at tests/x.rs:1: assertion failed
failures:

failures:
    late

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out'
    printf 'EXPECTED_RED=("E2E-X-01|asupersync-x|after 20")\njudge 101 %q\n' "$rows" | plant "$http"
    step "red as expected" good 0 "$http" "PASS (1 expected red)" --suite http
    printf 'EXPECTED_RED=("E2E-X-01|asupersync-x|never woke")\njudge 101 %q\n' "$rows" | plant "$http"
    step "red with another text" planted 1 "$http" "FAIL (exit 1)" --suite http
    printf 'EXPECTED_RED=("E2E-X-01|asupersync-x|after 20")\njudge 0 %q\n' \
        'E2E_ROW {"scenario_id":"E2E-X-01","step":"one","observed_outcome":"passed"}
test result: ok. 1 passed; 0 failed; 0 ignored' | plant "$http"
    step "expected red that passes" planted 1 "$http" "FAIL (exit 1)" --suite http
    printf 'EXPECTED_RED=("E2E-X-01|asupersync-x|after 20")\njudge 101 %q\n' \
        "$(sed 's/^    late$/    late\n    other/; s/1 passed; 1 failed/0 passed; 2 failed/' <<< "$rows")" | plant "$http"
    step "another test fails beside the expected red" planted 1 "$http" "FAIL (exit 1)" --suite http
    printf 'EXPECTED_RED=("E2E-X-01|asupersync-x|after 20")\njudge 101 %q\n' "${rows}
  process didn't exit successfully: \`/t/deps/y\` (signal: 6, SIGABRT: process abort signal)" | plant "$http"
    step "another test program aborts beside the expected red" planted 1 "$http" "FAIL (exit 1)" --suite http
    printf 'SCENARIOS=(E2E-X-01 E2E-X-02)\njudge 0 %q\n' \
        'E2E_ROW {"scenario_id":"E2E-X-01","step":"one","observed_outcome":"passed"}
test result: ok. 1 passed; 0 failed; 0 ignored' | plant "$http"
    step "a scenario prints no row" planted 1 "$http" "FAIL (exit 1)" --suite http

    printf 'NOT_RUN=("E2E-X-02|no server|asupersync-y")\njudge 0 %q\n' \
        'E2E_ROW {"scenario_id":"E2E-X-01","step":"one","observed_outcome":"passed"}
test result: ok. 1 passed; 0 failed; 0 ignored' | plant "$http"
    step "a scenario did not run" planted 3 "$http" "INCOMPLETE (1 not run: E2E-X-02)" --suite http
    printf '%s\n' 'fields="{\"tests_passed\":3,\"commit\":\"${E2E_BASE}\",\"not_run\":[{\"scenario_id\":\"E2E-X-02\",\"reason\":\"no server\",\"waits_for\":\"y\"}]}"' | plant "$http"
    step "exit 0, but a scenario did not run" planted 1 "$http" "FAIL (exit 0, but its summary lists scenarios" --suite http

    # --- which commit ---
    plant "$http" <<< 'fields="{\"tests_passed\":3}"'
    step "summary without a commit" planted 0 "$http" "PASS (no commit)" --suite http
    plant "$http" <<< 'fields="{\"tests_passed\":3,\"commit\":\"${E2E_BASE}\",\"overlay_paths\":[\"src/lib.rs\"]}"'
    step "files on top of the commit" planted 0 "$http" "PASS (no commit)" --suite http
    plant "$http" <<< 'fields="{\"tests_passed\":3,\"commit\":\"0123456789012345678901234567890123456789\"}"'
    step "another commit than asked for" planted 1 "$http" "FAIL (tested 0123456789" --suite http
    plant "$http" <<< 'fields="{\"tests_passed\":3,\"commit\":\"main\"}"'
    step "a commit that is no hash" planted 2 "$http" "Artifact contract: FAILED" --suite http

    # --- time limits ---
    plant "$http" <<< 'sleep 30'
    STEP_ENV=(E2E_TIMEOUT=2)
    step "over the limit, no summary" planted 2 "$http" "TIMEOUT (2s)" --suite http
    printf 'source "${root}/scripts/e2e_suite_lib.sh"\nrun_in_time sleep 30 || judge $? %q\n' \
        'E2E_ROW {"scenario_id":"E2E-X-01","step":"one","observed_outcome":"passed"}' | plant "$http"
    STEP_ENV=(E2E_TIMEOUT=20)
    step "over its own limit, with a summary" planted 1 "$http" "TIMEOUT (20s)" --suite http
    plant
    STEP_ENV=(E2E_TIMEOUT=100)
    step "limit of the caller" good 0 "$http" "E2E_TIMEOUT)" --suite http
    check "limit of the caller, for the script" "$(cut -d ' ' -f 2 "${PROJECT}/ran.txt")" 50
    check "replay command names the caller's limit" \
        "$(jq -r '.[0].replay_command | contains(" E2E_TIMEOUT=100 ")' "$(manifest)")" true
    STEP_ENV=(E2E_TIMEOUT=0)
    step "limit 0" planted 1 "" "E2E_TIMEOUT must be a number of seconds above 0" --suite http
    STEP_ENV=()
    step "limit of the table" good 0 "$http" "Status: PASSED" --suite http
    check "limit of the table, for the script" "$(cut -d ' ' -f 2 "${PROJECT}/ran.txt")" \
        "$(($(sed -n '/^declare -A SUITE_TIMEOUTS=(/,/^)/s/^ *\[http\]=//p' "$runner") - 60))"
    check "replay command names no limit" \
        "$(jq -r '.[0].replay_command | contains("E2E_TIMEOUT")' "$(manifest)")" false

    # --- several suites: 2 before 1 before 3 before 0 ---
    PROJECT="${ARTIFACT_DIR}/project_three"
    make_project "$PROJECT" "http redis fabric"
    plant
    step "three green suites" good 0 "${http} ${redis} ${fabric}" "Status: PASSED"
    printf 'NOT_RUN=("E2E-X-02|no server|asupersync-y")\njudge 0 %q\n' \
        'test result: ok. 1 passed; 0 failed; 0 ignored' | plant "$http"
    step "one incomplete" planted 3 "${http} ${redis} ${fabric}" "Status: INCOMPLETE"
    printf 'status=failed\ncode=1\n' > "${PROJECT}/plant/${redis}"
    step "one incomplete, one failed" planted 1 "${http} ${redis} ${fabric}" "Status: FAILED"
    printf 'write=0\n' > "${PROJECT}/plant/${fabric}"
    step "one incomplete, one failed, one without a summary" planted 2 \
        "${http} ${redis} ${fabric}" "Artifact contract: FAILED"

    PROJECT="${ARTIFACT_DIR}/project_none"
    make_project "$PROJECT" ""
    plant
    step "nothing selected" planted 1 "" "No suite selected"

    # --- the suite scripts themselves, and a copy of the template in place of http ---
    PROJECT="${ARTIFACT_DIR}/project_real"
    make_project "$PROJECT"
    for name in websocket messaging fabric transport database distributed h2-security redis; do
        from_commit "$PROJECT" "scripts/test_${name//-/_}_e2e.sh"
    done
    from_commit "$PROJECT" scripts/count_matches.sh scripts/e2e_test_template.sh
    mkdir "${PROJECT}/bin"
    write_stand_ins "${PROJECT}/bin"
    STEP_ENV=("PATH=${PROJECT}/bin:${PATH}")
    sed -e 's/^SUITE_NAME="SUITE_NAME"/SUITE_NAME="http"/' \
        -e 's/^SCENARIOS=()/SCENARIOS=(E2E-X-01)/' \
        "${PROJECT}/scripts/e2e_test_template.sh" > "${PROJECT}/scripts/${http}"
    for name in http websocket messaging fabric transport database distributed h2-security redis; do
        step "real script of ${name}" good 0 "" "Status: PASSED" --suite "$name"
        check "it names the commit that RCH built: ${name}" \
            "$(jq -r '.[0].commit' "$(manifest)")" "$SUITE_COMMIT"
    done
    STEP_ENV+=(E2E_TIMEOUT=20 STAND_IN_SLEEP=60)
    for name in http transport distributed; do
        step "the build of ${name} takes too long" planted 1 "" "TIMEOUT (20s)" --suite "$name"
    done
    STEP_ENV=("PATH=${PROJECT}/bin:${PATH}" STAND_IN_BASES=2)
    step "two stages build two commits" planted 1 "" "FAIL (exit 1)" --suite distributed
    STEP_ENV=()
}

# write_stand_ins FOLDER: an rch that builds nothing and prints the lines of one
# green Cargo stage, and a docker for the redis suite.
write_stand_ins() {
    cat > "${ARTIFACT_DIR}/rch.sh" << 'END'
#!/usr/bin/env bash
# Prints what a green stage prints. STAND_IN_SLEEP: takes so long. STAND_IN_BASES:
# every call names another commit.
set -u
calls="$(dirname "$0")/calls.txt"
printf '%s\n' "$*" >> "$calls"
base=""
while [ $# -gt 0 ]; do
    if [ "$1" = --base ]; then base="$2"; fi
    shift
done
if [ -n "${STAND_IN_SLEEP:-}" ]; then sleep "$STAND_IN_SLEEP"; fi
if [ -n "${STAND_IN_BASES:-}" ]; then base="$(printf '%040d' "$(grep -c '' "$calls")")"; fi
if [ -n "$base" ]; then
    echo "[RCH] clean-overlay receipt: base=${base} overlay-fingerprint=0"
fi
echo 'running 3 tests'
echo 'test one::a ... E2E_ROW {"scenario_id":"E2E-X-01","step":"one","observed_outcome":"passed"}'
echo ok
echo 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'
END
    cp "${ARTIFACT_DIR}/rch.sh" "$1/rch"
    printf '#!/bin/sh\nexit 0\n' > "$1/docker"
    chmod 755 "$1/rch" "$1/docker"
}

# The newest manifest that the runner left in PROJECT.
manifest() {
    local folder newest=""
    for folder in "${PROJECT}"/target/e2e-results/orchestrator_*; do
        newest="$folder"
    done
    printf '%s/artifact_manifest.json' "$newest"
}

gate_exit=0
gate_03 > "$LOG_FILE" 2>&1 || gate_exit=$?
cat "$LOG_FILE"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo ""
SCENARIOS=(E2E-GATE-03)
suite_judge "$LOG_FILE" "$gate_exit" "$ARTIFACT_DIR"
rows="$(grep -c '^' "${ARTIFACT_DIR}/scenarios.ndjson" || true)"
passed="$(jq -s 'map(select(.observed_outcome == "passed")) | length' "${ARTIFACT_DIR}/scenarios.ndjson")"
jq -n --argjson fields "$SUITE_FIELDS" --arg status "$SUITE_STATUS" --arg class "$FAILURE_CLASS" \
    --arg started "$RUN_STARTED_TS" --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg path "$SUMMARY_FILE" --arg log "$LOG_FILE" --arg commit "$SUITE_COMMIT" \
    --arg repro "E2E_BASE=${SUITE_COMMIT} bash ${SCRIPT_DIR}/test_gate_controls_e2e.sh" \
    --argjson overlays "$(suite_json_list "${SUITE_OVERLAYS[@]+"${SUITE_OVERLAYS[@]}"}")" \
    --argjson passed "$passed" --argjson rows "$rows" --argjson duration "$SECONDS" '{
        schema_version: "e2e-suite-summary-v3", suite_id: "gate_controls_e2e",
        scenario_id: "E2E-SUITE-GATE-CONTROLS", seed: "0", started_ts: $started, ended_ts: $ended,
        status: $status, failure_class: $class, repro_command: $repro, artifact_path: $path,
        commit: $commit, overlay_paths: $overlays, tests_passed: $passed,
        tests_failed: ($rows - $passed), duration_s: $duration, log_file: $log} + $fields' \
    > "$SUMMARY_FILE"

echo "  Steps:   ${rows}, passed ${passed}, ${SECONDS}s"
echo "  Summary: ${SUMMARY_FILE}"
echo "  Status:  ${SUITE_STATUS}"
exit "$SUITE_EXIT"
