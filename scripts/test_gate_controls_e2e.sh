#!/usr/bin/env bash
# Calls the project's own gates as a maintainer calls them. Good input has to end
# with 0, planted input with the right exit code and the name of the culprit
# (asupersync-bi2462.294.4).
#
# This is part A, the scenarios without a Cargo job. So far it holds four:
#   E2E-GATE-02  scripts/main_watchdog.py tests-ran, which tells gate scripts whether
#                the tests that they name have run (asupersync-bi2462.184)
#   E2E-GATE-03  scripts/run_all_e2e.sh and the suite's side of its contract,
#                scripts/e2e_suite_lib.sh (asupersync-bi2462.291)
#   E2E-GATE-04  scripts/main_watchdog.py evaluate: which commits a run answers, and what
#                is new beside a known red (asupersync-bi2462.147.212.1). The step for
#                uncompiled commits on top of each other comes with asupersync-bi2462.198,
#                where the owner decides what the watchdog has to say about them.
#   E2E-BUILD-06 scripts/check_crate_package.py: the crates that this commit would publish are
#                complete, hold our licence, and crates.io takes their size (asupersync-b1dgjj,
#                asupersync-bi2462.314, asupersync-bi2462.170). The part that builds them is in
#                tests/build_matrix_e2e.rs.
#
# The scripts under test come from one commit, not from the working tree. They run
# in folders of their own, where stubs stand in for all suites.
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
    OUTPUT="$(cd "$PROJECT" && run_in_time env -u CI -u E2E_TIMEOUT -u E2E_OVERLAY_PATHS -u SUITE_TIMEOUT \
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

# record NAME INPUT EXIT TEXT ERROR SECONDS: prints the row of a step of SCENARIO,
# with ROW_FIELDS in it.
ROW_FIELDS='{}'
record() {
    local outcome=passed
    if [[ -n "$5" ]]; then
        outcome=failed
        printf '%s\n' "--- output of: $1" "$OUTPUT" "---"
    fi
    echo "E2E_ROW $(jq -cn --arg bead "$BEAD" --arg commit "$SUITE_COMMIT" --arg step "$1" \
        --arg input "$2" --argjson exit "$3" --arg culprit "$4" --arg error "$5" \
        --argjson seconds "$6" --arg outcome "$outcome" --arg scenario "$SCENARIO" \
        --arg gate "$GATE" --argjson fields "$ROW_FIELDS" '{
            schema_version: 1, bead_id: $bead, scenario_id: $scenario,
            gate: $gate, step: $step, input: $input, commit: $commit,
            exit_code: $exit, named_culprit: $culprit, duration_s: $seconds,
            observed_outcome: $outcome} + $fields + if $error == "" then {} else {error: $error} end')"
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
# E2E-GATE-02
# ---------------------------------------------------------------------------

# cargo_log "TARGET PASSED IGNORED FILTERED"...: what Cargo prints for test targets
# in which nothing fails.
cargo_log() {
    local block target passed ignored filtered i
    for block in "$@"; do
        read -r target passed ignored filtered <<< "$block"
        printf '     Running tests/%s.rs (/t/debug/deps/%s-0123456789abcdef)\n\n' "$target" "$target"
        printf 'running %s tests\n' $((passed + ignored))
        for ((i = 1; i <= passed; i++)); do
            printf 'test case_%s ... ok\n' "$i"
        done
        for ((i = 1; i <= ignored; i++)); do
            printf 'test slow_%s ... ignored\n' "$i"
        done
        printf '\ntest result: ok. %s passed; 0 failed; %s ignored; 0 measured; %s filtered out; finished in 0.01s\n\n' \
            "$passed" "$ignored" "$filtered"
    done
}

# remote_end EXIT: the line in which RCH reports the exit code of the remote command.
remote_end() {
    printf '  2026-01-01T00:00:00Z  INFO rch::hook: Remote command finished: exit=%s in 1000ms\n' "$1"
}

# verdict NAME INPUT BLAMED TEXT LOG_EXIT [ARGUMENT...]
#
# Gives the log on stdin to `main_watchdog.py tests-ran`, as a gate script does.
# LOG_EXIT is the exit code of the command that wrote it. The report has to blame
# exactly the targets in BLAMED, none for good input, and to contain TEXT.
verdict() {
    local name="$1" input="$2" want_blamed="$3" text="$4" log_exit="$5"
    local log="${ARTIFACT_DIR}/tests_ran/${1// /_}.log"
    local got_exit=0 want_exit=1 blamed error="" began=$SECONDS
    shift 5
    cat > "$log"
    if [[ "$input" == good ]]; then
        want_exit=0
    fi
    OUTPUT="$(run_in_time python3 "${ARTIFACT_DIR}/tests_ran/scripts/main_watchdog.py" tests-ran \
        --log "$log" --exit-code "$log_exit" "$@" 2>&1)" || got_exit=$?
    ROW_FIELDS="$(jq -c --arg log "$log" '{planted_file: $log, verdict} +
        (.targets | {selected: map(.selected) | add, passed: map(.passed) | add,
            failed: map(.failed) | add, ignored: map(.ignored) | add, filtered: map(.filtered) | add})' \
        <<< "$OUTPUT" 2>/dev/null)" || ROW_FIELDS='{}'
    blamed="$(jq -r '[.targets[] | select(.verdict != "pass") | .target] | join(" ")' <<< "$OUTPUT" 2>/dev/null)" ||
        blamed="(no report)"
    if [[ "$got_exit" -ne "$want_exit" ]]; then
        error="exit code ${got_exit} instead of ${want_exit}"
    elif [[ "$blamed" != "$want_blamed" ]]; then
        error="blames '${blamed}' instead of '${want_blamed}'"
    elif [[ "$OUTPUT" != *"$text"* ]]; then
        error="does not say: ${text}"
    fi
    record "$name" "$input" "$got_exit" "${want_blamed:-none}" "$error" $((SECONDS - began))
    ROW_FIELDS='{}'
}

gate_02() {
    BEAD=asupersync-bi2462.184 SCENARIO=E2E-GATE-02 GATE="scripts/main_watchdog.py tests-ran"
    mkdir -p "${ARTIFACT_DIR}/tests_ran/scripts"
    from_commit "${ARTIFACT_DIR}/tests_ran" scripts/main_watchdog.py

    { cargo_log "alpha 3 0 0" "beta 2 0 0"; remote_end 0; } |
        verdict "complete log" good "" '"verdict": "pass"' 0 --target alpha --target beta
    { cargo_log "alpha 1 1 4"; remote_end 0; } |
        verdict "declared filter and ignored test" good "" '"verdict": "pass"' 0 \
            --target alpha --filter case --ignored alpha=1
    { cargo_log "alpha 0 0 5"; remote_end 0; } |
        verdict "the filter matches nothing" planted alpha "alpha (0 selected" 0 \
            --target alpha --filter nothing
    { printf 'error: no test target named `gamma` in default-run packages\n'; remote_end 101; } |
        verdict "a target does not exist" planted "alpha gamma" 'no target `gamma`' 101 \
            --target alpha --target gamma
    { cargo_log "alpha 3 0 0" "beta 0 0 0"; remote_end 0; } |
        verdict "an empty target among green ones" planted beta "beta (0 selected" 0 \
            --target alpha --target beta
    { cargo_log "alpha 3 0 0" "beta 0 4 0"; remote_end 0; } |
        verdict "all tests ignored" planted beta "beta (4 selected, 4 ignored)" 0 \
            --target alpha --target beta
    cargo_log "alpha 3 0 0" "beta 4 0 0" | sed '/case_4/,$d' |
        verdict "cut off before the summary" planted "alpha beta" "no remote exit in log" 0 \
            --target alpha --target beta
    { cargo_log "alpha 3 0 0" "beta 4 0 0" | sed '/case_4/,$d'; remote_end 0; } |
        verdict "cut off, but the command ended with 0" planted beta "the output ends before the test summary of: beta" 0 \
            --target alpha --target beta
}

# lane_step NAME INPUT EXIT TEXT [ARGUMENT...]: runs scripts/ci/lanes/run_lane.sh with stand-ins
# for RCH and Cargo in which every test passes, unless STEP_ENV says otherwise. It has to end
# with EXIT and to print TEXT.
lane_step() {
    local name="$1" input="$2" want_exit="$3" text="$4"
    local folder="${ARTIFACT_DIR}/lanes" got_exit=0 error="" began=$SECONDS
    shift 4
    : > "${folder}/bin/calls.txt"
    OUTPUT="$(cd "$folder" && run_in_time env -u E2E_OVERLAY_PATHS "PATH=${folder}/bin:${PATH}" \
        "E2E_BASE=${SUITE_COMMIT}" "${STEP_ENV[@]}" \
        bash scripts/ci/lanes/run_lane.sh --mode smoke "$@" 2>&1)" || got_exit=$?
    if [[ "$got_exit" -ne "$want_exit" ]]; then
        error="exit code ${got_exit} instead of ${want_exit}"
    elif [[ "$OUTPUT" != *"$text"* ]]; then
        error="does not print: ${text}"
    fi
    record "$name" "$input" "$got_exit" "$text" "$error" $((SECONDS - began))
}

gate_02_lanes() {
    BEAD=asupersync-bi2462.234 SCENARIO=E2E-GATE-02 GATE="scripts/ci/lanes/run_lane.sh"
    local folder="${ARTIFACT_DIR}/lanes"
    local -a STEP_ENV=()
    mkdir -p "${folder}/bin"
    from_commit "$folder" scripts/ci/lanes/run_lane.sh scripts/main_watchdog.py scripts/e2e_suite_lib.sh
    cat > "${folder}/bin/rch" << 'END'
#!/usr/bin/env bash
# As `rch` and as `cargo`: prints a green run of each test target that the command names.
# STAND_IN_EMPTY: this target runs no test. STAND_IN_RED: one of its tests fails.
# STAND_IN_FILTERED: a name filter leaves some of its tests out. STAND_IN_REFUSED: RCH has no worker.
set -u
printf '%s\n' "$*" >> "$(dirname "$0")/calls.txt"
if [ -n "${STAND_IN_REFUSED:-}" ]; then echo "[RCH] refused: no_free_slots"; exit 103; fi
if [ "$(basename "$0")" = rch ] && [ "${RCH_REQUIRE_REMOTE:-}" != 1 ]; then echo "[RCH] local"; exit 0; fi
targets=() code=0
while [ $# -gt 0 ]; do
    if [ "$1" = --test ]; then targets+=("$2"); fi
    shift
done
for target in "${targets[@]:-lib}"; do
    passed=3 failed=0 filtered=0 result=ok name="tests/${target}.rs (/t/debug/deps/${target}-0123456789abcdef)"
    if [ "$target" = lib ]; then name="unittests src/lib.rs (/t/debug/deps/asupersync-0123456789abcdef)"; fi
    if [ "${STAND_IN_EMPTY:-}" = "$target" ]; then passed=0; fi
    if [ "${STAND_IN_RED:-}" = "$target" ]; then failed=1 code=101 result=FAILED; fi
    if [ "${STAND_IN_FILTERED:-}" = "$target" ]; then filtered=9; fi
    printf '     Running %s\n\nrunning %s tests\n' "$name" $((passed + failed))
    for ((i = 1; i <= passed; i++)); do echo "test case_$i ... ok"; done
    if [ "$failed" = 1 ]; then printf 'test case_red ... FAILED\n\nfailures:\n    case_red\n'; fi
    printf '\ntest result: %s. %s passed; %s failed; 0 ignored; 0 measured; %s filtered out; finished in 0.01s\n' \
        "$result" "$passed" "$failed" "$filtered"
done
if [ "$(basename "$0")" = rch ]; then
    echo "  2026-01-01T00:00:00Z  INFO rch::hook: Remote command finished: exit=$code in 1000ms"
fi
exit "$code"
END
    cp "${folder}/bin/rch" "${folder}/bin/cargo"
    chmod 755 "${folder}/bin/rch" "${folder}/bin/cargo"

    STEP_ENV=(STAND_IN_FILTERED=atp_e2e_proof_suite)
    lane_step "a lane with a filter is green" good 0 "Lane atp_fuzz completed successfully" \
        --lane atp_fuzz --platform linux
    check "Cargo ran on the commit under test" \
        "$(grep -c -- "exec --base ${SUITE_COMMIT} --clean-overlay --no-overlay -- env" "${folder}/bin/calls.txt")" 2
    check "the lane keeps commit and counts" \
        "$(jq -r '[.commit, (.tests[].targets[] | .target, .passed)] | join(" ")' \
            "${folder}/artifacts/atp_fuzz/metadata.json")" \
        "${SUITE_COMMIT} quic_frame_decode_robustness 3 atp_e2e_proof_suite 3"
    STEP_ENV=(STAND_IN_EMPTY=atp_e2e_proof_suite STAND_IN_FILTERED=atp_e2e_proof_suite)
    lane_step "the filter of a lane matches nothing" planted 1 "atp_e2e_proof_suite (0 selected" \
        --lane atp_fuzz --platform linux
    STEP_ENV=(STAND_IN_EMPTY=atpd_live_cli)
    lane_step "the security lane runs no test" planted 1 "atpd_live_cli (0 selected" \
        --lane atp_security --platform linux
    STEP_ENV=(STAND_IN_EMPTY=atp_cli_quic_loopback)
    lane_step "the security lane runs no attacker" planted 1 "atp_cli_quic_loopback (0 selected" \
        --lane atp_security --platform linux
    STEP_ENV=(STAND_IN_EMPTY=atpd_sender_journal)
    lane_step "the last of several targets runs no test" planted 1 "atpd_sender_journal (0 selected" \
        --lane atp_e2e --platform linux
    STEP_ENV=(STAND_IN_RED=atp_e2e_proof_suite)
    lane_step "one of two commands fails" planted 1 "1 required commands failed" \
        --lane atp_conformance --platform linux
    check "the other command still counts" \
        "$(jq -r '[.tests[] | .verdict] | join(" ")' "${folder}/artifacts/atp_conformance/metadata.json")" "fail pass"
    STEP_ENV=(STAND_IN_REFUSED=1)
    lane_step "RCH has no worker" planted 1 "admission refused" --lane atp_fuzz --platform linux
    STEP_ENV=()
    lane_step "a platform without a worker" planted 1 "RCH has no worker for the platform windows" \
        --lane platform_caps --platform windows
    lane_step "macOS runs on a Mac" good 0 "Lane platform_caps completed successfully" \
        --lane platform_caps --platform macos
    check "the target chooses the worker" \
        "$(grep -c -- "--target aarch64-apple-darwin" "${folder}/bin/calls.txt")" 1
}

# ---------------------------------------------------------------------------
# E2E-GATE-04
# ---------------------------------------------------------------------------

# The planted history, as jq functions. Every commit says that it was not compiled, so each
# owes a receipt; at noon they are twelve hours old.
HISTORY='
def sha(n): ("0\(n)"[-2:]) * 20;
def commit(n): {sha: sha(n), author_name: "a", author_email: "a@example.com", committed_at: "2026-01-01T00:00:00+00:00",
    subject: "commit \(n)", message: "The tests were not compiled or executed.", paths: ["tests/alpha.rs"], beads: [],
    unsafe_paths: [], is_merge: false, owed: {groups: {"": ["alpha"]}}};
def ran(lane; targets): {lane: lane, sha: sha(40), recorded_at: "2026-01-01T11:00:00+00:00", verdict: "green",
    scope: {features: [], services: []}, targets: targets, culprit: null};
def ledger(count; targets): {plan: {commits: [commit(1)], lanes: []}, lane_logs: {}, probes: {receipt_ledger: [{
    commits: ([range(1; count + 1) | commit(.)] + [commit(40) + {message: "docs", paths: ["docs/x.md"]}]),
    receipts: (if targets then [ran("check-default"; {}), ran("tests"; targets)] else [] end),
    now: "2026-01-01T12:00:00+00:00", filed: (if count == 1 then {(sha(1)): "b1"} else {} end),
    open_issues: [{id: "b1", status: "open"}]}]}};
def answer: .probe_results.receipt_ledger[0];
def run(lane; known; log): {plan: {commits: [commit(2)], lanes: [lane]}, lane_logs: {(lane.id): {(sha(2)): {log: log}}},
    state: {known_reds: (if known then {(lane.id): {(known[0]): {key: known[0], forms: known[1:], bead: "b2"}}} else {} end)}};
def tests: {id: "tests", kind: "test", argv: ["cargo", "test", "--test", "alpha"], expected_targets: ["alpha"]};
def weekly(last): {plan: {commits: [commit(2)], lanes: []}, lane_logs: {}, now: "2026-01-10T00:00:00+00:00",
    state: {known_reds: {}, periodic: {weekly: {last_run: last}}},
    periodic: {limit: 0, rows: [{id: "weekly", argv: ["cargo", "check"], every: 168, kind: "build"}]}};
'

# judged NAME INPUT CULPRIT WANT FILTER HISTORY [JQ_ARGUMENT...]
#
# Gives the planted history to `main_watchdog.py evaluate`, which runs the watchdog's engine and
# starts nothing. FILTER has to find WANT in the answer. CULPRIT is what the answer has to name.
judged() {
    local name="$1" input="$2" culprit="$3" want="$4" filter="$5" history="$6"
    local file="${ARTIFACT_DIR}/evaluate/${1// /_}.json" got="" got_exit=0 error="" began=$SECONDS
    shift 6
    jq -n "$@" "${HISTORY} ${history}" > "$file"
    OUTPUT="$(run_in_time python3 "${ARTIFACT_DIR}/evaluate/scripts/main_watchdog.py" evaluate --scenario "$file" 2>&1)" ||
        got_exit=$?
    got="$(jq -c "${HISTORY} ${filter}" <<< "$OUTPUT" 2>/dev/null)" || got="nothing that jq can read"
    if [[ "$got_exit" -ne 0 ]]; then
        error="exit code ${got_exit}: ${OUTPUT##*$'\n'}"
    elif [[ "$got" != "$want" ]]; then
        error="answers ${got} instead of ${want}"
    fi
    ROW_FIELDS="$(jq -nc --arg file "$file" '{planted_file: $file}')"
    record "$name" "$input" "$got_exit" "${culprit:-none}" "$error" $((SECONDS - began))
    ROW_FIELDS='{}'
}

# failed_test PANIC...: the log of a target whose only test fails with these panics.
failed_test() {
    local panic
    printf '     Running tests/alpha.rs (/t/debug/deps/alpha-0123456789abcdef)\n\nrunning 1 test\ntest t1 ... FAILED\n\n'
    printf 'failures:\n\n---- t1 stdout ----\n\n'
    for panic in "$@"; do
        printf "thread 't1' (77) panicked at tests/alpha.rs:12:5:\n%s\nnote: run with a backtrace\n" "$panic"
    done
    printf '\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
    remote_end 101
}

# lints MESSAGE...: the log of a library that clippy refuses, one file for each message.
lints() {
    local lint line=0
    for lint in "$@"; do
        line=$((line + 1))
        printf 'src/file%s.rs:%s:9: error: %s\n' "$line" "$line" "$lint"
    done
    printf 'error: could not compile `asupersync` (lib) due to 1 previous error\n'
    remote_end 101
}

gate_04() {
    BEAD=asupersync-bi2462.147.212.1 SCENARIO=E2E-GATE-04 GATE="scripts/main_watchdog.py evaluate"
    mkdir -p "${ARTIFACT_DIR}/evaluate/scripts"
    from_commit "${ARTIFACT_DIR}/evaluate" scripts/main_watchdog.py
    local reds='.receipts[0] | [.verdict, .new_red]' stale='"alpha::t1", "tests/alpha.rs: pin of a is stale"'

    # --- which beads a green run closes, and how many an unanswered history files ---
    judged "a green run with the target of the commit" good "" '[["b1",true]]' \
        'answer.closures.reported | map([.bead, .closed])' 'ledger(1; {alpha: {passed: 2}})'
    judged "a green run without the target of the commit" planted "test target alpha" '[[],["test target alpha"]]' \
        'answer.closures | [.reported, .gaps[sha(1)]]' 'ledger(1; {beta: {passed: 2}})'
    judged "a green run whose target passed no test" planted "test target alpha" '[[],["test target alpha"]]' \
        'answer.closures | [.reported, .gaps[sha(1)]]' 'ledger(1; {alpha: {passed: 0}})'
    judged "thirty answered commits" good "" '[]' 'answer.payloads' 'ledger(30; {alpha: {passed: 2}})'
    judged "thirty unanswered commits" planted "all thirty" '[1,30]' \
        'answer.payloads | [length, (.[0].description | [scan("`[0-9]{40}`")] | length)]' 'ledger(30; null)'

    # --- what counts as new beside a known red ---
    judged "a known red that fails as before" good "" '["red",null]' "$reds" "run(tests; [${stale}]; \$log)" \
        --arg log "$(failed_test 'pin of a is stale')"
    judged "the same test with another message" planted "pin of b is stale" \
        '["red",["alpha::t1 [tests/alpha.rs: pin of b is stale]"]]' "$reds" "run(tests; [${stale}]; \$log)" \
        --arg log "$(failed_test 'pin of b is stale')"
    judged "another panic before the same last one" planted "pin of b is stale" \
        '["red",["alpha::t1 [tests/alpha.rs: pin of b is stale]"]]' "$reds" \
        "run(tests; [${stale}, \"tests/alpha.rs: Disconnected\"]; \$log)" \
        --arg log "$(failed_test 'pin of b is stale' Disconnected)"
    judged "a second lint in a red library" planted "unnested or-patterns" \
        '["red",["asupersync (lib) [src/file2.rs: unnested or-patterns]"]]' "$reds" \
        'run({id: "clippy", kind: "build", argv: ["cargo", "clippy"]};
            ["asupersync (lib)", "src/file1.rs: unused variable: `x`"]; $log)' \
        --arg log "$(lints 'unused variable: `x`' 'unnested or-patterns')"

    # --- a lane that left something out, and one that did not run ---
    judged "a run without a skip list" good "" '["green",null]' "$reds" 'run(tests; null; $log)' \
        --arg log "$(cargo_log "alpha 3 0 0"; remote_end 0)"
    judged "the same run with a skip list" planted "net::slow" '["partial",true]' \
        '.receipts[0] | [.verdict, (.reason | contains("net::slow"))]' \
        'run(tests + {lib_skips: {"net::slow": "hangs, b7"}}; null; $log)' --arg log "$(cargo_log "alpha 3 0 0"; remote_end 0)"
    judged "a weekly lane that ran six days ago" good "" '[]' '.periodic.overdue' 'weekly("2026-01-04T00:00:00+00:00")'
    judged "a weekly lane that ran nine days ago" planted weekly '["weekly"]' '.periodic.overdue | map(.lane)' \
        'weekly("2026-01-01T00:00:00+00:00")'
}

# ---------------------------------------------------------------------------
# E2E-GATE-03
# ---------------------------------------------------------------------------

http=test_http_e2e.sh redis=test_redis_e2e.sh fabric=test_fabric_e2e.sh

# start_part NAME [SUITE_ORDER]: a project of its own for a part of E2E-GATE-03.
start_part() {
    BEAD=asupersync-bi2462.291 SCENARIO=E2E-GATE-03 GATE=scripts/run_all_e2e.sh
    PROJECT="${ARTIFACT_DIR}/project_$1"
    shift
    make_project "$PROJECT" "$@"
    plant
}

gate_03_names() {
    local name script
    start_part names
    while read -r name script; do
        step "--suite ${name}" good 0 "$script" "Status: PASSED" --suite "$name"
    done < <(suites_of "${PROJECT}/scripts/run_all_e2e.sh")
}

gate_03_refused() {
    start_part refused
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
}

# The four groups of scenarios, and the commit.
gate_03_groups() {
    local rows
    start_part groups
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
}

gate_03_limits() {
    start_part limits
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
        "$(($(sed -n '/^declare -A SUITE_TIMEOUTS=(/,/^)/s/^ *\[http\]=//p' "${PROJECT}/scripts/run_all_e2e.sh") - 60))"
    check "replay command names no limit" \
        "$(jq -r '.[0].replay_command | contains("E2E_TIMEOUT")' "$(manifest)")" false
}

# Several suites in one run: 2 before 1 before 3 before 0.
gate_03_several() {
    start_part three "http redis fabric"
    step "three green suites" good 0 "${http} ${redis} ${fabric}" "Status: PASSED"
    printf 'NOT_RUN=("E2E-X-02|no server|asupersync-y")\njudge 0 %q\n' \
        'test result: ok. 1 passed; 0 failed; 0 ignored' | plant "$http"
    step "one incomplete" planted 3 "${http} ${redis} ${fabric}" "Status: INCOMPLETE"
    printf 'status=failed\ncode=1\n' > "${PROJECT}/plant/${redis}"
    step "one incomplete, one failed" planted 1 "${http} ${redis} ${fabric}" "Status: FAILED"
    printf 'write=0\n' > "${PROJECT}/plant/${fabric}"
    step "one incomplete, one failed, one without a summary" planted 2 \
        "${http} ${redis} ${fabric}" "Artifact contract: FAILED"

    start_part none ""
    step "nothing selected" planted 1 "" "No suite selected"
}

# The suite scripts themselves, and a copy of the template in place of http.
gate_03_scripts() {
    local name
    start_part real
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

# ---------------------------------------------------------------------------
# E2E-BUILD-06, its part without Cargo
# ---------------------------------------------------------------------------

# packaged NAME INPUT EXIT TEXT FOLDER [ARGUMENT...]
#
# Runs the check that lies in FOLDER. It reads the repository around FOLDER, has to end
# with EXIT and to print TEXT.
packaged() {
    local name="$1" input="$2" want_exit="$3" text="$4" folder="$5" got_exit=0 error="" began=$SECONDS
    shift 5
    OUTPUT="$(run_in_time python3 "${folder}/scripts/check_crate_package.py" "$@" 2>&1)" || got_exit=$?
    if [[ "$got_exit" -ne "$want_exit" ]]; then
        error="exit code ${got_exit} instead of ${want_exit}"
    elif [[ "$OUTPUT" != *"$text"* ]]; then
        error="does not print: ${text}"
    fi
    record "$name" "$input" "$got_exit" "$text" "$error" $((SECONDS - began))
}

build_06() {
    BEAD=asupersync-bi2462.170 SCENARIO=E2E-BUILD-06 GATE=scripts/check_crate_package.py
    local folder="${ARTIFACT_DIR}/package" crate
    mkdir -p "${folder}/scripts"
    from_commit "$folder" "$GATE"
    # One run for three rows, so that a missing file does not hide behind the size, which is red.
    local got_exit=0 lacking unlicensed large began=$SECONDS
    OUTPUT="$(run_in_time python3 "${folder}/${GATE}" --rev "$SUITE_COMMIT" 2>&1)" || got_exit=$?
    lacking="$(grep -E 'NOT PACKAGED|CANNOT BE FOLLOWED' <<< "$OUTPUT" || true)"
    unlicensed="$(grep -E 'LICENSE (MISSING|DIFFERS)' <<< "$OUTPUT" || true)"
    large="$(grep 'TOO LARGE' <<< "$OUTPUT" || true)"
    if [[ "$OUTPUT" != *"PACKAGE CHECK "* ]]; then
        lacking="exit code ${got_exit} and no result"
        unlicensed="$lacking" large="$lacking"
    fi
    record "every module file of this commit is in its package" good "$got_exit" "NOT PACKAGED" "$lacking" $((SECONDS - began))
    BEAD=asupersync-bi2462.314
    record "every package holds the licence of the project" good "$got_exit" "LICENSE" "$unlicensed" 0
    BEAD=asupersync-bi2462.170
    record "crates.io takes the size of every package" good "$got_exit" "TOO LARGE" "$large" 0
    packaged "a commit that does not exist" planted 2 "could not run" "$folder" --rev no-such-commit

    # A crate in a repository of its own. It goes away again: one plant is as large as the limit.
    crate="$(mktemp -d)"
    trap 'rm -rf "$crate"' EXIT
    # A Git hook sets GIT_DIR. The commits below would then go into the project itself.
    # shellcheck disable=SC2046
    unset $(git rev-parse --local-env-vars)
    git init --quiet "$crate"
    [[ "$(git -C "$crate" rev-parse --absolute-git-dir)" == "$(cd "$crate" && pwd -P)/.git" ]]
    mkdir -p "${crate}/scripts" "${crate}/src"
    cp "${folder}/${GATE}" "${crate}/${GATE}"
    printf '%s\n' '[workspace]' 'members = ["."]' '[package]' 'name = "planted"' 'version = "0.0.0"' \
        'include = ["src/**", "!**/*_tests.rs", "Cargo.toml", "LICENSE"]' > "${crate}/Cargo.toml"
    echo 'the terms' > "${crate}/LICENSE"
    printf '%s\n' 'pub mod shipped;' '#[cfg(test)]' 'mod unit_tests;' \
        '#[cfg(all(test, feature = "extra"))]' 'mod more_tests;' > "${crate}/src/lib.rs"
    touch "${crate}"/src/{shipped,unit_tests,more_tests,extra_tests}.rs
    save() {
        git -C "$crate" add --all
        git -C "$crate" -c user.name=suite -c user.email=suite@example.com -c commit.gpgsign=false \
            -c core.hooksPath=/dev/null commit --quiet --message "$1"
    }
    save "test modules stay out"
    packaged "a crate whose test modules stay out" good 0 "PACKAGE CHECK GREEN" "$crate"

    # 0.5.0 and 0.6.0 were published like this.
    BEAD=asupersync-b1dgjj
    printf '%s\n' '#[cfg(feature = "extra")]' 'pub mod extra_tests;' >> "${crate}/src/lib.rs"
    save "a module of a feature stays out too"
    packaged "a module of a feature that stays out" planted 1 \
        'src/lib.rs:7 mod extra_tests (cfg: cfg(feature = "extra")) -> src/extra_tests.rs NOT PACKAGED' "$crate"
    sed -i.orig 's|, "Cargo.toml"|, "src/extra_tests.rs"&|' "${crate}/Cargo.toml"
    save "the module is named after the exclusion"
    packaged "the same module named after the exclusion" good 0 "PACKAGE CHECK GREEN" "$crate"

    # Eight crates of 0.7.0 were published without the licence, and a copy goes stale when the original changes.
    BEAD=asupersync-bi2462.314
    sed -i.orig 's|^members = .*|members = [".", "member"]|' "${crate}/Cargo.toml"
    mkdir -p "${crate}/member/src"
    touch "${crate}/member/src/lib.rs"
    printf '%s\n' '[package]' 'name = "member"' 'version = "0.0.0"' > "${crate}/member/Cargo.toml"
    save "a member without the licence"
    packaged "a crate without the licence" planted 1 "member: LICENSE MISSING" "$crate"
    echo 'the terms of last year' > "${crate}/member/LICENSE"
    save "a member with an older licence"
    packaged "a crate with an older licence" planted 1 "member: LICENSE DIFFERS" "$crate"
    cp "${crate}/LICENSE" "${crate}/member/LICENSE"
    save "the copy equals the original"
    packaged "a crate with a copy of the licence" good 0 "PACKAGE CHECK GREEN" "$crate"

    BEAD=asupersync-bi2462.170
    head -c 10500000 /dev/urandom > "${crate}/src/noise.bin"
    save "random bytes do not compress"
    packaged "a package above the limit of crates.io" planted 1 "planted: TOO LARGE by" "$crate"
}

# Each part has folders of its own, so all of them run at the same time.
PARTS=(gate_02 gate_02_lanes gate_04 gate_03_names gate_03_refused gate_03_groups gate_03_limits gate_03_several gate_03_scripts build_06)
gate_exit=0
pids=()
for part in "${PARTS[@]}"; do
    "$part" > "${ARTIFACT_DIR}/${part}.log" 2>&1 &
    pids+=($!)
done
for pid in "${pids[@]}"; do
    wait "$pid" || gate_exit=$?
done
for part in "${PARTS[@]}"; do
    cat "${ARTIFACT_DIR}/${part}.log"
done > "$LOG_FILE"
cat "$LOG_FILE"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo ""
SCENARIOS=(E2E-GATE-02 E2E-GATE-03 E2E-GATE-04 E2E-BUILD-06)
# Red until crates.io allows the crate more bytes or a part of it moves out. Both are up to the owner.
EXPECTED_RED=("E2E-BUILD-06|asupersync-bi2462.170| asupersync: TOO LARGE by")
suite_judge "$LOG_FILE" "$gate_exit" "$ARTIFACT_DIR"
rows="$(grep -c '^' "${ARTIFACT_DIR}/scenarios.ndjson" || true)"
passed="$(jq -s 'map(select(.observed_outcome == "passed")) | length' "${ARTIFACT_DIR}/scenarios.ndjson")"
jq -n --argjson fields "$SUITE_FIELDS" --arg status "$SUITE_STATUS" --arg class "$FAILURE_CLASS" \
    --arg started "$RUN_STARTED_TS" --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg path "$SUMMARY_FILE" --arg log "$LOG_FILE" --arg commit "$SUITE_COMMIT" \
    --arg repro "E2E_BASE=${SUITE_COMMIT} bash ${SCRIPT_DIR}/test_gate_controls_e2e.sh" \
    --argjson overlays "$(suite_json_list "${SUITE_OVERLAYS[@]}")" \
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
