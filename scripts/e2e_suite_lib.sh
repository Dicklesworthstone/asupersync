# shellcheck shell=bash
# Sourced by the end-to-end suite scripts, right after `set -euo pipefail`.
#
# TESTING.md, "What a suite and the runner agree on", describes the contract with
# scripts/run_all_e2e.sh. These functions keep the suite's side of it.

# Build and run of a suite share one limit, and it counts from here. The runner
# passes SUITE_TIMEOUT, a little less than its own limit, so that the script ends
# first and still writes its summary.
SECONDS=0
SUITE_TIMEOUT="${SUITE_TIMEOUT:-2340}"

# Optional fields of e2e-suite-summary-v3 that the functions below fill, as JSON.
SUITE_FIELDS='{}'

# From 5.1 on, bash writes a here-document or here-string into a pipe before anything reads it,
# and waits for ever when the pipe has less room than that. It happened on a Mac with many
# processes. At compatibility level 5.0 bash writes a temporary file. Every script that the
# suite starts inherits the level.
if ((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] > 500)); then
    export BASH_COMPAT=5.0
fi

# run_in_time COMMAND [ARGUMENT...]
#
# Runs a step with what is left of SUITE_TIMEOUT. Ends with 124 when the time is
# over, also before the step: `timeout 0` would mean no limit at all.
run_in_time() {
    local left=$((SUITE_TIMEOUT - SECONDS)) code=0
    if [[ "$left" -le 0 ]]; then
        echo "not started, the ${SUITE_TIMEOUT}s of this suite are used up: $*" >&2
        return 124
    fi
    timeout --kill-after=20 "$left" "$@" || code=$?
    # 137 after the limit: the step did not stop when it was told to.
    if [[ "$code" -eq 137 && "$SECONDS" -ge "$SUITE_TIMEOUT" ]]; then
        code=124
    fi
    return "$code"
}

# suite_select_commit REPOSITORY
#
# Chooses the commit under test: E2E_BASE, which the runner sets, or HEAD. Sets
#   SUITE_COMMIT    its full hash; empty without a Git checkout and E2E_BASE
#   SUITE_SOURCE    arguments for `rch exec`. They send this commit, and not the
#                   unfinished edits of others in a shared working tree
#   SUITE_OVERLAYS  the paths in E2E_OVERLAY_PATHS (separated by colons) that lie
#                   on top of it during development
suite_select_commit() {
    local path
    SUITE_SOURCE=()
    SUITE_OVERLAYS=()
    SUITE_COMMIT="$(git -C "$1" rev-parse --verify --quiet "${E2E_BASE:-HEAD}^{commit}" 2>/dev/null)" ||
        SUITE_COMMIT=""
    if [[ -z "$SUITE_COMMIT" && "${E2E_BASE:-}" =~ ^[0-9a-f]{40}$ ]]; then
        SUITE_COMMIT="$E2E_BASE"
    fi
    if [[ -z "$SUITE_COMMIT" ]]; then
        if [[ -n "${E2E_BASE:-}" ]]; then
            echo "E2E_BASE names no commit of this repository: ${E2E_BASE}" >&2
            return 1
        fi
        return 0
    fi
    SUITE_SOURCE=(--base "$SUITE_COMMIT" --clean-overlay)
    if [[ -z "${E2E_OVERLAY_PATHS:-}" ]]; then
        SUITE_SOURCE+=(--no-overlay)
        return 0
    fi
    IFS=: read -r -a SUITE_OVERLAYS <<< "$E2E_OVERLAY_PATHS"
    for path in "${SUITE_OVERLAYS[@]}"; do
        SUITE_SOURCE+=(--overlay-path "$path")
    done
}

# suite_bind_commit LOG...
#
# Reads which commit RCH says it built, one log for each Cargo stage, and puts it
# into SUITE_FIELDS as `commit`, with the `overlay_paths`. A log without a receipt
# binds the result to no commit, and the runner says so. Ends with 1 when two
# stages built different commits: such a suite has failed.
suite_bind_commit() {
    local log found commit=""
    for log in "$@"; do
        found="$(sed $'s/\x1b\\[[0-9;]*m//g' "$log" 2>/dev/null |
            grep -aoE '^\[RCH\] clean-overlay receipt: base=[0-9a-f]{40}' |
            sed 's/.*base=//' | sort -u)" || true
        if [[ -z "$found" ]]; then
            echo "  No commit: RCH left no receipt in ${log}"
            return 0
        fi
        if [[ "$found" == *$'\n'* || ( -n "$commit" && "$found" != "$commit" ) ]]; then
            echo "  ERROR: the stages of this suite built different commits"
            return 1
        fi
        commit="$found"
    done
    SUITE_FIELDS="$(jq -c --arg commit "$commit" \
        --argjson overlays "$(suite_json_list "${SUITE_OVERLAYS[@]}")" \
        '. + {commit: $commit, overlay_paths: $overlays}' <<< "$SUITE_FIELDS")"
}

# suite_add_fields SUMMARY_FILE: adds SUITE_FIELDS to a summary.json that is written.
suite_add_fields() {
    local whole
    whole="$(jq --argjson fields "$SUITE_FIELDS" '. + $fields' "$1")"
    printf '%s\n' "$whole" > "$1"
}

# suite_test_counts LOG...
#
# Prints how many tests passed and failed, as two numbers. It adds up the
# `test result:` lines. With --nocapture a test that prints something has no line
# `test NAME ... ok`, so counting those lines can give 0 for a green run.
suite_test_counts() {
    awk '
        /^test result: / {
            for (i = 2; i <= NF; i++) {
                if ($i ~ /^passed/) passed += $(i - 1)
                if ($i ~ /^failed/) failed += $(i - 1)
            }
        }
        END { print passed + 0, failed + 0 }
    ' "$@" 2>/dev/null || echo "0 0"
}

# Prints the names of the failed tests, from the last `failures:` list before
# each `test result: FAILED`.
suite_failed_tests() {
    awk '
        /^failures:$/ { names = ""; listed = 1; next }
        listed && /^    [^ ]/ { names = names substr($0, 5) "\n"; next }
        /^test result: FAILED/ { printf "%s", names; names = ""; listed = 0 }
    ' "$1" 2>/dev/null || true
}

# suite_judge LOG EXIT_CODE FOLDER
#
# Judges a suite whose tests print rows: one JSON object behind `E2E_ROW ` for
# each step. EXIT_CODE is the one of the command that wrote the log. Copies the
# rows to FOLDER/scenarios.ndjson and sorts the scenarios into four groups. The
# script may set, before the call:
#   SCENARIOS     every scenario of this run; one without a row has failed
#   EXPECTED_RED  "SCENARIO|BEAD|TEXT": red until BEAD is closed. It counts as such
#                 only while a step fails with TEXT in its row
#   NOT_RUN       "SCENARIO|REASON|WAITS_FOR": not started by this script
# A row decides with "observed_outcome": "passed", "failed" or "not_run" (then
# also "reason" and "waits_for"). Another text there leaves the verdict to the
# Cargo test. A failed row has the text of the failure in "error" and the name of
# its Cargo test in "test"; a failed test that no such row names is a failure.
#
# Sets SUITE_STATUS, FAILURE_CLASS and SUITE_EXIT, and adds the groups to
# SUITE_FIELDS.
suite_judge() {
    local log="$1" exit_code="$2" folder="$3"
    local rows="${folder}/scenarios.ndjson"
    local -a trouble=() failed_tests=()
    local line counts judged

    : > "$rows"
    while IFS= read -r line; do
        line="${line#E2E_ROW }"
        if jq -e 'type == "object" and (.scenario_id | type == "string" and length > 0)' \
            <<< "$line" >/dev/null 2>&1; then
            printf '%s\n' "$line" >> "$rows"
        else
            trouble+=("a row that is no JSON object with a scenario_id: ${line:0:120}")
        fi
    done < <(grep -ao 'E2E_ROW .*' "$log" 2>/dev/null || true)

    mapfile -t failed_tests < <(suite_failed_tests "$log")
    counts="$(suite_test_counts "$log")"
    if [[ "${counts#* }" -ne "${#failed_tests[@]}" ]]; then
        trouble+=("${counts#* } tests failed, but the log names ${#failed_tests[@]}")
    fi
    if [[ "$exit_code" -eq 124 ]]; then
        trouble+=("the time limit of ${SUITE_TIMEOUT}s ended the tests")
    elif [[ "$exit_code" -ne 0 && "${#failed_tests[@]}" -eq 0 ]]; then
        trouble+=("exit code ${exit_code}, and no failed test is named")
    fi
    # A test program that a signal ended lists no failed test and no result.
    while IFS= read -r line; do
        trouble+=("$line")
    done < <(grep -aoE "process didn't exit successfully: .*\(signal: .*" "$log" 2>/dev/null || true)

    judged="$(jq -n \
        --slurpfile rows "$rows" \
        --argjson scenarios "$(suite_json_list "${SCENARIOS[@]}")" \
        --argjson expected "$(suite_json_list "${EXPECTED_RED[@]}")" \
        --argjson off "$(suite_json_list "${NOT_RUN[@]}")" \
        --argjson failed_tests "$(suite_json_list "${failed_tests[@]}")" \
        --argjson trouble "$(suite_json_list "${trouble[@]}")" '
        def entries(a; b; c):
            map(split("|") as $p
                | if ($p | length) < 3 or ($p[:2] | any(. == "")) or ($p[2:] | join("|")) == ""
                  then error("needs three parts: " + .)
                  else {(a): $p[0], (b): $p[1], (c): ($p[2:] | join("|"))} end);
        def decided(words): (.observed_outcome | type) == "string" and
            (.observed_outcome as $o | words | index($o)) != null;
        def red: decided(["failed"]);
        # The other words mean the same in rows of older suites. None is a pass.
        def idle: decided(["not_run", "not_attempted", "skipped", "unsupported"]);
        def text: .error | if type == "string" then . else "" end;

        ($expected | entries("scenario_id"; "bead_id"; "expected_text")) as $expected
        | ($off | entries("scenario_id"; "reason"; "waits_for")) as $off
        | (([$expected[], $off[]] | map(.scenario_id)) as $all
            | if ($all | length) != ($all | unique | length)
              then error("a scenario stands twice in EXPECTED_RED and NOT_RUN") else . end)
        | [ [$scenarios[], $rows[].scenario_id, $expected[].scenario_id, $off[].scenario_id]
            | unique[] as $id
            | [$rows[] | select(.scenario_id == $id)] as $steps
            | [$steps[] | select(red)] as $reds
            | [$steps[] | select(idle)] as $idles
            | (first($expected[] | select(.scenario_id == $id)) // null) as $wanted
            | (first($off[] | select(.scenario_id == $id)) // null) as $left_out
            | {id: $id} + (
                if $left_out then
                    if ($steps | length) == 0 then {group: "not_run", entry: $left_out}
                    else {group: "failed", why: "listed as not run, but it ran"} end
                elif ($steps | length) == 0 then {group: "failed", why: "printed no row"}
                elif $wanted then
                    if ($reds | length) == 0 then
                        {group: "failed", why: "expected red for \($wanted.bead_id), but no step failed"}
                    elif all($reds[]; text | contains($wanted.expected_text)) then
                        {group: "expected_red", entry: $wanted}
                    else {group: "failed", why: "red for \($wanted.bead_id), but not with the expected text: \($wanted.expected_text)"} end
                elif ($reds | length) > 0 then
                    {group: "failed", why: ($reds[0] | "\(.step // "a step"): \(text)")}
                elif ($idles | length) > 0 then
                    if ($idles | all((.reason | type) == "string" and (.waits_for | type) == "string"))
                    then {group: "not_run", entry: ($idles[0] | {scenario_id, reason, waits_for})}
                    else {group: "failed", why: "not run, but the row gives no reason and waits_for"} end
                else {group: "passed"} end)
          ] as $judged
        | ([$rows[] | select(red) | .test | select(type == "string")]) as $named
        | ($trouble + [($failed_tests - $named)[] | "test \(.) failed, and no failed row names it"]) as $trouble
        | def group($g): [$judged[] | select(.group == $g)];
          {
            fields: ({
                scenarios_selected: ($judged | length),
                scenarios_passed: (group("passed") | length),
                scenarios_failed: (group("failed") | length),
                failed_scenarios: [group("failed")[].id],
                expected_red: [group("expected_red")[].entry],
                not_run: [group("not_run")[].entry]
              } + if ($trouble | length) > 0 then {other_failures: $trouble} else {} end),
            exit: (if (group("failed") | length) + ($trouble | length) > 0 then 1
                   elif (group("not_run") | length) > 0 then 3 else 0 end),
            lines: (
                [group("failed")[] | "FAILED        \(.id): \(.why)"]
                + [$trouble[] | "FAILED        \(.)"]
                + [group("expected_red")[] | "expected red  \(.id): \(.entry.bead_id)"]
                + [group("not_run")[] | "not run       \(.id): \(.entry.reason), waits for \(.entry.waits_for)"])
          }')" || {
        echo "  ERROR: the rows of ${log} could not be judged" >&2
        judged='{"fields":{"other_failures":["the rows could not be judged"]},"exit":1,"lines":[]}'
    }

    jq -r '.lines[] | "  " + .' <<< "$judged"
    SUITE_FIELDS="$(jq -c --argjson fields "$SUITE_FIELDS" '$fields + .fields' <<< "$judged")"
    SUITE_EXIT="$(jq -r '.exit' <<< "$judged")"
    case "$SUITE_EXIT" in
        0) SUITE_STATUS=passed FAILURE_CLASS=none ;;
        3) SUITE_STATUS=failed FAILURE_CLASS=not_run ;;
        *) SUITE_STATUS=failed FAILURE_CLASS=test_or_pattern_failure ;;
    esac
    if [[ "$exit_code" -eq 124 ]]; then
        SUITE_EXIT=124
        FAILURE_CLASS=time_limit
    fi
}

# Prints the arguments as a JSON list of strings.
suite_json_list() {
    jq -cn '$ARGS.positional' --args -- "$@"
}
