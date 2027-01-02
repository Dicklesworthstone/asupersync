# shellcheck shell=bash
# The verdict that scripts/atp_enhanced_release_gates.sh and scripts/atp_release_gates.sh
# share. They source this file after scripts/e2e_suite_lib.sh, declare their gates with
# `gate`, and call gates_run and gates_report.
#
# A commit is approved for release only when the script ran all its gates, each one passed,
# and each one counted at least one check. A gate that was skipped, or that names something
# which does not exist, blocks the approval. A mode that leaves gates out, --dry-run, and a
# working tree that differs from the commit never approve.
#
# Cargo runs on RCH workers, on the commit E2E_BASE (default: HEAD), never on this host. All
# gates made of unit tests share one command, and so do those made of integration tests: a
# release run waits for a few builds, and each gate is still judged by its own tests alone.

GATE_MODE=""
GATE_FULL=false     # true when the script declares every gate that it has
GATE_DRY_RUN=false
GATE_PARALLEL=false # true starts all commands at once
GATE_VERBOSE=false
GATE_TIMEOUT=10800  # seconds for each command, the wait for a worker included
# atp::transfer_actor exists only with tokio-compat, a feature that does not bring in Tokio.
GATE_FEATURES=atp-cli,atpd-daemon,benchmark-adapters,cli,criterion-benches,http3,test-internals,tls,tokio-compat

GATE_IDS=()
declare -A GATE_PRIORITY=() GATE_TITLE=() GATE_KIND=() GATE_SUBJECT=() GATE_IGNORED=() GATE_JOB=()
declare -A GATE_VERDICT=() GATE_COUNT=() GATE_REASON=()
declare -A JOB_COMMAND=() JOB_EXIT=() JOB_SECONDS=()

# gates_begin NAME: sets GATE_ROOT, GATE_FOLDER and GATE_REPORT, and picks the commit.
gates_begin() {
    GATE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    cd "$GATE_ROOT" || exit 2
    suite_select_commit "$GATE_ROOT"
    if [[ -z "$SUITE_COMMIT" ]]; then
        echo "FATAL: needs a Git checkout to name the commit under test" >&2
        exit 2
    fi
    GATE_NAME="$1"
    GATE_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    GATE_FOLDER="${GATE_ROOT}/artifacts/${1}/$(date +%Y%m%d_%H%M%S)_$$"
    GATE_REPORT="${GATE_FOLDER}/report.json"
    mkdir -p "$GATE_FOLDER"
    # The scripts behind some gates start RCH themselves.
    export RCH_REQUIRE_REMOTE=1 E2E_BASE="$SUITE_COMMIT"
    GATE_CARGO=(env RCH_REQUIRE_REMOTE=1 rch exec "${SUITE_SOURCE[@]}" -- env
        "CARGO_TARGET_DIR=${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}/rch_target_atp_release_gates"
        CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 cargo)
    echo "Gates:  ${GATE_NAME}, mode ${GATE_MODE}"
    echo "Commit: ${SUITE_COMMIT}"
    echo "Folder: ${GATE_FOLDER}"
}

# gate ID PRIORITY TITLE KIND SUBJECT...
#
# Declares a gate. KIND says what has to pass:
#   unit FILTER [N]          the library's unit tests with FILTER in their name; N are ignored
#   modules FILE...          a unit test in every public module that these module files declare;
#                            one that only passes on names of others needs none
#   test TARGET[=N]...       every test of these integration targets; N are ignored
#   doc                      the documentation tests
#   bench TARGET [ARG...]    at least one benchmark of the target
#   script COMMAND [ARG...]  a script of this repository. It counts its checks in a line
#                            `Passed: N`, or in a JSON summary whose parts have the status
#                            "pass". `Skipped: N`, or exit 75, means that some did not run
#   files PATH...            files that the commit has to hold
#   missing WHAT             nothing yet: WHAT does not exist
gate() {
    local id="$1" kind="$4" path
    local -a absent=()
    GATE_IDS+=("$id")
    GATE_PRIORITY[$id]="$2"
    GATE_TITLE[$id]="$3"
    GATE_KIND[$id]="$kind"
    shift 4
    GATE_SUBJECT[$id]="$*"
    GATE_JOB[$id]="$id"
    case "$kind" in
        unit)
            GATE_SUBJECT[$id]="$1"
            GATE_IGNORED[$id]="${2:-0}"
            GATE_JOB[$id]=unit-tests
            ;;
        modules)
            GATE_JOB[$id]=unit-tests
            for path in "$@"; do in_commit "$path" || absent+=("$path"); done
            ;;
        test)
            GATE_SUBJECT[$id]="${*%%=*}"
            GATE_JOB[$id]=integration-tests
            for path in "$@"; do
                [[ "$path" != *=* ]] || GATE_IGNORED[$id]+="${path} "
                in_commit "tests/${path%%=*}.rs" || absent+=("the test target ${path%%=*}")
            done
            ;;
        bench) in_commit "benches/${1}.rs" || absent+=("the benchmark ${1}") ;;
        script) in_commit "$1" || absent+=("$1") ;;
        files)
            for path in "$@"; do in_commit "$path" || absent+=("$path"); done
            [[ "${#absent[@]}" -gt 0 || "$GATE_DRY_RUN" == true ]] || settle "$id" pass "$#" ""
            ;;
        missing) absent=("$*") ;;
        doc) ;;
        *)
            echo "FATAL: gate ${id} has the unknown kind ${kind}" >&2
            exit 2
            ;;
    esac
    # One name that does not exist would end the Cargo command that other gates share.
    if [[ "${#absent[@]}" -gt 0 ]]; then
        settle "$id" missing 0 "does not exist: $(IFS=,; echo "${absent[*]}")"
    fi
}

# Does the commit, or an overlay on top of it, hold this path?
in_commit() {
    git -C "$GATE_ROOT" cat-file -e "${SUITE_COMMIT}:$1" 2>/dev/null || [[ " ${SUITE_OVERLAYS[*]} " == *" $1 "* ]]
}

# tests_below FILE: how the names of the unit tests below a module file begin.
tests_below() {
    local path="${1#src/}"
    path="${path%/mod.rs}"
    echo "${path//\//::}::"
}

# source_of FILE: its text in the overlay, or else in the commit.
source_of() {
    if [[ " ${SUITE_OVERLAYS[*]} " == *" $1 "* ]]; then
        cat "${GATE_ROOT}/$1"
    else
        git -C "$GATE_ROOT" show "${SUITE_COMMIT}:$1"
    fi
}

# only_reexports FILE MODULE: is there nothing but `use` in the file of this module, which FILE
# declares? Then there is nothing in it that a test could run.
only_reexports() {
    local folder="${1%/mod.rs}" path
    for path in "${folder}/$2/mod.rs" "${folder}/$2.rs"; do
        in_commit "$path" || continue
        source_of "$path" | sed 's|//.*||' | tr '\n' ' ' | awk '
            BEGIN { RS = ";" }
            { gsub(/#!?\[[^]]*\]/, ""); gsub(/^[ \t]+|[ \t]+$/, "") }
            $0 != "" && $0 !~ /^(pub(\([^)]*\))? +)?use / { own = 1 }
            END { exit own }'
        return
    done
    return 1
}

# public_modules FILE: the modules that the file declares as public. One that is compiled for
# tests only is no part of the product.
public_modules() {
    source_of "$1" | awk '
        /^[[:space:]]*(#\[|\/\/)/ { attributes = attributes $0; next }
        $1 == "pub" && $2 == "mod" && attributes !~ /cfg\((all\()?test[,)]/ { sub(/[;{].*/, "", $3); print $3 }
        { attributes = "" }'
}

# settle ID VERDICT COUNT REASON
settle() {
    GATE_VERDICT[$1]="$2"
    GATE_COUNT[$1]="$3"
    GATE_REASON[$1]="$4"
}

# start_job NAME COMMAND [ARG...]: its output goes to NAME.log in GATE_FOLDER.
start_job() {
    local name="$1"
    shift
    JOB_COMMAND[$name]="$*"
    if [[ "$GATE_DRY_RUN" == true ]]; then
        echo "Would run: $*"
        return
    fi
    echo "Running: $*"
    (
        child="" began=$SECONDS code=0
        trap 'kill "$child" 2>/dev/null' TERM
        timeout --kill-after=20 "$GATE_TIMEOUT" "$@" > "${GATE_FOLDER}/${name}.log" 2>&1 &
        child=$!
        wait "$child" || code=$?
        echo "$code $((SECONDS - began))" > "${GATE_FOLDER}/${name}.exit"
    ) &
    [[ "$GATE_PARALLEL" == true ]] || wait "$!"
}

gates_run() {
    local id name
    local -a filters=() targets=() subject=()
    # A shell without job control starts background jobs deaf to Ctrl-C.
    trap 'kill $(jobs -p) 2>/dev/null; exit 130' INT TERM
    for id in "${GATE_IDS[@]}"; do
        [[ -z "${GATE_VERDICT[$id]:-}" ]] || continue
        read -r -a subject <<< "${GATE_SUBJECT[$id]}"
        case "${GATE_KIND[$id]}" in
            unit) filters+=("${subject[0]}") ;;
            modules) for name in "${subject[@]}"; do filters+=("$(tests_below "$name")"); done ;;
            test) for name in "${subject[@]}"; do targets+=(--test "$name"); done ;;
        esac
    done
    if [[ "${#filters[@]}" -gt 0 ]]; then
        mapfile -t filters < <(printf '%s\n' "${filters[@]}" | awk '!seen[$0]++')
        start_job unit-tests "${GATE_CARGO[@]}" test --locked --no-fail-fast -p asupersync \
            --features "$GATE_FEATURES" --lib -- "${filters[@]}"
    fi
    if [[ "${#targets[@]}" -gt 0 ]]; then
        # They start real processes: two at a time, as in scripts/ci/lanes/run_lane.sh.
        start_job integration-tests "${GATE_CARGO[@]}" test --locked --no-fail-fast -p asupersync \
            --features "$GATE_FEATURES" "${targets[@]}" -- --test-threads=2
    fi
    for id in "${GATE_IDS[@]}"; do
        [[ -z "${GATE_VERDICT[$id]:-}" ]] || continue
        read -r -a subject <<< "${GATE_SUBJECT[$id]}"
        case "${GATE_KIND[$id]}" in
            doc) start_job "$id" "${GATE_CARGO[@]}" test --locked --no-fail-fast -p asupersync --doc ;;
            bench)
                start_job "$id" "${GATE_CARGO[@]}" bench --locked -p asupersync \
                    --features "$GATE_FEATURES" --bench "${subject[0]}" -- "${subject[@]:1}"
                ;;
            script) start_job "$id" bash "${subject[@]}" ;;
        esac
    done
    wait
    trap - INT TERM
    for id in "${GATE_IDS[@]}"; do
        name="${GATE_JOB[$id]}"
        if [[ -n "${GATE_VERDICT[$id]:-}" ]]; then
            continue
        elif [[ "$GATE_DRY_RUN" == true ]]; then
            settle "$id" not_run 0 "--dry-run"
            continue
        elif ! read -r "JOB_EXIT[$name]" "JOB_SECONDS[$name]" 2>/dev/null < "${GATE_FOLDER}/${name}.exit"; then
            settle "$id" fail 0 "the command left no exit code"
            continue
        fi
        case "${GATE_KIND[$id]}" in
            unit | test | doc) judge_tests "$id" "$name" ;;
            modules) judge_modules "$id" "$name" ;;
            bench) judge_bench "$id" "$name" ;;
            script) judge_script "$id" "$name" ;;
        esac
        if [[ "$GATE_VERBOSE" == true && "${GATE_VERDICT[$id]}" != pass ]]; then
            echo "--- end of ${GATE_FOLDER}/${name}.log"
            tail -n 40 "${GATE_FOLDER}/${name}.log"
        fi
    done
}

# count_tests JOB: what `scripts/main_watchdog.py tests-ran` says about each filter and target
# of the command, once for all its gates.
count_tests() {
    local name="$1" log="${GATE_FOLDER}/${1}.log" counts="${GATE_FOLDER}/${1}.json" other word
    local -a declared=()
    [[ ! -e "$counts" ]] || return 0
    for other in "${GATE_IDS[@]}"; do
        [[ "${GATE_JOB[$other]}" == "$name" && "${GATE_VERDICT[$other]:-}" != missing ]] || continue
        case "${GATE_KIND[$other]}" in
            unit)
                declared+=(--filter "${GATE_SUBJECT[$other]}" --ignored "${GATE_SUBJECT[$other]}=${GATE_IGNORED[$other]}")
                ;;
            modules)
                for word in ${GATE_SUBJECT[$other]}; do declared+=(--filter "$(tests_below "$word")"); done
                ;;
            test)
                for word in ${GATE_SUBJECT[$other]}; do declared+=(--target "$word"); done
                for word in ${GATE_IGNORED[$other]:-}; do declared+=(--ignored "$word"); done
                ;;
            # Code blocks marked `ignore` are part of the documentation. The report shows them.
            doc) declared+=(--target doc --ignored "doc=$(ignored_in "$log")") ;;
        esac
    done
    [[ "$name" != unit-tests ]] || declared+=(--target lib)
    python3 "${GATE_ROOT}/scripts/main_watchdog.py" tests-ran --log "$log" \
        --exit-code "${JOB_EXIT[$name]}" "${declared[@]}" > "$counts" || true
}

# judge_modules ID JOB: the gate passes when every public module of its files has a unit test
# of its own that passed. A failed test is the business of the gate that runs it; a log that
# is no evidence fails this one too. Its count is the number of modules.
judge_modules() {
    local id="$1" name="$2" path below module tested trouble count=0
    local -a without=()
    count_tests "$name"
    for path in ${GATE_SUBJECT[$id]}; do
        below="$(tests_below "$path")"
        trouble="$(jq -r --arg below "$below" '
            [.filters[] | select(.filter == $below)][0]
            | if .verdict == "pass" or (.reason | test("^[0-9]+ failed: ")) then "" else "\(.filter): \(.reason)" end
        ' "${GATE_FOLDER}/${name}.json" 2>/dev/null)" || trouble="scripts/main_watchdog.py tests-ran could not judge the log"
        if [[ -n "$trouble" ]]; then
            settle "$id" fail 0 "$trouble"
            return 0
        fi
        tested=" $(sed $'s/\x1b\\[[0-9;]*m//g' "${GATE_FOLDER}/${name}.log" |
            sed -nE "s/^test ${below}([A-Za-z0-9_]+)::.* \.\.\. ok.*/\1/p" | sort -u | tr '\n' ' ')"
        while read -r module; do
            count=$((count + 1))
            [[ "$tested" == *" ${module} "* ]] || only_reexports "$path" "$module" || without+=("${below}${module}")
        done < <(public_modules "$path")
    done
    if [[ "$count" -eq 0 ]]; then
        settle "$id" fail 0 "no public module in ${GATE_SUBJECT[$id]}"
    elif [[ "${#without[@]}" -gt 0 ]]; then
        settle "$id" fail "$count" "no unit test passed in ${#without[@]} of ${count} modules: ${without[*]}"
    else
        settle "$id" pass "$count" ""
    fi
}

# judge_tests ID JOB: the gate passes when each of its filters or targets passed all its
# tests, at least one, on a worker.
judge_tests() {
    local id="$1" counts="${GATE_FOLDER}/${2}.json"
    local -a row=()
    count_tests "$2"
    [[ "${GATE_KIND[$id]}" != doc ]] || GATE_SUBJECT[$id]=doc
    mapfile -t row < <(jq -r --arg names "${GATE_SUBJECT[$id]}" '
        ($names | split(" ")) as $names
        | . as $report
        # Two gates may use the same filter.
        | ([(.filters // [])[], .targets[]] | unique_by(.filter // .target)) as $all
        | [$all[] | select((.filter // .target) as $name | $names | index($name))] as $mine
        | [$mine[] | select(.verdict != "pass") | "\(.filter // .target): \(.reason)"] as $why
        | if ($mine | length) != ($names | length) then "fail", 0, "the report does not name every test of this gate"
          # The command failed, but no filter and no target explains it.
          elif .verdict != "pass" and all($all[]; .verdict == "pass") then "fail", 0, $report.reason
          else (if ($why | length) == 0 then "pass" else "fail" end), ($mine | map(.passed) | add), ($why | join("; ")) end
    ' "$counts" 2>/dev/null)
    if [[ "${#row[@]}" -ne 3 ]]; then
        row=(fail 0 "scripts/main_watchdog.py tests-ran could not judge the log")
    fi
    settle "$id" "${row[@]}"
}

ignored_in() {
    awk '/^test result: / { for (i = 2; i <= NF; i++) if ($i ~ /^ignored/) sum += $(i - 1) } END { print sum + 0 }' "$1"
}

# judge_bench ID JOB: counts what Criterion measured, or with `--test` ran once.
judge_bench() {
    local log="${GATE_FOLDER}/${2}.log" count
    count="$(grep -acE '(^|[[:space:]])time: +\[|^Success$' "$log")" || true
    if [[ "${JOB_EXIT[$2]}" -ne 0 ]]; then
        settle "$1" fail "$count" "exit code ${JOB_EXIT[$2]}: $(last_line "$log")"
    elif ! grep -aqE 'Remote command finished: exit=0( |$)' "$log"; then
        settle "$1" fail 0 "no remote exit in log: nothing ran on a worker"
    elif [[ "$count" -eq 0 ]]; then
        settle "$1" fail 0 "no benchmark ran"
    else
        settle "$1" pass "$count" ""
    fi
}

# judge_script ID JOB
judge_script() {
    local log="${GATE_FOLDER}/${2}.log" passed skipped
    passed="$(sed -n 's/^Passed: \([0-9][0-9]*\)$/\1/p' "$log" | tail -n 1)"
    skipped="$(sed -n 's/^Skipped: \([0-9][0-9]*\)$/\1/p' "$log" | tail -n 1)"
    if [[ -z "$passed" ]]; then
        passed="$(grep -acE '"status": "pass"' "$log")" || true
    fi
    if [[ "${JOB_EXIT[$2]}" -eq 75 ]]; then
        settle "$1" skipped "$passed" "$(last_line "$log")"
    elif [[ "${JOB_EXIT[$2]}" -ne 0 ]]; then
        settle "$1" fail "$passed" "exit code ${JOB_EXIT[$2]}: $(last_line "$log")"
    elif [[ "$passed" -eq 0 ]]; then
        settle "$1" fail 0 "the script counted no check"
    elif [[ "${skipped:-0}" -gt 0 ]]; then
        settle "$1" skipped "$passed" "${skipped} of its checks did not run"
    else
        settle "$1" pass "$passed" ""
    fi
}

last_line() {
    sed $'s/\x1b\\[[0-9;]*m//g' "$1" | grep -av '^[[:space:]]*$' | tail -n 1 | cut -c 1-200
}

# gates_report: writes GATE_REPORT and prints the verdict. Ends with 0 for an approved commit,
# for a mode that leaves gates out when all its own gates passed, and after --dry-run. Only
# `approved` in the report, or the words "Release APPROVED", mean an approval.
gates_report() {
    local id job
    local -a blockers=()
    if [[ "$GATE_DRY_RUN" == true ]]; then
        blockers+=("--dry-run: nothing ran")
    fi
    if [[ "$GATE_FULL" != true ]]; then
        blockers+=("the mode ${GATE_MODE} leaves gates out")
    fi
    if [[ "${#SUITE_OVERLAYS[@]}" -gt 0 ]]; then
        blockers+=("ran with own files on top of the commit: ${SUITE_OVERLAYS[*]}")
    fi
    if ! git -C "$GATE_ROOT" diff --quiet "$SUITE_COMMIT" -- . ':(exclude).beads' 2>/dev/null; then
        blockers+=("the working tree, which some gates read, differs from the commit")
    fi
    echo ""
    printf '%-8s %-9s %-34s %7s  %s\n' VERDICT PRIORITY GATE CHECKS REASON
    for id in "${GATE_IDS[@]}"; do
        job="${GATE_JOB[$id]}"
        printf '%-8s %-9s %-34s %7s  %s\n' "${GATE_VERDICT[$id]}" "${GATE_PRIORITY[$id]}" \
            "${id} ${GATE_TITLE[$id]}" "${GATE_COUNT[$id]}" "${GATE_REASON[$id]}"
        jq -cn --arg gate "$id" --arg priority "${GATE_PRIORITY[$id]}" --arg title "${GATE_TITLE[$id]}" \
            --arg command "${JOB_COMMAND[$job]:-}" --arg verdict "${GATE_VERDICT[$id]}" \
            --argjson count "${GATE_COUNT[$id]}" --arg reason "${GATE_REASON[$id]}" \
            --argjson duration "${JOB_SECONDS[$job]:-0}" --arg log "${GATE_FOLDER}/${job}.log" '{
                gate: $gate, priority: $priority, title: $title, command: $command, verdict: $verdict,
                count: $count, reason: $reason, duration_s: $duration,
                log: (if $command == "" then null else $log end)}' >> "${GATE_FOLDER}/gates.ndjson"
    done
    jq -n --slurpfile gates "${GATE_FOLDER}/gates.ndjson" --arg name "$GATE_NAME" --arg mode "$GATE_MODE" \
        --arg commit "$SUITE_COMMIT" --arg started "$GATE_STARTED" \
        --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson dry_run "$GATE_DRY_RUN" \
        --argjson blockers "$(suite_json_list "${blockers[@]}")" '
        ([$gates[] | select(.verdict != "pass" or .count < 1)]) as $open
        | ($blockers + [$open[] | "\(.gate): \(.verdict)" + if .reason == "" then "" else ", \(.reason)" end]) as $blockers
        | {schema_version: 1, script: $name, mode: $mode, dry_run: $dry_run, commit: $commit,
           started_ts: $started, ended_ts: $ended, gates_open: ($open | length),
           approved: (($gates | length) > 0 and ($blockers | length) == 0), blockers: $blockers, gates: $gates}' \
        > "$GATE_REPORT"

    echo ""
    echo "Report: ${GATE_REPORT}"
    if [[ "$(jq -r '.approved' "$GATE_REPORT")" == true ]]; then
        echo "Release APPROVED: ${SUITE_COMMIT} passed all ${#GATE_IDS[@]} gates"
        return 0
    fi
    echo "No release approval:"
    jq -r '.blockers[] | "  - " + .' "$GATE_REPORT"
    if [[ "$GATE_DRY_RUN" == true ]]; then
        return 0
    fi
    [[ "$GATE_FULL" != true && "$(jq -r '.gates_open' "$GATE_REPORT")" -eq 0 && "${#GATE_IDS[@]}" -gt 0 ]]
}
