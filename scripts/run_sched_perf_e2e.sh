#!/usr/bin/env bash
# run_sched_perf_e2e.sh — Scheduler perf-epic invariant floor e2e
# (bead asupersync-sched-hot-path-perf-bt4y5f.8).
#
# The SCHED-PERF epic's promise is "faster WITHOUT losing a single
# invariant". The first stage watches the first half, the other two are the
# standing proof of the second, with logs detailed enough to diagnose drift.
#
# Stages, each a scenario of scripts/e2e_suite_lib.sh (suite_judge):
#   S1 regression  — E2E-GATE-10 (br-asupersync-bi2462.243). The Phase 6 gate
#                    of benches/methodology_baselines.rs, on a host that
#                    recorded rows of artifacts/baseline.json. The limit of a
#                    row is max(p50 * 1.05, ci95 upper * 1.02, p50 + 0.6 ns).
#                    A row above it is a suspicion, because the recorded
#                    numbers are months old. The commit recorded in the row
#                    and the commit under test then run in turn on that same
#                    worker, only for the suspicious rows. The stage is red
#                    when the median of the current runs exceeds the other by
#                    more than the row allows. Without a recording host the
#                    result is "not comparable": the suite ends with 3, never
#                    with 0. No comparison at all and a missing benchmark are
#                    red.
#   S2 invariants  — mixed workload (spawn storm + cancellation waves +
#                    channel pressure + timers) on the PRODUCTION
#                    runtime via tests/e2e_sched_perf_invariants.rs:
#                    clean quiescence (no live tasks, no draining
#                    regions, no pending obligations — shard-C-aware
#                    since m9wsza S4c-2c-iv) across the S4 config
#                    matrix, PLUS the documented fairness envelope
#                    (PreemptionFairnessCertificate::invariant_holds,
#                    src/runtime/scheduler/three_lane.rs) via the
#                    scheduler's certificate tests by name.
#   S3 determinism — the unified|sharded replay-fingerprint corpus
#                    (lib tests, internally seed-parameterized) run
#                    TWICE; both runs must pass and agree, catching
#                    nondeterministic flake in the fingerprint path.
#   S4 config-matrix — folded into S2: the invariant test enumerates
#                    {spawn_admission Direct|Mailbox} x {state shape
#                    Unified|Sharded}. Grow the matrix in
#                    tests/e2e_sched_perf_invariants.rs as new perf
#                    flags land (io_uring cells require kernel support
#                    and stay script-gated until wired).
#
# Breakage rehearsal (bead AC5), env-injected — never source-mutating:
#   --rehearse runs (a) S1 with a planted slowdown of 10 %: the gate lowers
#   the recorded numbers of one row in memory and has to name that row. In
#   the paired comparison the same commit on both sides has to stay quiet,
#   and a build with opt-level 1 has to be found; (b) S2 with
#   ASUPERSYNC_SCHED_E2E_SABOTAGE=quiescence (a deliberately-leaked sleeper
#   must fail the quiescence assertion with a pointed message). A rehearsal
#   that finds nothing is itself a suite failure.
#
# Usage:
#   bash scripts/run_sched_perf_e2e.sh              # full suite
#   bash scripts/run_sched_perf_e2e.sh --rehearse   # breakage rehearsal
#   SCHED_PERF_SKIP_S1=1 bash scripts/run_sched_perf_e2e.sh  # without the
#                    benchmark; S1 then counts as not run, and the suite ends with 3
#
# Environment Variables:
#   SCHED_PERF_WORKERS - RCH workers that recorded rows (default: hz2 ovh-a, whose
#                       host names are hetzner2 and fixmydocuments)
#   SUITE_TIMEOUT     - seconds for everything together (the runner sets it)
#   E2E_BASE          - commit under test (default: HEAD)
#   E2E_OVERLAY_PATHS - own files on top of it while developing, separated by colons
#   RCH_BIN           - remote compilation helper executable (default: rch)
#
# All cargo work routes through strict RCH (no local fallback). Needs
# python3 + jq. Nothing shared is removed; everything lands under $OUT.
set -uo pipefail

REHEARSE=0
case "${1:-}" in
  "") ;;
  --rehearse) REHEARSE=1 ;;
  *) echo "usage: $0 [--rehearse]" >&2; exit 2 ;;
esac

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
# Up to eight optimized builds of the library, and two test builds.
SUITE_TIMEOUT="${SUITE_TIMEOUT:-14400}"
source "$HERE/e2e_suite_lib.sh"
suite_select_commit "$ROOT" || exit 2

OUT="${OUT:-$ROOT/target/e2e-results/sched_perf/$(date +%Y%m%d_%H%M%S)_$$}"
SUMMARY="$OUT/summary.json"
ROWS="$OUT/rows.log"
STARTED_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
REPRO="${SUITE_COMMIT:+E2E_BASE=$SUITE_COMMIT }bash scripts/run_sched_perf_e2e.sh"
[ "$REHEARSE" = "1" ] && REPRO+=" --rehearse"
TD="${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}"
RCH_BIN="${RCH_BIN:-rch}"
read -r -a RECORDING_WORKERS <<< "${SCHED_PERF_WORKERS:-hz2 ovh-a}"
BENCH=(cargo bench -p asupersync --bench methodology_baselines
       --features test-internals,criterion-benches -- --noplot)
PERFORMANCE='{}'      # what the first stage adds to the summary
PROVEN=()             # logs that end with a receipt for the commit under test
export RCH_REQUIRE_REMOTE=1 RCH_BUILD_TIMEOUT_SEC=5400 NO_COLOR=1

mkdir -p "$OUT"
: > "$ROWS"
log() { printf '%s | %s\n' "$(date '+%H:%M:%S')" "$*" >&2; }

# row STEP EXPECTED OUTCOME [JSON with more fields]: one row for suite_judge.
row() {
  local more="${4:-}"
  [ -n "$more" ] || more='{}'
  jq -cn --arg bead "$BEAD" --arg scenario "$SCENARIO" --arg step "$1" --arg expected "$2" \
    --arg outcome "$3" --arg commit "${SUITE_COMMIT:-unknown}" --arg repro "$REPRO" \
    --argjson ms "$(((SECONDS - STAGE_START) * 1000))" --argjson more "$more" '
      {schema_version: 1, bead_id: $bead, scenario_id: $scenario, step: $step, commit: $commit,
       expected_outcome: $expected, observed_outcome: $outcome, duration_ms: $ms,
       replay_pointer: $repro} + $more' | sed 's/^/E2E_ROW /' >> "$ROWS"
  log "$SCENARIO, $1: $3 $(jq -r '.error // .reason // .detail // ""' <<< "$more")"
}

passed() { row "$1" "$2" passed "$(jq -n --arg text "$3" '{detail: $text}')"; }
failed() { row "$1" "$2" failed "$(jq -n --arg text "$3" '{error: $text}')"; }
not_run() { # STEP EXPECTED REASON WAITS_FOR
  row "$1" "$2" not_run "$(jq -n --arg why "$3" --arg waits "$4" '{reason: $why, waits_for: $waits}')"
}

# The worker that brought a command to its own end, green or red. Nothing is printed
# for a run that RCH refused or stopped, or whose compiler was killed: such a run says
# nothing about the code.
finished() {
  sed -nE 's/^\[RCH\] remote ([^ ]+) (\([^)]*\)|failed \(exit [0-9]+\))$/\1/p' "$1" | tail -n 1
}

# rch_run LOG WORKER COMMIT COMMAND...: a command on a clean copy of COMMIT. An empty
# WORKER leaves the choice to RCH. A named one is a recording host, and the smaller of
# them has two slots: RCH would ask for four and refuse it. Tries again while a worker
# gives no result.
rch_run() {
  local lf="$1" worker="$2" commit="$3" code=1 attempt left
  local give_up=$((SECONDS + 1800))
  local -a where=() slots=() source=("${SUITE_SOURCE[@]}")
  shift 3
  [ -n "$worker" ] && where=(--worker "$worker") slots=(env RCH_BUILD_SLOTS=2)
  [ "$commit" = "$SUITE_COMMIT" ] || source=(--base "$commit" --clean-overlay --no-overlay)
  for attempt in 1 2 3; do
    left=$((give_up - SECONDS))
    [ "$left" -gt 0 ] || break
    export RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS="$left"
    code=0
    run_in_time "${slots[@]}" "$RCH_BIN" exec "${where[@]}" "${source[@]}" -- "$@" > "$lf" 2>&1 || code=$?
    if [ -n "$(finished "$lf")" ]; then
      [ "$code" -eq 0 ] && [ "$commit" = "$SUITE_COMMIT" ] && PROVEN+=("$lf")
      return "$code"
    fi
    [ "$code" -eq 124 ] && return 124
    log "no result from a worker (attempt $attempt, exit $code): $(tail -n 1 "$lf")"
    sleep "${SCHED_PERF_RETRY_PAUSE:-60}"
  done
  return "$code"
}

# What a run without a result says, for the reason of a row.
last_words() { grep -a '^\[RCH\]' "$1" | tail -n 1 | cut -c1-300; }

# ---------- S1: regression gate ----------

# gate LOG WORKER [NAME=VALUE...]: the gate as docs/perf_runbook.md calls it.
gate() {
  rch_run "$1" "$2" "$SUITE_COMMIT" env CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR="$TD/rch_target_asupersync_phase6_baselines" \
    ASUPERSYNC_PHASE6_BASELINE=artifacts/baseline.json \
    ASUPERSYNC_PHASE6_MAX_REGRESSION_PCT=5 "${@:3}" "${BENCH[@]}"
}

# medians LOG CRITERION_DIRECTORY SIDE ROWS: the median of each row in ROWS from the
# files that a run brought back. Criterion prints the slope or the mean, not the median;
# that number has to be the one in the file, or the file comes from another run.
medians() {
  python3 - "$@" <<'PY'
import json, os, re, sys

log, root, side, rows = sys.argv[1:5]
unit = {"ps": 1e-3, "ns": 1.0, "us": 1e3, "\u00b5s": 1e3, "ms": 1e6, "s": 1e9}
printed, title = {}, ""
with open(log, encoding="utf-8", errors="replace") as lines:
    for line in lines:
        found = re.match(r"(\S*)\s+time:\s+\[\S+ \S+ ([0-9.]+) (\S+) ", line)
        if found and found[3] in unit:
            printed[found[1] or title] = float(found[2]) * unit[found[3]]
        elif line.strip():
            title = line.strip()
folders = {}
for folder, _, names in os.walk(root):
    if os.path.basename(folder) == "new" and "benchmark.json" in names:
        with open(os.path.join(folder, "benchmark.json"), encoding="utf-8") as f:
            folders[json.load(f)["full_id"]] = folder
with open(rows, encoding="utf-8") as f:
    wanted = [json.loads(line)["operation"] for line in f]
for operation in wanted:
    if operation not in printed or operation not in folders:
        sys.exit(f"{operation} was not measured by this run")
    with open(os.path.join(folders[operation], "estimates.json"), encoding="utf-8") as f:
        estimates = json.load(f)
    shown = (estimates.get("slope") or estimates["mean"])["point_estimate"]
    if abs(shown / printed[operation] - 1) > 0.0005:
        sys.exit(f"{operation}: the estimates here are not those of this run")
    print(json.dumps({"operation": operation, "side": side,
                      "p50_ns": estimates["median"]["point_estimate"]}))
PY
}

# paired FOLDER WORKER COMMIT ROWS [NAME=VALUE...]: runs the rows in ROWS three times
# at COMMIT and at the commit under test, in turn on WORKER, each side with its own
# target directory. NAME=VALUE counts only for the commit under test. Writes one
# comparison for each row to FOLDER/pairs.ndjson, or the reason why there is none to
# FOLDER/why.txt, and ends with 1 then.
paired() {
  local folder="$1" worker="$2" recorded="$3" rows="$4" round side commit lf filter
  local -a extra
  shift 4
  mkdir -p "$folder"
  : > "$folder/medians.ndjson"
  filter="^($(jq -rs 'map(.operation | gsub("(?<c>[^A-Za-z0-9_/])"; "\\\(.c)")) | join("|")' "$rows"))\$"
  for round in 1 2 3; do
    for side in recorded current; do
      commit="$recorded" extra=()
      [ "$side" = current ] && commit="$SUITE_COMMIT" extra=("$@")
      lf="$folder/$side.$round.log"
      if ! rch_run "$lf" "$worker" "$commit" env CARGO_INCREMENTAL=0 \
        CARGO_TARGET_DIR="$folder/$side" "${extra[@]}" "${BENCH[@]}" "$filter"; then
        echo "run $round of $commit ended without a measurement: $(last_words "$lf")" > "$folder/why.txt"
        return 1
      fi
      if ! medians "$lf" "$folder/$side/criterion" "$side" "$rows" \
        >> "$folder/medians.ndjson" 2> "$folder/why.txt"; then
        return 1
      fi
    done
  done
  jq -cn --slurpfile rows "$rows" --slurpfile runs "$folder/medians.ndjson" --arg recorded "$recorded" '
    $rows[] as $row
    | def side($name): [$runs[] | select(.operation == $row.operation and .side == $name) | .p50_ns];
      def middle: sort | .[length / 2 | floor];
      (side("recorded") | middle) as $old | (side("current") | middle) as $new
    | {operation: $row.operation, git_sha: $recorded, recorded_runs_ns: side("recorded"),
       current_runs_ns: side("current"), change_pct: (($new / $old - 1) * 100),
       allowance_pct: $row.allowance_pct,
       confirmed: ($new > $old * (1 + $row.allowance_pct / 100))}' > "$folder/pairs.ndjson"
}

# The comparisons in a file as one line for people.
in_words() {
  jq -rs 'def two: . * 100 | round / 100;
    map("\(.operation) \(.change_pct | two) % (allowed \(.allowance_pct | two) %)") | join(", ")' "$1"
}

# compare_on_a_recording_host [NAME=VALUE...]: runs the gate on the first host that
# takes it and recorded rows. Sets GATE_LOG, GATE_CODE and GATE_WORKER, or GATE_REFUSAL.
compare_on_a_recording_host() {
  local worker
  GATE_WORKER="" GATE_REFUSAL=""
  for worker in "${RECORDING_WORKERS[@]}"; do
    GATE_LOG="$OUT/s1_$worker.log" GATE_CODE=0
    gate "$GATE_LOG" "$worker" "$@" || GATE_CODE=$?
    if [ -z "$(finished "$GATE_LOG")" ]; then
      GATE_REFUSAL+="${GATE_REFUSAL:+; }$worker gave no result: $(last_words "$GATE_LOG")"
    elif grep -aq '^\[PHASE6\] baseline gate failed: environment mismatch' "$GATE_LOG"; then
      GATE_REFUSAL+="${GATE_REFUSAL:+; }$worker is not comparable: it recorded no row"
    else
      GATE_WORKER="$worker"
      break
    fi
  done
  [ -n "$GATE_WORKER" ] || return 1
  grep -ao '\[PHASE6\] compared {.*}' "$GATE_LOG" | sed 's/^\[PHASE6\] compared //' > "$OUT/compared.ndjson"
  jq -c 'select(.above)' "$OUT/compared.ndjson" > "$OUT/suspicions.ndjson"
  PERFORMANCE="$(jq -cs --arg worker "$GATE_WORKER" --arg rows "$OUT/compared.ndjson" '
    {worker: $worker, environment: (.[0].environment // null), comparisons: length, compared_rows: $rows,
     weak_rows: map(select(.allowance_pct > 10) | {operation, allowance_pct}),
     suspicions: map(select(.above) | {operation, git_sha, recorded_p50_ns, recorded_ci95_ns, p50_ns,
                                       ci95_ns, limit_ns, delta_pct})}' "$OUT/compared.ndjson")"
}

# Whether the gate ended because rows are above their limit, and for no other reason.
only_rows_above() {
  [ "$GATE_CODE" -ne 0 ] && [ -s "$OUT/suspicions.ndjson" ] &&
    grep -aq '^\[PHASE6\] baseline gate failed: p50 regressions' "$GATE_LOG"
}

gate_error() { grep -a -A3 '^\[PHASE6\] .*failed\|^error' "$GATE_LOG" | head -n 4 | cut -c1-400; }

s1() {
  local step="no row is slower than it was" wants="at least one row compared, and no confirmed slowdown"
  local commit undecided=""
  SCENARIO=E2E-GATE-10 BEAD=asupersync-bi2462.243 STAGE_START=$SECONDS
  if [ "${SCHED_PERF_SKIP_S1:-0}" = "1" ]; then
    not_run "$step" "$wants" "SCHED_PERF_SKIP_S1=1" "a run with the benchmark"
    return
  fi
  if ! compare_on_a_recording_host; then
    not_run "$step" "$wants" "not comparable: $GATE_REFUSAL" "a recording host that takes the run"
    return
  fi
  local compared
  compared="$(wc -l < "$OUT/compared.ndjson" | tr -d ' ')"
  if [ "$compared" -eq 0 ]; then
    failed "$step" "$wants" "the gate compared no row (exit $GATE_CODE): $(gate_error)"
  elif [ "$GATE_CODE" -eq 0 ]; then
    passed "$step" "$wants" "$compared rows compared on $GATE_WORKER"
  elif ! only_rows_above; then
    failed "$step" "$wants" "exit $GATE_CODE: $(gate_error)"
  else
    : > "$OUT/pairs.ndjson"
    while IFS= read -r commit; do
      jq -c --arg commit "$commit" 'select(.git_sha == $commit)' "$OUT/suspicions.ndjson" > "$OUT/rows_$commit.ndjson"
      if paired "$OUT/pair_$commit" "$GATE_WORKER" "$commit" "$OUT/rows_$commit.ndjson"; then
        cat "$OUT/pair_$commit/pairs.ndjson" >> "$OUT/pairs.ndjson"
      else
        undecided="$(cat "$OUT/pair_$commit/why.txt")"
      fi
    done < <(jq -r '.git_sha // "unknown"' "$OUT/suspicions.ndjson" | sort -u)
    PERFORMANCE="$(jq -c --slurpfile pairs "$OUT/pairs.ndjson" '. + {paired: $pairs}' <<< "$PERFORMANCE")"
    jq -c 'select(.confirmed)' "$OUT/pairs.ndjson" > "$OUT/confirmed.ndjson"
    if [ -s "$OUT/confirmed.ndjson" ]; then
      failed "$step" "$wants" "slower than the recorded commit on $GATE_WORKER: $(in_words "$OUT/confirmed.ndjson")"
    elif [ -n "$undecided" ]; then
      not_run "$step" "$wants" "$(wc -l < "$OUT/suspicions.ndjson" | tr -d ' ') rows are above their limit, and the comparison with the recorded commit has no result: $undecided" \
        "a paired run on $GATE_WORKER"
    else
      passed "$step" "$wants" "$compared rows compared on $GATE_WORKER; above the recorded limit, but not slower than the recorded commit: $(in_words "$OUT/pairs.ndjson")"
    fi
  fi
}

s1_rehearsal() {
  local step="a planted slowdown of 10 %" wants="the gate is red and names the planted row"
  SCENARIO=E2E-GATE-10 BEAD=asupersync-bi2462.243 STAGE_START=$SECONDS
  if ! compare_on_a_recording_host ASUPERSYNC_PHASE6_PLANT_PCT=10; then
    not_run "$step" "$wants" "not comparable: $GATE_REFUSAL" "a recording host that takes the run"
    return
  fi
  jq -c 'select(.planted)' "$OUT/suspicions.ndjson" > "$OUT/planted.ndjson"
  local name
  name="$(jq -r '.operation' "$OUT/planted.ndjson")"
  if ! only_rows_above || [ "$(wc -l < "$OUT/planted.ndjson")" -ne 1 ] || ! grep -aqF -- "- $name: " "$GATE_LOG"; then
    failed "$step" "$wants" "REHEARSAL BREACH: exit $GATE_CODE, planted row \"$name\": $(gate_error)"
    return
  fi
  passed "$step" "$wants" "$name"

  step="the same commit on both sides" wants="no slowdown is confirmed"
  if ! paired "$OUT/pair_same" "$GATE_WORKER" "$SUITE_COMMIT" "$OUT/planted.ndjson"; then
    not_run "$step" "$wants" "$(cat "$OUT/pair_same/why.txt")" "a paired run on $GATE_WORKER"
  elif jq -e '.confirmed' "$OUT/pair_same/pairs.ndjson" > /dev/null; then
    failed "$step" "$wants" "REHEARSAL BREACH: $(in_words "$OUT/pair_same/pairs.ndjson")"
  else
    passed "$step" "$wants" "$(in_words "$OUT/pair_same/pairs.ndjson")"
  fi

  step="a build with opt-level 1" wants="the slowdown is confirmed"
  if ! paired "$OUT/pair_slow" "$GATE_WORKER" "$SUITE_COMMIT" "$OUT/planted.ndjson" CARGO_PROFILE_BENCH_OPT_LEVEL=1; then
    not_run "$step" "$wants" "$(cat "$OUT/pair_slow/why.txt")" "a paired run on $GATE_WORKER"
  elif jq -e '.confirmed' "$OUT/pair_slow/pairs.ndjson" > /dev/null; then
    passed "$step" "$wants" "$(in_words "$OUT/pair_slow/pairs.ndjson")"
  else
    failed "$step" "$wants" "REHEARSAL BREACH: $(in_words "$OUT/pair_slow/pairs.ndjson")"
  fi
}

# ---------- S2: invariant floor + fairness envelope ----------
TEST_ENV=(CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 RUSTFLAGS='-C debuginfo=0'
          CARGO_TARGET_DIR="$TD/rch_target_test_module")

# tests LOG STEP EXPECTED [NAME=VALUE... --] CARGO_TEST_ARGUMENT...: runs tests and sets
# TESTS_CODE. Ends with 1, and leaves a row, when no worker gave a result.
tests() {
  local lf="$1" step="$2" wants="$3"
  shift 3
  TESTS_CODE=0
  rch_run "$lf" "" "$SUITE_COMMIT" env "${TEST_ENV[@]}" "$@" || TESTS_CODE=$?
  [ -n "$(finished "$lf")" ] && return 0
  not_run "$step" "$wants" "no worker gave a result: $(last_words "$lf")" "an RCH worker that finishes this build"
  return 1
}

s2() {
  local lf="$OUT/s2_invariants.log" step="mixed load" wants="quiescence in every configuration" passes fails
  SCENARIO=E2E-SCHED-PERF-INVARIANTS BEAD=asupersync-sched-hot-path-perf-bt4y5f.8 STAGE_START=$SECONDS
  if [ "$REHEARSE" = "1" ]; then
    step="a leaked sleeper" wants="the quiescence assertion fails and says so"
    tests "$lf" "$step" "$wants" ASUPERSYNC_SCHED_E2E_SABOTAGE=quiescence \
      cargo test -p asupersync --test e2e_sched_perf_invariants --features test-internals -- mixed_load_floor_direct_unified || return
    if [ "$TESTS_CODE" -ne 0 ] && grep -aq "SABOTAGE CONTROL" "$lf"; then
      passed "$step" "$wants" "$(grep -a "SABOTAGE CONTROL" "$lf" | head -n 1 | cut -c1-300)"
    else
      failed "$step" "$wants" "REHEARSAL BREACH: exit $TESTS_CODE without the pointed message"
    fi
    return
  fi
  tests "$lf" "$step" "$wants" \
    cargo test -p asupersync --test e2e_sched_perf_invariants --features test-internals -- --nocapture || return
  read -r passes fails <<< "$(suite_test_counts "$lf")"
  if [ "$TESTS_CODE" -eq 0 ] && [ "$passes" -gt 0 ]; then
    passed "$step" "$wants" "$passes passed"
  else
    failed "$step" "$wants" "exit $TESTS_CODE, $passes passed, $fails failed: $(suite_failed_tests "$lf" | tr '\n' ' ')"
  fi
  # Fairness envelope: the documented certificate contract, by name.
  lf="$OUT/s2_fairness.log" step="fairness certificate" wants="the documented envelope holds"
  tests "$lf" "$step" "$wants" \
    cargo test -p asupersync --lib --features test-internals -- preemption_fairness_certificate || return
  read -r passes fails <<< "$(suite_test_counts "$lf")"
  if [ "$TESTS_CODE" -eq 0 ] && [ "$passes" -gt 0 ]; then
    passed "$step" "$wants" "$passes passed"
  else
    failed "$step" "$wants" "exit $TESTS_CODE, $passes passed (none is a failure), $fails failed: $(suite_failed_tests "$lf" | tr '\n' ' ')"
  fi
}

# ---------- S3: determinism (fingerprint corpus, twice) ----------
s3() {
  # The totals of filtered-out tests legitimately differ across heterogeneous
  # fleet workers (cfg-gated tests vary by host), and timings always differ.
  # The invariant is: both runs green, identical non-zero passed count —
  # per-seed fingerprint identity is asserted INSIDE the corpus test itself.
  local step="fingerprint corpus, twice" wants="both runs pass the same tests" run
  local -a counts codes
  SCENARIO=E2E-SCHED-PERF-DETERMINISM BEAD=asupersync-sched-hot-path-perf-bt4y5f.8 STAGE_START=$SECONDS
  for run in 1 2; do
    tests "$OUT/s3_run$run.log" "$step" "$wants" \
      cargo test -p asupersync --lib --features test-internals -- unified_and_sharded || return
    codes+=("$TESTS_CODE")
    counts+=("$(suite_test_counts "$OUT/s3_run$run.log")")
  done
  if [ "${codes[*]}" = "0 0" ] && [ "${counts[0]}" = "${counts[1]}" ] && [ "${counts[0]%% *}" -gt 0 ]; then
    passed "$step" "$wants" "${counts[0]%% *} passed in each run"
  else
    failed "$step" "$wants" "exits ${codes[*]}, passed and failed: ${counts[0]}, then ${counts[1]}"
  fi
}

log "sched-perf e2e starting (rehearse=$REHEARSE, commit ${SUITE_COMMIT:-unknown}) → $OUT"
SCENARIOS=(E2E-GATE-10 E2E-SCHED-PERF-INVARIANTS)
EXPECTED_RED=()                   # ("SCENARIO|BEAD|TEXT of the failure")
NOT_RUN=()                        # ("SCENARIO|REASON|WHAT IT WAITS FOR")
if [ "$REHEARSE" = "1" ]; then
  s1_rehearsal
  s2
else
  SCENARIOS+=(E2E-SCHED-PERF-DETERMINISM)
  s1
  s2
  s3
fi

LIMIT=0
[ "$SECONDS" -lt "$SUITE_TIMEOUT" ] || LIMIT=124
suite_judge "$ROWS" "$LIMIT" "$OUT"
# Only green runs leave a receipt. A gate with a suspicion ends red, so the paired runs
# speak for the commit then.
if [ "${#PROVEN[@]}" -gt 0 ] && ! suite_bind_commit "${PROVEN[@]}"; then
  SUITE_STATUS=failed FAILURE_CLASS=test_or_pattern_failure SUITE_EXIT=1
fi
jq -n --argjson fields "$SUITE_FIELDS" --argjson performance "$PERFORMANCE" --arg status "$SUITE_STATUS" \
  --arg class "$FAILURE_CLASS" --arg started "$STARTED_TS" --arg ended "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg path "$SUMMARY" --arg repro "$REPRO" --argjson duration "$SECONDS" '{
    schema_version: "e2e-suite-summary-v3", suite_id: "sched-perf",
    scenario_id: "E2E-SUITE-SCHED-PERF-INVARIANT-FLOOR", seed: "unused", started_ts: $started,
    ended_ts: $ended, status: $status, failure_class: $class, repro_command: $repro, artifact_path: $path,
    tests_passed: $fields.scenarios_passed, tests_failed: $fields.scenarios_failed, duration_s: $duration,
    performance: $performance, bead: "asupersync-sched-hot-path-perf-bt4y5f.8"} + $fields' > "$SUMMARY"
echo "Summary: $SUMMARY"
log "sched-perf e2e $SUITE_STATUS → $SUMMARY"
exit "$SUITE_EXIT"
