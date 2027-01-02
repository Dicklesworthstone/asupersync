# Deterministic Replay Debugging

This guide explains how to use asupersync's deterministic replay debugging to diagnose async bugs. This capability is unique to asupersync's design and transforms debugging concurrent code from "add print statements and pray" to "record once, replay anywhere."

## Conceptual Overview

### What is Deterministic Replay?

Deterministic replay records the decisions of one execution, so that you can run the same execution again and look at it step by step. A lab recording contains:

- **Scheduling decisions**: which task was polled, at which step, and whether it yielded or completed
- **Time advancement**: every jump of the virtual clock
- **RNG values**: the seed and the random values that the lab's scheduler drew
- **I/O readiness**: which registered source became ready (not the bytes that were read)
- **Chaos injections**: every fault that the lab injected

A lab run with the same seed, the same configuration and the same inputs makes the same decisions in the same order. The recording shows you what they were, and lets you check that a later run still makes them.

### Why Asupersync Uniquely Enables This

Traditional async runtimes use wall-clock time and non-deterministic scheduling. A bug that manifests in production may never reproduce locally.

Asupersync's Lab runtime is designed for determinism:

1. **Virtual time** - No wall-clock dependency; time only advances when you advance it
2. **Seeded scheduling** - Same seed produces same task ordering
3. **Trace recording** - All non-determinism sources are captured
4. **Capability isolation** - Effects flow through `Cx`, making them interceptable

This means: Same seed + same inputs = same execution, every time.

### Determinism Contract (Replay Preconditions)

Deterministic replay only works when the environment is fully controlled. The contract:

- **Same runtime + trace schema**: replays must use a compatible build and trace version.
- **Same Lab config**: seed, scheduler mode, and recording options must match the original run.
- **No ambient nondeterminism**: wall-clock, OS RNG, and global mutable state are forbidden inputs.
- **All effects through `Cx`**: I/O, timers, randomness, and cancellation must be intercepted.
- **Verify certificates when present**: if a trace includes proof/cert data, verify it before replay.

If any precondition is violated, replay should fail fast with explicit diagnostics rather than “best-effort.”

### Lab-Test Crashpack Replay

Auto-crashpacks produced by `#[lab_test]` and by `#[explore_seeds]` (of the crate `asupersync-macros`) record the
exact libtest name, seed, worker count, step limit, and (when the source tree
was clean at build time) Git revision. Their generated replay command uses the
same environment variables consumed by the test harness:

```sh
ASUPERSYNC_LAB_TEST_SEED=42 ASUPERSYNC_WORKERS=4 \
ASUPERSYNC_MAX_STEPS=1000 cargo test lab::tests::case -- --exact --nocapture
```

The seed override runs exactly one seed even when the original attribute
declared a range. `ASUPERSYNC_MAX_STEPS=none` reproduces an unlimited step
budget. The command deliberately names no crashpack argument: libtest does not
accept one, and the crashpack is evidence used to construct the replay rather
than a positional test input.

Builds outside a clean repository may set `ASUPERSYNC_GIT_COMMIT` to a 40- or
64-digit hexadecimal revision. Without a clean package-root checkout or that
explicit input, the crashpack omits `commit_hash` instead of making a stale
provenance claim.

## Production schedule projection (what a production trace can re-drive)

`Runtime::trace_snapshot()` exports the production ring buffer in the same
`TraceEvent` schema the lab records. Enable
`RuntimeBuilder::capture_schedules(true)` before building to include actual
native dispatch, poll-entry, wake, yield, and cancellation-ack observations.
Capture is off by default. Its task ids are arena slots with generations that
a fresh lab run need not reproduce.
`asupersync::trace::ProductionSchedule` reduces such a trace to what the lab
can re-drive:

| Production event | Projected replay event | Note |
|---|---|---|
| `Spawn` | `TaskSpawned { task, region, at_tick }` | assigns the task its **spawn ordinal**; the replay binds lab ids to recorded ids in this order |
| `Poll` | `TaskScheduled { task, at_tick }` | one **step** per poll; if the trace has no `Poll` events at all, `Schedule` events are the steps instead (`summary().steps_from_schedule_events`) |
| `Yield`, `Complete` | `TaskYielded`, `TaskCompleted { outcome: 0 }` | the production trace records no outcome severity |
| `TimeAdvance`, `TimerScheduled/Fired/Cancelled` | `TimeAdvanced`, `TimerCreated/Fired/Cancelled` | hints only; the lab clock is virtual |
| I/O, obligation, region, cancellation, wake events | dropped, counted in `summary().skipped` | outcomes to re-inject, not decisions to re-drive |

`at_tick` is the production sequence number, monotone within the trace.

For a replayable native capture, prefer `Runtime::schedule_capture_snapshot()`
and its checked `production_schedule()` method. The immutable snapshot carries
the atomic insertion count, retained event count, worker identity and per-worker
sequence for scheduler observations. Wake delivery is unattributed because a
Waker can be called from any thread. The checked projection rejects ring
eviction, absent poll/context observations, invalid task lifecycles and tasks
that have not yet completed. The trace-storage profile bounds both events and
context metadata. A live snapshot can be inspected even when it is incomplete.
A snapshot in which every recorded task completed does not attest runtime
quiescence or the absence of pending admissions: another task may not have
entered the recorded task set yet. Establish that boundary in the source
workload before treating the capture as its complete execution.

Each checked capture records whether each native poll yielded or completed.
Strict replay binds those observations to the task that was polled, including
when other workers polled between dispatch and completion. If the reconstructed
future returns Ready too early or stays Pending on its recorded final poll, the
Lab stops before the next dispatch. Its `PollCompletionMismatch` identifies the
task's spawn ordinal, the zero-based dispatch index and the expected readiness.
A checked source with an unpaired poll result fails admission before any Lab
task runs.

The capture also stores each task's terminal severity (Ok, Err, Cancelled or
Panicked). `ScheduleCaptureSnapshot::terminal_outcomes()` lists them and
`production_schedule()` carries them into the projected completions. A strict
replay stops with `OutcomeMismatch` when a task finishes with a different
severity. Both checks apply to stepped and one-shot replay. The harness can
compare application return values. A native task whose future panics records
Panicked, including when `RuntimeHandle::spawn` re-raises the panic payload
on its `JoinHandle`. The same severity is recorded for a panicking Lab task.

For a cancelled workload, use
`ScheduleCaptureSnapshot::production_schedule_with_cancellation()` and pass
the checked result to `LabRuntime::run_production_schedule_strict`. The capture
includes witnessed cancellation requests, checkpoint acknowledgements, full
reason attribution and effective cleanup budgets. The strict driver checks
these observations along with the recorded polls and terminal severity. A
capture archive retains this evidence when saved and reopened.

Direct `Cx::cancel_with` and `Cx::cancel_with_reason` calls can escalate a
witnessed request before that task's next poll, such as User to Timeout to
Shutdown. Each effective update must preserve the previous attribution under
the normal reason merge and preserve or tighten its cleanup budget. Equal or
weaker repeats produce no extra request. Replay charges each effective request
as a separate work unit and checks the previous task and context state before
applying it, so a later escalation cannot hide an unrecorded mutation.

This support requires complete, serial publication evidence between worker
polls. Strengthening after the target has polled its earlier request, including
during acknowledged cleanup, remains refused because its budget timing is not
yet reproduced. Overlapping publication, missing predecessors, capture loss
and attempts to relax an earlier cleanup ceiling also remain refused. Direct
cancellation observation never waits for a contended trace lock: cancellation
still takes effect, and the lost evidence prevents a checked replay.

Raw projection: a task that acts before its `Spawn` means the ring buffer
truncated the trace (or it was filtered). `ProductionSchedule::from_runtime_trace`
refuses with `ProjectionError::MissingSpawn { task, seq, kind }` rather than
replaying a partial history; `from_runtime_trace_with(ProjectionOptions {
allow_orphans: true })` admits such tasks at first sight and lists them in
`summary().orphans`, which is the right choice for a long-running service
whose early spawns predate the ring window. A duplicate `Spawn` for one id is
an error. A spawn-only raw projection can have zero steps; it is not sufficient
to replay and the checked capture API rejects it. Sequence gaps alone do not
prove loss because the runtime may reserve and abandon an event sequence.

```rust
use asupersync::Cx;
use asupersync::runtime::{RuntimeBuilder, yield_now};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = RuntimeBuilder::current_thread()
        .capture_schedules(true)
        .build()?;
    runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a context");
        let mut worker = cx
            .spawn(|_| async { yield_now().await })
            .expect("spawn the workload");
        worker.join(&cx).await.expect("the workload ends well");
    });

    let capture = runtime
        .schedule_capture_snapshot()
        .expect("capture is enabled");
    let schedule = capture.production_schedule()?;
    for (spawn_ordinal, tick) in schedule.steps() {
        // The recorded interleaving: which task (by birth order) was polled, and when.
        println!("{tick}: task {spawn_ordinal}");
    }
    let replay_trace = schedule.into_trace(); // feeds trace::replayer::TraceReplayer
    assert!(!replay_trace.is_empty());
    Ok(())
}
```

With several workers, `join` can return before the worker has recorded the
completion. Take the snapshot again while `production_schedule()` answers
`ScheduleCaptureError::UnfinishedTasks`.

Reconstruct the task workload and external inputs in a fresh `LabRuntime`, then
call `run_production_schedule_strict` with explicit
`StrictProductionReplayLimits`. Its typed receipt requires exact retained
choice consumption, matching spawn counts, quiescence, and passing lab checks.
The default `replay_production_schedule` also stops before unrecorded work;
`replay_production_schedule_prefix` explicitly enables exploratory continuation
and reports `Prefix` through `production_replay_boundary`.

This captures poll-entry order, including polls that overlap on different
workers. It does not replay instruction-level parallelism, I/O values, entropy,
or arbitrary user effects. Supply those inputs independently and compare the
workload's terminal values. The bounded capture detects ring eviction; an
unvalidated raw slice carries no equivalent completeness evidence.

### Analyze a native capture offline

`LabRuntime::analyze_native_capture` combines checked native-capture admission
with canonical Foata layers, a structural fingerprint, happens-before evidence,
and potential resource conflicts. It is an associated function: no Lab instance
is needed and no workload executes. The report preserves all original
observations, including caller-task and region events. Race indexes and
happens-before queries address `report.source_events()`; normalized positions
are available separately through `report.canonical_trace().flatten()`.

```rust
use asupersync::lab::{LabRuntime, NativeTraceAnalysisLimits};
use asupersync::trace::ScheduleCaptureSnapshot;
use asupersync::trace::capture::ScheduleCaptureArchiveLimits;

/// `capture` comes from a runtime with `capture_schedules(true)`, after all its tasks ended.
fn analyze(capture: &ScheduleCaptureSnapshot) -> Result<(), Box<dyn std::error::Error>> {
    let limits = NativeTraceAnalysisLimits::default();
    let report = LabRuntime::analyze_native_capture(capture, limits)?;
    println!("{} layers", report.canonical_trace().depth());
    for conflict in report.races() {
        // The exact source observations; the report also has their causal evidence.
        let earlier = &report.source_events()[conflict.race.earlier];
        let later = &report.source_events()[conflict.race.later];
        println!("{earlier:?} conflicts with {later:?}");
    }

    // Save the complete evidence in the bounded capture archive, and read it back.
    let archive_limits = ScheduleCaptureArchiveLimits::default();
    let archive = capture.to_bytes(archive_limits)?;
    let reopened =
        LabRuntime::analyze_native_capture_archive(archive.as_bytes(), archive_limits, limits)?;
    assert_eq!(reopened.source_events(), report.source_events());
    assert_eq!(reopened.fingerprint(), report.fingerprint());
    Ok(())
}
```

The default analysis budget admits at most 1,024 events and 523,776 unordered
event pairs. Set both ceilings explicitly with
`NativeTraceAnalysisLimits::new(max_events, max_event_pairs)` when a larger
capture is appropriate. Admission checks these budgets before constructing
analysis indexes; exhaustion returns a typed error instead of trimming evidence.
Foata canonicalization uses resource-indexed layers without a geodesic search or
dependency matrix. The budgets limit event count and pairwise analysis work;
archive decoding separately bounds bytes and record sizes.

A capture with evicted observations, missing poll/context/outcome evidence, or
unfinished scheduled tasks is refused. Archive analysis first applies the
canonical archive decoder's framing, checksum, canonical-record and evidence-join
checks. A well-formed archive of a partial capture is still refused by complete
analysis. Keep the original snapshot when partial diagnostic inspection is
needed.

The fingerprint identifies a structural trace equivalence class; it is not an
authenticated content digest. Potential conflicts describe recorded causal
evidence, and neither their presence nor their absence proves an application
bug or its absence. Completed captured tasks do not establish source-runtime
quiescence or exclude later admissions. The checked task-order schedule remains
available through `report.production_schedule()` for a separate strict replay
with reconstructed task bodies and external inputs. Analysis itself does not
execute that schedule or inject cancellation.

### Check cancellation evidence and replay a saved capture

When cancellation matters, use
`LabRuntime::analyze_native_capture_with_cancellation` or
`LabRuntime::analyze_native_capture_archive_with_cancellation`. The returned
schedule includes checked request and acknowledgement observations with their
source sequence, task poll, reason and cleanup budget. An empty cancellation
list means the checks ran and found no requests. An absent list on a task-order
report means those checks did not run. Lost witnesses and publications that
overlap native polls are refused even when task-order analysis still succeeds.

For execution alone, `run_native_capture_archive_strict` goes from archive bytes
to the strict driver without constructing the race detector or canonical layers.
Reconstruct the task bodies and external inputs on a fresh Lab first. This
function performs no file I/O and never downgrades missing cancellation evidence
to a task-order replay.

```rust
use asupersync::lab::{LabRuntime, NativeArchiveReplayError, NativeArchiveReplayReport};
use asupersync::lab::runtime::production_strict::StrictProductionReplayLimits;
use asupersync::trace::capture::ScheduleCaptureArchiveLimits;

fn replay_saved(
    lab: &mut LabRuntime,
    bytes: &[u8],
) -> Result<NativeArchiveReplayReport, NativeArchiveReplayError> {
    // The harness already scheduled the reconstructed tasks in spawn order.
    let archive = ScheduleCaptureArchiveLimits::default();
    let execution = StrictProductionReplayLimits::new(4_096, 8, 1_024, 4_096, 8);
    lab.run_native_capture_archive_strict(bytes, archive, execution)
}
```

Archive limits cover decoding and raw evidence. The execution limits above
allow 4,096 projected events including cancellation observations, eight spawns,
1,024 dispatches, 4,096 work units and eight waits per recorded choice.
The receipt records the SHA-256 of the full archive, source workers and events,
and the admitted request and acknowledgement counts. These counts describe the
source even if execution stops early. Check `receipt.passed()` and inspect
`receipt.report.termination` for the actual result. A digest lets you compare
archives but cannot establish their origin.

Decoding, projection and admission errors leave the Lab untouched. A divergence
or exhausted execution budget returns a receipt with dispatch paused. Call
`discard_production_replay` explicitly before ordinary cancellation and drain.
The native escalation fixture in `tests/native_schedule_capture.rs` replays
three requests and two checkpoint acknowledgements and compares the final
reason. The ring fixture checks that an early completion stops sibling polls.
The caller still supplies external inputs and verifies application values.

## Golden Replay-Delta Verification

When the same scenario is expected to remain stable across releases, compare
its golden fixtures instead of only checking pass/fail.

- Build fixtures from deterministic runs (`GoldenTraceFixture::from_events`).
- Compare expected vs actual using `delta_report`.
- Persist the JSON report as CI artifact for triage.
- Emit a triage bundle with a one-command repro string for fast incident handoff.

```rust
use asupersync::trace::TraceEvent;
use asupersync::trace::format::{GoldenTraceConfig, GoldenTraceFixture};

/// Both event lists come from `LabRuntime::trace().snapshot()`.
fn assert_no_drift(config: &GoldenTraceConfig, expected: &[TraceEvent], actual: &[TraceEvent]) {
    let fixture = |events| {
        GoldenTraceFixture::from_events(config.clone(), events, std::iter::empty::<String>())
    };
    let report = fixture(expected).delta_report(&fixture(actual));
    assert!(
        report.is_clean(),
        "golden replay drift detected: {}",
        report.to_json().expect("the report serializes")
    );
}
```

The report classifies drift into `config`, `timing`, `semantic`, and `observability` and
includes per-field mismatch entries (`fingerprint`, `canonical_prefix`,
`event_count`, `oracle_violations`, etc.) for stable machine parsing.

In CI/E2E flows, write both:
- `golden_trace_replay_delta_report.json` (full drift report)
- `golden_trace_replay_delta_triage_bundle.json` (scenario metadata, drift fields, repro command)

---

## Schedule Exploration (Seed Sweep + DPOR)

Asupersync ships a deterministic **schedule explorer** in `src/lab/explorer.rs` to
systematically vary task interleavings and discover concurrency bugs.

Two modes are available:
- **Seed sweep** (`ScheduleExplorer`): run many seeds, classify runs by Foata fingerprints, and track equivalence classes.
- **DPOR-guided** (`DporExplorer`): detect races, generate backtrack points, and explore alternative schedules with sleep-set pruning.

### When to Use

- Use **seed sweep** for quick coverage with minimal configuration.
- Use **DPOR-guided** when you need systematic exploration of race alternatives and coverage metrics.

### Example: Seed Sweep

```rust
use asupersync::lab::LabRuntime;
use asupersync::lab::explorer::{ExplorerConfig, ScheduleExplorer};
use asupersync::runtime::yield_now;
use asupersync::types::Budget;

/// Two tasks whose steps the scheduler can interleave.
fn two_tasks(runtime: &mut LabRuntime) {
    let root = runtime.state.create_root_region(Budget::INFINITE);
    for _ in 0..2 {
        let (task, _handle) = runtime
            .state
            .create_task(root, Budget::INFINITE, async { yield_now().await })
            .expect("spawn a task");
        runtime.scheduler.lock().schedule(task, 0);
    }
    runtime.run_until_quiescent();
}

let mut explorer = ScheduleExplorer::new(ExplorerConfig::new(42, 50));
let report = explorer.explore(two_tasks);

assert!(!report.has_violations());
println!("Unique classes: {}", report.unique_classes);
```

A run that records no event belongs to no class and cannot saturate the
coverage, so `unique_classes` is 0 when the body runs no task.

### Example: DPOR-Guided Exploration

```rust
use asupersync::lab::LabRuntime;
use asupersync::lab::explorer::{DporExplorer, ExplorerConfig};
use asupersync::types::Budget;

fn one_task(runtime: &mut LabRuntime) {
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async {})
        .expect("spawn a task");
    runtime.scheduler.lock().schedule(task, 0);
    runtime.run_until_quiescent();
}

let mut explorer = DporExplorer::new(ExplorerConfig::new(42, 25));
let report = explorer.explore(one_task);
assert!(!report.has_violations());

let coverage = explorer.dpor_coverage();
println!("Total races: {}", coverage.total_races);
println!("Backtrack points: {}", coverage.total_backtrack_points);
```

### Coverage Signals

DPOR coverage metrics include:
- `total_races` and `total_hb_races`
- `total_backtrack_points`, `pruned_backtrack_points`, and `sleep_pruned`
- `estimated_class_trend` for saturation signals

These metrics are deterministic and can be logged alongside the replay artifacts
described below.

### Exporting JSON Reports

Use the JSON export helpers on `ExplorationReport` to write a deterministic,
machine‑readable summary for CI artifacts:

```rust
use asupersync::lab::explorer::ExplorationReport;

/// Writes the summary to a stable artifact path; the directory must exist.
fn save(report: &ExplorationReport) -> std::io::Result<()> {
    report.write_json_summary("target/test-artifacts/dpor_report.json", true)
}
```

The JSON output is intentionally lightweight: it records coverage metrics,
fingerprints, certificate hashes, and stringified violations without embedding
large trace payloads.

## Deterministic Seed Registry + Artifact Schema (bd-30pc)

This section standardizes how seeds are chosen, propagated, logged, and stored in
repro artifacts. The goal is: **given a test_id + seed + inputs, anyone can
reproduce the exact run without guessing**.

### Seed Taxonomy

We use one **primary test seed** and derive all secondary seeds deterministically.

**Primary**
- `test_seed` (u64): The root seed for a test/E2E run.

**Derived (stable)**
- `schedule_seed`: scheduling RNG
- `entropy_seed`: capability RNG (Cx::random_*)
- `fault_seed`: chaos/fault injection
- `fuzz_seed`: property/fuzz generators

**Derivation rule (canonical):**
```text
derived = H(test_seed || purpose_tag || scope_id)
```
Where `H` is a stable 64-bit hash (e.g., SplitMix64 or xxhash64) and
`purpose_tag` is a short ASCII tag (`"schedule"`, `"entropy"`, `"fault"`, `"fuzz"`).

### Seed Selection + Propagation (Required)

1. **Explicit seed wins**: if a test specifies a seed, use it.
2. **Environment override**: tests with `#[lab_test]` or `#[explore_seeds]` take
   `ASUPERSYNC_LAB_TEST_SEED`, and there it wins over the seed in the source. Other
   tests take none: for another seed, change it in the source. A report that does not
   know its test leaves the name open:
   `cargo test <the test that runs cancel.race with seed 0x2A> -- --nocapture`.
3. **Fallback**: a constant seed (e.g., `0x_1234_5678_9abc_def0`) for local runs.

**Logging requirement** (unit + integration + E2E):
- Always log `test_id`, `test_seed`, and all derived seeds used.
- Emit these fields at test start **and** on failure.

### Artifact Schema (Repro Manifest)

Artifacts are emitted **only on failure** unless explicitly enabled. The
artifact root is controlled by `ASUPERSYNC_TEST_ARTIFACTS_DIR` so CI and
local runs can write to stable, deterministic locations.

**Directory layout (current harness):**
```text
$ASUPERSYNC_TEST_ARTIFACTS_DIR/
  {test_id}/
    repro_manifest.json
    event_log.txt
    failed_assertions.json
    trace.async          # optional (if captured)
    inputs.bin           # optional (failing input payload)
  {test_id}_summary.json  # summary for the latest run
```

**Notes:**
- The `test_id` directory is sanitized (non-alphanumeric → `_`).
- The seed is stored in `repro_manifest.json` (future work may add a seed-hash
  subdirectory when bd-30pc lands).

### Artifact Lifecycle (Local + CI)

Artifact storage, retention, redaction, and retrieval are explicit:

- Storage:
  - Failure bundles: `$ASUPERSYNC_TEST_ARTIFACTS_DIR/{test_id}/...`
  - E2E suite artifacts: `target/e2e-results/<suite>/`
  - Orchestrator reports: `target/e2e-results/orchestrator_<timestamp>/`
- Retention defaults:
  - local runs: `ARTIFACT_RETENTION_DAYS_LOCAL=14`
  - CI runs: `ARTIFACT_RETENTION_DAYS_CI=30`
- Redaction policy:
  - `ARTIFACT_REDACTION_MODE=metadata_only` by default
  - accepted values: `metadata_only`, `none`, `strict`
  - CI-allowed values: `metadata_only`, `strict` (`none` is local-only)
  - required redacted fields include: `suite_log`
- Privacy contract source:
  - `.github/security_release_policy.json` (`trace_telemetry_privacy`)
  - schema: `trace-telemetry-privacy-v1`
- Retrieval:
  - rerun one suite: `bash ./scripts/run_all_e2e.sh --suite <suite>`
  - verify matrix + lifecycle contract: `bash ./scripts/run_all_e2e.sh --verify-matrix`

The orchestrator emits a deterministic lifecycle descriptor:
`target/e2e-results/orchestrator_<timestamp>/artifact_lifecycle_policy.json`
containing retention settings, redaction mode, suite artifact roots, and replay commands.

In CI, the D4 matrix gate enforces the privacy policy contract:
- retention must be numeric and <= CI cap
- redaction mode must be in the CI-allowed set
- required redacted fields must be present
- storage roots must match approved artifact path fragments
- suites must keep replay/artifact routing enabled

**`repro_manifest.json` schema (minimum, current):**
```json
{
  "schema_version": 1,
  "seed": 42,
  "scenario_id": "cancel_request_drain_finalize",
  "entropy_seed": 123,
  "config_hash": "sha256:...",
  "trace_fingerprint": "sha256:...",
  "input_digest": "sha256:...",
  "oracle_violations": ["loser_drain"],
  "passed": false,
  "subsystem": "cancel",
  "invariant": "request_drain_finalize",
  "trace_file": "trace.async",
  "input_file": "inputs.bin",
  "env_snapshot": [["ASUPERSYNC_LAB_TEST_SEED","42"]],
  "phases_executed": ["setup","run","assertions"],
  "failure_reason": "cancelled completions count mismatch"
}
```

### Replay Workflow (Required)

1. Load `repro_manifest.json`.
2. Verify `schema_version` and `config_hash`.
3. Re-run with the same seed and same inputs (or load `trace.async` directly).
   For a scenario file, a failed `asupersync lab run` or `frankenlab run` prints
   the command for that after `Repeat:`. Its JSON report has it as `repro_command`.
4. If divergence happens, emit a **divergence artifact** with the first mismatched event.

## WASM Incident Forensics Playbook (asupersync-umelq.12.5)

This section defines the canonical browser-incident triage workflow and the
minimum evidence required before closure.

### Operator Workflow

1. `intake`: classify symptom and severity (`sev1|sev2|sev3`), assign incident
   owner, and attach initial artifact pointer.
2. `replay`: run deterministic replay with pinned seed and scenario.
3. `diagnose`: compare expected/observed replay outputs and capture divergence
   or confidence evidence.
4. `contain`: apply mitigation (fallback, rollback, or channel hold) and
   document the exact command path used.
5. `closure`: verify replay is reproducible, evidence is complete, and handoff
   notes include next actions.

### Canonical Commands

```bash
# 1) Deterministic replay drill (writes summary + repro bundle artifacts)
TEST_SEED=4242 bash ./scripts/test_wasm_incident_forensics_e2e.sh

# 1b) Contract-only fallback (when remote compile fleet is saturated)
INCIDENT_FORENSICS_DRY_RUN=1 TEST_SEED=4242 bash ./scripts/test_wasm_incident_forensics_e2e.sh

# 2) Single-suite orchestration path (for matrix + replay command routing)
bash ./scripts/run_all_e2e.sh --suite wasm-incident-forensics

# 3) Playbook/docs contract check (fails on command or artifact drift)
python3 ./scripts/check_incident_forensics_playbook.py

# 4) Direct replay command template (always offload cargo-heavy execution)
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_docs cargo run --quiet --features cli --bin asupersync -- --format json --color never \
  lab replay examples/scenarios/smoke_happy_path.yaml \
  --seed 4242 \
  --artifact-pointer artifacts/replay/wasm-incident-smoke-4242.json \
  --artifact-output target/e2e-results/wasm_incident_forensics/replay_report.json \
  --window-start 1 \
  --window-events 10
```

### Required Evidence Bundle

- `target/e2e-results/wasm_incident_forensics/artifacts_<timestamp>/summary.json`
- `target/e2e-results/wasm_incident_forensics/artifacts_<timestamp>/incident_summary.json`
- `target/e2e-results/wasm_incident_forensics/artifacts_<timestamp>/incident_events.ndjson`
- `target/e2e-results/wasm_incident_forensics/artifacts_<timestamp>/repro_bundle.json`
- replay output payload (`replay_run1.json`, `replay_run2.json`) and
  expected-failure probe log (`expected_failure.log`)

### Handoff Contract

| Role | Required handoff fields |
|------|-------------------------|
| Incident owner | `incident_id`, `severity`, `seed`, `repro_command`, `artifact_dir` |
| Runtime responder | mitigation action, containment status, fallback mode, ETA |
| Verification reviewer | deterministic replay status, divergence status, closure recommendation |

### Failure Triage + Repro Pipeline (bd-1ex7)

This is the standard failure triage pipeline used across unit, integration,
and E2E tests. It defines the minimum information needed to reproduce any
failure without guesswork.

**Failure summary (required):**
- Emit a structured log entry with `test_id`, `seed`, `subsystem`, `invariant`,
  and a human-readable `reason`.
- Use `TestContext::log_failure` so failures show up as:
  `TEST FAILURE — reproduce with seed 0x{SEED}` plus structured fields.

**Artifacts (required on failure when `ASUPERSYNC_TEST_ARTIFACTS_DIR` is set):**
- `event_log.txt` (high-signal event timeline)
- `failed_assertions.json` (all failed assertions)
- `repro_manifest.json` (canonical repro manifest)
- `trace.async` (if replay recording enabled)
- `inputs.bin` (if the failure depends on input bytes)

**Fast local repro workflow:**
1. Read `seed`, `scenario_id` and `replay_command` from `repro_manifest.json`.
2. Re-run the test through `rch`. One with `#[lab_test]` takes the seed from the
   variable. Any other has it in its source, and the variable changes nothing there:
   `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_repro ASUPERSYNC_LAB_TEST_SEED=<seed> ASUPERSYNC_TEST_ARTIFACTS_DIR=target/test-artifacts cargo test <test_id> -- --nocapture`
3. Inspect trace artifacts (if present):
   `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_repro cargo run --features cli --bin asupersync -- trace info <trace.async>`
4. If two traces differ, use:
   `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_repro cargo run --features cli --bin asupersync -- trace diff <trace_a> <trace_b>`

### Deterministic Logging Rules (Reference)

- Avoid wall-clock timestamps; use lab time or event indices.
- All logs must include `test_id`, `seed`, `subsystem`, `phase`, and `outcome`.
- For multi-phase protocols, log phase transitions explicitly.

### When to Use Replay Debugging

| Scenario | Use Replay? |
|----------|------------|
| Intermittent test failure | **Yes** - Record the failing run, replay to investigate |
| Race condition | **Yes** - Replay lets you step through the race |
| Cancellation misbehavior | **Yes** - See what each task did after the request |
| Timer interaction bugs | **Yes** - See at which virtual time each task ran |
| Performance investigation | Maybe - Traces add overhead; use for correctness first |
| Production debugging | **Yes, with capture** - `RuntimeBuilder::capture_schedules(true)` records the order in which a native run polled its tasks, and the lab can run that order again with reconstructed tasks (see [Production schedule projection](#production-schedule-projection-what-a-production-trace-can-re-drive)). Without it, `Runtime::trace_snapshot()` exports the ring buffer (default 4096 events) for offline analysis only: canonicalization, happens-before, race detection. |

---

## Getting Started

### Recording a Test Execution

Enable replay recording when creating the Lab runtime:

```rust
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::types::Budget;

let config = LabConfig::new(42).with_default_replay_recording();
let mut runtime = LabRuntime::new(config);
let root = runtime.state.create_root_region(Budget::INFINITE);

// Create the root task, then put it on the scheduler.
let (task, mut handle) = runtime
    .state
    .create_task(root, Budget::INFINITE, async {
        // The code under test.
        7
    })
    .expect("spawn the root task");
runtime.scheduler.lock().schedule(task, 0);
runtime.run_until_quiescent();

assert_eq!(handle.try_join().expect("the task ended well"), Some(7));
let trace = runtime.finish_replay_trace().expect("recording was enabled");
assert_eq!(trace.metadata.seed, 42);
assert!(!trace.is_empty());
```

The lab records these events:

| Event | Recorded when |
|---|---|
| `RngSeed`, `RngValue` | the run starts; the scheduler draws a random value (once per step) |
| `TaskScheduled`, `TaskYielded`, `TaskCompleted` | a task is polled; the poll returned `Pending`; the task ended |
| `TimeAdvanced` | the virtual clock moved |
| `IoReady` | a source of the lab reactor became ready |
| `ChaosInjection` | the lab injected a fault |

`ReplayEvent` has more variants, for example for timers, wakers and regions. A
lab run does not write them. Cancellation requests and region events are in the
event buffer, `runtime.trace().snapshot()`.

For more control over what gets recorded:

```rust
use asupersync::lab::LabConfig;
use asupersync::trace::RecorderConfig;

// Custom recorder configuration
let recorder_config = RecorderConfig::enabled()
    .with_capacity(10_000) // Reserve room for 10,000 events up front
    .with_rng(false); // Leave out the random values, one per scheduler step

let config = LabConfig::new(42).with_replay_recording(recorder_config);
assert!(config.has_replay_recording());
```

### Saving the Trace

After execution, extract and save the trace:

```rust
use asupersync::lab::LabRuntime;
use asupersync::trace::{TraceFileError, write_trace};

/// `runtime` was created with replay recording and has finished its run.
fn save_trace(runtime: &mut LabRuntime) -> Result<(), TraceFileError> {
    let trace = runtime.take_replay_trace().expect("recording was enabled");
    write_trace("failing_test.trace", &trace.metadata, &trace.events)?;
    println!("Saved {} events to failing_test.trace", trace.len());
    Ok(())
}
```

### Loading and Replaying

Load a saved trace and create a replayer:

```rust
use asupersync::trace::{ReplayTrace, TraceFileError, TraceReplayer, read_trace};

fn load_replayer(path: &str) -> Result<TraceReplayer, TraceFileError> {
    let (metadata, events) = read_trace(path)?;
    println!("Loaded trace with seed: {}", metadata.seed);
    println!("Event count: {}", events.len());

    let mut trace = ReplayTrace::new(metadata);
    trace.events = events;
    Ok(TraceReplayer::new(trace))
}
```

### Basic Debugging Workflow

The typical workflow:

1. **Record**: Run your test with recording enabled
2. **Save**: If it fails, save the trace
3. **Load**: Load the trace in a debugging session
4. **Step**: Walk through events to find the bug
5. **Fix**: Make your change
6. **Verify**: Run the test again with the same seed, and compare its events with the trace

```rust
use asupersync::trace::TraceReplayer;

/// Prints every event with its position.
fn walk(replayer: &mut TraceReplayer) {
    loop {
        let index = replayer.current_index();
        let Some(event) = replayer.next() else { break };
        println!("[{index}] {event:?}");

        // Your analysis here...
    }
    assert!(replayer.is_completed());
}
```

`next()` lends you the event from the replayer. Read the position before the
call, as above, or clone the event.

---

## Advanced Usage

### Stepping Through Execution

`next()` always advances by one event. Look at the ones that matter to you:

```rust
use asupersync::trace::{ReplayEvent, TraceReplayer};

fn explain(replayer: &mut TraceReplayer) {
    while let Some(event) = replayer.next() {
        match event {
            ReplayEvent::TaskScheduled { task, at_tick } => {
                println!("Tick {at_tick}: task {task:?} scheduled");
            }
            ReplayEvent::TaskCompleted { task, outcome } => {
                println!("Task {task:?} completed with outcome {outcome}");
            }
            ReplayEvent::ChaosInjection { kind, task, data } => {
                println!("Chaos: kind={kind} task={task:?} data={data}");
            }
            _ => {}
        }
    }
}
```

`outcome` is the severity of the result: 0 = Ok, 1 = Err, 2 = Cancelled, 3 = Panicked.

### Setting Breakpoints

Run until a specific point. `run()` stops at the breakpoint or at the end of the
trace, and returns how many events it passed:

```rust
use asupersync::trace::{
    Breakpoint, CompactTaskId, ReplayError, ReplayEvent, ReplayMode, ReplayTrace, TraceMetadata,
    TraceReplayer,
};

fn main() -> Result<(), ReplayError> {
    let (first, second) = (CompactTaskId(1), CompactTaskId(2));
    let mut trace = ReplayTrace::new(TraceMetadata::new(42));
    trace.push(ReplayEvent::TaskScheduled {
        task: first,
        at_tick: 1,
    });
    trace.push(ReplayEvent::TaskYielded { task: first });
    trace.push(ReplayEvent::TaskScheduled {
        task: second,
        at_tick: 2,
    });
    trace.push(ReplayEvent::TaskScheduled {
        task: first,
        at_tick: 3,
    });
    let mut replayer = TraceReplayer::new(trace);

    // Until tick 2 or later is scheduled
    replayer.set_mode(ReplayMode::RunTo(Breakpoint::Tick(2)));
    assert_eq!(replayer.run()?, 3);
    assert!(replayer.at_breakpoint());

    // Until a specific task is scheduled. Outside of examples, take the id from
    // an event of the trace, or from `CompactTaskId::from(task_id)`.
    replayer.reset();
    replayer.set_mode(ReplayMode::RunTo(Breakpoint::Task(second)));
    assert_eq!(replayer.run()?, 3);

    // Until the event with index 1 has been replayed
    replayer.reset();
    replayer.set_mode(ReplayMode::RunTo(Breakpoint::EventIndex(1)));
    assert_eq!(replayer.run()?, 2);
    Ok(())
}
```

### Inspecting State at Each Step

Combine replay with state inspection:

```rust
use asupersync::trace::{ReplayEvent, TraceReplayer};
use std::collections::BTreeMap;

/// The last thing that each task did, by the raw id of the task.
fn last_states(replayer: &mut TraceReplayer) -> BTreeMap<u64, &'static str> {
    let mut states = BTreeMap::new();
    while let Some(event) = replayer.next() {
        match event {
            ReplayEvent::TaskScheduled { task, .. } => states.insert(task.0, "scheduled"),
            ReplayEvent::TaskYielded { task } => states.insert(task.0, "yielded"),
            ReplayEvent::TaskCompleted { task, .. } => states.insert(task.0, "completed"),
            _ => None,
        };
    }
    states
}
```

### Handling Divergence Errors

If you change the code and run it again with the same seed, the execution may
diverge from the trace. Compare the new events with the old ones:

```rust
use asupersync::trace::{ReplayError, ReplayEvent, ReplayTrace, TraceMetadata, TraceReplayer};

let mut recorded = ReplayTrace::new(TraceMetadata::new(42));
recorded.push(ReplayEvent::RngSeed { seed: 42 });
recorded.push(ReplayEvent::TimeAdvanced { from_nanos: 0, to_nanos: 100 });

let new_run = [
    ReplayEvent::RngSeed { seed: 42 },
    ReplayEvent::TimeAdvanced { from_nanos: 0, to_nanos: 200 },
];

let mut replayer = TraceReplayer::new(recorded);
let mut first_difference = None;
for actual in &new_run {
    if let Err(ReplayError::Divergence(divergence)) = replayer.verify_and_advance(actual) {
        println!("Divergence at event {}", divergence.index);
        println!("Expected: {:?}", divergence.expected);
        println!("Actual:   {:?}", divergence.actual);
        println!("Context:  {}", divergence.context);
        first_difference = Some(divergence.index);
        break;
    }
}
// This tells you where your change altered the behavior.
assert_eq!(first_difference, Some(1));
```

`verify(actual)` makes the same comparison without advancing. If the new run has
more events than the trace, the divergence has `expected: None`.

### Divergence Diagnostics Protocol (spec)

When a replay diverges, the diagnostics should pinpoint **where** and **why**
with minimal noise. The engine should emit a structured report that includes:

- First divergence index (event number).
- Expected vs actual event (compact form, redacted payloads if large).
- Schedule certificate prefix hash (determinism witness).
- Trace equivalence fingerprint at the divergence point.
- Minimal context window (last N events + next M expected events).
- Involved task/region IDs and scheduler lane.

#### Certificate-based divergence (recommended)

The runtime already maintains a schedule certificate (hash of scheduling
decisions). A replay should recompute this certificate and compare at every
step. If the certificate diverges before the event stream diverges, report that
earlier certificate mismatch to avoid chasing the wrong symptom.

Conceptual report:

```text
DivergenceReport = {
  index: u64,
  expected: EventSummary,
  actual: EventSummary,
  schedule_cert_expected: Hash,
  schedule_cert_actual: Hash,
  trace_fingerprint: Hash,
  lane: DispatchLane,
  task_id: TaskId,
  region_id: RegionId,
  context: [EventSummary; N]
}
```

#### Minimal context payloads

To keep diagnostics lightweight:
- Event summaries include IDs, kinds, and hashes, but avoid large buffers.
- Context window is capped (e.g., last 16 events).
- Divergence payloads are deterministic and stable across replays.

#### Replay workflow with diagnostics

1. Recompute schedule certificate hash per step.
2. Compare expected vs actual event, plus certificate hashes.
3. On first mismatch, emit `DivergenceReport` and stop.
4. If replay finishes but certificates differ, emit a certificate-only mismatch.

---

## Real-World Examples

### Example 1: Race Condition

**Problem**: A test fails now and then with "message received out of order." Two
tasks write to one list, and nothing decides who comes first.

Try seeds until one of them shows the failure. That seed reproduces it from now on:

```rust
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::trace::{CompactTaskId, ReplayEvent, ReplayTrace};
use asupersync::types::Budget;
use std::sync::{Arc, Mutex};

/// Runs both senders under one seed: the messages, the trace, and the id of the second sender.
fn run(seed: u64) -> (Vec<&'static str>, ReplayTrace, CompactTaskId) {
    let config = LabConfig::new(seed).with_default_replay_recording();
    let mut runtime = LabRuntime::new(config);
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let log = Arc::new(Mutex::new(Vec::new()));

    let mut senders = Vec::new();
    for message in ["first", "second"] {
        let log = Arc::clone(&log);
        let (task, _handle) = runtime
            .state
            .create_task(root, Budget::INFINITE, async move {
                log.lock().expect("no sender panicked").push(message);
            })
            .expect("spawn a sender");
        runtime.scheduler.lock().schedule(task, 0);
        senders.push(task);
    }
    runtime.run_until_quiescent();

    let trace = runtime.finish_replay_trace().expect("recording was enabled");
    let messages = log.lock().expect("no sender panicked").clone();
    (messages, trace, CompactTaskId::from(senders[1]))
}

let (seed, trace, second) = (0..100)
    .find_map(|seed| {
        let (messages, trace, second) = run(seed);
        (messages == ["second", "first"]).then_some((seed, trace, second))
    })
    .expect("one of 100 seeds runs the second sender first");
println!("Messages out of order with seed {seed}");

// The trace shows the decision: which task did the scheduler poll first?
let polled_first = trace.iter().find_map(|event| match event {
    ReplayEvent::TaskScheduled { task, .. } => Some(*task),
    _ => None,
});
assert_eq!(polled_first, Some(second));
```

The fix is an order that the program states itself, for example one sender, or a
second sender that waits for the first.

### Example 2: Cancellation Bug

**Problem**: A worker publishes its result after a waiting period of ten seconds.
Somebody cancels it before that, and it publishes anyway.

```rust
use asupersync::Cx;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::time::{sleep, sleep_cx};
use asupersync::trace::{ReplayEvent, ReplayTrace};
use asupersync::types::{Budget, CancelReason};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const WAITING_PERIOD: Duration = Duration::from_secs(10);

/// Cancels the worker while it waits. Did it publish, and what did the lab record?
fn cancel_while_waiting(repaired: bool) -> (bool, ReplayTrace) {
    let config = LabConfig::new(42).with_default_replay_recording();
    let mut runtime = LabRuntime::new(config);
    let root = runtime.state.create_root_region(Budget::INFINITE);

    let published = Arc::new(AtomicBool::new(false));
    let output = Arc::clone(&published);
    let (task, handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("a lab task has a context");
            if repaired {
                if sleep_cx(&cx, WAITING_PERIOD).await.is_err() {
                    return; // cancelled: nothing to publish
                }
            } else {
                sleep(cx.now(), WAITING_PERIOD).await; // the bug
            }
            output.store(true, Ordering::SeqCst);
        })
        .expect("spawn the worker");
    runtime.scheduler.lock().schedule(task, 0);

    runtime.run_until_idle(); // the worker is parked in its wait
    assert!(!handle.is_finished());
    handle.abort_with_reason(CancelReason::user("no longer wanted"));
    runtime.run_until_quiescent();

    let trace = runtime.finish_replay_trace().expect("recording was enabled");
    (published.load(Ordering::SeqCst), trace)
}

let (published, trace) = cancel_while_waiting(false);
assert!(published, "this is the bug");

// The worker ended, but the trace has no jump of the clock: it never waited ten seconds.
let ended = |event: &ReplayEvent| matches!(event, ReplayEvent::TaskCompleted { .. });
let waited = |event: &ReplayEvent| matches!(event, ReplayEvent::TimeAdvanced { .. });
assert!(trace.iter().any(ended));
assert!(!trace.iter().any(waited));

let (published, _) = cancel_while_waiting(true);
assert!(!published);
```

`sleep` ends early when its task is cancelled. It returns `()` in both cases, so
the next line runs as if the time had passed. `sleep_cx` returns an error instead.
Code that keeps using `sleep` can ask `cx.checkpoint()` afterwards.

### Example 3: Timer Interaction

**Problem**: Two retries end in an order that nobody expected.

The recording has no timer events. It has the jumps of the clock and the tasks
that ran after each of them, which answers the question:

```rust
use asupersync::Cx;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::time::sleep;
use asupersync::trace::{CompactTaskId, ReplayEvent};
use asupersync::types::Budget;
use std::time::Duration;

let config = LabConfig::new(42)
    .with_auto_advance() // jump to the next timer when no task can run
    .with_default_replay_recording();
let mut runtime = LabRuntime::new(config);
let root = runtime.state.create_root_region(Budget::INFINITE);

let mut names = Vec::new();
for (name, delay) in [("slow", 300), ("fast", 100)] {
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("a lab task has a context");
            sleep(cx.now(), Duration::from_millis(delay)).await;
        })
        .expect("spawn a retry");
    runtime.scheduler.lock().schedule(task, 0);
    names.push((CompactTaskId::from(task), name));
}
runtime.run_until_quiescent();
let trace = runtime.finish_replay_trace().expect("recording was enabled");

// The virtual time, in milliseconds, at which each task ended
let mut now = 0;
let mut ended = Vec::new();
for event in trace.iter() {
    match event {
        ReplayEvent::TimeAdvanced { to_nanos, .. } => now = to_nanos / 1_000_000,
        ReplayEvent::TaskCompleted { task, .. } => {
            let (_, name) = names.iter().find(|(id, _)| id == task).expect("a known task");
            ended.push((now, *name));
        }
        _ => {}
    }
}
assert_eq!(ended, [(100, "fast"), (300, "slow")]);
```

---

## Best Practices

### Keep Traces Small

Large traces are slow to save and load. Filter what you record:

```rust
use asupersync::trace::RecorderConfig;

// The random values are the largest part of most traces: one per scheduler step
let config = RecorderConfig::enabled().with_rng(false);
assert!(!config.record_rng);
```

### Version Control Trace Files

Save trace files for known regressions:

```text
tests/
  traces/
    issue_123_race_condition.trace
    issue_456_cancellation_leak.trace
```

Then add regression tests that load the saved trace and run the analysis
that caught the bug. The ring buffer of a native runtime can be analyzed the same
way (see `tests/runtime_trace_export_e2e.rs` for the export path end to end):

```rust
use asupersync::runtime::RuntimeBuilder;
use asupersync::trace::{RaceDetector, normalize_trace_default};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Export the ring buffer (default 4096 events) after the suspicious run.
    // `TraceEvent` implements serde's traits, so you can save the events for later.
    let runtime = RuntimeBuilder::multi_thread().build()?;
    runtime.block_on(async { /* the suspicious workload */ });
    let events = runtime.trace_snapshot();

    // Offline: canonicalize, and look for conflicts in the exported trace.
    let (canonical, _geodesic) = normalize_trace_default(&events);
    assert_eq!(canonical.len(), events.len());
    for race in RaceDetector::from_trace(&canonical).races() {
        println!("{race:?}");
    }
    Ok(())
}
```

The detector reports pairs of conflicting events without a recorded order between
them. An empty list does not prove that the program has no race.

### Combine with Tracing

With the feature `tracing-integration`, the lab reports its steps through the
`tracing` crate as well. Before the run, install a subscriber that lets the level
`TRACE` through, for example
`tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).init()`. Both crates
are dependencies of your own.

The messages name the same task ids as the events of the recording.

---

## Troubleshooting

### No trace after the run

Take the trace before you drop the runtime. It keeps the events in memory only:

```rust
use asupersync::lab::{LabConfig, LabRuntime};

let trace = {
    let mut runtime = LabRuntime::new(LabConfig::new(42).with_default_replay_recording());
    runtime.run_until_quiescent();
    runtime.finish_replay_trace() // without this line, the events go with the runtime
};
assert!(trace.is_some());
```

`finish_replay_trace()` returns `None` when the configuration has no replay
recording.

### "schema version mismatch" or "unsupported file version"

The file was written by a version of asupersync with another trace format:

```rust
use asupersync::trace::{TraceFileError, read_trace};

fn explain(path: &str) {
    match read_trace(path) {
        Ok((metadata, events)) => println!("seed {}, {} events", metadata.seed, events.len()),
        Err(
            error @ (TraceFileError::SchemaMismatch { .. }
            | TraceFileError::UnsupportedVersion { .. }),
        ) => println!("{error}: record the trace again, or use the version that wrote it"),
        Err(error) => println!("not a readable trace: {error}"),
    }
}
```

### "Divergence at event 0"

The new run used another seed or another configuration. Take the seed from the trace:

```rust
use asupersync::lab::LabConfig;
use asupersync::trace::{TraceFileError, read_trace};

fn config_of(path: &str) -> Result<LabConfig, TraceFileError> {
    let (metadata, _events) = read_trace(path)?;
    Ok(LabConfig::new(metadata.seed).with_default_replay_recording())
}
```

### "Events seem wrong"

Look at the first events as they were recorded:

```rust
use asupersync::trace::ReplayTrace;

fn print_start(trace: &ReplayTrace) {
    for (index, event) in trace.iter().enumerate().take(50) {
        println!("[{index:4}] {event:?}");
    }
}
```

### Large trace files

Traces grow linearly with execution length. `with_capacity` only reserves memory.
For a limit, set the maximum number of events and say what happens when it is reached:

```rust
use asupersync::trace::{LimitAction, RecorderConfig};

// Stop recording after 100,000 events; the beginning of the run is kept
let first = RecorderConfig::enabled().with_max_events(Some(100_000));

// Keep the newest events instead: what happened shortly before the failure
let last = RecorderConfig::enabled()
    .with_max_events(Some(100_000))
    .on_limit(LimitAction::DropOldest);
```

`LabRuntime::finish_replay_recording()` returns the trace together with the number
of lost events. `TraceReplayer::from_recording` refuses a recording that lost any.

---

## API Reference

### RecorderConfig

```text
pub struct RecorderConfig {
    pub enabled: bool,           // Primary switch
    pub initial_capacity: usize, // Pre-allocated event buffer
    pub record_rng: bool,        // Include RNG values
    pub record_wakers: bool,     // Include waker events (a lab run writes none)
    pub max_events: Option<u64>, // No limit by default
    pub max_memory: usize,       // 100 MB by default
    pub max_file_size: u64,      // Not enforced by the recorder
    pub on_limit: LimitAction,   // StopRecording by default
}

impl RecorderConfig {
    pub fn enabled() -> Self;           // Recording on, all features
    pub fn disabled() -> Self;          // Recording off
    pub const fn with_capacity(self, capacity: usize) -> Self;
    pub const fn with_rng(self, record: bool) -> Self;
    pub const fn with_wakers(self, record: bool) -> Self;
    pub const fn with_max_events(self, max_events: Option<u64>) -> Self;
    pub const fn with_max_memory(self, max_memory: usize) -> Self;
    pub const fn with_max_file_size(self, max_file_size: u64) -> Self;
    pub fn on_limit(self, action: LimitAction) -> Self;
}
```

### TraceReplayer

```text
pub struct TraceReplayer {
    // ...
}

impl TraceReplayer {
    pub fn new(trace: ReplayTrace) -> Self;
    pub fn from_recording(recording: TraceRecording) -> Result<Self, TraceRecordingError>;
    pub fn metadata(&self) -> &TraceMetadata;
    pub fn event_count(&self) -> usize;
    pub fn current_index(&self) -> usize;
    pub fn is_completed(&self) -> bool;
    pub fn at_breakpoint(&self) -> bool;

    pub fn set_mode(&mut self, mode: ReplayMode);
    pub fn mode(&self) -> &ReplayMode;

    pub fn peek(&self) -> Option<&ReplayEvent>;
    pub fn next(&mut self) -> Option<&ReplayEvent>;
    pub fn run(&mut self) -> Result<usize, ReplayError>;
    pub fn reset(&mut self);
    pub fn seek(&mut self, index: usize) -> Result<(), ReplayError>;

    pub fn verify(&self, actual: &ReplayEvent) -> Result<(), DivergenceError>;
    pub fn verify_and_advance(&mut self, actual: &ReplayEvent) -> Result<(), ReplayError>;
}
```

### ReplayMode and Breakpoint

```text
pub enum ReplayMode {
    Run,                    // Run to completion
    Step,                   // Stop after each event
    RunTo(Breakpoint),      // Run until breakpoint hit
}

pub enum Breakpoint {
    Tick(u64),              // Stop when a task is scheduled at this tick or later
    Task(CompactTaskId),    // Stop when this task is scheduled
    EventIndex(usize),      // Stop after the event with this index
}
```

### TraceWriter / TraceReader

```rust
use asupersync::trace::{ReplayTrace, TraceFileError, TraceReader, TraceWriter};

/// The same as `write_trace`, event by event.
fn write(trace: &ReplayTrace) -> Result<(), TraceFileError> {
    let mut writer = TraceWriter::create("trace.bin")?;
    writer.write_metadata(&trace.metadata)?;
    for event in &trace.events {
        writer.write_event(event)?;
    }
    writer.finish()
}

fn read_all_events() -> Result<(), TraceFileError> {
    let reader = TraceReader::open("trace.bin")?;
    println!("container version {}", reader.file_version());
    println!("seed {}", reader.metadata().seed);
    println!("{} events", reader.load_all()?.len());
    Ok(())
}

/// For large traces: one event in memory at a time.
fn stream_events() -> Result<(), TraceFileError> {
    for event in TraceReader::open("trace.bin")?.events() {
        println!("{:?}", event?);
    }
    Ok(())
}
```

Current writers emit checksummed container version 3. Readers accept supported
legacy v1/v2 containers, but embedded replay metadata must still use the exact
supported replay schema. Unknown versions, records, checksum mismatches, and
truncation fail closed.

Use a distinct destination to migrate a legacy container while retaining the
source as a rollback anchor:

```text
asupersync trace migrate legacy-v2.trace current-v3.trace
```

The destination must not exist and the source must be v1 or v2. For damaged
input, `recover_trace_prefix(path, max_events)` returns only the contiguous
decoded prefix plus an explicit `Complete`, `Partial`, or `LimitReached`
status. Recovery never skips a corrupt event and does not convert a partial
trace into deterministic replay proof. For v3, only `Complete` authenticates
the whole event stream; partial and limit-reached receipts are decoded prefixes,
not checksum admission.

The CLI exposes this recovery path with a required event-count bound:

```text
asupersync --format json trace recover crashed.trace --max-events 10000 --output recovered-prefix.json
```

The command preserves the source and creates the JSON destination only if it
does not already exist. The report includes the recovered events, metadata,
counts, and exact stopping status. It writes one report to stdout; diagnostics
go to stderr. `Partial` and `LimitReached` exit with code **5**, including an
unfinished writer whose available frames all decode. `Complete` exits with code
**0**, but legacy v1/v2 recovery still reports `event_stream_verified: false`.
Every report has `replay_executed: false`: recovery extracts evidence and does
not execute or certify a deterministic replay. The event-count bound and the
existing per-frame/chunk limits apply; there is no cumulative decoded-byte
budget. `--max-events 0` inspects the header without recovering any events.

### ReplayEvent Variants

A lab run writes only the events in the table of
[Recording a Test Execution](#recording-a-test-execution). `TaskSpawned` and the
timer events also occur in a trace that was projected from a native capture.

```text
pub enum ReplayEvent {
    // Task lifecycle
    TaskScheduled { task: CompactTaskId, at_tick: u64 },
    TaskYielded { task: CompactTaskId },
    TaskCompleted { task: CompactTaskId, outcome: u8 },
    TaskSpawned { task: CompactTaskId, region: CompactRegionId, at_tick: u64 },

    // Time
    TimeAdvanced { from_nanos: u64, to_nanos: u64 },
    TimerCreated { timer_id: u64, deadline_nanos: u64 },
    TimerFired { timer_id: u64 },
    TimerCancelled { timer_id: u64 },

    // I/O
    IoReady { token: u64, readiness: u8 },
    IoResult { token: u64, bytes: i64 },
    IoError { token: u64, kind: u8 },

    // RNG
    RngSeed { seed: u64 },
    RngValue { value: u64 },

    // Chaos
    ChaosInjection { kind: u8, task: Option<CompactTaskId>, data: u64 },

    // Regions
    RegionCreated { region: CompactRegionId, parent: Option<CompactRegionId>, at_tick: u64 },
    RegionClosed { region: CompactRegionId, outcome: u8 },
    RegionCancelled { region: CompactRegionId, cancel_kind: u8 },

    // Wakers
    WakerWake { task: CompactTaskId },
    WakerBatchWake { count: u32 },
    // ... and `Checkpoint`
}
```

---

## See Also

- [Lab Runtime Configuration](../README.md#lab-runtime-configuration) - How to configure the Lab runtime
- [Troubleshooting](../README.md#troubleshooting) - Common issues and solutions
- [Formal Semantics](../asupersync_v4_formal_semantics.md) - The math behind determinism
