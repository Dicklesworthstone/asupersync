# Deterministic Replay Debugging

This guide explains how to use asupersync's deterministic replay debugging to diagnose async bugs. This capability is unique to asupersync's design and transforms debugging concurrent code from "add print statements and pray" to "record once, replay anywhere."

## Conceptual Overview

### What is Deterministic Replay?

Deterministic replay captures every decision point during program execution and allows you to replay that exact execution later. For concurrent programs, this includes:

- **Scheduling decisions**: Which task runs when
- **Time advancement**: Virtual time progression
- **RNG values**: Randomness consumed by the runtime
- **I/O results**: What data was read/written
- **Chaos injections**: Any fault injection events

When you replay a trace, the runtime makes the same decisions in the same order, producing identical behavior.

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

Auto-crashpacks produced by `#[lab_test]` and `#[explore_seeds]` record the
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
let runtime = asupersync::runtime::RuntimeBuilder::new()
    .capture_schedules(true)
    .build()?;
// Run and await the workload. Observe task retirement before taking a complete snapshot.
let capture = runtime.schedule_capture_snapshot().expect("capture enabled");
let schedule = capture.production_schedule()?;
for (spawn_ordinal, tick) in schedule.steps() {
    // the recorded interleaving: which task (by birth order) was polled, when
}
let replay_trace = schedule.into_trace(); // feeds trace::replayer::TraceReplayer
```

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
use asupersync::trace::capture::ScheduleCaptureArchiveLimits;

// Enable capture_schedules(true), run the workload, and observe task retirement.
let capture = runtime.schedule_capture_snapshot().expect("capture enabled");
let limits = NativeTraceAnalysisLimits::default();
let report = LabRuntime::analyze_native_capture(&capture, limits)?;
let normalized = report.canonical_trace().flatten();
let fingerprint = report.fingerprint();
for conflict in report.races() {
    let earlier = &report.source_events()[conflict.race.earlier];
    let later = &report.source_events()[conflict.race.later];
    // Inspect these exact source observations and the report's causal evidence.
}

// Persist the complete evidence using the existing bounded capture archive.
let archive_limits = ScheduleCaptureArchiveLimits::default();
let archive = capture.to_bytes(archive_limits)?;
let reopened = LabRuntime::analyze_native_capture_archive(
    archive.as_bytes(),
    archive_limits,
    limits,
)?;
assert_eq!(reopened.source_events(), report.source_events());
assert_eq!(reopened.fingerprint(), fingerprint);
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
use asupersync::trace::format::{GoldenTraceConfig, GoldenTraceFixture};

let expected = GoldenTraceFixture::from_events(cfg.clone(), &expected_events, std::iter::empty::<String>());
let actual = GoldenTraceFixture::from_events(cfg, &actual_events, std::iter::empty::<String>());
let report = expected.delta_report(&actual);

assert!(report.is_clean(), "golden replay drift detected: {}", report.to_json()?);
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
use asupersync::lab::explorer::{ExplorerConfig, ScheduleExplorer};

let mut explorer = ScheduleExplorer::new(ExplorerConfig::new(42, 50));
let report = explorer.explore(|runtime| {
    // setup tasks, then run
    runtime.run_until_quiescent();
});

assert!(!report.has_violations());
println!("Unique classes: {}", report.unique_classes);
```

A run that records no event belongs to no class and cannot saturate the
coverage, so `unique_classes` is 0 when the body runs no task.

### Example: DPOR-Guided Exploration

```rust
use asupersync::lab::explorer::{DporExplorer, ExplorerConfig};

let mut explorer = DporExplorer::new(ExplorerConfig::new(42, 25));
let report = explorer.explore(|runtime| {
    runtime.run_until_quiescent();
});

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
// After exploration:
let report = explorer.explore(|runtime| {
    runtime.run_until_quiescent();
});

// Write to a stable artifact path
report.write_json_summary("target/test-artifacts/dpor_report.json", true)?;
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
```
derived = H(test_seed || purpose_tag || scope_id)
```
Where `H` is a stable 64-bit hash (e.g., SplitMix64 or xxhash64) and
`purpose_tag` is a short ASCII tag (`"schedule"`, `"entropy"`, `"fault"`, `"fuzz"`).

### Seed Selection + Propagation (Required)

1. **Explicit seed wins**: if a test specifies a seed, use it.
2. **Environment override**: `ASUPERSYNC_SEED` (preferred) or `CI_SEED`.
3. **Fallback**: a constant seed (e.g., `0x_1234_5678_9abc_def0`) for local runs.

**Logging requirement** (unit + integration + E2E):
- Always log `test_id`, `test_seed`, and all derived seeds used.
- Emit these fields at test start **and** on failure.

### Artifact Schema (Repro Manifest)

Artifacts are emitted **only on failure** unless explicitly enabled. The
artifact root is controlled by `ASUPERSYNC_TEST_ARTIFACTS_DIR` so CI and
local runs can write to stable, deterministic locations.

**Directory layout (current harness):**
```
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
  "env_snapshot": [["ASUPERSYNC_SEED","42"]],
  "phases_executed": ["setup","run","assertions"],
  "failure_reason": "cancelled completions count mismatch"
}
```

### Replay Workflow (Required)

1. Load `repro_manifest.json`.
2. Verify `schema_version`, `config_hash`, and `trace_schema`.
3. Re-run with `ASUPERSYNC_SEED` and same inputs (or load `trace.async` directly).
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
1. Read `seed` + `test_id` from `repro_manifest.json` or the failure summary.
2. Re-run through `rch`:
   `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_repro ASUPERSYNC_SEED=<seed> ASUPERSYNC_TEST_ARTIFACTS_DIR=target/test-artifacts cargo test <test_id> -- --nocapture`
3. Inspect trace artifacts (if present):
   `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_repro cargo run --bin asupersync trace info <trace.async>`
4. If two traces differ, use:
   `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_replay_debugging_repro cargo run --bin asupersync trace diff <trace_a> <trace_b>`

### Deterministic Logging Rules (Reference)

- Avoid wall-clock timestamps; use lab time or event indices.
- All logs must include `test_id`, `seed`, `subsystem`, `phase`, and `outcome`.
- For multi-phase protocols, log phase transitions explicitly.

### When to Use Replay Debugging

| Scenario | Use Replay? |
|----------|------------|
| Intermittent test failure | **Yes** - Record the failing run, replay to investigate |
| Race condition | **Yes** - Replay lets you step through the race |
| Cancellation misbehavior | **Yes** - Trace cancellation propagation step by step |
| Timer interaction bugs | **Yes** - See exact firing order |
| Performance investigation | Maybe - Traces add overhead; use for correctness first |
| Production debugging | **Partly** - `Runtime::trace_snapshot()` exports the production ring buffer (default 4096 events) for offline analysis (canonicalization, happens-before, race detection). Schedule re-execution of a production interleaving is not available; replay drives lab-recorded runs. |

---

## Getting Started

### Recording a Test Execution

Enable replay recording when creating the Lab runtime:

```rust
use asupersync::{Cx, LabConfig, LabRuntime, Outcome, Scope};
use asupersync::trace::{RecorderConfig, TraceRecorder};
use asupersync::types::{policy::FailFast, Budget};

// Enable recording with default config
let config = LabConfig::new(42)
    .with_default_replay_recording();

let mut runtime = LabRuntime::new(config);
let root = runtime.state.create_root_region(Budget::INFINITE);
let cx = Cx::for_testing();
let scope = Scope::<FailFast>::new(root, Budget::INFINITE);

// Spawn the root task explicitly, then enqueue it.
let handle = scope
    .spawn_registered(&mut runtime.state, &cx, |_task_cx| async move {
        // Exercise the code under test here.
        Outcome::ok(())
    })
    .expect("spawn root task");
runtime.scheduler.lock().schedule(handle.task_id(), 0);
runtime.run_until_quiescent();
```

For more control over what gets recorded:

```rust
use asupersync::trace::RecorderConfig;

// Custom recorder configuration
let recorder_config = RecorderConfig::enabled()
    .with_capacity(10_000)      // Pre-allocate for 10k events
    .with_rng(true)             // Record RNG values (verbose but complete)
    .with_wakers(false);        // Skip waker events (reduces noise)

let config = LabConfig::new(42)
    .with_replay_recording(recorder_config);
```

### Saving the Trace

After execution, extract and save the trace:

```rust
use asupersync::trace::file::TraceWriter;

// Get the trace from the runtime
let trace = runtime.take_replay_trace()
    .expect("replay recording was enabled");

// Save to file
let mut writer = TraceWriter::create("failing_test.trace")?;
writer.write_trace(&trace)?;
writer.finish()?;

println!("Saved {} events to failing_test.trace", trace.len());
```

### Loading and Replaying

Load a saved trace and create a replayer:

```rust
use asupersync::trace::file::TraceReader;
use asupersync::trace::replayer::{TraceReplayer, ReplayMode};

// Load the trace
let trace = TraceReader::open("failing_test.trace")?.read_all()?;

println!("Loaded trace with seed: {}", trace.metadata.seed);
println!("Event count: {}", trace.len());

// Create a replayer
let mut replayer = TraceReplayer::new(trace);
```

### Basic Debugging Workflow

The typical workflow:

1. **Record**: Run your test with recording enabled
2. **Save**: If it fails, save the trace
3. **Load**: Load the trace in a debugging session
4. **Step**: Walk through events to find the bug
5. **Fix**: Make your change
6. **Verify**: Replay the trace to confirm the fix

```rust
// Step through the trace
replayer.set_mode(ReplayMode::Step);

while let Some(event) = replayer.next() {
    println!("[{}] {:?}", replayer.current_index(), event);

    // Your analysis here...
}

if replayer.is_completed() {
    println!("Replay complete");
}
```

---

## Advanced Usage

### Stepping Through Execution

Use `ReplayMode::Step` to stop after each event:

```rust
replayer.set_mode(ReplayMode::Step);

while let Some(event) = replayer.next() {
    // Examine the event
    match event {
        ReplayEvent::TaskScheduled { task, at_tick } => {
            println!("Tick {}: Task {:?} scheduled", at_tick, task);
        }
        ReplayEvent::TaskCompleted { task, outcome } => {
            println!("Task {:?} completed with outcome {}", task, outcome);
        }
        ReplayEvent::ChaosInjection { kind, task, data } => {
            println!("Chaos: kind={} task={:?} data={}", kind, task, data);
        }
        _ => {}
    }

    // Optionally wait for user input
    // readline().unwrap();
}
```

### Setting Breakpoints

Run until a specific point:

```rust
use asupersync::trace::replayer::Breakpoint;

// Run until tick 500
replayer.set_mode(ReplayMode::RunTo(Breakpoint::Tick(500)));
while let Some(event) = replayer.next() {
    if replayer.at_breakpoint() {
        println!("Hit breakpoint at event {}", replayer.current_index());
        break;
    }
}

// Run until a specific task is scheduled
let target_task = CompactTaskId::from_raw(42);
replayer.set_mode(ReplayMode::RunTo(Breakpoint::Task(target_task)));

// Run until event index 1000
replayer.set_mode(ReplayMode::RunTo(Breakpoint::EventIndex(1000)));
```

### Inspecting State at Each Step

Combine replay with state inspection:

```rust
// Track state as you replay
let mut task_states: HashMap<CompactTaskId, &'static str> = HashMap::new();
let mut scheduled_count = 0;
let mut completed_count = 0;

while let Some(event) = replayer.next() {
    match event {
        ReplayEvent::TaskScheduled { task, .. } => {
            task_states.insert(*task, "scheduled");
            scheduled_count += 1;
        }
        ReplayEvent::TaskYielded { task } => {
            task_states.insert(*task, "yielded");
        }
        ReplayEvent::TaskCompleted { task, .. } => {
            task_states.insert(*task, "completed");
            completed_count += 1;
        }
        _ => {}
    }

    // Print summary at intervals
    if replayer.current_index() % 100 == 0 {
        println!("Progress: {} scheduled, {} completed",
                 scheduled_count, completed_count);
    }
}
```

### Handling Divergence Errors

If you modify code and replay, the execution may diverge:

```rust
use asupersync::trace::replayer::ReplayError;

match replayer.verify_event(&actual_event) {
    Ok(()) => {
        // Execution matches trace
    }
    Err(ReplayError::Divergence(div)) => {
        eprintln!("Divergence at event {}!", div.index);
        eprintln!("Expected: {:?}", div.expected);
        eprintln!("Actual:   {:?}", div.actual);
        eprintln!("Context:  {}", div.context);

        // This tells you where your fix changed behavior
    }
    Err(ReplayError::UnexpectedEnd { index }) => {
        eprintln!("Trace ended at event {}, but execution continued", index);
    }
    Err(e) => {
        eprintln!("Replay error: {}", e);
    }
}
```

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

```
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

**Problem**: A test occasionally fails with "message received out of order."

```rust
#[test]
fn test_message_ordering() {
    // This test fails ~10% of the time
    let config = LabConfig::from_time()  // Random seed for variety
        .with_default_replay_recording();
    let mut runtime = LabRuntime::new(config);

    // ... test code that spawns sender and receiver ...

    runtime.run_until_quiescent();

    // On failure, save the trace
    if !messages_in_order(&received) {
        let trace = runtime.take_replay_trace().unwrap();
        TraceWriter::create("race_failure.trace")
            .unwrap()
            .write_trace(&trace)
            .unwrap()
            .finish()
            .unwrap();

        panic!("Messages out of order! Trace saved to race_failure.trace");
    }
}
```

**Debugging**:

```rust
fn analyze_race() {
    let trace = TraceReader::open("race_failure.trace")
        .unwrap()
        .read_all()
        .unwrap();

    let mut replayer = TraceReplayer::new(trace);
    replayer.set_mode(ReplayMode::Step);

    // Find the interleaving
    let mut sender_events = vec![];
    let mut receiver_events = vec![];

    while let Some(event) = replayer.next() {
        if let ReplayEvent::TaskScheduled { task, at_tick } = event {
            // Assuming task IDs: sender=1, receiver=2
            if task.as_raw() == 1 {
                sender_events.push(*at_tick);
            } else if task.as_raw() == 2 {
                receiver_events.push(*at_tick);
            }
        }
    }

    println!("Sender scheduled at ticks: {:?}", sender_events);
    println!("Receiver scheduled at ticks: {:?}", receiver_events);
    // Now you can see the exact interleaving that caused the bug
}
```

### Example 2: Cancellation Bug

**Problem**: A task doesn't clean up properly when cancelled.

```rust
use asupersync::{CancelReason, Cx, LabConfig, LabRuntime, Outcome, Scope};
use asupersync::time::{sleep, wall_now};
use asupersync::types::{policy::FailFast, Budget};
use std::time::Duration;

#[test]
fn test_cancellation_cleanup() {
    let config = LabConfig::new(42)
        .with_default_replay_recording();
    let mut runtime = LabRuntime::new(config);
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let cx = Cx::for_testing();
    let scope = Scope::<FailFast>::new(root, Budget::INFINITE);

    // Spawn a task and cancel it mid-operation
    let handle = scope
        .spawn_registered(&mut runtime.state, &cx, |task_cx| async move {
            let permit = resource.acquire(&task_cx).await.expect("acquire permit");
            let now = task_cx.timer_driver().map_or_else(wall_now, |driver| driver.now());
            // Long operation that gets cancelled
            sleep(now, Duration::from_secs(10)).await;
            // Cleanup code that should run
            permit.release();
            Outcome::ok(())
        })
        .expect("spawn cancellable task");

    runtime.scheduler.lock().schedule(handle.task_id(), 0);
    runtime.step_n(100);
    let cancel_reason = CancelReason::user("debug cancellation");
    let cancelled = runtime.state.cancel_task(handle.task_id(), &cancel_reason);
    assert!(cancelled, "task should accept cancellation");
    runtime.scheduler.lock().schedule_cancel(
        handle.task_id(),
        cancel_reason.cleanup_budget().priority,
    );
    runtime.run_until_quiescent();

    // Bug: permit wasn't released!
    if resource.permits_held() > 0 {
        let trace = runtime.take_replay_trace().unwrap();
        save_trace(&trace, "cancel_bug.trace");
        panic!("Resource leak after cancellation");
    }
}
```

**Debugging**:

```rust
fn analyze_cancellation() {
    let trace = TraceReader::open("cancel_bug.trace")
        .unwrap()
        .read_all()
        .unwrap();

    let mut replayer = TraceReplayer::new(trace);

    // Find cancellation events
    while let Some(event) = replayer.next() {
        match event {
            ReplayEvent::ChaosInjection { kind, task, .. }
                if *kind == chaos_kind::CANCEL => {
                println!("Cancel injected for task {:?} at event {}",
                         task, replayer.current_index());
            }
            ReplayEvent::TaskCompleted { task, outcome } => {
                println!("Task {:?} completed with outcome {} at event {}",
                         task, outcome, replayer.current_index());
                // Check if outcome indicates proper cancellation handling
            }
            _ => {}
        }
    }

    // The trace shows the task was cancelled but never got to run
    // its cleanup code because sleep() didn't checkpoint properly
}
```

### Example 3: Timer Interaction

**Problem**: Timers fire in unexpected order.

```rust
use asupersync::{join, Cx, LabConfig, LabRuntime, Outcome, Scope};
use asupersync::time::{sleep, wall_now};
use asupersync::types::{policy::FailFast, Budget};
use std::time::Duration;

#[test]
fn test_timer_ordering() {
    let config = LabConfig::new(42)
        .with_default_replay_recording();
    let mut runtime = LabRuntime::new(config);
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let cx = Cx::for_testing();
    let scope = Scope::<FailFast>::new(root, Budget::INFINITE);

    let handle = scope
        .spawn_registered(&mut runtime.state, &cx, |task_cx| async move {
            let now = task_cx.timer_driver().map_or_else(wall_now, |driver| driver.now());
            // These should complete in order
            let t1 = sleep(now, Duration::from_millis(100));
            let t2 = sleep(now, Duration::from_millis(200));
            let t3 = sleep(now, Duration::from_millis(300));

            let mut order = vec![];

            join!(
                async { t1.await; order.push(1); },
                async { t2.await; order.push(2); },
                async { t3.await; order.push(3); },
            );

            assert_eq!(order, vec![1, 2, 3], "Timers fired out of order!");
            Outcome::ok(())
        })
        .expect("spawn timer task");

    runtime.scheduler.lock().schedule(handle.task_id(), 0);
    runtime.run_until_quiescent();
}
```

**Debugging**:

```rust
fn analyze_timers() {
    let trace = TraceReader::open("timer_bug.trace")
        .unwrap()
        .read_all()
        .unwrap();

    let mut replayer = TraceReplayer::new(trace);

    // Track timer lifecycle
    let mut timers: HashMap<u64, (u128, Option<u128>)> = HashMap::new();

    while let Some(event) = replayer.next() {
        match event {
            ReplayEvent::TimerCreated { timer_id, deadline_nanos } => {
                timers.insert(*timer_id, (*deadline_nanos, None));
                println!("Timer {} created, deadline={}ns", timer_id, deadline_nanos);
            }
            ReplayEvent::TimerFired { timer_id } => {
                if let Some((deadline, fired)) = timers.get_mut(timer_id) {
                    *fired = Some(replayer.current_index() as u128);
                    println!("Timer {} fired at event {} (deadline was {}ns)",
                             timer_id, replayer.current_index(), deadline);
                }
            }
            ReplayEvent::TimeAdvanced { from_nanos, to_nanos } => {
                println!("Time advanced: {}ns -> {}ns", from_nanos, to_nanos);
            }
            _ => {}
        }
    }

    // Analyze firing order vs deadline order
    let mut by_deadline: Vec<_> = timers.iter().collect();
    by_deadline.sort_by_key(|(_, (deadline, _))| *deadline);

    println!("\nTimer analysis:");
    for (id, (deadline, fired)) in by_deadline {
        println!("  Timer {}: deadline={}ns, fired_at_event={:?}",
                 id, deadline, fired);
    }
}
```

---

## Best Practices

### Keep Traces Small

Large traces are slow to save and load. Filter what you record:

```rust
// For normal testing, skip verbose events
let config = RecorderConfig::enabled()
    .with_rng(false)      // Skip RNG values unless debugging randomness
    .with_wakers(false);  // Skip waker events unless debugging wake patterns
```

### Version Control Trace Files

Save trace files for known regressions:

```
tests/
  traces/
    issue_123_race_condition.trace
    issue_456_cancellation_leak.trace
```

Then add regression tests that load the saved trace and run the analysis
that caught the bug (see `tests/runtime_trace_export_e2e.rs` for the
production export path end to end):

```rust
use asupersync::runtime::RuntimeBuilder;
use asupersync::trace::{RaceDetector, normalize_trace_default};

// Export the production ring buffer (default 4096 events) after the
// suspicious run; save it with serde_json for later.
let runtime = RuntimeBuilder::multi_thread().build()?;
runtime.block_on(app());
let events = runtime.trace_snapshot();

// Offline: canonicalize and look for races in the exported trace.
let (canonical, _geodesic) = normalize_trace_default(&events);
let detector = RaceDetector::from_trace(&canonical);
assert_eq!(detector.race_count(), 0, "the fix removed the race");
```

### Combine with Tracing

For richer context, enable the tracing integration:

```rust
// Before running, enable tracing subscriber
tracing_subscriber::fmt()
    .with_max_level(tracing::Level::TRACE)
    .init();

// The replay events will correlate with tracing spans
// Use the task IDs to cross-reference
```

---

## Troubleshooting

### "Trace file not found"

Ensure you saved the trace before the runtime was dropped:

```rust
// Wrong: runtime dropped, trace lost
{
    let mut runtime = LabRuntime::new(config);
    runtime.run_until_quiescent();
} // trace gone!

// Right: extract trace before drop
{
    let mut runtime = LabRuntime::new(config);
    runtime.run_until_quiescent();
    let trace = runtime.take_replay_trace();  // Extract first
}
```

### "Version mismatch"

The trace file version doesn't match the current code:

```rust
// The trace was recorded with an older/newer schema version
Err(ReplayError::VersionMismatch { expected: 1, found: 2 })

// Solution: Re-record the trace with the current version
// Or use the git revision that matches the trace
```

### "Divergence at event 0"

The trace's seed doesn't match:

```rust
// Make sure you're using the same seed
let trace = TraceReader::open("test.trace")?.read_all()?;
let config = LabConfig::new(trace.metadata.seed);  // Use trace's seed
```

### "Events seem wrong"

Verify the trace was recorded correctly:

```rust
// Dump raw events to inspect
for (i, event) in trace.events.iter().enumerate().take(50) {
    println!("[{:4}] {:?}", i, event);
}
```

### Large trace files

Traces grow linearly with execution length. For long-running tests:

```rust
// Limit trace size
let config = RecorderConfig::enabled()
    .with_capacity(100_000);  // Cap at 100k events

// Or record only the interesting part
runtime.step_n(900_000);  // Skip to near the bug
runtime.enable_recording();  // Start recording
runtime.step_n(1000);  // Capture just the problematic section
```

---

## API Reference

### RecorderConfig

```rust
pub struct RecorderConfig {
    pub enabled: bool,           // Primary switch
    pub initial_capacity: usize, // Pre-allocated event buffer
    pub record_rng: bool,        // Include RNG values
    pub record_wakers: bool,     // Include waker events
}

impl RecorderConfig {
    pub fn enabled() -> Self;           // Recording on, all features
    pub fn disabled() -> Self;          // Recording off
    pub fn with_capacity(self, n: usize) -> Self;
    pub fn with_rng(self, b: bool) -> Self;
    pub fn with_wakers(self, b: bool) -> Self;
}
```

### TraceReplayer

```rust
pub struct TraceReplayer {
    // ...
}

impl TraceReplayer {
    pub fn new(trace: ReplayTrace) -> Self;
    pub fn metadata(&self) -> &TraceMetadata;
    pub fn event_count(&self) -> usize;
    pub fn current_index(&self) -> usize;
    pub fn is_completed(&self) -> bool;
    pub fn at_breakpoint(&self) -> bool;

    pub fn set_mode(&mut self, mode: ReplayMode);
    pub fn mode(&self) -> &ReplayMode;

    pub fn peek(&self) -> Option<&ReplayEvent>;
    pub fn next(&mut self) -> Option<&ReplayEvent>;
    pub fn reset(&mut self);
    pub fn seek(&mut self, index: usize) -> Result<(), ReplayError>;

    pub fn verify_event(&self, actual: &ReplayEvent) -> Result<(), ReplayError>;
}
```

### ReplayMode and Breakpoint

```rust
pub enum ReplayMode {
    Run,                    // Run to completion
    Step,                   // Stop after each event
    RunTo(Breakpoint),      // Run until breakpoint hit
}

pub enum Breakpoint {
    Tick(u64),              // Stop at specific tick/step
    Task(CompactTaskId),    // Stop when task scheduled
    EventIndex(usize),      // Stop at event index
}
```

### TraceWriter / TraceReader

```rust
// Writing
let mut writer = TraceWriter::create("trace.bin")?;
writer.write_metadata(&trace.metadata)?;
for event in &trace.events {
    writer.write_event(event)?;
}
writer.finish()?;

// Reading all events
let reader = TraceReader::open("trace.bin")?;
let file_version = reader.file_version();
let metadata = reader.metadata().clone();
let events = reader.load_all()?;

// Streaming read (large traces)
let reader = TraceReader::open("trace.bin")?;
for event in reader.events() {
    let event = event?;
    // process event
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

```rust
pub enum ReplayEvent {
    // Task lifecycle
    TaskScheduled { task: CompactTaskId, at_tick: u64 },
    TaskYielded { task: CompactTaskId },
    TaskCompleted { task: CompactTaskId, outcome: u8 },
    TaskSpawned { task: CompactTaskId, region: CompactRegionId, at_tick: u64 },

    // Time
    TimeAdvanced { from_nanos: u128, to_nanos: u128 },
    TimerCreated { timer_id: u64, deadline_nanos: u128 },
    TimerFired { timer_id: u64 },
    TimerCancelled { timer_id: u64 },

    // I/O
    IoReady { token: u64, readiness: u8 },
    IoResult { token: u64, bytes: i64 },
    IoError { token: u64, error_kind: u8 },

    // RNG
    RngSeed { seed: u64 },
    RngValue { value: u64 },

    // Chaos
    ChaosInjection { kind: u8, task: Option<CompactTaskId>, data: u64 },

    // Wakers
    WakerWake { task: CompactTaskId },
    WakerBatchWake { count: u32 },
}
```

---

## See Also

- [Lab Runtime Configuration](../README.md#lab-runtime-configuration) - How to configure the Lab runtime
- [Troubleshooting](../README.md#troubleshooting) - Common issues and solutions
- [Formal Semantics](../asupersync_v4_formal_semantics.md) - The math behind determinism
