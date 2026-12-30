# Testing For Agents

This is the compressed testing router for agents working in this repo. Use it
to choose the right test shape quickly, then fall back to `TESTING.md`,
`docs/replay-debugging.md`, and the module under test for full contracts.

Heavy Cargo work must run through `rch exec -- env CARGO_TARGET_DIR=... cargo`.
Do not run broad local Cargo validation because shared agent sessions can starve
the workstation and the RCH fleet.

Every Rust sample here is compiled and run by `cargo test --doc -p asupersync`.
The samples use `asupersync::test_utils`, which exists only with the feature
`test-internals`, and the crates that this repository's tests depend on. Fence a
new sample that holds a `#[test]` or `#[lab_test]` function as
`rust,test_harness`: in a plain `rust` fence rustdoc never compiles the function
and still reports the sample as passed.

## Decision Tree

| Claim | Use | Anchor |
| --- | --- | --- |
| Pure function, parser, state transition, error mapping | Inline unit test | `src/*` module `#[cfg(test)]` |
| Cancellation protocol, task ownership, obligation, virtual time | Lab integration test | `src/lab/*`, `src/test_utils.rs` |
| Native worker wakeup, parked primitive, `TaskHandle` result, spawn wrapper | Native parked-task integration contract | `tests/runtime_abort_vs_cancel_semantics_audit.rs` |
| Same invariant across seed/config matrix | `#[asupersync::lab_test(seeds = A..B)]` | Fixed seeds, deterministic lab runtime, seed in failure output |
| Schedule sensitivity, DPOR, seed search, replay equivalence | Exploration test | `src/lab/explorer.rs`, `src/lab/replay.rs` |
| Every interleaving of two or three small tasks | Exact exploration test | `src/lab/exact_explorer.rs`, `src/lab/exact_dpor.rs` |
| User-visible workflow across modules | Scenario YAML or e2e script | `examples/scenarios/*.yaml`, `scripts/run_all_e2e.sh` |

If a bead changes production behavior, add the narrowest unit or lab proof first.
Only then run broader gates. If a proof lane is already active or
progress-stale, coordinate by Agent Mail before starting another RCH job.

### Do not model away a native cancellation boundary

Lab and model tests prove cancellation protocols, schedules, and invariants;
they do not prove that a real worker wakes a genuinely parked future or that a
spawn wrapper publishes the exact nested result through `TaskHandle`. Any
change to `Cx`, `TaskHandle`, scheduler cancellation wakeup, spawn wrappers, or
cancel-aware primitives must also run the unfiltered, remote-required
`native-parked-task-cancellation` lane recorded in
`artifacts/proof_lane_manifest_v1.json`.

That lane must establish the parked state before abort, then assert the exact
task-level versus domain-level result and resource cleanup for native mutex,
bounded MPSC, and semaphore cases. It must retain current-thread,
owner-local, cross-thread abort on a multi-worker runtime,
abort-before-first-poll, cancellation-after-`Pending`
race, and panic-classification coverage. A red, zero-test, filtered, skipped,
unrun, or missing-required-sentinel result blocks release. It must also prove
that acknowledged asynchronous cleanup can cross another `Pending`; fixing a stuck task by
inventing a hard-stop or truncating protocol cleanup is not acceptable.
Ordinary `Cx::spawn*` preserves a typed result returned after cancellation
acknowledgement, but retains v0.4.3 task-level cancellation for cancellation-
blind late values and cancellation before the first poll. Cancellation-
dominant combinators, blocking wrappers, and low-level state tasks keep their
separately asserted policies.
Structural scans, model refinement, broad E2E counts, and tens of thousands of
unrelated passing tests are not substitutes. For an escaped regression, record
old-code failure and repaired-code success before closing the bead.
The lane also pins the private capability-restricted `TaskHandle` result sender;
a raw result channel in a spawn adapter is a release-blocking regression even
if broad tests happen to pass.
GitHub's direct native-Linux run is supplementary; it is not the canonical
remote proof and cannot replace the remote-required release wrapper.

## Oracle Registry

Use `asupersync::lab::OracleRegistry` to discover lab invariant checkers instead
of guessing from `src/lab/oracle/`. `OracleRegistry::list_all()` returns
descriptors with the stable name, invariant statement, description, required
features/config, diagnostic code family, and whether the oracle is emitted by
`OracleSuite::report`. Scenario YAML names and `LabConfig::with_oracles(&[...])`
are validated through the same registry; `oracles: ["all"]` still means every
suite-reported oracle.

Common selections:

- `task_leak`, `obligation_leak`, `quiescence`: ownership and close invariants
- `cancellation_protocol`, `cancel_correctness`: cancellation lanes
- `loser_drain`, `finalizer`, `region_tree`, `deadline_monotone`: structured concurrency checks
- `down_order`, `supervision`, `reply_linearity`: monitors, supervisors and servers

A `LabRuntime` feeds only the oracles above. Every other name in the next list
observes only what a test feeds it by hand. In the report of a lab run that feeds
it nothing, such an oracle passes without having checked anything: do not name
`cancel_debt`, `channel_atomicity` or `waker_dedup` as proof for a lab test.
`OracleRegistry::is_fed_by_lab_runtime(name)` tells the two kinds apart.

Reportable registry names:

- `task_leak`, `quiescence`, `cancellation_protocol`, `loser_drain`
- `obligation_leak`, `ambient_authority`, `finalizer`, `region_tree`
- `region_leak`, `deadline_monotone`, `cancel_correctness`, `cancel_debt`
- `cancel_signal_ordering`, `runtime_epoch`, `channel_atomicity`, `waker_dedup`
- `actor_leak`, `supervision`, `mailbox`, `rref_access`
- `reply_linearity`, `registry_lease`, `down_order`, `supervisor_quiescence`
- `fabric_publish`, `fabric_reply`, `fabric_quiescence`, `fabric_redelivery` when
  `messaging-fabric` is enabled

## Determinism Assertions

Use `asupersync::lab::assert_deterministic_for_seeds` when the claim is "same
seed, same execution" across a fixed seed matrix. The helper runs each seed
twice with `LabConfig::new(seed)` and panics with `[ASUP-E403]` on the first
divergence. The rendered violation includes the first divergent event, context
before the fork, expected/actual context after the fork, and a searchable
checklist hint.

Checklist hints:

- `determinism.checklist.ambient-clock`: wall-clock reads, timer drift, or
  changed virtual-time deadlines
- `determinism.checklist.ambient-entropy`: ambient randomness or shifted
  deterministic RNG call order
- `determinism.checklist.scheduler-ordering`: readiness, wakeup, I/O, or chaos
  ordering changed
- `determinism.checklist.user-trace`: user trace payloads diverged
- `determinism.checklist.trace-length`: one run leaked or added runtime activity
- `determinism.checklist.inspect-first-divergence`: inspect the first divergent
  event when no narrower heuristic applies

## Required Metadata

Every new deterministic test or script should expose these in the test name,
artifact, or closeout note:

- `bead_id`: owning bead or explicit `N/A`
- `scenario_id`: stable, grep-friendly scenario token
- `seed_or_fixture`: fixed seed, fixture path, or why none is needed
- `command`: exact RCH-wrapped replay command
- `artifact_path`: summary JSON, NDJSON log, crashpack, or replay pointer
- `expected_outcome`: `pass`, `fail`, `blocked`, `unsupported`, or `no_win`

Use `ASUPERSYNC_TEST_ARTIFACTS_DIR=target/test-artifacts/agent-lane` when a test
emits repro bundles. E2E suites should write under their
`target/e2e-results/$SUITE` directory.

## Load-Isolation Policy

The CI lib-unit lane runs `cargo test --lib` with explicit max-parallel
`--test-threads` and one retry for flake classification. A retry-pass is still a
flake signal: inspect the uploaded `ci-summaries/lib-unit` artifacts and fix or
quarantine the root cause instead of treating the retry as proof of health.

New tests must be isolated enough to survive that lane:

- use virtual clocks or per-test time sources instead of wall-clock fallbacks;
- keep counters, snapshots, and registries per instance or per test, not
  process-global;
- assert deltas, ordering, or deterministic fingerprints rather than absolute
  elapsed wall-clock values;
- mark true stress tests `#[ignore]` and give an explicit repro command instead
  of letting them run in the default lib-unit graph.

## Recipe 1: Oracle Unit Test

Use this for local invariants that do not need real scheduler interleavings.
Keep the test inline with the module it protects.

```rust,test_harness
use asupersync::Budget;

#[test]
fn a_budget_only_ever_gets_tighter() {
    let wide = Budget::INFINITE.with_poll_quota(100);
    let narrow = Budget::INFINITE.with_poll_quota(10);
    assert_eq!(wide.meet(narrow).poll_quota, 10);
    assert_eq!(narrow.meet(wide).poll_quota, 10);
    // The edge: a budget without any poll left stays without one.
    let empty = Budget::INFINITE.with_poll_quota(0);
    assert_eq!(empty.meet(wide).poll_quota, 0);
}
```

Backed by compiling tests: `src/lab/fuzz.rs` regression-corpus unit tests and
`src/lab/scenario.rs` validation tests.

Run:

```bash
TEST_FILTER=lab::fuzz
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="${TMPDIR:-/tmp}/rch_target_agents_unit" cargo test --lib --features test-internals "$TEST_FILTER" -- --nocapture
```

## Recipe 2: Lab Integration Test

Use this for cancellation, virtual-time, region, and obligation behavior. Prefer
`run_test_with_cx` when the tested API expects a `Cx`; use direct `LabRuntime`
only when you need scheduler or trace control.

The runtime helpers preserve any dispatcher supplied by the caller. Otherwise
they use a thread-scoped subscriber for runtime construction and future polling,
honoring a wholly valid `RUST_LOG` and falling back to
`warn,asupersync=debug`. They do not mutate the process-global tracing
subscriber or install a `log` bridge. Do not precede them with
`init_test_logging`.

Use the named OFF authority when test-helper tracing must remain disabled
across runtime construction, polling, and cleanup. The scope is synchronous,
so drive the future inside it rather than returning a future from the closure:

```rust
asupersync::test_utils::with_test_logging_disabled(|| {
    asupersync::test_utils::run_test_with_cx(|cx| async move {
        assert!(cx.checkpoint().is_ok());
    });
});
```

A raw `tracing::subscriber::NoSubscriber` is the ambient-absence sentinel and
is not supported as disable intent; helpers will install the safe default over
it. A nested `with_test_logging(&config, ...)` can explicitly re-enable logging
and restores OFF afterward. These policies are thread-local, so OS workers need
an explicitly cloned and entered `tracing::Dispatch`. See
[`TESTING.md`](./TESTING.md#logging-standards) for nested, propagation, and
fresh-process global-bridge examples.

```rust,test_harness
use asupersync::channel::mpsc::{self, RecvError};

#[test]
fn a_cancelled_receive_loses_no_value() {
    asupersync::test_utils::run_test_with_cx(|cx| async move {
        let (sender, mut receiver) = mpsc::channel::<u32>(1);
        cx.set_cancel_requested(true);
        assert_eq!(receiver.recv(&cx).await, Err(RecvError::Cancelled));
        cx.set_cancel_requested(false);

        sender.try_send(7).expect("the channel is still open");
        assert_eq!(receiver.recv(&cx).await, Ok(7));
    });
}
```

Backed by compiling code: `src/test_utils.rs::{run_test, run_test_with_cx}` and
lab runtime tests under `src/lab/runtime.rs`.

Run:

```bash
TEST_FILTER=cancel_path_is_clean
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="${TMPDIR:-/tmp}/rch_target_agents_lab" cargo test --lib --features test-internals "$TEST_FILTER" -- --nocapture
```

## Recipe 3: Lab Test Matrix

Use `#[asupersync::lab_test]` for deterministic lab tests that fit one of the
two blessed signatures. The macro creates the lab runtime for each seed, drives
the lab to quiescence, and reports the failing seed plus a rerun command.

With the feature `test-internals` the generated test also starts the
process-wide test log. It honors a valid `RUST_LOG`, otherwise uses
`warn,asupersync=debug`, and never installs `LogTracer`; the first installation
in a process wins. Use the direct runtime helpers when a test needs its own
filter or subscriber. Without that feature the macro starts no log, so a crate
that uses `asupersync` with its default features can install its own.

```rust,test_harness
use asupersync::runtime::yield_now;
use asupersync::{Budget, lab::LabRuntime, lab_test};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[lab_test(seeds = 1..5)]
fn every_schedule_finishes_both_tasks(lab: &mut LabRuntime) {
    let finished = Arc::new(AtomicUsize::new(0));
    let root = lab.state.create_root_region(Budget::INFINITE);
    for _ in 0..2 {
        let finished = Arc::clone(&finished);
        let (task, _handle) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                yield_now().await;
                finished.fetch_add(1, Ordering::SeqCst);
            })
            .expect("create a task");
        lab.scheduler.lock().schedule(task, 0);
    }
    lab.run_until_quiescent();

    let seed = lab.config().seed;
    assert_eq!(finished.load(Ordering::SeqCst), 2, "seed={seed}");
}
```

Backed by compiling code: `asupersync-macros/tests/lab_test.rs` covers raw
`&mut LabRuntime`, async `&Cx`, seed matrices, chaos, seed failure output, and
automatic crashpack capture on failure.
`src/lab/runtime.rs` includes representative in-crate ports for empty runtime,
virtual time, timer-empty, clock pause/resume, clock skew, and auto-advance
quiescence.

Run:

```bash
TEST_FILTER=seed_matrix
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="${TMPDIR:-/tmp}/rch_target_agents_seed_matrix" cargo test --lib --features test-internals "$TEST_FILTER" -- --nocapture
```

For new deterministic lab tests, prefer `#[asupersync::lab_test]` over copying
the setup block. Use `fn case(lab: &mut LabRuntime)` for raw state-level tests
and `async fn case(cx: &Cx)` for root-task tests that should be driven to
quiescence with oracle checks. Spell out a manual seed loop only when the test
needs non-contiguous seeds or custom per-seed setup.

Failing `#[lab_test]` cases write deterministic crashpacks by default under
`ASUPERSYNC_TEST_ARTIFACTS_DIR` or `target/test-artifacts/<test>/<seed+trace>/`.
Set `ASUPERSYNC_AUTO_ARTIFACTS=0` only for tests that intentionally assert
stderr text and do not need forensic bundles. The panic tail includes both the
crashpack path and replay command.

## Recipe 4: Exploration And Replay

Use this when a bug depends on interleavings, seed search, or trace equivalence.
The closeout must include the seed range and replay command.

```rust,test_harness
use asupersync::lab::{Scenario, ScenarioRunner};

#[test]
fn the_smoke_scenario_holds_for_sixteen_seeds() {
    let text = std::fs::read_to_string("examples/scenarios/smoke_happy_path.yaml")
        .expect("read the scenario");
    let scenario: Scenario = serde_yaml::from_str(&text).expect("a valid scenario");
    let report = ScenarioRunner::explore_seeds(&scenario, 0, 16).expect("seed exploration");
    assert!(report.all_passed(), "smoke-happy-path report={report:?}");
}
```

Backed by compiling code: `src/lab/scenario_runner.rs` exploration tests,
`src/lab/replay.rs`, and `tests/frankenlab_integration.rs`.

Run:

```bash
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="${TMPDIR:-/tmp}/rch_target_agents_explore" cargo test --lib --features test-internals scenario_runner -- --nocapture
```

If exploration finds a failure, preserve the smallest seed, the scenario hash,
and the normalized trace fingerprint in the bead notes.

Seeds can miss an interleaving. For two or three small tasks, run all of them:

```rust,test_harness
use asupersync::lab::{
    ExactScheduleExplorer, ExactScheduleLimits, ExactScheduleSearchTermination, LabConfig,
};
use asupersync::runtime::yield_now;
use asupersync::types::Budget;
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

#[test]
fn a_read_and_a_later_write_lose_updates_in_four_of_six_schedules() {
    let counters = RefCell::new(Vec::new());
    // Runs, steps per run, polls per run, waiting prefixes, scheduler entries.
    let limits = ExactScheduleLimits::new(64, 256, 64, 256, 64);
    let report = ExactScheduleExplorer::new(LabConfig::new(7), limits)
        .explore(|lab| {
            // Every run needs fresh state.
            let counter = Arc::new(AtomicU32::new(0));
            let root = lab.state.create_root_region(Budget::INFINITE);
            for _ in 0..2 {
                let counter = Arc::clone(&counter);
                let (task, _handle) = lab
                    .state
                    .create_task(root, Budget::INFINITE, async move {
                        let read = counter.load(Ordering::SeqCst);
                        yield_now().await;
                        counter.store(read + 1, Ordering::SeqCst);
                    })
                    .expect("create a task");
                lab.scheduler.lock().schedule(task, 0);
            }
            counters.borrow_mut().push(counter);
        })
        .expect("one worker and no chaos");

    // Without this check, a limit that was too small would look like a pass.
    assert_eq!(report.termination, ExactScheduleSearchTermination::SearchExhausted);
    let mut results: Vec<u32> = counters
        .borrow()
        .iter()
        .map(|counter| counter.load(Ordering::SeqCst))
        .collect();
    results.sort_unstable();
    assert_eq!(results, [1, 1, 1, 1, 2, 2]);
}
```

The number of schedules grows quickly. `ExactDporExplorer` runs only those that
can reverse a conflict, but it sees only effects that are in the trace; its
module documentation says which ones the runtime records. Each complete run
carries a receipt in `schedule`, and `LabRuntime::run_forced_schedule` runs it
again.

## Recipe 5: Scenario YAML E2E

Use this for user-visible or cross-component workflows. Prefer an existing
scenario under `examples/scenarios/` and extend it only when the scenario
meaning truly changes.

```rust
use asupersync::lab::{Scenario, ScenarioRunner};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string("examples/scenarios/smoke_happy_path.yaml")?;
    let scenario: Scenario = serde_yaml::from_str(&text)?;
    let result = ScenarioRunner::run(&scenario)?;
    assert!(result.passed());
    Ok(())
}
```

Backed by compiling code: `src/lab/scenario_runner.rs` module doctest and
`tests/frankenlab_integration.rs`.

Run one scenario-backed integration test:

```bash
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="${TMPDIR:-/tmp}/rch_target_agents_scenario_yaml" cargo test --test frankenlab_integration --features test-internals -- --nocapture
```

Run an E2E suite only when the bead specifically owns that workflow:

```bash
SUITE=stub-resolution
rch exec -- bash scripts/run_all_e2e.sh --suite "$SUITE"
```

## Recipe 6: Assert No Leaked Obligations Through The Mailbox Seam

A primitive that holds only a `&Cx` mints a runtime-tracked obligation with
`cx.try_register_obligation(kind, cx.task_id())` (crate-private,
`runtime::obligation_mailbox`, br-asupersync-bi2462.13). The reservation is a
post on the runtime's obligation mailbox; the `LabRuntime` applies posts at
the start of every step, so the accounting is deterministic. To assert a
primitive leaks nothing:

1. Build the lab with `state.set_obligation_leak_response(ObligationLeakResponse::Silent)`
   when the test wants to observe a leak instead of panicking on it.
2. Drive the scenario to `run_until_quiescent()`; `is_quiescent()` is false
   while a post is undrained or a token is alive, so a hung reservation
   shows up as a non-quiescent run, not as a silent pass.
3. Read the mailbox counters through
   `runtime.state.obligation_gateway().unwrap().mailbox().stats()`:
   `posted == applied`, `refused == 0`, and `leaked == 0` for a clean run;
   `open_tickets() == 0` proves every applied reservation was resolved.
4. `runtime.state.pending_obligation_count() == 0` and
   `runtime.state.leak_count() == 0` close the loop on the authoritative
   table. A planted negative (drop the token unresolved) must move
   `leaked` and `leak_count()` to 1, or the assertion never ran.

`Cx::for_testing()` has no gateway and returns `None`: a test that needs the
seam must build its task through a runtime (`create_task` on the lab state
or a spawn), never through a hand-built `Cx`.

## Failure Forensics Loop

1. Capture the exact command, RCH build id if present, `CARGO_TARGET_DIR`, and
   dirty-tree state.
2. Find the artifact root: `ASUPERSYNC_TEST_ARTIFACTS_DIR`, `target/e2e-results`,
   or the suite-specific summary path.
3. Read `summary.json`, `repro_manifest.json`, and the primary NDJSON/event log.
4. Minimize only the scenario inputs or seed range. Do not rewrite unrelated
   fixtures or delete artifacts.
5. Replay with the smallest deterministic command, still through RCH:

```bash
TEST_FILTER=cancel_path_is_clean
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="${TMPDIR:-/tmp}/rch_target_agents_replay" ASUPERSYNC_TEST_ARTIFACTS_DIR=target/test-artifacts/agent-lane cargo test "$TEST_FILTER" --features test-internals -- --nocapture
```

6. Record the minimized seed, fixture path, artifact path, and first failing
   assertion in the bead before changing code.
7. After the fix, rerun the smallest repro first, then the nearest contract gate.

## Determinism Checklist

- Use virtual time or explicit fixture clocks; avoid wall-clock sleeps.
- Use fixed seeds and record them in the test name, artifact, or summary.
- Use deterministic maps/sets where output order is observed.
- Do not depend on thread scheduling unless the lab/explorer owns the schedule.
- Sort listings before asserting on public diagnostic output.
- Avoid ambient randomness, global env mutation, and process-wide tracing state
  unless the test holds the relevant repo helper lock or runtime subscriber.
- Do not make logs the assertion. Assert structured fields and keep logs as
  forensics.

## RCH Gotchas

- Always pass `CARGO_TARGET_DIR`; repeated commands in one lane can reuse the
  same isolated target dir.
- For full lib or all-target lanes, prefer link-light flags when the lane owner
  asks for them: `CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 RUSTFLAGS="-C debuginfo=0"`.
- `active_project_exclusion` means another asupersync job owns admission. Check
  `rch queue --json` and coordinate before retrying.
- Heartbeat-live/progress-stale is not automatically a source failure. Wait,
  inspect queue metadata, and coordinate before canceling a build you do not own.
- If RCH falls back local, the result is not valid proof for a remote-required
  lane. Record it as degraded or blocked instead of green.
- `cargo fmt --check` may be rejected as non-compilation work; if so, use the
  repo-accepted local read-only formatter check on the touched files and say so.

## Closeout Shape

Use this compact closeout in bead notes or Agent Mail:

```text
Bead: <id>
Surface: unit|lab|explore|e2e|docs
Command: rch exec -- env CARGO_TARGET_DIR=... cargo ...
Artifact: <path or N/A>
Result: pass|blocked|degraded|not-run
Replay: <seed/fixture/filter or N/A>
Residual risk: <one sentence>
```

If this guide conflicts with `AGENTS.md`, `AGENTS.md` wins. If it conflicts with
`TESTING.md`, use `TESTING.md` for the detailed contract and update this router
afterward.
