# Cancellation Injection Testing

Asupersync provides a deterministic framework for testing that your async code handles
cancellation correctly at every await point. This document explains how to use it.

The Rust samples below are compiled and run by `cargo test --doc`. Blocks without
highlighting are declarations and output, not programs.

## Overview

### The Problem: Cancellation Can Strike Anywhere

In async Rust, a future can be cancelled at any `.await` point. Consider this code:

```text
async fn transfer_money(from: Account, to: Account, amount: u64) {
    from.debit(amount).await;          // await point 1
    to.credit(amount).await;           // await point 2
    log_transaction(from, to, amount).await;  // await point 3
}
```

If this future is cancelled after the debit but before the credit, money vanishes.
Traditional testing cannot catch this because:

- Unit tests run futures to completion
- Integration tests don't systematically test every cancellation point
- Production bugs are non-deterministic and hard to reproduce

### The Solution: Systematic Cancellation Injection

Asupersync's lab runtime enables deterministic cancellation testing:

1. **Recording Phase**: Run your async code once to discover all await points
2. **Injection Phase**: Re-run with cancellation injected at each await point
3. **Verification Phase**: Check that nothing was left behind after the cancellation

The lab runtime's virtual time and deterministic scheduling guarantee reproducibility:
same seed = same execution order = same test results.

An await point here is one poll of the instrumented future. An await that is ready at once
adds no point, and an await that is polled three times adds three. Injection drops the
future instead of polling it, as a lost race or an expired timeout would.

## Quick Start

```rust
use asupersync::Cx;
use asupersync::channel::mpsc;
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};
use asupersync::runtime::yield_now;

// The code under test.
async fn produce(cx: &Cx, out: mpsc::Sender<u32>) {
    let permit = out.reserve(cx).await.expect("the receiver is alive");
    yield_now().await; // any work that awaits while the permit is held
    permit.send(42);
}

let report = lab(42) // seed for determinism
    .with_cancellation_injection(InjectionStrategy::AllPoints)
    .with_all_oracles()
    .run_owned(|injector| {
        // This closure builds a fresh future for every run.
        let (out, inbox) = mpsc::channel(1);
        InstrumentedFuture::new(
            async move {
                let _inbox = inbox;
                let cx = Cx::current().expect("run_owned runs this as a task");
                produce(&cx, out).await;
            },
            injector,
        )
    });

assert!(report.all_passed(), "Cancellation failures:\n{report}");
```

In your test suite, put these statements into a `#[test]` function.

This will:
1. Run the future once to record its await points
2. Re-run it N times, injecting cancellation at each of the N await points
3. After each run, the recording included, close the region that owns the future and wait
   until its tasks and finalizers are done
4. Report any failures with reproduction instructions

### What `run_owned` finds

`run_owned` runs your future as a task of the lab runtime, in a region of its own. That is
what makes a leak visible:

| Defect in the code under test | What the report shows |
|---|---|
| A permit that is neither sent nor released | `Panic("obligation leak: …")` at the point that leaks it |
| A child task that ignores cancellation | `Timeout` at every point that leaves the child running |
| A race whose loser ignores cancellation | `Timeout` at point 0, because the recording run cannot finish either |
| A finalizer that never finishes | `Timeout` at every point that leaves it waiting |

Point 0 is the recording run. A failure there ends the exploration.

Check once that your test can fail. This child looks at its parent's flag, but never at its
own context, so a parent that is dropped early leaves it running:

```rust
use asupersync::Cx;
use asupersync::channel::mpsc;
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};
use asupersync::runtime::yield_now;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

async fn supervise(cx: &Cx) {
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&stop);
    let (started, mut running) = mpsc::channel(1);
    let mut child = cx
        .spawn(move |child_cx| async move {
            started.send(&child_cx, ()).await.expect("the parent waits for this");
            // The defect: `child_cx.checkpoint()` is never asked.
            while !seen.load(Ordering::Relaxed) {
                yield_now().await;
            }
        })
        .expect("the region accepts work");
    running.recv(cx).await.expect("the child started");
    stop.store(true, Ordering::Relaxed);
    child.join(cx).await.expect("the child stopped");
}

let report = lab(42)
    .with_cancellation_injection(InjectionStrategy::AllPoints)
    .max_steps(1_000) // a stuck run ends after this many scheduler steps
    .run_owned(|injector| {
        InstrumentedFuture::new(
            async {
                let cx = Cx::current().expect("run_owned runs this as a task");
                supervise(&cx).await;
            },
            injector,
        )
    });

assert!(!report.all_passed());
assert_eq!(report.failures()[0].injection.injection_point, 2);
```

With `while !seen.load(Ordering::Relaxed) && child_cx.checkpoint().is_ok()` the report is
green: the region cancels the child it still owns and waits for it. A child that obeys
cancellation is not a leak, even if nobody joins it.

### What it cannot find

- **A finalizer that was never registered.** Nothing records it, so nothing misses it. Assert
  the effect of your cleanup, not only `all_passed()`.
- **Broken data.** No oracle knows that two balances belong together. Check your own
  invariant after every run, as the sample of [Pattern 1](#pattern-1-two-phase-commit) does.

### Borrowed and `!Send` futures

`run_owned` needs a future that is `Send + 'static`, and an output that is too. For others
there is `run`. It polls the future outside the lab runtime, so it reports panics and
futures that did not complete, and nothing else. The future has no task context there, and
`with_all_oracles` has nothing to check: a green report from `run` says nothing about leaks.

| Method of the builder | Future | Checks |
|---|---|---|
| `run_owned` | `Send + 'static` | Panics, stuck runs, permits, child tasks, races, finalizers |
| `run_owned_with_lab` | `Send + 'static` | The same; the closure also gets the runtime, the oracles and the region |
| `run` | any | Panics and stuck runs |
| `run_with_lab` | any | Panics, stuck runs, and what the closure itself puts into the runtime or the oracles |

## Injection Strategies

A strategy selects from the points of the recording run. The seed decides the random ones:

```rust
use asupersync::lab::InjectionStrategy;

let recorded = [1, 2, 3, 4, 5, 6];
let points = |strategy: InjectionStrategy| strategy.select_points(&recorded, 42);

assert_eq!(points(InjectionStrategy::AllPoints), [1, 2, 3, 4, 5, 6]);
assert_eq!(points(InjectionStrategy::RandomSample(2)).len(), 2);
assert_eq!(points(InjectionStrategy::SpecificPoints(vec![3, 5])), [3, 5]);
assert!(points(InjectionStrategy::Probabilistic(0.1)).len() <= 6);
assert_eq!(points(InjectionStrategy::FirstN(3)), [1, 2, 3]);
assert_eq!(points(InjectionStrategy::EveryNth(5)), [5]);
assert_eq!(points(InjectionStrategy::AtSequence(4)), [4]);
assert!(points(InjectionStrategy::Never).is_empty());
```

### `AllPoints` - Exhaustive Testing

Tests cancellation at every discovered await point. Use for:
- Critical code paths (payment processing, data persistence)
- Small tests with few await points
- Pre-release validation

**Trade-off**: O(N) test runs for N await points. Thorough but slow for large tests.

### `RandomSample(n)` - Probabilistic Coverage

Selects n random await points using a deterministic RNG seeded by the test seed.
Use for:
- Large tests with many await points
- CI pipelines with time constraints
- Fuzzing campaigns

**Trade-off**: May miss edge cases, but same seed = same points tested.

### `SpecificPoints(vec)` - Targeted Regression Testing

Tests only the specified await points. Use for:
- Regression tests for known-problematic points
- Focused testing during development
- Reproducing specific failures

### `Probabilistic(p)` - Chaos Testing

Each await point has probability p of being tested. Use for:
- Long-running chaos/soak tests
- Random exploration of the cancellation space
- Discovering unexpected interactions

### `FirstN(n)` - Early Await Points

Tests the first n await points. Use for:
- Testing initialization/setup code
- When early cancellation is most critical
- Quick smoke tests

### `EveryNth(n)` - Periodic Sampling

Tests every nth await point. Use for:
- Systematic sampling of large futures
- When you expect periodic patterns

### `Never` - Recording Only

Records await points without injecting. The recording run itself is still checked. Use for:
- Discovering how many await points exist
- Debugging instrumentation
- Baseline measurements

## Understanding Failures

When a test fails, the report provides actionable information.

### Reading the Report

`println!("{report}")` prints a summary first: how many await points were found, how many were
tested and with which strategy, how many runs passed and failed, the seed, and the verdict
`PASS` or `FAIL`.

Then comes one entry for each failure:

- the await point at which the future was dropped, and the seed
- `Injection outcome`, for example `Timeout` or `Panic("…")`, if the run itself failed
- `Failed oracles`, with one line for each violation, if an oracle found something
- `To reproduce`, with code that repeats exactly this run

The reproduction enables the oracles when one of them found the failure. If your test called
another method than `run_owned`, call that one.

### What a Failure Means

#### `Panic("obligation leak: …")`

**Symptom**: A permit was reserved and then neither sent nor released. The lab stops the
run at the step that loses it and names the permit and the task that held it.

**Common causes**:
- A guard or permit kept from being dropped (`ManuallyDrop`, `mem::forget`, a reference cycle)
- A permit moved into state that outlives the task

**Fix**: Keep permits in local variables, so that dropping the future releases them.

#### `Timeout`

**Symptom**: The run used up its steps (`max_steps`, 100,000 by default) before the region
was closed. Something the future started does not end.

**Common causes**:
- A child task that never looks at its context (`cx.checkpoint()`) and awaits nothing that does
- A race loser that ignores cancellation
- A finalizer that waits for something only the normal path provides
- Infinite loops in spawned tasks

**Fix**: Give every task a way to notice cancellation, and let finalizers depend only on
state that exists when they are registered.

#### Oracle violations

`with_all_oracles` adds the checks of the lab's oracles to every run. The report lists them
under `Failed oracles`:

- **Task leak**: a region closed while one of its tasks was still running.
- **Obligation leak**: a region closed while a permit, ack or lease was unresolved.
- **Quiescence violation**: a region closed with live work or unfinished finalizers.
- **Loser drain violation**: a race returned before its losers had ended. Use `race!` or
  `Cx::race_drained`, which wait for them; `Cx::race` only drops them.

If your code goes through the public API, the runtime keeps these rules itself, and a defect
shows up as `Panic` or `Timeout` first. The oracles matter most when a test drives the
runtime by hand through `run_owned_with_lab`.

## Best Practices

### Pattern 1: Two-Phase Commit

For operations that modify multiple resources, do everything that may fail first. Then
commit in a task of its own. The region owns that task, so dropping the caller does not
split the commit, and `commit_section` hides a cancellation request from it while it runs:

```rust
use asupersync::Cx;
use asupersync::combinator::commit_section;
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};
use asupersync::runtime::yield_now;
use std::sync::{Arc, Mutex};

struct Account(Mutex<i64>);

impl Account {
    // Stands for a write that has to wait, for example for a database.
    async fn add(&self, amount: i64) {
        yield_now().await;
        *self.0.lock().unwrap() += amount;
    }

    fn balance(&self) -> i64 {
        *self.0.lock().unwrap()
    }
}

type Accounts = Arc<(Account, Account)>;

async fn transfer(cx: &Cx, accounts: Accounts, amount: i64) {
    // Phase 1: prepare. This may fail, wait or be cancelled.
    yield_now().await;

    // Phase 2: commit. Cancelled before it starts, this task changes nothing;
    // once started, it finishes. The section masks at most 16 polls.
    let mut commit = cx
        .spawn(move |cx| async move {
            commit_section(&cx, 16, async {
                accounts.0.add(-amount).await;
                accounts.1.add(amount).await;
            })
            .await;
        })
        .expect("the region accepts work");
    yield_now().await; // other work: dropped here, the commit still completes
    commit.join(cx).await.expect("the commit finished");
}

let runs = Mutex::new(Vec::new());
let report = lab(42)
    .with_cancellation_injection(InjectionStrategy::AllPoints)
    .with_all_oracles()
    .run_owned(|injector| {
        let accounts: Accounts = Arc::new((Account(Mutex::new(100)), Account(Mutex::new(0))));
        runs.lock().unwrap().push(Arc::clone(&accounts));
        InstrumentedFuture::new(
            async move {
                let cx = Cx::current().expect("run_owned runs this as a task");
                transfer(&cx, accounts, 30).await;
            },
            injector,
        )
    });
assert!(report.all_passed(), "{report}");

// No oracle knows what a balance is, so look at the accounts of every run.
let runs = runs.into_inner().unwrap();
assert_eq!(runs.len(), report.tests_run + 1); // the recording comes first
for (run, accounts) in runs.iter().enumerate() {
    let balances = (accounts.0.balance(), accounts.1.balance());
    assert!(matches!(balances, (100, 0) | (70, 30)), "run {run}: {balances:?}");
}
```

Written as in the [overview](#overview), with both writes awaited one after the other in the
future itself, a run ends with the balances `(70, 0)`, and `all_passed()` is still true.

If the two writes need no await, no task is needed either: reserve both permits first, then
send both without an await in between.

### Pattern 2: RAII Guards

Use guard types that clean up on drop:

```rust
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};
use asupersync::runtime::yield_now;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct ConnectionGuard(Arc<AtomicUsize>);

impl ConnectionGuard {
    fn open(connections: &Arc<AtomicUsize>) -> Self {
        connections.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(connections))
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        // Cleanup happens even if cancelled
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn use_connection(connections: Arc<AtomicUsize>) {
    let _guard = ConnectionGuard::open(&connections);
    yield_now().await; // dropped here, the guard still closes the connection
}

let connections = Arc::new(AtomicUsize::new(0));
let report = lab(42)
    .with_cancellation_injection(InjectionStrategy::AllPoints)
    .run_owned(|injector| {
        InstrumentedFuture::new(use_connection(Arc::clone(&connections)), injector)
    });
assert!(report.all_passed(), "{report}");
assert_eq!(connections.load(Ordering::Relaxed), 0);
```

### Pattern 3: Finalizer Registration

For cleanup that has to await, register a finalizer in a child region. The region owns it:
it runs after the region's work is done, whether the body finished or was dropped.

```rust
use asupersync::Cx;
use asupersync::cx::{ChildRegionError, ChildRegionSpec};
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};
use asupersync::runtime::yield_now;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Batch {
    Untouched,
    Written,
    Committed,
}

async fn process_batch(cx: &Cx, batch: Arc<Mutex<Batch>>) -> Result<(), ChildRegionError> {
    let work = cx.open_child_region(ChildRegionSpec::inherit()).await?;

    // Register the finalizer before the first change.
    let undo = Arc::clone(&batch);
    work.defer_async(async move {
        yield_now().await; // a rollback that has to wait
        let mut batch = undo.lock().unwrap();
        if *batch == Batch::Written {
            *batch = Batch::Untouched;
        }
    })
    .await?;

    *batch.lock().unwrap() = Batch::Written;
    yield_now().await; // dropped here, the finalizer rolls back
    *batch.lock().unwrap() = Batch::Committed;

    work.close().await // runs the finalizer and waits for it
}

let runs = Mutex::new(Vec::new());
let report = lab(42)
    .with_cancellation_injection(InjectionStrategy::AllPoints)
    .with_all_oracles()
    .run_owned(|injector| {
        let batch = Arc::new(Mutex::new(Batch::Untouched));
        runs.lock().unwrap().push(Arc::clone(&batch));
        InstrumentedFuture::new(
            async move {
                let cx = Cx::current().expect("run_owned runs this as a task");
                process_batch(&cx, batch).await.expect("the region closed");
            },
            injector,
        )
    });
assert!(report.all_passed(), "{report}");
for batch in runs.into_inner().unwrap() {
    assert_ne!(*batch.lock().unwrap(), Batch::Written);
}
```

`defer_async` registers nothing until you await it.

### Pattern 4: Masking Critical Sections

Masking hides a cancellation request from the code inside, so that its checkpoints and
cancel-aware awaits carry on:

```rust
use asupersync::Cx;
use asupersync::combinator::commit_section;
use asupersync::runtime::yield_now;

async fn atomic_update(cx: &Cx, state: &mut Vec<&'static str>) {
    // Synchronous steps
    cx.masked(|| {
        state.push("begin");
        state.push("update");
    });

    // Steps that await, for at most 16 polls
    commit_section(cx, 16, async {
        yield_now().await;
        state.push("commit");
    })
    .await;
}
```

Masking does not keep the future alive. Whoever owns it can still drop it at an await, as
`Cx::race` does with its losers and the injector does at its point. A section that must
finish belongs into a task of its own, as in [Pattern 1](#pattern-1-two-phase-commit).

Keep such sections short: until they end, the task does not respond to cancellation.

## CI Integration

### JSON Output for Parsing

```rust
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};

let report = lab(42)
    .with_cancellation_injection(InjectionStrategy::AllPoints)
    .run_owned(|injector| InstrumentedFuture::new(async { 7 }, injector));
let json = report.to_json();
println!("{}", serde_json::to_string_pretty(&json).unwrap());
assert_eq!(json["summary"]["verdict"], "PASS");
```

The output has two keys:

| Key | Content |
|---|---|
| `summary` | `total_await_points`, `tests_run`, `passed`, `failed`, `strategy`, `seed`, `verdict` |
| `failures` | One object for each failed run: `index`, `injection_point`, `outcome`, `await_points_before`, `oracle_violations`, `reproduction_code` |

### JUnit XML for Test Frameworks

```rust,no_run
use asupersync::lab::{InstrumentedFuture, lab};

let report = lab(42).run_owned(|injector| InstrumentedFuture::new(async { 7 }, injector));
std::fs::write("test-results.xml", report.to_junit_xml()).unwrap();
```

Most CI systems (Jenkins, GitHub Actions, GitLab CI) can parse JUnit XML for
test result visualization and failure tracking.

### Recommended CI Strategy

For CI pipelines, balance coverage with execution time. Call a function like this one from a
`#[test]`:

```rust
use asupersync::lab::{InjectionStrategy, InstrumentedFuture, lab};
use asupersync::runtime::yield_now;

async fn my_critical_operation() {
    yield_now().await;
}

fn cancellation_injection_ci() {
    // Use environment variable for seed to enable reproduction
    let seed = std::env::var("CI_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        });

    println!("Using seed: {seed}");

    // In CI, use RandomSample for speed; locally, use AllPoints for thoroughness
    let strategy = if std::env::var("CI").is_ok() {
        InjectionStrategy::RandomSample(10)
    } else {
        InjectionStrategy::AllPoints
    };

    let report = lab(seed)
        .with_cancellation_injection(strategy)
        .with_all_oracles()
        .run_owned(|injector| InstrumentedFuture::new(my_critical_operation(), injector));

    if !report.all_passed() {
        // Output JSON for CI parsing
        eprintln!("{}", serde_json::to_string_pretty(&report.to_json()).unwrap());
        panic!("Cancellation injection tests failed. Seed: {seed}");
    }
}

cancellation_injection_ci();
```

## Troubleshooting

### Test Hangs

**Symptom**: Test never completes.

**Cause**: The instrumented future entered an infinite loop or deadlock. `run_owned` gives up
after 100,000 steps and reports `Timeout`. `run` has no limit unless you set one.

**Fix**: Set `.max_steps(10_000)` on the lab builder. No limit helps if a single poll never
returns.

### Non-Deterministic Failures

**Symptom**: Same seed gives different results.

**Cause**: Code uses real time, random numbers, or non-deterministic I/O.

**Fix**: Ensure all randomness and time comes from the lab runtime's virtual clock.

### Too Many Await Points

**Symptom**: Test takes too long with AllPoints.

**Cause**: Complex futures with many await points.

**Fix**: Use `RandomSample` or `FirstN` for routine CI, AllPoints for release validation.

## API Reference

### Key Types

#### AwaitPoint

Identifies a specific await point within a task:

```text
pub struct AwaitPoint {
    /// The task this await point belongs to (optional).
    pub task_id: Option<TaskId>,
    /// The sequential number of this await point (1-based).
    pub sequence: u64,
    /// Optional source location (file:line) for debugging.
    pub source_location: Option<String>,
}
```

```rust
use asupersync::lab::AwaitPoint;

let point = AwaitPoint::new(None, 5); // or Some(task_id)
let anonymous = AwaitPoint::anonymous(10); // no task association
let with_location = AwaitPoint::anonymous(5).with_source("src/lib.rs:42");
assert_eq!(with_location.source_location(), Some("src/lib.rs:42"));
```

#### InstrumentedFuture

Wraps any future to track await points:

```rust
use asupersync::lab::{CancellationInjector, InstrumentedFuture};

let instrumented = InstrumentedFuture::new(async { 7 }, CancellationInjector::inject_at(1));
let recording = InstrumentedFuture::recording(async { 7 });

assert_eq!(instrumented.await_count(), 0); // current await counter
assert!(!instrumented.was_cancelled()); // whether cancellation was injected
assert_eq!(instrumented.injection_point(), None); // which point was injected (if any)
assert!(recording.injector().recorded_points().is_empty()); // reference to the injector
```

Output type wraps the inner future's result:

```text
pub enum InstrumentedPollResult<T> {
    /// The inner future returned this result.
    Inner(T),
    /// Cancellation was injected at this await point.
    CancellationInjected(u64),
}
```

#### CancellationInjector

Controls when and where cancellation is injected:

```rust
use asupersync::lab::{AwaitPoint, CancellationInjector, InjectionStrategy};

// Recording mode - tracks await points without injecting
let recording = CancellationInjector::recording();

// Inject at a specific sequence number, at a specific (task-aware) await point,
// at every Nth await point, or as a strategy says
let at_three = CancellationInjector::inject_at(3);
let at_point = CancellationInjector::inject_at_point(AwaitPoint::anonymous(3));
let every_fourth = CancellationInjector::inject_every_nth(4);
let custom = CancellationInjector::with_strategy(InjectionStrategy::FirstN(5));

// Query recorded points
let points: Vec<u64> = recording.recorded_points();
let count: u64 = recording.injection_count();
recording.clear_recorded(); // reset for reuse
assert!(points.is_empty() && count == 0);
```

#### InjectionRunner (Low-Level)

Orchestrates recording and injection phases without Lab integration. Like `run`, it cannot
find a leak:

```rust
use asupersync::lab::{
    InjectionOutcome, InjectionRunner, InjectionStrategy, InstrumentedFuture,
    InstrumentedPollResult,
};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

let mut runner = InjectionRunner::new(42); // seed

// Simple interface: the last closure judges the result
let report = runner.run_simple(
    InjectionStrategy::FirstN(5),
    |injector| InstrumentedFuture::new(async { 7 }, injector),
    |result| {
        matches!(
            result,
            InstrumentedPollResult::Inner(7) | InstrumentedPollResult::CancellationInjected(_)
        )
    },
);
assert!(report.all_passed());

// Full control over polling
let report = runner.run_with_injection(
    InjectionStrategy::AllPoints,
    |injector| InstrumentedFuture::new(async { 7 }, injector),
    |instrumented| {
        let mut instrumented = pin!(instrumented);
        let mut context = Context::from_waker(Waker::noop());
        match instrumented.as_mut().poll(&mut context) {
            Poll::Ready(_) => InjectionOutcome::Success,
            Poll::Pending => InjectionOutcome::Timeout,
        }
    },
);
assert!(report.all_passed());
```

#### LabInjectionConfig and LabInjectionRunner

The configuration and the runner behind the `lab(seed)` builder:

```rust
use asupersync::lab::{
    InjectionMode, InjectionStrategy, InstrumentedFuture, LabInjectionConfig, LabInjectionRunner,
};

let config = LabInjectionConfig::new(42) // seed
    .with_strategy(InjectionStrategy::AllPoints)
    .with_all_oracles() // enable oracle verification
    .stop_on_failure(true) // stop at first failure
    .max_steps_per_run(10_000); // prevent infinite loops
assert_eq!(config.seed(), 42);
assert!(matches!(config.strategy(), InjectionStrategy::AllPoints));

let mut runner = LabInjectionRunner::new(config);

// The default choice
let report = runner.run_owned(|injector| InstrumentedFuture::new(async { 7 }, injector));
assert!(report.all_passed());

// The same with access to the runtime, the oracle suite and the owning region
let report = runner.run_owned_with_lab(|injector, runtime, _oracles, region| {
    // Set up state for this run before the future starts
    assert!(runtime.state.register_sync_finalizer(region, || {}));
    InstrumentedFuture::new(async { 7 }, injector)
});
assert!(report.all_passed());

assert_eq!(runner.current_mode(), InjectionMode::Recording); // between runs
```

`run_simple` and `run_with_lab` are the counterparts of the builder's `run` and
`run_with_lab` for [borrowed and `!Send` futures](#borrowed-and-send-futures).

#### LabInjectionReport

Extended report with oracle violations:

```text
pub struct LabInjectionReport {
    pub total_await_points: usize,
    pub tests_run: usize,
    pub successes: usize,
    pub failures: usize,
    pub results: Vec<LabInjectionResult>,
    pub strategy: String,
    pub seed: u64,
}

// Query
report.all_passed()          // bool
report.failures()            // Vec<&LabInjectionResult>
report.categorize_failures() // (injection_failures, oracle_failures)

// Output
report.to_json()       // serde_json::Value
report.to_junit_xml()  // String
report.display()       // LabInjectionReportDisplay (implements Display)
format!("{report}")    // human-readable output
```

#### LabInjectionResult

Individual test result with oracle information:

```text
pub struct LabInjectionResult {
    pub injection: InjectionResult,
    pub oracle_violations: Vec<OracleViolation>,
}

result.is_success()             // both injection and oracles passed
result.reproduction_code(seed)  // Rust code to reproduce this failure
```

#### InjectionOutcome

Classification of test results:

```text
pub enum InjectionOutcome {
    Success,                    // Handled correctly
    Panic(String),              // Panicked
    AssertionFailed(String),    // Assertion failed
    Timeout,                    // Timed out
    ResourceLeak(String),       // Resource leaked
}
```

### Module Structure

```text
asupersync::lab
├── mod.rs                      # Re-exports
├── instrumented_future.rs      # Core injection framework
│   ├── AwaitPoint
│   ├── InstrumentedFuture<F>
│   ├── InstrumentedPollResult<T>
│   ├── CancellationInjector
│   ├── InjectionStrategy
│   ├── InjectionMode
│   ├── InjectionRunner
│   ├── InjectionReport
│   ├── InjectionResult
│   └── InjectionOutcome
├── injection.rs                # Lab runtime integration
│   ├── LabInjectionConfig
│   ├── LabInjectionRunner
│   ├── LabInjectionReport
│   ├── LabInjectionResult
│   ├── LabBuilder
│   └── lab()
└── oracle/                     # Verification oracles
    ├── OracleSuite
    ├── TaskLeakOracle
    ├── QuiescenceOracle
    ├── LoserDrainOracle
    ├── ObligationLeakOracle
    ├── FinalizerOracle
    └── DeterminismOracle
```

### Fluent API Quick Reference

```text
lab(seed)                                    // Create builder
    .with_cancellation_injection(strategy)   // Set strategy
    .with_all_oracles()                      // Enable oracles
    .stop_on_failure(true)                   // Stop on first failure
    .max_steps(10_000)                       // Prevent hangs
    .run_owned(|injector| /* ... */)         // Run and check
```

## Conformal Bounds on Cancellation Latency (spec)

This chapter is a specification. No part of the crate emits a `CancelLatencyBound` yet. The
calibrator in [`lab::conformal`](../src/lab/conformal.rs) covers oracle metrics.

We want **distribution-free** guarantees on how long cancellation/drain takes.
Conformal prediction gives a simple, deterministic bound that holds under
minimal assumptions.

### Definitions

- `T_request`: time (or tick) when cancellation is requested
- `T_complete`: time (or tick) when the task reaches `Completed(Cancelled)`
- `L = T_complete - T_request`: observed drain latency

### Calibration (per workload or policy)

Collect a calibration set of latencies `L_1..L_n` from lab runs (or production
traces with deterministic replay). For a target coverage `1 - alpha`, compute:

```text
k = ceil((n + 1) * (1 - alpha))
bound = kth_order_statistic(L_1..L_n, k)
```

This `bound` is a **distribution-free** upper bound: future latencies exceed it
with probability at most `alpha`, assuming exchangeability.

### Reporting format (diagnostics)

Report the bound alongside the target coverage:

```text
CancelLatencyBound {
  coverage: 0.99,
  bound_ticks: 1234,
  sample_count: 512,
  scope: "task" | "region" | "workload"
}
```

### Integration points

- Lab runtime: compute bounds from deterministic test suites and emit in reports.
- Production traces: compute bounds from replayable traces, tagged by workload.
- CI: verify coverage on synthetic schedules (below).

### Synthetic coverage tests (acceptance)

1. Generate a known distribution of drain latencies in the lab runtime.
2. Calibrate on a subset; evaluate on a held-out subset.
3. Assert empirical coverage `>= 1 - alpha` within tolerance.

This provides an automated check that the conformal bound is correctly computed.

## See Also

- [Macro DSL](./macro-dsl.md) - Structured concurrency macros
- [`examples/cancellation_injection.rs`](../examples/cancellation_injection.rs)
- Source: [`lab::injection`](../src/lab/injection.rs)
- Source: [`lab::instrumented_future`](../src/lab/instrumented_future.rs)
- Source: [`lab::oracle`](../src/lab/oracle/mod.rs)
