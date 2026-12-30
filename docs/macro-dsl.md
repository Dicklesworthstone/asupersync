# Structured Concurrency Macro DSL

This document describes the Asupersync macro DSL for structured concurrency:
`#[main]`, `#[test]`, `#[lab_test]`, `scope!`, `spawn!`, `join!`, `join_all!`,
`race!`, and `select!`.

The macros are designed to reduce boilerplate while preserving Asupersync
invariants: structured concurrency, cancellation correctness, and deterministic
testing.

Every Rust sample below is a complete program or test that needs only the
default features of `asupersync`. A crate of this repository that has nothing
else compiles and runs them (`tests/fixtures/ucr01-host-worker-pump-consumer`).
Syntax summaries and expansions are not programs; they stand in plain text
blocks.

## Enable Macros

The macro DSL ships in the default feature set, so a standard dependency is
enough. If you disable default features, re-enable `proc-macros` explicitly.

```toml
[dependencies]
asupersync = "0.7.0"
```

```toml
[dependencies]
asupersync = { version = "0.7.0", default-features = false, features = ["proc-macros"] }
```

`#[lab_test]` then also needs `full-runtime`, which holds the lab.

All macros of this document are at the crate root and in
`asupersync::proc_macros`:

```rust
use asupersync::proc_macros::{join, join_all, lab_test, main, race, scope, select, spawn, test};
```

Up to and including v0.7.0, `#[lab_test]` compiles only with the feature
`test-internals`, and `#[test]` only under its full path `#[asupersync::test]`.

## Supported Contract

| Macro | `proc-macros` build | No-`proc-macros` build | Current semantics |
|------|----------------------|------------------------|-------------------|
| `scope!` | Supported and re-exported by `asupersync` | Unavailable | Binds a `Scope` for the current region; does not create a fresh child-region boundary |
| `spawn!` | Supported and re-exported by `asupersync` | Unavailable | Expands to `Scope::spawn_registered`; requires ambient `__state` and `__cx` |
| `join!` | Supported and re-exported by `asupersync` | Contract-enforcement `compile_error!` fallback | Polls all branches concurrently in one `poll_fn`; pending branches never block ready ones |
| `join_all!` | Supported and re-exported by `asupersync` | Unavailable | Concurrent like `join!`, returns an array (branches share one type) |
| `race!` | Supported and re-exported by `asupersync` | Contract-enforcement `compile_error!` fallback | Expands to `Cx::race_drained*`; losers are protocol-cancelled **and drained** |
| `select!` | Supported and re-exported by `asupersync` | Unavailable | N-ary heterogeneous select; blocking form drains losers via `Cx::race_drained`, optional `else` arm is a non-blocking Go-style default |
| `#[main]` / `#[test]` | Supported and re-exported by `asupersync` | Unavailable | Runs async entry functions on the production runtime and optionally injects the installed root `Cx` |
| `#[lab_test]` | Supported and re-exported by `asupersync` | Unavailable | Runs deterministic lab tests under one seed or a seed matrix and fails with seed/rerun details |

`session_protocol!` is only in `asupersync::proc_macros`. `#[explore_seeds]` and
`#[conformance]` are only in the crate `asupersync-macros`.

`#[main]` and `#[test]` are production-runtime entry attributes. They build an
`asupersync::runtime::Runtime`, call `block_on`, and allow an optional
`cx: &Cx` parameter that is bound from the root context installed by `block_on`.
They accept `flavor`, `workers`, `budget`, `blocking`, `drain_ms`, and
`drain_report` arguments (`#[main]` also `drain_timeout_exit_code`) and reject
unsupported signatures at macro expansion time.

The attribute writes the root context into the function in place of the parameter,
so the compiler reports an import of `Cx` that only this signature uses as unused.
Write `cx: &asupersync::Cx` in that case, as the examples below do.

When paired with a runtime that provides `Runtime::drain_root_region`, the
macros drain the root region after the entry future returns: every task that
outlived the entry future is protocol-cancelled with `CancelKind::Shutdown`
and given `drain_ms` (default 2000) to run its cleanup before teardown drops
whatever is still running. `drain_ms = 0` restores drop-at-teardown.

A drain that times out does not change the exit status of the program.
`#[main(drain_timeout_exit_code = 75)]` makes it 75, unless `main` panicked or
returned an `Err`. `drain_report = true` prints the outcome of every drain to
stderr. With the feature `tracing-integration`, `Runtime::drain_root_region`
also emits one warning event on a timeout, with the number of tasks,
obligations, regions and finalizers that are left.

A runtime from before that API, such as `0.4.3`, keeps its drop-at-teardown
behavior when `drain_ms` is omitted. An explicit positive `drain_ms` and a
`drain_timeout_exit_code` need the API and do not compile without it.

Defaults differ by attribute, mirroring tokio: `#[main]` builds
`RuntimeBuilder::multi_thread()` (the host-independent default worker count,
currently 4; pass `workers = N` or `flavor = "current_thread"` to change it),
while `#[test]` builds `RuntimeBuilder::current_thread()` so test bodies stay
replay-stable. Both configure an on-demand blocking pool
(`blocking_threads(0, 512)`, the `RuntimeBuilder` default, named explicitly) so
`spawn_blocking` offloads to a dedicated thread; `blocking = N` changes the cap
and `blocking = 0` emits `blocking_threads(0, 0)`, which runs it inline.

```rust
use asupersync::main;

#[main(flavor = "current_thread", workers = 1, budget = 128)]
async fn main(cx: &asupersync::Cx) -> Result<(), asupersync::Error> {
    cx.checkpoint()?;
    Ok(())
}
```

`#[test]` uses the same production runtime path under the Rust test harness:

```rust,test_harness
use asupersync::test;

#[test(flavor = "multi_thread", workers = 2)]
async fn production_runtime_smoke(cx: &asupersync::Cx) {
    cx.checkpoint().expect("nobody cancels this task");
}
```

`#[lab_test]` wraps deterministic lab tests in a fixed seed or seed matrix,
drives the lab to quiescence, and fails with the exact seed plus a rerun command
when the body, oracle report, or invariant report fails. Without `seeds` it runs
the seed 0.

```rust,test_harness
use asupersync::{lab::LabRuntime, lab_test};

#[lab_test(seeds = 0..16)]
fn invariant_matrix(lab: &mut LabRuntime) {
    assert!(lab.config().seed < 16);
}
```

The async form receives a `&Cx` and runs as the root task of a lab. With
`auto_advance` the virtual clock moves to the next timer whenever the lab is idle:

```rust,test_harness
use asupersync::lab_test;
use asupersync::time::sleep;
use std::time::Duration;

#[lab_test(seeds = 7..9, auto_advance)]
async fn an_hour_passes_at_once(cx: &asupersync::Cx) {
    let start = cx.now();
    let hour = Duration::from_secs(3600);
    let mut child = cx
        .spawn(move |child| async move {
            sleep(child.now(), hour).await;
            42
        })
        .expect("spawn a task");
    assert_eq!(child.join(cx).await.expect("the task ends well"), 42);
    assert_eq!(cx.now(), start + hour);
}
```

A third argument, `chaos`, injects faults, cancellation among them. The body of
such a test must accept that any `cx` operation can answer "cancelled".

## Quick Start (Runnable)

A whole program, run by the production runtime:

```rust
use asupersync::{join, main};

#[main]
async fn main(cx: &asupersync::Cx) {
    let mut task = cx.spawn(|_| async { 40 }).expect("spawn a task");
    let (forty, two) = join!(task.join(cx), async { 2 });
    assert_eq!(forty.expect("the task ends well") + two, 42);
}
```

## What to Know First

- `scope!` binds the existing region. It opens no region of its own, and it does
  not wait for the tasks started in it. For a region that ends before its parent,
  use `Cx::open_child_region`; closing it cancels its tasks and waits for them.
- `spawn!` needs a `&mut RuntimeState`. Only a lab or test harness has one. In a
  running program, start tasks with `cx.spawn(...)`, or with
  `cx.spawn_in(&scope, ...)` to give them the budget of a `scope!`.
- A `TaskHandle` is not a future. Wait for the task with `handle.join(cx).await`,
  which is also what goes into `join!`.
- `race!` and the blocking form of `select!` start every branch as a region task.
  They cancel every loser **and drain it**: they await its end before they
  return. Branches and their outputs must therefore be `Send + 'static`, and `cx`
  must be able to spawn. The `Cx::race*` methods without `drained` in their name
  drop the losers instead; they take futures that are not `'static`.
- `join!` and `join_all!` poll all branches in the calling task: concurrent, but
  not parallel. Three sleeps of the same length take as long as one.

## Macro Reference

### scope!

Create a `Scope` binding for the current region. The macro binds a `scope`
variable inside the body.

**Syntax**

```text
scope!(cx, { ... })
scope!(cx, "name", { ... })
scope!(cx, budget: Budget::INFINITE, { ... })
scope!(cx, state: &mut state, { ... })
scope!(cx, "name", budget: Budget::INFINITE, state: &mut state, { ... })
```

A name comes first. `budget:` and `state:` follow in any order.

**Expansion (conceptual)**

```text
{
    let __cx = &cx;
    let __scope = __cx.scope();   // or __cx.scope_with_budget(budget)
    let __state = state;          // only with `state:`
    async move {
        let scope = __scope;
        /* body */
    }.await
}
```

**Example**

```rust
use asupersync::cx::ChildRegionSpec;
use asupersync::{Budget, main, scope};
use std::time::Duration;

#[main]
async fn main(cx: &asupersync::Cx) {
    let region = scope!(cx, "outer", { scope.region_id() });

    // The same region again, with a deadline for the tasks started here.
    let limit = Budget::INFINITE.with_timeout(cx.now(), Duration::from_secs(5));
    let has_deadline = scope!(cx, budget: limit, {
        assert_eq!(scope.region_id(), region);
        let mut task = cx
            .spawn_in(&scope, |child| async move { child.budget().deadline.is_some() })
            .expect("spawn a task");
        task.join(cx).await.expect("the task ends well")
    });
    assert!(has_deadline);

    // A region of its own. Closing it cancels its tasks and waits for them.
    let child = cx
        .open_child_region(ChildRegionSpec::inherit())
        .await
        .expect("open a child region");
    assert_ne!(child.cx().region_id(), region);
    child.close().await.expect("close the child region");
}
```

**Notes**

- `scope!` always inserts `.await`, so it must be invoked inside an async context.
- A budget can only tighten what the caller already has.
- The name has no effect at run time.
- `return` is rejected inside the body, except in a closure or an `async` block of
  its own.

### spawn!

Create a task from a lab or test harness that holds the `RuntimeState`.

**Syntax**

```text
spawn!(future)
spawn!("name", future)
spawn!(scope, future)
spawn!(scope, "name", future)
```

In the place of the future you can write `|cx| async move { ... }`, which gives
the task its own context.

**Expansion (conceptual)**

```text
scope
    .spawn_registered(__state, __cx, |_child| async move { future.await })
    .expect("spawn! failed: region closed or not found")
```

**Example**

```rust
use asupersync::runtime::{RuntimeState, TaskHandle};
use asupersync::{Cx, scope, spawn};

/// For a harness: `state` is the state of the runtime that `cx` belongs to.
pub async fn two_tasks(state: &mut RuntimeState, cx: &Cx) -> [TaskHandle<u32>; 2] {
    scope!(cx, state: state, {
        [
            spawn!(async { 1 }),
            spawn!("second", |child| async move {
                u32::from(child.checkpoint().is_ok())
            }),
        ]
    })
}
```

**Notes**

- `spawn!` expects `__state: &mut RuntimeState` and `__cx: &Cx` to be in scope.
  `scope!(..., state: ..., { ... })` introduces both.
- It panics if the region no longer admits tasks. `cx.spawn` returns an error.
- It stores the task but does not schedule it. The harness does that, for example
  with `lab.scheduler.lock().schedule(handle.task_id(), 0)`.
- The name has no effect at run time.

### join!

Join multiple futures and return a tuple of results.

**Syntax**

```text
join!(f1, f2, f3)
join!(cx; f1, f2, f3)
```

**Example**

```rust
use asupersync::{join, main};

#[main]
async fn main(cx: &asupersync::Cx) {
    // The branches may have different types.
    let (number, word) = join!(async { 42 }, async { "ready" });
    assert_eq!((number, word), (42, "ready"));

    // An error in one branch does not stop the other.
    let (good, bad) = join!(async { "7".parse::<i32>() }, async { "x".parse::<i32>() });
    assert_eq!(good, Ok(7));
    assert!(bad.is_err());

    // Tasks are joined through a context.
    let mut first = cx.spawn(|_| async { 1 }).expect("spawn a task");
    let mut second = cx.spawn(|_| async { 2 }).expect("spawn a task");
    let (first, second) = join!(first.join(cx), second.join(cx));
    let sum = first.expect("it ends well") + second.expect("it ends well");
    assert_eq!(sum, 3);
}
```

**Notes**

- Polls all branches concurrently in a single `poll_fn`: each branch is pinned
  once and only the not-yet-ready branches are re-polled per wake, so a pending
  branch never blocks the others. Three 10ms sleeps complete in ~10ms, not 30ms.
- `cx;` is type-checked and reserved for cancellation propagation; the concurrent
  polling itself needs no scheduler support.

### join_all!

Join multiple futures and return an array.

**Syntax**

```text
join_all!(f1, f2, f3)
```

**Example**

```rust
use asupersync::{join_all, main};

async fn square(number: u32) -> u32 {
    number * number
}

#[main]
async fn main() {
    let squares = join_all!(square(1), square(2), square(3));
    assert_eq!(squares.iter().sum::<u32>(), 14);
}
```

**Notes**

- All futures must return the same type.
- The branches are written out in the source. For a number of children that is
  known only at run time, use [fibers](#fan-out-over-borrowed-data-fibers) or
  `cx.spawn`.
- Concurrent, like `join!`: the same single-`poll_fn` expansion, returning an
  array instead of a tuple.

### race!

Race inline futures and return the first completion. Losers are
protocol-cancelled **and drained** — awaited to termination — before the macro
returns, so obligations and finalizers a loser holds are resolved, not
abandoned. This drain guarantee is the differentiator versus a plain
drop-the-losers select (e.g. `tokio::select!`).

**Syntax**

```text
// Factory form (preferred): each branch receives its own child `Cx`.
race!(cx, { move |child| fetch(child, a), move |child| fetch(child, b) })
race!(cx, { "fast" => move |child| f1(child), "slow" => move |child| f2(child) })
race!(cx, timeout: Duration::from_secs(5), { move |child| f1(child), move |child| f2(child) })

// Prebuilt-future form
race!(cx, { f1, f2 })
race!(cx, { "fast" => f1, "slow" => f2 })
race!(cx, timeout: Duration::from_secs(5), { f1, f2 })
```

**Example**

```rust
use asupersync::channel::oneshot;
use asupersync::{main, race};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[main]
async fn main(cx: &asupersync::Cx) {
    // Nothing is ever sent, so only cancellation ends the slow branch.
    let (_silent, mut never) = oneshot::channel::<()>();
    let cleaned_up = Arc::new(AtomicBool::new(false));
    let cleaning = Arc::clone(&cleaned_up);

    let winner = race!(cx, {
        move |_child| async move { "fast" },
        move |child| async move {
            // `child` sees the cancellation of this branch; the caller's `cx` would not.
            let _ = never.recv(&child).await;
            cleaning.store(true, Ordering::SeqCst);
            "slow"
        },
    });

    assert_eq!(winner.expect("one branch wins"), "fast");
    // The slow branch has finished its cleanup before `race!` returned.
    assert!(cleaned_up.load(Ordering::SeqCst));
}
```

**Notes**

- Expands to the drain-correct `Cx::race_drained*` methods (`race_drained_with*`
  for the factory form): each branch is spawned as a region task and resolved
  through `Scope::race_all`. Every branch must use the same form.
- Branches and their outputs must be `Send + 'static`, and `cx` must carry spawn
  authority (a runtime-wired context).
- Semantics: the winner returns first; every loser is cancelled and drained.
- Each branch runs in its own child region of the caller's region. Once the
  race resolves, everything a losing branch spawned through its own context
  (and their descendants) is cancelled and awaited before the race returns;
  on a failed race (owner cancellation, admission failure) that covers every
  branch. Tasks the winner spawned keep running, and the winner's region
  closes by itself once they finish. A caller region with admission limits
  keeps branches directly in that region, so its limits still apply.
- **A branch must use its own context to observe loser cancellation.** Loser
  cancellation targets the branch's task. A prebuilt future that awaits a
  cancel-aware operation on the caller's `cx` (for example `rx.recv(&cx)`) never
  sees it, so the drain waits until that branch finishes on its own. Use the
  factory form and pass `child` to the branch's operations, or call
  `Cx::current()` inside the branch.
- Owner cancellation: if the task awaiting `race!` is cancelled while every
  branch is still pending, that cancellation is forwarded to all branches, they
  are drained, and the race returns `Err(JoinError::Cancelled(_))` with the
  owner's reason. A branch panic still takes precedence.
- `timeout:` with the factory form cancels and drains every branch when the
  deadline passes and returns `Err(JoinError::Cancelled(_))` with a timeout
  reason. With prebuilt futures an elapsed deadline abandons the race by drop.
- For a lower-level drop-on-cancel select over non-`'static` inline futures,
  call `Cx::race*` directly.

### select!

Select over **heterogeneous** branches — each branch awaits its own future type
and runs a handler arm; every handler must yield the same result type. `select!`
lifts the fixed `Race2`/`Race3`/`Race4` arity ceiling and is the drain-correct
alternative to `tokio::select!`.

**Syntax**

```text
// blocking, drain-correct: Result<R, JoinError>
select!(cx, { pattern = move |child| future => handler, ... })
select!(cx, { pattern = future => handler, ... })
select!(cx, biased, { pattern = future => handler, ... })

// non-blocking Go-style default: R
select!(cx, { pattern = future => handler, ..., else => handler })
```

**Example**

```rust
use asupersync::channel::{mpsc, oneshot};
use asupersync::{main, select};

#[main]
async fn main(cx: &asupersync::Cx) {
    let (numbers, mut next_number) = mpsc::channel::<u32>(1);
    let (_silent, mut next_word) = oneshot::channel::<String>();
    numbers.send(cx, 7).await.expect("the receiver is open");

    // The branches receive different types; their handlers return the same one.
    let chosen = select!(cx, {
        number = move |child| async move { next_number.recv(&child).await } => match number {
            Ok(number) => format!("number {number}"),
            Err(_) => "no number".to_owned(),
        },
        word = move |child| async move { next_word.recv(&child).await } => match word {
            Ok(word) => format!("word {word}"),
            Err(_) => "no word".to_owned(),
        },
    });
    assert_eq!(chosen.expect("one branch wins"), "number 7");

    // With `else` nothing waits.
    let (_quiet, mut empty) = mpsc::channel::<u32>(1);
    let now = select!(cx, {
        number = empty.recv(cx) => number.ok(),
        else => None,
    });
    assert_eq!(now, None);
}
```

**Two forms**

- **Blocking** (no `else`): each `pat = fut => handler` branch is rewritten into
  `async move { let pat = fut.await; handler }`, and the homogeneous per-branch
  list routes through `Cx::race_drained`. The first branch to win resolves the
  macro; every loser is protocol-cancelled **and drained** before it returns.
  Resolves to `Result<R, JoinError>`. Branch futures and `R` must be
  `Send + 'static`, and `cx` must carry spawn authority. As with `race!`, a
  branch may be a child-context factory (`pat = move |child| work(child) =>
  handler`), and every branch must then use that form. Use it whenever a branch
  awaits a cancel-aware operation, so the operation observes loser and owner
  cancellation on its own context.
- **Non-blocking default** (trailing `else => handler`): each branch is polled
  **exactly once** in source order; the first ready branch wins, otherwise the
  `else` handler runs immediately. This never waits, so it does **not** drain —
  the not-ready branches are dropped. Resolves to `R`.

**Determinism / tie-break**

- Every `select!` is replay-deterministic: same seed ⇒ same winner.
- The blocking form breaks same-turn ties with the runtime drain engine's
  **seeded** scheduler RNG (`Scope::race_all`) — fixed by the seed, not by
  source position, so a different seed may pick a different same-turn winner.
- The `else` form polls in strict **source order** (first listed ready branch
  wins, seed-independent).
- `biased` is accepted on the blocking form for `tokio::select!` familiarity and
  documents that selection is deterministic; it does not impose strict source
  order — use the `else` form for that.

**Handlers**

In the blocking form a handler is the last part of its branch. A loser that still
finishes while it is drained runs its handler too, and the result is thrown away.
Put effects that belong only to the winner after the `select!`.

## Patterns

### Fan-out / fan-in

```rust
use asupersync::main;

async fn length(word: &'static str) -> usize {
    word.len()
}

#[main]
async fn main(cx: &asupersync::Cx) {
    let mut tasks = Vec::new();
    for word in ["fan", "out", "and", "in"] {
        tasks.push(cx.spawn(move |_| length(word)).expect("spawn a task"));
    }
    let mut letters = 0;
    for task in &mut tasks {
        letters += task.join(cx).await.expect("the task ends well");
    }
    assert_eq!(letters, 11);
}
```

### Timeout wrapper

With a factory for every branch, an expired `timeout:` cancels and drains them
all:

```rust
use asupersync::channel::oneshot;
use asupersync::runtime::JoinError;
use asupersync::{main, race};
use std::time::Duration;

#[main]
async fn main(cx: &asupersync::Cx) {
    let (_silent, mut primary) = oneshot::channel::<u32>();
    let (_quiet, mut backup) = oneshot::channel::<u32>();

    let late = race!(cx, timeout: Duration::from_millis(20), {
        move |child| async move { primary.recv(&child).await.ok() },
        move |child| async move { backup.recv(&child).await.ok() },
    });

    assert!(matches!(late, Err(JoinError::Cancelled(_))));
}
```

`race!` needs at least two branches. For one operation use
`asupersync::time::timeout`.

### Fan-out over borrowed data: fibers

There is no fiber macro; `cx::fiber::scope` is a plain function. Use it when
the number of children is dynamic, when they borrow the caller's data, or when
each child needs its own cancellation:

```rust
use asupersync::cx::fiber;
use asupersync::main;

#[main]
async fn main() {
    let words = vec!["structured", "concurrency", "over", "borrowed", "data"];
    let words = &words;
    let letters = fiber::scope(|scope| async move {
        let handles: Vec<_> = words
            .iter()
            .map(|word| scope.spawn(async move { word.len() }))
            .collect();
        let mut letters = 0;
        for handle in handles {
            letters += handle.await.expect("fiber finished");
        }
        letters
    })
    .await;
    assert_eq!(letters, 37);
}
```

Fibers run inside the calling task, like the branches of `join!`, so they are
concurrent but not parallel. Unlike the branches of `race!`, they are not
region tasks: they need no `'static` bound and no spawn authority. The scope
returns only after every fiber has finished:
- the task's cancellation reaches every fiber;
- `FiberHandle::cancel` stops one fiber;
- a panicking fiber cancels its siblings.

A longer version is [`examples/fibers_borrowing.rs`](../examples/fibers_borrowing.rs).

## Examples

Example binaries live in `examples/`:

- `examples/macros_basic.rs`
- `examples/macros_race.rs`
- `examples/macros_nested.rs`
- `examples/macros_error_handling.rs`

Run with:

```bash
cargo run --example macros_basic
```
