# Asupersync On-Ramp

This guide starts with a normal async entry point and adds one layer at a time.
Every level is a complete program under `examples/`; the commands below compile
and run those exact files.

| Level | Add these concepts | Example |
| --- | --- | --- |
| 0 | Attribute entry point; no runtime concepts yet | [`onramp_level0.rs`](../examples/onramp_level0.rs) |
| 1 | Prelude, `Cx`, `Outcome`, and `Budget` | [`onramp_level1.rs`](../examples/onramp_level1.rs) |
| 2 | Scope, region ownership, policy, `JoinSet`, and fibers | [`onramp_level2.rs`](../examples/onramp_level2.rs), [`fibers_borrowing.rs`](../examples/fibers_borrowing.rs) |
| 3 | Obligations, two-phase effects, and deterministic lab oracles | [`onramp_level3.rs`](../examples/onramp_level3.rs) |

## Level 0: enter the runtime

Start with the attribute macro and one import:

```rust
use asupersync::main;

#[main]
async fn main() {
    println!("hello from asupersync");
}
```

`#[main]` builds and drives the production runtime. There is no builder,
executor handle, or capability to learn before the first program runs.

```bash
cargo run --example onramp_level0
```

## Level 1: name cancellation and resource bounds

Level 1 imports the curated prelude. `Cx` carries cancellation and runtime
capabilities. `Outcome<T, E>` preserves the difference between success,
ordinary failure, cancellation, and panic. `Budget` composes bounds with
`meet`, which keeps the tighter quota or deadline.

The complete program is
[`examples/onramp_level1.rs`](../examples/onramp_level1.rs):

```bash
cargo run --example onramp_level1
```

Keep ordinary domain errors in `Outcome::Err`. A cancellation request is
`Outcome::Cancelled`, not a made-up domain error, and a panic remains
`Outcome::Panicked`.

## Level 2: own fan-out

Tasks belong to regions. `cx.scope_with_budget(...)` returns a scope for the
current region with a budget no looser than its parent. `JoinSet::new(&scope)`
spawns every member through that scope and drains collected members:

```bash
cargo run --example onramp_level2
```

The default scope policy is `FailFast`, but a scope's policy is only a type
marker: when a task of the scope fails, its siblings keep running. To cancel
them, choose one of these:
- `JoinSet::try_join_all` cancels the other members of the set when one fails.
- `cx.open_policy_region(spec, policy, limit)` opens a child region that applies
  its policy. With `FailFast` a failing member cancels its siblings, also while
  the owner waits for something else. With `CollectAll` they keep running.

This API intentionally does not hide a new child-region allocation:
`cx.scope()` and `cx.scope_with_budget(...)` refer to the current region. Code
that needs a fresh child-region boundary uses the explicit `Scope::region`
state-threaded API. In both cases, the runtime owns every admitted task and
region close is the quiescence backstop.

Use `JoinSet::join_next` for completion order, `join_all` for spawn order, and
`cancel_all` when you want to request cancellation and drain the remaining
members explicitly.

When the fan-out needs concurrency but not parallelism, or the children should
borrow the caller's data, use `fiber::scope` instead of tasks:

```bash
cargo run --example fibers_borrowing
```

Fibers run inside the calling task. They need no `'static` bound and no spawn
authority, and the scope returns only after every fiber has finished. Each
fiber has its own cancellation:
- the task's cancellation reaches every fiber;
- `FiberHandle::cancel` stops one fiber;
- a panicking fiber cancels its siblings.

## Level 3: prove the cleanup contract

The channel send in
[`examples/onramp_level3.rs`](../examples/onramp_level3.rs) is two-phase:
`reserve` waits cancel-safely, and `send` commits the reserved slot. Dropping an
uncommitted permit aborts it cleanly.

The same program then runs a deterministic lab task that reserves a real
`mpsc` permit and lets it escape without `send` or `abort`. Stock permits are
runtime obligations, so no hand-built obligation record is needed: panic-on-leak
is disabled so the example can inspect the report, and the `obligation_leak`
oracle must report the leaked `SendPermit`:

```bash
cargo run --example onramp_level3
```

That failure is the lesson. Production code must resolve every obligation;
tests should make the lab prove the invariant instead of trusting cleanup
comments.

## Where to go next

- [`examples/README.md`](../examples/README.md) indexes every runnable example
  and scenario.
- [`TESTING_FOR_AGENTS.md`](../TESTING_FOR_AGENTS.md) chooses between unit,
  lab, exploration, and scenario tests.
- [`docs/macro-dsl.md`](macro-dsl.md) covers `scope!`, `spawn!`, `join!`, and
  `race!`.
- [`docs/cancellation-testing.md`](cancellation-testing.md) goes deeper on
  deterministic cancellation injection and cleanup oracles.
