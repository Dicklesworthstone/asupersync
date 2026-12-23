# Spork vs OTP: Comparison Matrix and Non-Goals

> What Spork replicates from OTP, what it intentionally does not, and where it
> is strictly stronger.
>
> Bead: bd-2ser2 | Parent: bd-2rm8l

---

## 1. Feature Comparison Matrix

### 1.1 Core Abstractions

| OTP Concept | Spork Equivalent | Status | Structural Difference |
|---|---|---|---|
| Process (`pid`) | Region-owned task (`TaskRecord`) | Implemented | Tasks cannot orphan; region close implies quiescence |
| Mailbox (`!`) | Bounded MPSC with two-phase reserve/commit | Implemented | Sends are cancel-safe; backpressure is explicit, never silent drop |
| `gen_server` | `GenServer` trait (`src/gen_server.rs`) | Implemented | Typed requests; reply obligations are linear tokens |
| `handle_call` | `GenServer::handle_call` + reply obligation | Implemented | Leaked replies are detected deterministically in lab mode |
| `handle_cast` | `GenServer::handle_cast` (bounded mailbox) | Implemented | Backpressure via bounded channel, not unbounded accumulation |
| `handle_info` | `GenServer::handle_info` (Down, Exit, Timeout) | Implemented | System messages deterministically ordered by `(vt, kind_rank, subject_key)` |
| `init` / `terminate` | `on_start` / `on_stop` with separate budgets | Implemented | Init unmasked (skipped if cancelled); drain + on_stop masked with bounded budget |
| Supervisor | `SupervisorBuilder` + compiled topology | Implemented | Deterministic child ordering; restart decisions are immutable trace facts |
| `one_for_one` | `RestartPolicy::OneForOne` | Implemented | Identical semantics |
| `one_for_all` | `RestartPolicy::OneForAll` | Implemented | Concurrent sibling cancellation before reverse-start-order drain (unlike OTP's sequential stop-one-and-wait) |
| `rest_for_one` | `RestartPolicy::RestForOne` | Implemented | Concurrent affected-sibling cancellation before reverse-start-order drain |
| `max_restarts` / `max_seconds` | `RestartConfig { max_restarts, window }` | Implemented | Window uses virtual time (deterministic in lab) |
| Backoff | `BackoffStrategy::None \| Fixed \| Exponential` | Implemented | Virtual-time delays; deterministic under replay |
| `supervisor:start_child/2` | `DynamicSupervisor` (`Cx::open_dynamic_supervisor`) | Implemented | Adds and stops named supervision trees at runtime; a compiled supervisor's own children stay fixed (see NG-5) |
| Link (bidirectional) | `Cx::link`, `Cx::link_trapping` with a per-link `ExitPolicy` | Implemented | Policy is per-link, not global `process_flag(trap_exit)` |
| Monitor (unidirectional) | `Cx::monitor` + `DownNotification` | Implemented | Delivery order deterministic: `(completion_vt, monitored_tid)` |
| Registry (`register/2`) | `TrackedNameRegistry` with lease obligations | Implemented | No global singleton; a name is an obligation charged to its holder's region |
| `global` | `GlobalNameRegistry` | Partial | Names observed across a provisioned cluster; no single owner is guaranteed (see NG-1) |
| `pg` | `ManagedProcessGroup` | Partial | Live groups with checked broadcast, on one node (see NG-4) |
| `gen_event` | `EventManager` | Implemented | Each handler runs in its own supervised task |
| Application (`application`) | `AppSpec` + `CompiledApp` + `AppHandle` | Implemented | Cancel-correct shutdown; drop bomb prevents silent abandonment |

### 1.2 Supervision Strategies

| OTP Strategy | Spork Equivalent | Notes |
|---|---|---|
| `permanent` | `ManagedRestartMode::Permanent` | Restart after any exit, including success (within rate limits) |
| `transient` | `ManagedRestartMode::Transient` | Restart after an error or a panic; success and cancellation end the child |
| `temporary` | `ManagedRestartMode::Temporary` | Never restart |
| Supervisor gives up after too many restarts | `EscalationPolicy` | `Stop`, `Escalate` or `ResetCounter` when the restart window is used up |

`ManagedRestartMode` belongs to the running supervisor (`CompiledSupervisor::bind_managed` and
everything built on it). The older `SupervisionStrategy` (`Stop`, `Restart`, `Escalate`) belongs to
supervised actors and to the decision functions. `bind_managed` does not read it.

### 1.3 Severity and Restart Eligibility

OTP sees one kind of crash. Spork orders outcomes by severity and keeps them apart:

```
Ok < Err < Cancelled < Panicked
```

| Child Outcome | OTP Behavior | Managed Supervisor in Spork |
|---|---|---|
| Normal exit | Restart if `permanent` | Restart if `Permanent` |
| Error | Restart unless `temporary` | Restart unless `Temporary` |
| Cancelled | (No direct equivalent) | Restart only if `Permanent`: cancellation is an external directive, not a transient fault |
| Panic | Restart unless `temporary` | Restart unless `Temporary` |

A restart never changes the outcome of the failed instance, and supervision decisions are immutable facts in traces.

`Supervisor::on_failure` and `CompiledSupervisor::restart_plan_for_failure` are stricter: they return a restart only for `Err`, never for a cancelled or panicked child. INV-6 in `docs/spork_glossary_invariants.md` compares all supervisors.

---

## 2. Where Spork Is Strictly Stronger

### 2.1 Determinism

| Aspect | OTP | Spork |
|---|---|---|
| Scheduling | BEAM real-time; non-deterministic | Lab runtime: seeded scheduling, virtual time, trace replay |
| Message ordering | Non-deterministic across senders | Deterministic in lab (scheduler-determined, seed-stable) |
| Down notifications | Delivery order unspecified | Sorted by `(completion_vt, monitored_tid)` |
| Exit signals | Delivery order unspecified | Sorted by `(exit_vt, from_tid, to_tid, link_ref)` |
| System messages at shutdown | Implementation-dependent order | Sorted by `(vt, kind_rank, subject_key)` |
| Registry collision | Race-dependent | First-commit wins; tie-break via scheduler priority (deterministic in lab) |
| Restart decisions | Dependent on OS scheduling | Process failures by `(vt, tid)` order |

All ordering contracts are trace-visible and testable via `ScheduleCertificate` fingerprints.

### 2.2 Ownership and Safety

| Aspect | OTP | Spork |
|---|---|---|
| Process lifecycle | Convention-based (can detach, leak) | Ownership-enforced: region close guarantees quiescence |
| Reply obligations | Trusted convention | Linear tokens: leaked replies detected at runtime |
| Name ownership | Ambient table per node | Lease obligations: a `TrackedNameRegistry` lease is charged to the holder's region, and dropping it removes the name |
| Authority model | Global process table (`whereis/1`, `!`) | No ambient authority: all effects flow through `Cx` capabilities |

### 2.3 Cancellation and Cleanup

| Aspect | OTP | Spork |
|---|---|---|
| Cancellation mechanism | Exit signals (trappable) | Multi-phase protocol: request -> drain -> finalize |
| Cleanup bounds | Unbounded (process can trap and run forever) | Budget-driven: init, drain, and on_stop each have time/poll quotas |
| Loser draining | Not enforced | All losing race/select branches drain to completion before combinator returns |
| Mailbox drain | Not guaranteed on shutdown | Bounded drain after a graceful `stop()`: committed messages are processed before `on_stop` runs. An abort or cancellation drops them |

### 2.4 Observability

| Aspect | OTP | Spork |
|---|---|---|
| Debugging | `observer`, `sys:get_state/1` | Trace infrastructure with canonical fingerprints |
| Crash analysis | Crash dumps (often large, hard to parse) | Crash packs: minimal repro artifacts with replay commands |
| Test exploration | Property-based (random interleaving) | DPOR-style exploration: systematic, seed-stable, targets distinct behaviors |
| Invariant monitoring | Manual assertions | Oracle framework: obligation leaks, futurelock detection, anytime-valid monitoring |

---

## 3. Non-Goals (Explicit v1 Exclusions)

These are intentionally out of scope. They prevent "rebuild OTP" scope creep while
keeping the API extensible for future versions.

### NG-1: One Guaranteed Owner per Name Across Nodes

`GlobalNameRegistry` (`src/distributed/global_names.rs`) shares names between the nodes
of an explicitly provisioned cluster, but it has no quorum. A lookup returns what the
local node has observed. Both sides of a partition can hold the same name, and there is
no bound on how long the nodes take to agree. A name with one guaranteed owner needs a
consensus protocol, which is out of scope.

**OTP equivalent**: `global` with locks and conflict resolution.

### NG-2: Hot Code Reload

No live code upgrade while running. Restarts always use the factory closure provided
at spawn time. Conflicts with Rust's static dispatch model.

**OTP equivalent**: Release handler, `code_change/3` callback in `gen_server`.

### NG-3: Distribution Transparency

Remote actors do NOT appear identical to local ones. Remote work uses the explicit
`remote::spawn_remote` and `remote::spawn_remote_typed` calls with leases and
idempotency keys. No transparent proxying of messages to remote mailboxes.

**OTP equivalent**: Erlang distribution (transparent `Pid ! Msg` across nodes).

### NG-4: Cluster-Wide Process Groups

`spork::process_group::ManagedProcessGroup` is a live group on one node. It monitors its
members and broadcasts to them through their bounded mailboxes, with a result per
recipient. It is not an atomic multicast. For events with several handlers, use
`spork::event_manager::EventManager`. Groups that span nodes are out of scope.

**OTP equivalent**: `pg` across connected nodes.

### NG-5: Changing the Children of a Compiled Supervisor

A `CompiledSupervisor` keeps the children it was compiled with, because its start and
restart order is computed from them. To add children at runtime, use a
`DynamicSupervisor` (`Cx::open_dynamic_supervisor`): it starts and stops named
supervision trees that restart independently of each other. See
`docs/dynamic_supervision.md`.

**OTP equivalent**: `supervisor:start_child/2` and `supervisor:delete_child/2` on a
supervisor that also has static children. `simple_one_for_one` corresponds to
`DynamicSupervisor`.

### NG-6: Release Structure

`AppSpec` covers one application: a named supervision tree that is compiled, started and
stopped as a unit. Bundling several applications into a deployable release with ordered
startup and shutdown across them is out of scope.

**OTP equivalent**: application dependencies in `.app` resource files, release handler.

### NG-7: `sys` Debug Protocol

No OTP-style `sys` module for runtime introspection (`get_state`, `replace_state`,
`trace`). Observability through Asupersync's trace infrastructure instead.

**OTP equivalent**: `sys:get_state/1`, `sys:trace/2`, `dbg`.

### NG-8: Distributed Erlang Compatibility

Not wire-compatible with BEAM. No Erlang distribution protocol, EPMD, or
cookie-based authentication.

---

## 4. Design Principles Behind the Differences

### Why no global registry?

OTP's global `whereis/1` creates implicit dependencies between processes. Any
process can send a message to any registered name without the type system knowing
about the dependency. In Spork, a registry is a value: you must have been given the
`TrackedNameRegistry` to look up names in it. This makes dependencies explicit and
prevents "spooky action at a distance."

### Why are panics kept apart from errors?

In Erlang, all crashes look the same to the supervisor (`{'EXIT', Pid, Reason}`).
In Rust, a panic usually indicates a programming error (array bounds, unwrap on None,
etc.) rather than a transient operational failure, and a restart may run into the same
bug again. Spork therefore records `Panicked` as its own outcome, strictly worse than
`Err`.

What follows from a panic is the application's choice. `ManagedRestartMode::Permanent`
and `Transient` start a fresh instance, within the restart window, after the failed one
has been drained. `Temporary` leaves the child stopped.

### Why budgeted cleanup?

OTP processes that trap exits can run cleanup code indefinitely. If a process hangs
during cleanup, the supervisor hangs waiting for it. In Spork, cleanup phases
(`on_stop`, mailbox drain) have explicit budgets. If the budget is exceeded, the
runtime escalates rather than waiting forever. This prevents deadlocked shutdown
cascades.

### Why two-phase sends?

Erlang's `!` is fire-and-forget: the send succeeds even if the mailbox is
overflowing (Erlang mailboxes are unbounded). Spork uses bounded channels with
two-phase reserve/commit. The reserve step can fail or block with backpressure,
making overload visible and cancel-safe (uncommitted reservations are released on
drop).

### Why deterministic ordering contracts?

OTP makes few guarantees about message ordering across processes. This means
concurrency bugs are often non-reproducible: the same test may pass or fail
depending on OS scheduling. Spork specifies deterministic ordering for all system
events (down notifications, exit signals, shutdown messages) and provides a lab
runtime where the entire schedule is seed-determined and replayable.

---

## 5. Migration Guide: OTP Patterns to Spork

| OTP Pattern | Spork Equivalent |
|---|---|
| `gen_server:start_link({local, Name}, Mod, Args, [])` | `ChildSpec::new("name", named_gen_server_start(registry, "name", mailbox_capacity, make_server))` in a `SupervisorBuilder` |
| `gen_server:call(Pid, Request)` | `server_handle.call(&cx, request).await` |
| `gen_server:cast(Pid, Msg)` | `server_handle.cast(&cx, msg).await` |
| `supervisor:start_link(Mod, Args)` | `SupervisorBuilder::new("sup").with_restart_policy(policy).child(...).compile()?.bind_managed(bindings, config)?.spawn(&cx)?` |
| `supervisor:start_child(Sup, Spec)` | `dynamic_supervisor.start_child("name", managed_supervisor).await` |
| `erlang:monitor(process, Pid)` | `cx.monitor(&handle).await?`, then `monitor.down(&cx).await` |
| `erlang:link(Pid)` | `cx.link(&handle).await?` |
| `process_flag(trap_exit, true)` + link | `cx.link_trapping(&handle).await?`, then `link.exit(&cx).await` |
| `register(Name, self())` | `names.register(&cx, "name")?` on a `TrackedNameRegistry`; keep the returned lease |
| `whereis(Name)` | `names.whereis("name")` |
| `application:start(App)` | `AppSpec::new("app").child(...).start(&mut state, &cx, parent_region)?` |

`AppSpec::start` takes the runtime state that the lab and custom runtimes expose;
`examples/spork_minimal_supervised_app.rs` is a complete program.

---

## 6. Summary

Spork replicates the *ergonomic patterns* of OTP (GenServer, supervision trees,
monitoring, linking, naming) while enforcing *structural guarantees* that OTP leaves
to convention:

- **No orphan processes**: region ownership, not convention
- **No leaked replies**: linear obligations, not trust
- **No stale names**: a `TrackedNameRegistry` lease removes its name when it is released, aborted or dropped
- **No unbounded cleanup**: budgeted cancellation protocol
- **No flaky tests**: deterministic lab runtime with trace replay

The trade-offs are intentional: no hot code reload (Rust is statically dispatched),
no distribution transparency (explicit is better than implicit), no guaranteed single
owner for a name across nodes (that needs consensus). These non-goals keep scope
focused while preserving API extensibility for future versions.
