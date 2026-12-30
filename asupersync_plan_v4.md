# Asupersync 4.0 Design Bible

## A spec-first, law‑abiding, cancel‑correct, capability‑secure async runtime for Rust

### (single-thread → multi-core → distributed) with deterministic testing, trace replay, and formalizable semantics

> **North Star:** inside Asupersync’s runtime-managed capability boundary, concurrent programs built from covered primitives have (1) a well‑founded ownership tree, (2) explicit cancellation driven to quiescence under cited responsiveness bounds, (3) deterministic resource cleanup for scoped effects, and (4) compositional building blocks whose semantics are *lawful* and testable under a deterministic lab runtime.

This is a **blank‑slate** design: Asupersync owns the scheduler, cancellation protocol, region model, and (optionally) the I/O reactor. It is built on Rust’s `async/await` plus `core::future::Future` and `std::task::{Waker, RawWaker}`; the current repository pins a nightly Edition 2024 toolchain even though the semantic model itself does not require language changes.

---

## 0. Executive summary

Asupersync is not “an executor plus helpers.” It is a **semantic platform**:

* A **small kernel** of primitives with a **precise operational semantics**.
* A **capability/effect boundary** (`Cx`) that prevents ambient authority and makes determinism + distribution real.
* **Structured concurrency by construction** (tasks are owned; regions close to quiescence).
* **Cancellation as a protocol**: request → drain → finalize (idempotent, budgeted, schedulable).
* **Two‑phase effects by default** where cancellation can otherwise lose data: reserve/commit + ack tokens + leases.
* **Obligation tracking** (permits/acks/leaves/finalizers) so “futurelock” and effect leaks become detectable and testable.
* A **lab runtime** with virtual time and deterministic scheduling (plus DPOR‑class exploration hooks) so concurrency bugs become testable.
* A **distributed story that is honest**: named computations + leases + idempotency + sagas, not “serialize closures across machines.”

When code stays inside runtime-managed primitives and their documented support boundaries, Asupersync provides **cancel correctness**, **no orphan tasks**, **bounded cleanup where concrete responsiveness bounds exist**, **predictable shutdown**, and **replayable traces**. Adapter, host-boundary, and inherently partial I/O paths keep the narrower guarantees they explicitly publish.

---

## 1. Goals, non-goals, and the soundness frontier

### 1.1 Goals

1. **No orphaned work**: all spawned work is owned by a region; region close guarantees quiescence.
2. **Cancellation you can reason about**: explicit request with downward propagation, upward outcome reporting, and bounded cleanup.
3. **No silent data loss** under cancellation for covered two-phase library primitives (channels and selected queues/RPC handles); inherently partial I/O and adapter surfaces must state narrower cancel-safety boundaries instead of inheriting this blanket claim.
4. **Local reasoning**: inside a region, “when I leave this block, nothing from it is still running, and its resources are closed.”
5. **Composable concurrency**: join/race/timeout/hedge/quorum/pipeline/retry are safe and interoperable.
6. **Performance + scalability**: zero-cost where possible; predictable overhead where not.
7. **Distributed orchestration**: remote tasks behave like local tasks *semantically*, with explicit leases + idempotency.
8. **Deterministic testability**: virtual time, deterministic scheduling, trace replay, schedule exploration hooks.

### 1.2 Non-goals (core crate)

* Not a full web framework.
* Not “exactly once” distributed execution (we provide *idempotency + leases*; exactly once is a system property).
* Not magical cancellation for arbitrary user futures: non‑cooperative futures can still stall. We define escalation boundaries explicitly.
* Not a compiler feature: we do not require language changes, even though this repository currently pins a nightly toolchain and may optionally integrate nightly-only features.

### 1.3 The soundness frontier (explicit tiers)

Rust today cannot safely support “spawn arbitrary borrowing future onto an arbitrary worker thread” without restrictions.
Asupersync encodes this honestly via **tiers**:

1. **Fibers**: borrow-friendly, run concurrently inside the one task that opened `cx::fiber::scope`. They may borrow from its stack, because the scope returns only after every fiber has ended. They move between worker threads only together with that task.
2. **Tasks**: parallel, `Send`, migrate across worker threads; captures must be `Send + 'static`. Data in the region heap is passed as an `RRef<T>`. The compiler does not tie an `RRef` to its region: each access checks that the region still holds the value, and refuses otherwise. `Cx::spawn_local` takes futures that are not `Send` (still `'static`) and keeps them on one worker thread.
3. **Actors**: long-lived supervised tasks (still region-owned; no “detached by default”).
4. **Remote tasks**: named computations executed elsewhere with leases + idempotency.

This tiering is *the* mechanism that makes “best ever” credible instead of hand‑wavy.

---

## 2. Glossary

* **Region**: the unit of structured concurrency. Owns tasks/fibers/actors/resources/finalizers; closes to quiescence.
* **Scope**: the typed user handle to a region (`Scope<'r, …>`).
* **Quiescence**: no live children + all registered finalizers have run to completion (or escalated per policy).
* **Outcome**: terminal result of a task/region: Ok / Err / Cancelled / Panicked.
* **Cancellation checkpoint**: an explicit observation point where cancellation can take effect.
* **Masking**: temporarily defer responding to cancellation (bounded by budgets).
* **Obligation**: a linear “must be resolved” token (permit/ack/lease/finalizer handle). Dropping an obligation has defined semantics (abort/nack) and is detectable in lab mode.
* **Two-phase effect**: reserve (cancel-safe) then commit (linear, bounded masking).
* **Lab runtime**: deterministic scheduler + virtual time + trace capture + replay.

---

## 3. The mathematical spine

This section is not decoration. Every algebraic claim corresponds to a real engineering win: fewer surprises, more optimization freedom, and test oracles.

### 3.1 Outcomes form a severity lattice (policy-aware)

We model terminal states with a four-valued outcome:

```
Ok(V) < Err(E) < Cancelled(R) < Panicked(P)
```

This is a **default severity order** used for:

* region outcome aggregation defaults,
* supervision escalation defaults,
* trace summarization.

Policies may override combination behavior, but must remain **monotone**: “worse” states cannot become “better” when aggregated.

### 3.2 Concurrency operators form a near‑semiring (up to observational equivalence)

Two core combinators:

* `⊗` = **Join**: run both, wait both, combine outcomes under policy.
* `⊕` = **Race**: first terminal outcome wins; losers are cancelled and drained.

We treat laws as semantic (observational equivalence under the spec), not “Rust tuple ordering.”

#### Laws (core)

* Associativity:

  * `(a ⊗ b) ⊗ c  ≃  a ⊗ (b ⊗ c)`
  * `(a ⊕ b) ⊕ c  ≃  a ⊕ (b ⊕ c)`
* Identities:

  * `a ⊗ ⊤ ≃ a` where `⊤` is “immediate unit”
  * `a ⊕ ⊥ ≃ a` where `⊥` is “never completes”
* Cancellation correctness law:

  * **Race never abandons losers**: `a ⊕ b` must (1) choose winner, (2) cancel losers, (3) drain losers, then (4) return winner.

#### Conditional laws (opt-in / requires policy + adapter)

* Commutativity:

  * `a ⊗ b ≃ b ⊗ a` if combining is commutative or treated as multiset.
  * `a ⊕ b ≃ b ⊕ a` when symmetric (same type, no schedule-sensitive side effects).

#### Why laws matter

They enable:

* derived combinators with consistent semantics,
* DAG-level optimization when using the `plan` module,
* deterministic test oracles.

#### True concurrency: the semantics is *not* “a total order”

Most runtimes specify concurrency via **interleavings** (total orders of steps). That is an implementation model, not the right mathematics.
The right semantic object is a **trace equivalence class**:

* define an **independence relation** `I` on observable labels (e.g. “two steps commute because they touch disjoint regions/obligations”),
* quotient schedules by adjacent swaps of independent actions (`…ab… ≃ …ba…` when `(a,b) ∈ I`),
* reason about programs up to this equivalence (a **Mazurkiewicz trace** / partial order), not up to a brittle single schedule.

Why this matters inside Asupersync:

* **DPOR becomes semantics-preserving as a target**, not just a heuristic: the lab runtime should avoid redundant schedules by reasoning over trace classes (see §18). Current code is DPOR-style/guided coverage, not a certified optimal-DPOR engine that proves exactly one representative per trace class.
* **Trace replay becomes canonicalizable**: you can normalize executions (Foata normal form / “parallel layers”) and compare runs robustly.
* **Observational equivalence** (`≃`) becomes a real thing: many semiring laws are “true up to commuting independent work,” which is exactly what we want for lawful rewrites and plan optimization.

There is an even deeper view (useful later, not required day‑1): the space of executions forms a **directed topological space**; commutations become 2‑cells (squares), higher commutations become higher cubes, and schedule equivalence is **directed homotopy** (dihomotopy). This is the geometric backbone behind "don't explore the same concurrency twice."

*Practical note:* For finite discrete systems, Mazurkiewicz trace equivalence *is* the discrete version of dihomotopy equivalence; a complete optimal-DPOR implementation would achieve that topological reduction. The d‑space perspective is a cleaner mathematical lens, not a more powerful algorithm.

#### Geodesic schedule normalization — IMPLEMENTED (originally a Phase 5+ experiment)

**Status (2026-04-28):** shipped. The procedure described below lives in
`src/trace/geodesic.rs` (~77KB module) and is wired into the deterministic
lab-runtime replay path at `src/lab/replay.rs:1405` via
`crate::trace::normalize_trace(events, config)`, which returns the canonical
representative plus the switch count and chosen algorithm (`normalized_switches`,
`algorithm` in `ReplayResult`). This block is preserved as the design
specification; the "Experiment" framing is historical.

**Goal:** define a canonical representative per trace class that reduces context switches while preserving observable meaning.

**Normalization procedure (small model):**

1. Define an independence relation `I` on observable labels (same notion as DPOR).
2. Build a dependency DAG: for each pair `i < j`, add edge `i → j` if `(label_i, label_j) ∉ I`.
3. Compute the Foata normal form by repeatedly taking all minimal elements (no incoming edges) as a "parallel layer".
4. Linearize each layer with a stable order (task id, then original index). This yields a deterministic schedule.
5. Optional refinement: define switch cost (# of task changes) and choose the minimum-switch linear extension. The geodesic is the shortest path in the "swap graph" of adjacent independent swaps.

**Toy example (two tasks, independent steps):**

* Task A steps: `a1, a2`; Task B steps: `b1, b2`.
* Raw schedule `S = a1 b1 a2 b2` has 3 task switches.
* Foata layers: `[a1 b1][a2 b2]`.
* Canonical linearization (stable by task id): `a1 a2 b1 b2` has 1 switch.
* Both schedules are trace-equivalent; normalization reduces switches without changing observable outcomes.

**Comparison metrics:** switch count, swap distance to normal form, and trace length (should be identical). Normalized traces should be shorter in "visual entropy" and more stable for diff/replay.

**Tie-in to DPOR/Mazurkiewicz:** adjacent swaps of independent actions are 2-cells; the space of schedules is a cubical complex. Geodesic normalization picks a shortest path in that complex. The current DPOR-style machinery tracks equivalence-class fingerprints, races, backtrack points, and sleep-set deduplication; it does not prove complete optimal-DPOR one-representative coverage. This normalization makes discovered representatives deterministic and human-readable for replay and debugging.

#### Experiment: persistent directed homology for schedule prioritization (Phase 5+)

**Goal:** prioritize schedules that expose "essential holes" (ordering constraints, deadlock shapes) in the execution space.

**Data required from executions:**

* event structure / partial order with independence relation `I`
* happens-before edges and resource-acquire edges
* cancellation points (to identify truncated regions)
* schedule prefix lengths (for filtration)

**Concrete proxy + filtration + scoring (spec):**

**Proxy complex (local commutation square complex):**

- 0-cells are events in the prefix, indexed by sequence number.
- 1-cells are dependency edges from the trace poset (event structure) restricted to the prefix.
- 2-cells are commuting diamonds: `a→b`, `a→c`, `b→d`, `c→d` with `b < c` and `a < b,c < d`.
- This is the same local commutation proxy used by `src/trace/boundary.rs`.

**Filtration (exact):**

- Parameter `t` is prefix length (`t = 1..n`).
- `K_t` is the square complex built from the trace poset restricted to the first `t` events.
- Monotone: `K_t ⊆ K_{t+1}` by construction (we only add events/edges/squares as `t` grows).

**Scoring (exact):**

- Compute H1 persistence pairs over GF(2) for the filtered complexes `K_1..K_n`.
- Let each pair be `(birth, death)` with `death = n+1` if unpaired.
- Define `persistence = death - birth`.
- Score is a deterministic lexicographic tuple:
- `(long_lived, total_persistence, beta1_final, -n, fingerprint)`
- Rank by lexicographic descending order (higher is better).
- `long_lived` = count of pairs with `persistence ≥ P_min` (default `P_min = 3`).
- `total_persistence` = sum of `persistence` for all pairs.
- `beta1_final` = H1 Betti number of `K_n`.
- `fingerprint` = trace fingerprint (Foata/trace hash) as stable tie-break.

**Performance bounds + fallback:**

- Proxy size: `|V| = O(n)`, `|E| = O(n·d)`, `|S| = O(n²·d)` where `d` is max out-degree.
- Persistence reduction is cubic in matrix size; cap by fixed limits:
- `MAX_VERTICES = 512`, `MAX_EDGES = 20_000`, `MAX_SQUARES = 200_000`, `MAX_MATRIX_BYTES = 64 MiB`.
- If any cap is exceeded, skip persistence and use fallback score:
- `fallback_score = (beta1_final, indep_density, -n, fingerprint)`
- Rank fallback score lexicographically descending.
- `indep_density = (# independent pairs in prefix) / (t·(t-1)/2)` from the trace poset.

**Toy example (classic deadlock shape):**

* Two tasks acquire locks in opposite order: `A: L1 → L2`, `B: L2 → L1`.
* The independence relation admits interleavings that form a cycle in the wait-for graph.
* The cubical complex contains a 1-cycle corresponding to "either order leads to deadlock".
* The heuristic should prioritize the schedule prefix that creates the cycle early, surfacing the deadlock faster than uniform exploration.

**Success metric:** compared to uniform exploration, the heuristic reaches known deadlock or ordering bugs in fewer schedules (lower expected exploration count) in a deterministic lab benchmark.

#### Prototype: static obligation leak checker (Phase 5+)

**Goal:** conservatively flag code paths that may exit a scope while still holding unresolved obligations.

**Abstract domain (flow-sensitive, may-analysis):**

* `Held ⊆ ObligationKind` — the set of obligation kinds that may be pending at a program point.
* `⊔` (join) is set union, `⊥` is empty set.

**Transfer rules (core subset):**

* `reserve(kind)` ⇒ `Held := Held ∪ {kind}`
* `commit(kind)` / `abort(kind)` ⇒ `Held := Held \\ {kind}`
* unknown call ⇒ `Held := Held ∪ Summary(call)` (conservative summary)
* scope exit / function return: if `Held` non-empty ⇒ emit warning.

**Prototype scope (small model):**

* Model only a restricted IR: a list of operations `{reserve, commit, abort, call, branch, loop}`.
* Provide summaries for a small set of functions that manipulate obligations (e.g., semaphore acquire/release, pool checkout/return).
* Diagnostics sorted by (file, line, obligation kind) for determinism.

**Toy example:**

```
reserve(permit)
if cond { commit(permit) }
return
```

* The analysis reports: `permit` may be leaked on the `cond = false` branch.
* If both branches commit/abort, no warning is emitted.

**Prototype deliverable:** a deterministic checker that runs on a hand-written IR (or a tiny subset extracted from `sync/` primitives), emits stable warnings, and is wired into CI as a non-flaky report (warning-only at first).

**Tie-in:** complements the dynamic `ObligationLeakOracle` by catching obvious leaks earlier, without compromising determinism.

#### Experiment: graded / quantitative types for obligations and budgets (Phase 5+)

**Goal:** make “no obligation leaks” a type error in an opt-in surface and encode budget usage as a resource grade.

**Sketch (obligations):**

* `Obligation<K, n>` where `n` is a type-level natural (how many unresolved obligations of kind `K` are held).
* `reserve<K>() -> Obligation<K, 1>`
* `commit(ob: Obligation<K, 1>) -> Obligation<K, 0>`
* `abort(ob: Obligation<K, 1>) -> Obligation<K, 0>`
* `scope` requires all `Obligation<*, n>` to be `n = 0` at exit.

**Sketch (budgets):**

* `Budget<d, q, c>` where grades track deadline/quotas (or a single scalar for now).
* `spend(b: Budget<d, q, c>, cost) -> Budget<d', q', c'>` with `d' ≤ d`, `q' ≤ q`, `c' ≤ c`.
* `fork`/`join` operations require grades to satisfy the semiring laws (min on constraints, add on sequential cost).

**Toy API (leak is untypeable):**

```
fn safe_path() {
    let permit: Obligation<Permit, 1> = reserve::<Permit>();
    let _done: Obligation<Permit, 0> = commit(permit);
}

fn leak_path() {
    let _permit: Obligation<Permit, 1> = reserve::<Permit>();
    // no commit/abort => does not type-check at scope exit
}
```

**Prototype plan:** implement a tiny opt-in module using const generics or typenum (no runtime cost), and prove with compile-fail tests that leaking obligations is rejected. Extend later to encode budget grades.

### 3.3 Budgets compose by a product semiring (min core)

Budgets propagate by “stricter wins”:

```
Budget = Deadline × PollQuota × CostQuota × TraceCtx × Priority
combine(parent, child) = componentwise_min(parent, child)  // except priority: max
```

This gives automatic propagation for deadlines and quotas and makes “why did this cancel?” reasoning local.

#### Budget algebra as idempotent/tropical structure (for planning and scheduling)

The product budget above is an **idempotent** algebra (“tightening twice is the same as tightening once”). When we start doing *planning* (pipelines, DAGs, retries, hedges), we also need a second composition mode:

* **Sequential composition** accumulates time/cost (`+`).
* **Constraint propagation** tightens deadlines/quotas (`min` / meet).

This lands naturally in the world of **tropical / idempotent semirings** (e.g. `(ℝ∪{∞}, min, +)` for best‑case bounds, or `(ℝ∪{∞}, max, +)` for worst‑case critical paths).
Practical payoff:

* the `plan` module can compute **critical paths**, **slack**, and "where did my budget go?" explanations using shortest‑path style algorithms;
* policies and governors can treat budgets as **grades**: a task is scheduled only when it can make progress without violating its grade (deadline/poll/cost).

**Tropical matrix example:**
Budget propagation through a task tree is tropical matrix multiplication:

```
effective_budget[leaf] = min_{path root→leaf} Σ edge_costs
```

This is Floyd-Warshall in the tropical semiring `(ℝ∪{∞}, min, +)`. Critical path = longest path in the `(max, +)` dual.

---

## 4. Non-negotiable invariants

### I1. Tree ownership of live work

Every live task/fiber/actor is owned by exactly one region; regions form a rooted tree.

### I2. Region close = quiescence

A region cannot finish until:

1. all children reach terminal outcomes, and
2. all registered finalizers have run (subject to budgets/escalation policy), and
3. all in-flight **obligations** registered to the region are resolved.

### I3. Cancellation is a protocol (idempotent)

Cancellation is request → drain → finalize, driven by the scheduler.

### I4. Two-phase effects are default when loss is possible

If cancellation can lose data, the safe pattern is the natural one.

### I5. Losers are cancelled and drained

Any combinator that stops awaiting a branch must still drive it to terminal (or escalate).

### I6. Determinism is first-class

Every kernel primitive has a deterministic lab interpretation.

### I7. No ambient authority

Runtime-managed effects flow through explicit capabilities (`Cx` and narrower
capability tokens). Host-boundary adapters, legacy sync helpers, and test
support code may use ambient OS services only when the boundary is documented
and excluded from deterministic runtime guarantees unless a capability-mediated
path is used.

---

## 5. Capability/effect boundary (`Cx`)

### 5.1 Capability principles

* No hidden globals required for correctness.
* Runtime-managed effects require explicit capabilities.
* Deterministic substitution: swap `Cx` to change interpretation (prod vs lab vs remote).

#### `Cx` as algebraic effects + handlers (spec level)

Treat the `Cx` surface as an **effect signature** (checkpoint, sleep, trace, reserve/commit, etc.) and each runtime (prod/lab/remote) as a **handler**.
The purpose is not academic purity; it is to make these facts precise:

* **same user program, different interpretation** (lab vs prod) without changing its meaning,
* explicit **equational laws** for optimization and testing.

Example laws we want to hold (up to observational equivalence):

* `trace(e1); trace(e2)  ≃  trace(e2); trace(e1)` when `e1` and `e2` are independent (different tasks/regions),
* `checkpoint(); checkpoint()  ≃  checkpoint()` when no cancel is requested,
* `sleep_until(t1); sleep_until(t2)  ≃  sleep_until(max(t1,t2))` in a model where sleeps only delay readiness.

### 5.2 Core `Cx` surface (kernel)

* identity: `region_id()`, `task_id()`
* budgets: `budget()`, `now()`
* cancellation: `is_cancel_requested()`, `checkpoint()`, `with_cancel_mask()`
* scheduling: `yield_now()`
* timers: `sleep_until()`
* tracing: `trace(event)`

### 5.3 Capability tiers (typed tokens)

* `FiberCap<'r>`: spawn fibers, borrow `'r`, not `Send`.
* `TaskCap<'r>`: spawn `Send` tasks with region-safe storage.
* `IoCap<'r>`: submit I/O; binds in-flight ops to region quiescence.
* `RemoteCap<'r>`: remote named tasks with leases.
* `SupervisorCap<'r>`: supervised actors/restarts.

---

## 6. Regions and scopes

### 6.1 Region lifecycle states

```
Open → Closing → Draining → Finalizing → Closed(outcome)
```

### 6.2 Region close semantics (normative)

1. Mark closing (spawns forbidden).
2. If policy dictates or cancel requested, cancel remaining children.
3. Drain children to terminal outcomes (cancel lane prioritized).
4. Run finalizers (masked, budgeted).
5. Resolve obligations (permits/acks/leases/in-flight I/O).
6. Compute region outcome (policy-defined).

### 6.3 Scope API contracts

* `'r` ties handles to region lifetime.
* Handles are affine; join consumes.
* Dropping handle does not detach work; region still owns task.

### 6.4 Compositional reasoning: separation + rely/guarantee (spec language)

Asupersync’s invariants become dramatically easier to verify if we commit to a compositional logic *in the docs*:

* **Separation logic / separation algebras**: region resources (tasks, obligations, finalizers, in‑flight I/O) are *owned*, and ownership composes with `*` (“disjoint union”).
  * The **frame rule** is the workhorse: proving one component doesn’t require re‑proving the whole world.
* **Rely/Guarantee**: every primitive states what it *relies* on (e.g. fairness assumptions, “parent won’t reclaim region heap while I run”) and what it *guarantees* (e.g. “I checkpoint at most every `k` polls,” “I resolve all obligations before completion”).

This is the right formal home for "Region close = quiescence" and "no obligation leaks" as compositional contracts, not folklore.

**Separation logic assertion syntax:**

```
region(r, s, B)              region r in state s with budget B
task(t, r, S)                task t owned by r in state S
obligation(o, k, t, r)       obligation o of kind k held by t in region r
P * Q                        P and Q hold for disjoint resources
emp                          empty (no resources)
```

Example invariant: `region(r, Open, B) * task(t, r, Running) * obligation(o, Permit, t, r)` asserts disjoint ownership of region, task, and obligation.

---

## 7. Cancellation: explicit, enumerable, schedulable

### 7.1 Task cancellation state machine

```
Created
Running
CancelRequested { reason, budget }
Cancelling     { deadline, poll_budget }
Finalizing     { deadline, poll_budget }
Completed(outcome)
```

### 7.2 Idempotent strengthening

Multiple cancel requests merge: earlier deadline + stricter quotas + higher severity wins.

### 7.3 Checkpoints, masking, commit sections

Primitives declare cancellation behavior:

* checkpointing
* masked (bounded)
* commit (linear token; bounded mask by construction)

### 7.4 Cancel lane priority

Scheduler lanes:

1. cancel
2. timed (EDF-ish)
3. ready

### 7.5 Escalation boundaries

Modes:

* Soft: wait indefinitely (strict correctness).
* Bounded: after deadline/budget, abort-by-drop or panic (policy-controlled, trace-recorded).

### 7.6 Cancellation as an adversarial protocol (game semantics, quantitative)

Cancellation is not a flag; it is a **protocol** between:

* **System** (scheduler/runtime): wants quiescence within a budget.
* **Task** (user future): may cooperate, delay (mask), or stall.

Think of it as a two‑player game with bounded resources:

* System move: `request_cancel(reason, budget)`
* Task moves: `checkpoint`, `mask(k)` (bounded), `work`
* System wins iff the task reaches `Completed(Cancelled(_))` (or other terminal) within the budget under fair scheduling.

Spec requirement: primitives must publish a **cancellation responsiveness bound** with its unit, goal, and progress assumptions. A bound on acknowledging cancellation is distinct from a bound on returning from the primitive or draining its owning region. Budget composition must preserve those distinctions.

Implementation status: `cancel::ResponsivenessRegistry` in `src/cancel/mod.rs` inventories stock waits, commits, masks, joins, and finalizers. `lookup` identifies an entry; `ResponsivenessEntry::bound` checks a query against its implementation assumptions and either returns a finite bound or a typed refusal. Finite bounds count delivered polls or explicit checkpoint calls after cancellation is published, with separate best-effort I/O write-attempt accounting. They require the invoked poll, lock acquisition, callback, and destructor to return. Unknown operations, unsupported progress assumptions, and unbounded cleanup remain explicit. Registry unit tests and the responsiveness cases in `tests/cancellation_conformance.rs` exercise these boundaries; they do not establish termination of arbitrary user futures.

**Cancellation completeness requires additional premises.** Mask depth bounds nesting, not work inside a mask: a depth-one masked future can wait forever. Therefore `M × C × poll_cost` is not a sufficient cleanup budget. Use the registry's checked, same-goal/same-unit composition only where its premises hold. A whole-region termination argument additionally needs finite admitted work, eventual wake delivery and returning polls, bounded masking duration, and progress of every retained child, obligation owner, and finalizer. Fairness alone supplies neither those premises nor a wall-clock deadline.

### 7.7 (Optional) Cancellation as annihilation (Geometry of Interaction intuition)

For deep reasoning and future tooling, it is useful to view cancellation as introducing a **zero/annihilator** into a computation’s interaction graph:

* “commit sections” are bounded feedback loops,
* cancellation forces certain paths to evaluate to `0` (no further effect) unless masked,
* obligations ensure that even when a branch is annihilated, its linear resources are conserved (aborted/nacked) rather than leaked.

You do not need this to implement Phase‑0, but it is a powerful conceptual model for bounding cleanup cost and proving "cancellation cannot silently drop linear effects."

*Practical note:* Encoding programs as interaction nets for the full GoI formalism (nilpotent operators, trace in a *-algebra) remains a research project. The implemented operational approach exposes checkable primitive bounds and explicit refusals under §7.6's assumptions. It does not establish an equivalent whole-program termination theorem.

---

## 8. Two-phase effects + linear obligations

### 8.1 Obligations

Linear tokens:

* `SendPermit<T>` → `send` or `abort`
* `Ack` → `commit` or `nack`
* `Lease` → renew or expire
* `IoOp` → complete/cancel before close

Tracked in obligation registry; `Drop` is safe-by-default (abort/nack) and can be “panic-on-drop” in lab.

#### Linear logic and session types are the *spec* for obligations

The obligation system is not “like” linear logic — it **is** a linear resource discipline:

* obligations live in a linear context `Δ` (“must be used exactly once”) rather than the unrestricted context `Γ`,
* `reserve` introduces a linear resource (`Δ := Δ, o`),
* `commit/abort/nack/expire` eliminates it (`Δ := Δ \\ {o}`),
* reaching the end of a scope with `Δ ≠ ∅` is an **obligation leak**, i.e. a semantic error.

This same idea reappears in **session types** for communication:

* Sender protocol: `reserve → (send | abort)`
* Receiver protocol: `recv → (commit | nack)`

We can start with runtime enforcement (obligation registry + lab checks) and later add stronger static structure (`#[must_use]`, typestate, session-typed endpoints) without changing the meaning.

**Session type notation for two-phase send:**

```
S = !reserve.(?abort.end ⊕ !T.end)
R = dual(S) = ?reserve.(!abort.end ⊕ ?T.end)
```

Reading: Sender (`S`) outputs `reserve`, then either inputs `abort` and terminates, or outputs payload `T` and terminates. Receiver (`R`) is the dual. The `⊕` is internal choice (sender picks); the corresponding `&` in the dual is external choice (receiver follows).

### 8.2 Reserve/commit channels

```
let permit = tx.reserve(cx).await?;
let outcome = permit.send(msg);
// Handle publication or a disconnect that returns the original value.
```

Drop permit => abort and release capacity; message not moved => no silent loss.

### 8.3 Ack tokens

```
let (item, ack) = rx.recv_with_ack(cx).await?;
process(item, cx).await?;
ack.commit(); // drop => nack
```

### 8.4 RPC: leases + idempotency

Reserve slot + idempotency key; commit sends; cancel triggers best-effort cancel; lease bounds orphan work.

#### 8.4.1 Remote protocol state machine (named computations)

**Entities**

* **Origin node**: owns the region/handle; initiates spawn/cancel.
* **Remote node**: executes named computation; sends ack/result/lease renewals.

**Message types (Phase 1+)**

* `SpawnRequest { remote_task_id, computation, input, lease, idempotency_key, budget, origin_node, origin_region, origin_task }`
* `SpawnAck { remote_task_id, status: Accepted | Rejected(reason), assigned_node }`
* `CancelRequest { remote_task_id, reason, origin_node }`
* `ResultDelivery { remote_task_id, outcome, execution_time }`
* `LeaseRenewal { remote_task_id, new_lease, current_state, node }`

**Envelope + serialization**

* The abstract message model uses an explicit envelope:
  * `RemoteEnvelope { version, sender, sender_time, payload }`
  * `sender_time` is a logical clock snapshot (vector clock or equivalent).
* Transport framing is transport-specific (length prefix; optional magic for stream resync).
* The shipped service protocols V1, V2, and V3 use strict JSON through the versioned request/response and session command/event types in `src/remote.rs`, with bounded length-delimited transport frames. The abstract envelope above is not a serialization template for those service messages.
* Preserve the exact existing serialization goldens, including field order, tags, and byte representation. Unknown fields and variants are rejected, including nested metadata.
* Canonical CBOR was an earlier design proposal. Adopting it would require a separately versioned protocol and explicit negotiation; it is not the current wire format or an authorized same-version migration.

**Versioning rules**

* The shipped `RemoteProtocolVersion` has explicit V1, V2, and V3 identities; admission requires an exact supported version match.
* Do not add, remove, rename, retype, retag, or reorder serialized fields under an existing version. Even a new optional field is incompatible with strict older readers.
* A new encoding or field layout requires a new protocol version, deliberate negotiation, and compatibility/golden tests. There is no implicit unknown-minor or unknown-field acceptance.

**Handshake + capability checks**

* A transport-level handshake MUST occur before any `RemoteMessage` is accepted:
  * `Hello { protocol_version, node_id, clock_mode, max_lease, idempotency_ttl, computation_registry_hash }`
  * `HelloAck { accepted_version, clock_mode, assigned_node_id }`
* Capability checks are mandatory:
  * `SpawnRequest` must reference a registered computation name.
  * The remote node must validate authorization policy for `origin_node` (ACL or capability token).
  * `budget` is clamped to remote policy caps; `lease` is clamped to max lease.
  * `idempotency_key` must be unique per `(computation, input_schema_hash)` or rejected.

**Test vectors (canonical examples)**

```
SpawnRequest (new):
  { remote_task_id: 42, computation: "encode_block", input: "0xdeadbeef",
    lease: 30s, idempotency_key: IK-0001, budget: {poll_quota: 1000},
    origin_node: "node-a", origin_region: 7, origin_task: 9 }
Expect:
  SpawnAck { remote_task_id: 42, status: Accepted, assigned_node: "node-b" }
  ResultDelivery { remote_task_id: 42, outcome: Ok, execution_time: 5ms }

SpawnRequest (duplicate, same key + inputs):
  same as above, re-sent
Expect:
  SpawnAck { remote_task_id: 42, status: Accepted, assigned_node: "node-b" }
  ResultDelivery (cached outcome) if already completed

SpawnRequest (idempotency conflict):
  { remote_task_id: 43, computation: "encode_block", input: "0xBEEF",
    idempotency_key: IK-0001, ... }
Expect:
  SpawnAck { remote_task_id: 43, status: Rejected(IdempotencyConflict), assigned_node: "node-b" }

CancelRequest (best-effort):
  { remote_task_id: 42, reason: Timeout, origin_node: "node-a" }
Expect:
  ResultDelivery { remote_task_id: 42, outcome: Cancelled, ... } (if cancel wins)
```

**Stub implementation hooks**

* Phase 1 transport integration should implement:
  * `RemoteTransport::send(to, MessageEnvelope<RemoteMessage>)`
  * `RemoteTransport::try_recv() -> Option<MessageEnvelope<RemoteMessage>>`
* The transport is responsible for envelope framing, version checks, and handshake.
* The runtime remains message-driven and deterministic in lab mode; the lab harness
  can bypass serialization by injecting `MessageEnvelope<RemoteMessage>` directly.

**Origin-side states (RemoteHandle)**

```
Pending --(SpawnAck:Accepted)--> Running
Pending --(SpawnAck:Rejected)--> Failed(Rejected)
Running --(ResultDelivery:Success)--> Completed
Running --(ResultDelivery:Failed/Panicked)--> Failed
Running --(ResultDelivery:Cancelled)--> Cancelled
Running --(lease timeout)--> LeaseExpired
LeaseExpired --(ResultDelivery:any)--> terminal (Completed/Failed/Cancelled)
```

State transitions must be **monotone** and **idempotent**. Duplicate messages are legal and must not regress state.

**Origin-side transition table (Phase 1+)**

| Current | Input | Next | Notes |
| --- | --- | --- | --- |
| Pending | SpawnAck:Accepted | Running | Record assigned node and lease. |
| Pending | SpawnAck:Rejected | Failed | Rejection reason is terminal. |
| Pending | CancelRequest (local) | Pending | Cancel is best-effort before ack. |
| Running | ResultDelivery:Success | Completed | Terminal. |
| Running | ResultDelivery:Failed/Panicked | Failed | Terminal. |
| Running | ResultDelivery:Cancelled | Cancelled | Terminal. |
| Running | Lease timeout | LeaseExpired | Escalate via policy. |
| LeaseExpired | ResultDelivery:any | Completed/Failed/Cancelled | Terminal and idempotent. |

**Remote-side behavior**

* `SpawnRequest` -> check `idempotency_key` against a dedup store keyed by `(key, computation)`:
* `SpawnRequest` new -> record entry, start task, send `SpawnAck:Accepted`.
* `SpawnRequest` duplicate -> resend cached `SpawnAck`, and if outcome known, resend `ResultDelivery`.
* `SpawnRequest` conflict -> send `SpawnAck:Rejected(IdempotencyConflict)`.
* `SpawnRequest` reject -> if computation unknown or capacity exceeded, reject with reason (no task start).
* `CancelRequest` -> mark task cancel requested; eventually deliver `ResultDelivery:Cancelled`.
* Completion or cancel -> emit exactly one terminal `ResultDelivery`.
* Dedup entries expire after a TTL; expiry is a policy knob and must be traceable.

**Lease semantics**

* Leases are obligations; the origin's region cannot close while a lease is active.
* `LeaseRenewal` extends liveness; lack of renewal within the lease window moves origin state to `LeaseExpired`.
* After `LeaseExpired`, the origin may issue `CancelRequest` as a best-effort fence and must surface a deterministic outcome (policy: fail region, retry, or escalate).

**Determinism invariants**

* For each `RemoteTaskId`, at most one terminal outcome is accepted.
* `IdempotencyKey` deterministically maps to a single `(computation,input)` tuple.
* Message handling is order-agnostic: causal time orders only when required; duplicates are safe.
* Retries reuse the same `IdempotencyKey`; the remote responds with the original `remote_task_id` and any cached outcome.

### 8.5 Permit drop semantics

Release mode: auto-abort/nack + telemetry.
Debug/lab: configurable panic.

### 8.6 Futurelock detector

Detect “holds obligations but stops being polled” conditions; fail in lab/debug.

### 8.7 Obligation accounting as a Petri net / VASS (verification leverage)

For verification and schedule exploration, treat obligations as a **vector addition system**:

* each `reserve(kind)` adds a token to a place,
* each `commit/abort/nack/expire` removes a token,
* region close requires the marking to be **zero**.

This yields simple linear invariants (“no negative tokens,” “close implies zero marking”) that are easy to check from traces and can be used as property‑based test oracles.

### 8.8 Static leak checking (abstract interpretation hook)

Even without a full type system, we can build a sound static check:

* abstract state: “may hold unresolved obligations of kind K” per scope/task,
* `reserve` sets “may hold,” `commit/abort` clears,
* exiting a scope with “may hold” is a compile‑time warning/error.

This is an **abstract interpretation** in the Cousot–Cousot sense: sound, possibly conservative, and extremely valuable as the codebase grows.

---

## 9. Resource management and finalization

### 9.1 Finalizer stack (LIFO)

`defer_async` and `defer_sync`. Run after drain, under cancel mask, LIFO.

### 9.2 Bracket + commit sections

`bracket(acquire, use, release)` with release masked/budgeted.
`commit_section(fut)` for bounded masked critical commits.

### 9.3 Optional async-drop integration

Future-proof; not required.

---

## 10. Memory: region heap + quiescent reclamation

### 10.1 Allocation model (region-owned)

- Each region owns a `RegionHeap` for all region-scoped allocations.
- Handles are **indices with generations** (no pointer identity leaks).
- `RRef<'r, T>` is a typed handle tied to the region lifetime `'r`.
- `RRef<'r, T>` is `Send`/`Sync` when `T` is, but only valid while the region is open.

### 10.2 Quiescent reclamation invariant

- Reclamation happens **only** at region close after quiescence.
- `RegionRecord::clear_heap()` calls `RegionHeap::reclaim_all()` exactly once,
  during the `Finalizing -> Closed` transition.
- All admission paths are closed before draining; no new tasks/children/obligations
  can enter once closing begins.
- Stale handles are rejected: `HeapIndex` generation guards against ABA reuse and
  `RRef::get()` returns `AllocationInvalid` after close.

### 10.3 Obligations tie-in

- Any operation that holds region-owned memory across an await must create an
  obligation (permit/ack/lease) so region close blocks until it resolves.
- Region close is permitted iff:
  `children = 0 ∧ tasks = 0 ∧ obligations = 0 ∧ finalizers = 0`.
- Region admission enforces `RegionLimits::max_obligations` at reserve time and
  maps rejections to `AdmissionDenied` (create-obligation path).

### 10.4 Leak detection + determinism

- Deterministic counters (`GLOBAL_ALLOC_COUNT`, `HeapStats`) provide leak visibility.
- Lab oracles assert `global_alloc_count() == 0` after region close.
- Production uses structured trace + metrics for leak reporting.
- Tests cover ABA safety and deterministic reuse patterns in the heap, plus
  witness-based access rejection (`WrongRegion`, `RegionClosed`).
- Heap admission enforces `RegionLimits::max_heap_bytes` using live-bytes
  tracked in `HeapStats`.
- Free-list reuse is deterministic (LIFO), which makes `HeapIndex` reuse
  patterns reproducible under fixed schedules.

### 10.5 Proof obligations (memory/resource safety)

- **Safety:** no use-after-free; `RRef` is invalid after close.
- **Liveness:** if a region reaches quiescence, heap reclamation occurs.
- **Determinism:** `HeapIndex` generation prevents ABA; no pointer identity leaks.
- **Access control:** witness validation rejects wrong-region and closed-region
  access attempts.

### 10.6 Leak regression E2E (bd-105vq)

- Deterministic lab runs that stress region close under mixed obligations,
  heap allocations, and admission limits.
- Emit structured traces + allocation counters; assert `global_alloc_count() == 0`
  and `pending_obligations == 0` at quiescence.
- Record seeds and replay traces on failure for leak triage.

---

## 11. Scheduling

### 11.1 Lanes

Cancel > timed (EDF bounded) > ready.

### 11.2 Bounded fairness

Avoid starvation via poll budgets and fairness injection.

Concrete bound: with `cancel_streak_limit = L`, if any ready or due‑timed task
remains continuously enabled, then within at most `L + 1` dispatches the
scheduler must select a non‑cancel task (fairness yield). This bound is enforced
by the scheduler’s cancel‑streak counter and exercised in lab tests.

### 11.3 Cooperative preemption

Yield at checkpoints; poll budget and optional CPU budget.

### 11.4 Admission control/backpressure

Throttle spawn/admission per region; backpressure at reserve points; priorities in budget.

### 11.5 Adaptive governor (optional)

Pluggable controller adjusts runtime knobs from telemetry; default is static.

#### Lyapunov-guided scheduling (optional, but extremely high leverage)

Schedulers are usually heuristics; Asupersync has enough structure to do better.
Define a **potential function** `V(Σ)` over runtime state (regions/tasks/obligations), e.g.:

* number of live children (region “mass”),
* outstanding obligations weighted by age/priority,
* remaining finalizers,
* deadline slack / poll quota pressure.

Then require the governor/scheduler to choose steps that (in expectation or under a bound) **decrease `V`**, or decrease it under cancellation lanes first.
Convergence to quiescence is a conditional proof obligation: admitted work must be finite, runnable tasks must receive returning polls, masks must end, and retained children, obligation owners, and finalizers must make progress. A governor recommendation or bounded mask depth does not establish these premises. A LaSalle-style argument must identify a well-founded decrease and justify every step that can preserve or increase `V`; fairness alone is insufficient.

*Implementation note:* This is no longer a future seam: the repository already ships `LyapunovGovernor` in `src/obligation/lyapunov.rs` and wires it into the live three-lane scheduler through `src/runtime/scheduler/three_lane.rs::governor_suggest`, including drain/deadline suggestions, adaptive fairness hooks, and decision-contract evidence emission. The remaining documentation debt is to keep the written operational semantics aligned with that implemented scheduler/governor path by formalizing the concrete `V(Σ)` transition rules now that the scheduler exists and is under active hardening.

#### Policy seam + determinism rules

The governor must plug into the scheduler through a **narrow policy seam** so the
core scheduler remains correct-by-construction. The policy can *influence*, not
override, the schedule.

Allowed influence surface (explicit):
* deterministic tie-breaking among runnable tasks **within the same lane**,
* selection among multiple ready queues when semantics permit,
* optional bounded promotion (e.g., run cancel-debt tasks earlier) **only if** cancel-lane strictness is preserved.

Hard invariants (non-negotiable):
* **Cancel lane strictness** unless a formal proof allows relaxation.
* **Determinism**: no wall-clock, no ambient RNG, stable iteration order.
* **Bounded fairness**: a runnable task cannot be starved indefinitely.
* **No semantic changes**: only reordering of runnable work, never skipping required protocol steps.

Policy interface (conceptual):
* Input: immutable `RuntimeSnapshot` (no hot-path allocs).
* Output: a **deterministic** ranking or choice among eligible tasks.
* Tie-break rule is fixed and stable (e.g., by TaskId then insertion order).

Evidence ledger (debug-only, trace-backed):
* record `V` decomposition for each decision,
* record candidate comparisons (why X beat Y),
* record policy constraints that forced suboptimal choices.

### 11.6 DAG builder + lawful rewrites (optional)

`plan` module builds DAG nodes, applies rewrites, dedupes shared work, schedules locally or remotely.

#### 11.6.1 Rule inventory (Plan IR)

Patterns use the Plan IR node names: `Join[...]`, `Race[...]`, `Timeout(duration, child)`.
All rules require **explicit policy enablement** plus side-condition checks
(obligation/cancellation safety, budget monotonicity, deterministic ordering).

| Rule | Pattern → Replacement | Required law | Rationale |
| --- | --- | --- | --- |
| `JoinAssoc` | `Join[a, Join[b, c]] → Join[a, b, c]` | Join associativity | Flatten join trees for simpler scheduling and downstream dedup. |
| `RaceAssoc` | `Race[a, Race[b, c]] → Race[a, b, c]` | Race associativity | Flatten race trees to reduce depth and canonicalize structure. |
| `JoinCommute` | `Join[a, b] → Join[b, a]` | Join commutativity + independence | Canonical ordering when children are independent; enables stable certs. |
| `RaceCommute` | `Race[a, b] → Race[b, a]` | Race commutativity + independence | Canonical ordering for deterministic certificates and replay. |
| `DedupRaceJoin` | `Race[Join[s, a], Join[s, b]] → Join[s, Race[a, b]]` | Join/Race laws + shared-leaf safety | Deduplicate shared work while preserving loser-drain semantics. |
| `TimeoutMin` | `Timeout(t1, Timeout(t2, x)) → Timeout(min(t1, t2), x)` | Timeout idempotence | Tightest timeout dominates; avoids redundant timers. |

---

## 12. Derived combinators

All derived from kernel ops + join/race semantics with drained losers:

* join_all, race_all
* timeout
* first_ok
* quorum(k)
* hedge(delay)
* retry(strategy)
* pipeline
* map_reduce (monoid-based)

---

## 13. Communication + session typing

Base two-phase channels are default.
Optional session-typed channels provide compile-time protocol conformance (dual types, affine endpoints).

Session types scale beyond channels:

* actor request/response and mailbox semantics,
* lease renewal protocols,
* distributed sagas (compensation as a structured dual protocol),
* multiparty protocols (global type → projected local types) for n‑party workflows.

The point is not “types for types’ sake”: session typing gives *by construction* guarantees like “no one can forget to ack,” and can be layered on top of runtime obligation tracking.

---

## 14. Actors + supervision

Actors are region-owned; no detached by default.
Supervision policies (one-for-one, etc.) integrate with region close.
Mailboxes are two-phase.

---

## 15. I/O: region-integrated cancellation barrier (optional but first-class)

In-flight I/O ops are obligations tied to region.
Region memory buffers are safe for zero-copy if region cannot reclaim until op completes/cancels.
I/O submissions can be two-phase.
Reactor is pluggable; lab backend simulates I/O deterministically.

---

## 16. Distributed structured concurrency

Remote tasks are named computations (no closure shipping).
Handles include leases + idempotency keys.
Sagas are structured finalizers.
Durable workflows are an extension crate.

Distributed semantics needs two additional mathematical commitments:

* **Causal time**: traces are partially ordered; use vector clocks (or an equivalent) so we never impose a fake total order on concurrent remote events.
* **Convergent obligation state**: obligation/lease state should form a **join-semilattice** so replicas converge (a CRDT-style view).
  * `Reserved < Committed`, `Reserved < Aborted`.
  * `Committed ⊔ Aborted = Conflict` (protocol violation; surfaced deterministically in traces).

This makes “distributed structured concurrency” honest: we get determinism where possible (causal ordering), and explicit, detectable protocol violations where not.

---

## 17. Observability

Emit causal DAG trace events: parent/child, cancel edges, error edges, obligations, time.
Supports postmortem “why” and replay.

Make the trace model match the true-concurrency semantics:

* record enough edges to reconstruct a **happens-before** partial order,
* normalize traces up to independence (commutation) so replay and diffing are stable,
* keep a small set of “semantic events” (spawn/complete/cancel/reserve/resolve/finalize) that can drive both debugging and proofs.

---

## 18. Deterministic lab runtime + verification

Virtual time + deterministic scheduling + trace capture/replay.
Schedule exploration hooks (DPOR-class foundation).
Property assertions: no task leaks, quiescence, finalizers exactly once, no unresolved obligations, losers drained, deadlines respected.
Operational semantics is TLA+-friendly.

For schedule exploration, “DPOR-class” is the design target of **optimal DPOR**, but the current implementation is a DPOR-style/guided explorer rather than a certified optimal-DPOR engine:

* define independence `I` on labels (from §3.2),
* track Mazurkiewicz/Foata-style equivalence-class fingerprints for discovered traces,
* detect races and derive backtrack points,
* use sleep-set deduplication to reduce redundant backtrack exploration.

No current proof says every reachable trace class is explored exactly once. Longer-term, directed topological methods (dihomotopy classes of execution paths) can subsume some POR cases, but optimal DPOR remains the practical, proven target for the complete version.

---

## 19. Normative operational semantics

Small-step kernel state `Σ = (R, T, O, Now)` with explicit rules for spawn, cancel, join, close, obligations.

---

## 20. Rust API skeleton

(See file content in the diff for full skeleton; it includes `Scope`, `Cx`, `Policy`, `Budget`, `Outcome`, and two-phase channels.)

---

## 21. Phase‑0 kernel reference implementation plan

Single-thread deterministic-ready executor with:

* arenas for tasks/regions/obligations
* cancel + ready queues
* timers heap
* RawWaker that schedules TaskId with dedup
* JoinCell waiters and region close barrier waiters
* obligation registry + close waits on obligations too
* trace capture

---

## 22. Roadmap

Phase 0 kernel → Phase 1 parallel scheduler + region heap → Phase 2 I/O → Phase 3 actors/sessions → Phase 4 distributed → Phase 5 DPOR + TLA+ tooling.

---

## 23. The design rule you never compromise on

**Never allow a library primitive to stop being polled while holding an obligation** without either transferring it to a drain/finalizer task, aborting/nacking it, or escalating (trace-recorded).

---

If you want, next I can also produce a **single cohesive “crate layout + file-by-file skeleton”** (with module stubs and the exact structs/enums to implement Phase‑0) that matches this Bible one-to-one.
