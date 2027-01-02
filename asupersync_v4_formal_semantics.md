# Asupersync 4.0: Operational Semantics (Plan v4 Edition)

**Version:** `v4.0.0` (stable semantics tag)

## A Practical Small-Step Semantics for Implementation and Testing

This document defines the operational semantics of Asupersync 4.0 in a style suitable for:
1. Implementing the lab runtime exactly
2. Writing property-based test oracles
3. Translation to TLA+ for model checking
4. Reasoning about correctness without excessive formalism

### Normative Classification

Sections are **normative** by default unless their heading carries one of these
classification markers:

- `[Explanatory]`: intuition, proof sketches, and background that do not by
  themselves define runtime behavior.
- `[Implementation]`: implementation mapping, verifier contracts, or tooling
  interfaces that bind the semantics to concrete Rust/test artifacts.

### Canonical Rule Index

The canonical rule IDs are included here in the stable numbering used by the
semantic contract, runtime gap matrix, and docs lints:

- `rule.cancel.request` (#1)
- `rule.cancel.acknowledge` (#2)
- `rule.cancel.drain` (#3)
- `rule.cancel.finalize` (#4)
- `inv.cancel.idempotence` (#5)
- `inv.cancel.propagates_down` (#6)
- `def.cancel.reason_kinds` (#7)
- `def.cancel.severity_ordering` (#8)
- `prog.cancel.drains` (#9)
- `rule.cancel.checkpoint_masked` (#10)
- `inv.cancel.mask_bounded` (#11)
- `inv.cancel.mask_monotone` (#12)
- `rule.obligation.reserve` (#13)
- `rule.obligation.commit` (#14)
- `rule.obligation.abort` (#15)
- `rule.obligation.leak` (#16)
- `inv.obligation.no_leak` (#17)
- `inv.obligation.linear` (#18)
- `inv.obligation.bounded` (#19)
- `inv.obligation.ledger_empty_on_close` (#20)
- `prog.obligation.resolves` (#21)
- `rule.region.close_begin` (#22)
- `rule.region.close_cancel_children` (#23)
- `rule.region.close_children_done` (#24)
- `rule.region.close_run_finalizer` (#25)
- `rule.region.close_complete` (#26)
- `inv.region.quiescence` (#27)
- `prog.region.close_terminates` (#28)
- `def.outcome.four_valued` (#29)
- `def.outcome.severity_lattice` (#30)
- `def.outcome.join_semantics` (#31)
- `def.cancel.reason_ordering` (#32)
- `inv.ownership.single_owner` (#33)
- `inv.ownership.task_owned` (#34)
- `def.ownership.region_tree` (#35)
- `rule.ownership.spawn` (#36)
- `comb.join` (#37)
- `comb.race` (#38)
- `comb.timeout` (#39)
- `inv.combinator.loser_drained` (#40)
- `law.race.never_abandon` (#41)
- `law.join.assoc` (#42)
- `law.race.comm` (#43)
- `inv.capability.no_ambient` (#44)
- `def.capability.cx_scope` (#45)
- `inv.determinism.replayable` (#46)
- `def.determinism.seed_equivalence` (#47)

---

## 1. Domains

### 1.1 Identifiers

```
r ∈ RegionId    = ℕ
t ∈ TaskId      = ℕ
o ∈ ObligationId = ℕ
τ ∈ Time        = ℕ (discrete ticks in lab; real instants in prod)
```

### 1.2 Outcomes

Four-valued, severity-ordered:

```
Outcome ::= Ok(value)
          | Err(error)
          | Cancelled(reason)
          | Panicked(payload)

Severity: Ok < Err < Cancelled < Panicked
```

When combining outcomes, **worst wins** (monotone aggregation).

### 1.3 Cancel Reasons

```
CancelReason ::= { kind: CancelKind, message: Option<String> }

CancelKind ::=
  | User
  | Timeout | Deadline
  | PollQuota | CostBudget
  | FailFast | RaceLost | LinkedExit
  | ParentCancelled | ResourceUnavailable
  | Shutdown

Severity tiers (total order):
  User(0) < Timeout=Deadline(1) < PollQuota=CostBudget(2)
         < FailFast=RaceLost=LinkedExit(3)
         < ParentCancelled=ResourceUnavailable(4) < Shutdown(5)
```

### 1.4 Budgets [Explanatory]

Product semiring with componentwise min (except priority: max):

```
Budget ::= {
  deadline: Option<Time>,
  poll_quota: ℕ,
  cost_quota: Option<ℕ>,
  priority: ℕ
}

combine(b1, b2) = {
  deadline:   min_opt(b1.deadline, b2.deadline),
  poll_quota: min(b1.poll_quota, b2.poll_quota),
  cost_quota: min_opt(b1.cost_quota, b2.cost_quota),
  priority:   max(b1.priority, b2.priority)
}
```

### 1.5 Task States

```
TaskState ::= 
  | Created
  | Running
  | CancelRequested(reason, cleanup_budget)
  | Cancelling(reason, cleanup_budget)
  | Finalizing(reason, cleanup_budget)
  | Completed(outcome)
```

### 1.6 Region States

```
RegionState ::=
  | Open
  | Closing
  | Draining
  | Finalizing
  | Closed(outcome)
```

### 1.7 Obligation States

```
ObligationState ::= Reserved | Committed | Aborted | Leaked
ObligationKind  ::= SendPermit | Ack | Lease | IoOp
```

### 1.8 Trace labels, independence, and true concurrency [Explanatory]

Small-step semantics is written as interleavings, but Asupersync’s *spec* is intentionally stronger:
many interleavings are observationally the same because they differ only by reordering **independent** actions.

We model this with a standard trace theory.

#### Labels and traces

Let `Label` be the set of observable labels already used below (`spawn`, `complete`, `cancel`, `reserve`, `commit`, …).
An execution produces a trace by projecting out silent steps:

```
trace(Σ —[l1]→ … —[ln]→ Σn) = [ li | li ≠ τ ]
```

#### Independence relation

Define an independence relation `I ⊆ Label × Label` (symmetric, irreflexive) that encodes commutation:
two labels are independent if swapping them cannot change the observable meaning (outcomes, traces up to renaming, obligation resolution).
Examples (informal):

* actions in different regions often commute,
* `reserve(o)` never commutes with `commit(o)` or `abort(o)`,
* `cancel(r,_)` does not commute with `spawn(r,_)` (because close/cancel forbids new children).

#### Mazurkiewicz traces (equivalence classes)

Two traces are equivalent (`~`) when they are related by a finite sequence of adjacent swaps of independent actions:

```
… a b …  ~  … b a …   whenever (a,b) ∈ I
```

Asupersync’s “observational equivalence” (`≃`) is intended to respect this quotient:
we care about equivalence classes (partial orders), not raw interleavings.

This is the semantic backbone for the **optimal-DPOR design target** and stable
trace replay (§8). It does not by itself establish that one of the current
explorers implements an optimal-DPOR algorithm.

### 1.9 Linear resources (obligations) as a discipline

Obligations are *linear* resources: each reserved obligation must be resolved exactly once.

Concretely, define the set of currently-held obligations for a task:

```
Held(t) = { o ∈ dom(O) | O[o].holder = t ∧ O[o].state = Reserved }
```

The intended rule is: reaching `Completed(_)` with `Held(t) ≠ ∅` is a semantic error (a leak).
The operational rule `LEAK` below is the runtime witness of this linearity violation.

### 1.10 Distributed time [Explanatory] (optional causal partial order extension)

For distributed structured concurrency, traces should be **causally ordered**, not totally ordered.
A standard representation is a vector clock:

```
VC : NodeId → ℕ
e1 → e2  iff  VC(e1) < VC(e2)   (componentwise)
e1 ∥ e2  iff  neither VC(e1) ≤ VC(e2) nor VC(e2) ≤ VC(e1)
```

This lets remote traces remain honest: concurrent events stay unordered until causality forces an order.

### 1.11 Scheduler lanes [Implementation] (priority model)

Asupersync scheduling is modeled as **three priority lanes**:

```
Lane ::= Cancel | Timed | Ready
Priority order: Cancel > Timed > Ready
```

The lane selection function is:

```
lane(t) =
  Cancel  if T[t].state ∈ {CancelRequested, Cancelling, Finalizing}
  Timed   if deadline(T[t].region) is defined
  Ready   otherwise
```

Timed lane ordering is Earliest-Deadline-First (EDF). When deadlines tie,
deterministic task-id ordering breaks ties.

### 1.12 Derived predicates (definitions)

We will use the following derived predicates:

```
Resolved(o)   ≜ O[o].state ∈ {Committed, Aborted}

Quiescent(r)  ≜
  (∀t ∈ R[r].children: T[t].state = Completed(_)) ∧
  (∀r' ∈ R[r].subregions: R[r'].state = Closed(_)) ∧
  ledger(r) = ∅

LoserDrained(t1, t2) ≜
  T[t1].state = Completed(_) ∧ T[t2].state = Completed(_)
```

These are explicit names for the notions used throughout the invariants
and combinator rules.

---

## 2. Global State

The machine state Σ consists of:

```
Σ = ⟨R, T, O, S, τ_now⟩

R: RegionId → RegionRecord
T: TaskId → TaskRecord
O: ObligationId → ObligationRecord
S: SchedulerState
τ_now: Time
```

### 2.1 RegionRecord

```
RegionRecord = {
  parent:      Option<RegionId>,
  children:    Set<TaskId>,          // Owned tasks
  subregions:  Set<RegionId>,        // Child regions
  state:       RegionState,
  budget:      Budget,
  cancel:      Option<CancelReason>,
  finalizers:  List<Finalizer>,      // LIFO
  policy:      Policy
}
```

### 2.2 TaskRecord

```
TaskRecord = {
  region:   RegionId,
  state:    TaskState,
  cont:     Continuation,            // Abstract: remaining work
  mask:     ℕ,                       // How many of its coming polls a mask still covers
  waiters:  Set<TaskId>              // Tasks awaiting this one
}
```

### 2.3 ObligationRecord

```
ObligationRecord = {
  kind:    ObligationKind,
  holder:  TaskId,
  region:  RegionId,
  state:   ObligationState
}
```

### 2.4 SchedulerState

```
SchedulerState = {
  cancel_lane: Queue<TaskId>,
  timed_lane:  EDFQueue<TaskId>,
  ready_lane:  Queue<TaskId>
}
```

Queues are abstract; the only requirements are:

- Tasks appear at most once across all lanes.
- `cancel_lane` has strict priority over `timed_lane`, which has strict priority over `ready_lane`.
- `timed_lane` is ordered by deadline, with deterministic tie-breaking.

---

## 3. Transition Rules

Transitions have the form: `Σ —[label]→ Σ'`

Labels track observable actions for tracing:
```
label ::= τ                        // Silent/internal
        | spawn(r, t)
        | complete(t, outcome)
        | cancel(r, reason)
        | reserve(o)
        | commit(o)
        | abort(o)
        | leak(o)                  // Error case
        | defer(r, f)
        | finalize(r, f)
        | close(r, outcome)
        | tick
        | dedup(key)
        | compensate(saga)
```

---

### 3.0 Scheduling

Scheduling is factored from task semantics to highlight the priority lanes.
Task readiness is abstracted by `is_ready(t)` (e.g., a waker fires or a poll yields).

#### ENQUEUE — Put a runnable task into the correct lane

```
Preconditions:
  is_ready(t)
  T[t].state ∈ {Created, Running, CancelRequested(_), Cancelling(_, _), Finalizing(_, _)}

Σ —[τ]→ Σ' where:
  S'[lane(t)].push(t)
```

#### SCHEDULE-STEP — Pick next runnable task

```
Preconditions:
  S.cancel_lane ∪ S.timed_lane ∪ S.ready_lane ≠ ∅

Σ —[τ]→ Σ' where:
  t = pick_next(S)
  // pick_next obeys lane priority and EDF within timed lane
  // t is polled once; it may complete or yield
```

If `t` yields, it is re-enqueued via `ENQUEUE`. If `t` completes, it is not re-enqueued.
This captures the lane priority model without committing to a specific queue implementation.

##### Scheduler fairness [Explanatory]

We model the three-lane scheduler with explicit **cancel fairness** via a streak
counter, matching `src/runtime/scheduler/three_lane.rs`.

State:

- `C`, `T`, `R`: cancel, timed (EDF-ordered), and ready queues
- `cancel_streak : Nat` (number of consecutive cancel dispatches)
- `L : Nat` (fairness limit; `cancel_streak_limit`)
- `suggestion : {MeetDeadlines, DrainObligations, DrainRegions, NoPreference}`

Pseudo-code:

```
pick_next(S):
  if suggestion = MeetDeadlines then
     if due(T) ≠ ∅ then return pop_timed(T) and cancel_streak := 0
     else if cancel_streak < L and C ≠ ∅ then pop_cancel(C), cancel_streak++
     else if cancel_streak ≥ L then fairness_yield++
  else if suggestion ∈ {DrainObligations, DrainRegions} then
     let L' = 2 * L
     if cancel_streak < L' and C ≠ ∅ then pop_cancel(C), cancel_streak++
     else if cancel_streak ≥ L' then fairness_yield++
     if due(T) ≠ ∅ then pop_timed(T), cancel_streak := 0
  else // NoPreference
     if cancel_streak < L and C ≠ ∅ then pop_cancel(C), cancel_streak++
     else if cancel_streak ≥ L then fairness_yield++
     if due(T) ≠ ∅ then pop_timed(T), cancel_streak := 0

  if R ≠ ∅ then pop_ready(R), cancel_streak := 0
  else if stealable_ready ≠ ∅ then pop_ready(steal), cancel_streak := 0
  else if cancel_streak ≥ effective_limit and C ≠ ∅ then
       // fallback cancel: no non-cancel work available
       pop_cancel(C), cancel_streak := 1
  else none
```

Bounded fairness lemma (scheduler):

> If `cancel_streak_limit = L`, and a non-cancel task (ready or due-timed)
> remains continuously enabled, then within at most `L + 1` dispatch steps
> the scheduler selects a non-cancel task (or `2L + 1` when `Drain*` suggests
> boosted cancellation). This follows from the guard `cancel_streak < L` (or `< 2L`)
> and the mandatory ready/timed checks after each fairness yield.

Proof sketch (scheduler fairness):

- Define “continuously enabled” as: a ready task in `R` or a due-timed task in `T`
  remains present across dispatch steps (no completion/removal) and the scheduler
  is not halted.
- Each cancel dispatch increments `cancel_streak` by 1 and can occur only while
  `cancel_streak < L` (or `< 2L` under Drain*).
- When `cancel_streak` reaches the limit, the next `pick_next` must check timed/ready
  before any further cancel dispatch (fairness yield), so an enabled non-cancel
  task is selected within at most `L + 1` steps (or `2L + 1`).
- The fallback cancel path only occurs when no non-cancel work is available,
  preserving the lemma’s premise.

Code alignment (ThreeLaneScheduler::next_task):

- `MeetDeadlines` branch:
  1. `try_timed_work()` (EDF + due check) matches `if due(T) ≠ ∅ then pop_timed(T)`.
  2. `cancel_streak < L` gating `try_cancel_work()` matches the guarded cancel dispatch.
  3. Fairness yield increments map to `preemption_metrics.fairness_yields`.
- `DrainObligations` / `DrainRegions` branch:
  - Uses `boosted_limit = 2 * L` and otherwise the same structure; aligns with `L' = 2 * L`.
- `NoPreference` branch:
  - Cancel then timed with the same streak guard, matching the default lane ordering.
- Common tail:
  - `try_ready_work()` then `try_steal()` correspond to `R ≠ ∅` and `stealable_ready ≠ ∅`.
  - Fallback cancel when no non-cancel work exists corresponds to the final `effective_limit` clause.

### 3.1 Task Lifecycle

#### SPAWN — Create task in region

```
Preconditions:
  R[r].state = Open
  t ∉ dom(T)

Σ —[spawn(r,t)]→ Σ' where:
  T'[t] = { region: r, state: Created, cont: body, mask: 0, waiters: ∅ }
  R'[r].children = R[r].children ∪ {t}
```

#### SCHEDULE — Task begins running

```
Preconditions:
  T[t].state = Created
  R[T[t].region].state ∈ {Open, Closing, Draining}

Σ —[τ]→ Σ' where:
  T'[t].state = Running
```

#### COMPLETE-OK — Task finishes successfully

```
Preconditions:
  T[t].state = Running
  T[t].cont = done(v)

Σ —[complete(t, Ok(v))]→ Σ' where:
  T'[t].state = Completed(Ok(v))
  // Wake waiters
  ∀w ∈ T[t].waiters: T'[w].cont = resume(T[w].cont, Ok(v))
  // Apply policy
  apply_policy(T[t].region, t, Ok(v))
```

#### COMPLETE-ERR — Task finishes with error

```
Preconditions:
  T[t].state = Running
  T[t].cont = error(e)

Σ —[complete(t, Err(e))]→ Σ' where:
  T'[t].state = Completed(Err(e))
  ∀w ∈ T[t].waiters: T'[w].cont = resume(T[w].cont, Err(e))
  apply_policy(T[t].region, t, Err(e))
```

---

### 3.2 Cancellation Protocol

Cancellation flows through a well-defined state machine:

```
Running → CancelRequested → Cancelling → Finalizing → Completed(Cancelled)
```

#### 3.2.1 Budgets and guards

Each cancellation request carries a **cleanup budget** that bounds drain/finalize work.
We model this as a monotone function of the cancel reason and the task/region budget:

```
cleanup_budget(reason, budget) = budget ∧ policy(reason)
```

Where `policy(reason)` tightens deadlines/quotas as severity increases, and `∧`
is the budget meet operator (§1.4).

Guards for phase transitions:

```
Running → CancelRequested
  guard: cancel request observed (region cancel set)

CancelRequested → Cancelling
  guard: checkpoint observed in a poll that no mask covers (mask = 0)

Cancelling → Finalizing
  guard: task has reached a cleanup point (cont ∈ {done(_), cancelled})

Finalizing → Completed(Cancelled)
  guard: finalizers completed (if any)
```

These guards make cancellation **phase-structured** rather than an ambient flag.

#### 3.2.2 Idempotence (proof sketch)

Cancellation requests are **idempotent**:

```
cancel(r, a); cancel(r, b)  ≃  cancel(r, strengthen(a, b))
```

Because `strengthen` is associative, commutative, and idempotent (max on severity,
min on deadlines), repeated cancel requests only **tighten** the reason; they never
weaken or duplicate state.

#### 3.2.3 Bounded cleanup (proof sketch)

Under fair scheduling and **sufficient cleanup budgets**, every task that enters
`CancelRequested` eventually reaches `Completed(Cancelled)`, if its polls return
and its masks end (the premises of PROG-CANCEL):

1. `CancelRequested` tasks are prioritized (cancel lane).
2. Masks end: `Cx::masked` with its closure, a commit section after its
   `max_polls` polls, a finalizer's mask with the finalizer. The next checkpoint
   acknowledges.
3. Cleanup work is bounded by `cleanup_budget`.
4. Finalizers run under their budget and must terminate.

Therefore, cancellation completes in a bounded number of steps assuming budgets
cover required cleanup and finalizers are themselves terminating.

#### 3.2.4 Mapping to runtime transitions [Implementation]

The semantic states correspond directly to runtime records:

```
TaskState::CancelRequested  ↔  CancelRequested(reason, cleanup_budget)
TaskState::Cancelling       ↔  Cancelling(reason, cleanup_budget)
TaskState::Finalizing       ↔  Finalizing(reason, cleanup_budget)
Outcome::Cancelled(reason)  ↔  Completed(Cancelled(reason))
```

Runtime hooks:

- `Cx::checkpoint()` triggers CANCEL-ACKNOWLEDGE / CHECKPOINT-MASKED.
- Scheduler cancel lane prioritizes CancelRequested/Cancelling/Finalizing tasks.
- Finalizers are invoked by region close/finalize logic.

#### 3.2.5 Canonical cancellation automaton

We present the cancellation protocol as a **deterministic automaton** over
task-local state `(phase, reason, budget, mask)` with the following events:

```
Event ::= Request(reason) | MaskSection(n) | MaskedPoll | Checkpoint
        | CleanupDone | FinalizersDone
```

`MaskSection(n)`: from now on a mask covers the next `n` polls of the task.
`MaskedPoll`: one poll under a mask is over.

Transition table (deterministic):

```
Running:
  on Request(r) -> CancelRequested(strengthen(reason, r), tighten(budget, r))
  on MaskSection(n) -> Running with mask := n

CancelRequested:
  on Request(r) -> CancelRequested(strengthen(reason, r), tighten(budget, r))
  on MaskSection(n) -> CancelRequested(reason, budget) with mask := n
  on MaskedPoll when mask > 0 -> CancelRequested(reason, budget) with mask := mask - 1
  on Checkpoint when mask = 0 -> Cancelling(reason, budget)

Cancelling:
  on Request(r) -> Cancelling(strengthen(reason, r), tighten(budget, r))
  on CleanupDone -> Finalizing(reason, budget)

Finalizing:
  on Request(r) -> Finalizing(strengthen(reason, r), tighten(budget, r))
  on FinalizersDone -> Completed(Cancelled(reason))
```

An event without a line has no transition. In particular, a `Checkpoint` when
mask > 0 returns `Ok` and changes nothing.

Budget tightening:

```
tighten(budget, reason) = budget ∧ policy(reason)
```

This automaton makes two properties explicit:

- **Idempotence:** repeated Request events only strengthen reason and tighten budget.
- **Monotonicity:** budgets never increase across cancellation phases.

#### CANCEL-REQUEST — Initiate cancellation

```
Σ —[cancel(r, reason)]→ Σ' where:
  // Strengthen or set cancel reason
  R'[r].cancel = strengthen(R[r].cancel, reason)
  
  // Propagate to all descendant regions
  ∀r' ∈ descendants(r):
    R'[r'].cancel = strengthen(R[r'].cancel, ParentCancelled)
  
  // Mark tasks for cancellation
  ∀t ∈ R[r].children where T[t].state ∈ {Created, Running}:
    T'[t].state = CancelRequested(reason, cleanup_budget(reason, R[r].budget))
```

#### strengthen — Combine cancel reasons

```
strengthen(None, new) = Some(new)
strengthen(Some(old), new) = Some({
  kind: max(old.kind, new.kind),      // More severe wins
  // Tighter deadline wins
})
```

#### CANCEL-ACKNOWLEDGE — Task observes cancellation at checkpoint

```
Preconditions:
  T[t].state = CancelRequested(reason, budget)
  T[t].mask = 0
  T[t].cont = await(checkpoint)

Σ —[τ]→ Σ' where:
  T'[t].state = Cancelling(reason, budget)
  T'[t].cont = resume(T[t].cont, Cancelled(reason))
```

#### CHECKPOINT-MASKED — Defer cancellation (bounded masking)

```
Preconditions:
  T[t].state = CancelRequested(reason, budget)
  T[t].mask > 0

Σ —[τ]→ Σ' where:
  // One poll of t runs under the mask. Every await(checkpoint) in it
  // resumes with Ok(()), however many there are.
  T'[t].mask = T[t].mask - 1
```

A mask counts polls, not checkpoints, and it ends when its scope ends:

- `Cx::masked(f)` covers the synchronous closure `f` and ends when `f` returns.
- `commit_section(cx, n, f)` covers the first `n` polls of `f` (`T'[t].mask = n`).
- An async finalizer runs masked until it ends.

The step above also takes the last masked poll. It does not acknowledge: that
takes a checkpoint outside the mask (CANCEL-ACKNOWLEDGE). The budget does not end
a mask either. A checkpoint under a mask returns `Ok` even if the task's budget is
used up; the first checkpoint outside the mask reports it.

Masking is never “free”: a section defers a cancellation by up to `n` polls.
Primitives that use masking must state their `n`, so that cancellation has a quantitative bound.

#### Game-theoretic view [Explanatory]: cancellation as an adversarial, budgeted protocol

For reasoning (and eventually mechanized proofs), it is useful to interpret cancellation as a two-player, quantitative game:

* **System** chooses which runnable task to schedule and when to request cancellation.
* **Task** chooses how it responds: acknowledge at a checkpoint, or defer for the polls that its masks still cover.

Winning condition: System wins iff every cancellation request is eventually acknowledged and the task reaches a terminal state within the provided budget under fairness assumptions.

This perspective turns “bounded masking” into a mathematical promise: if every primitive has a known bound on its cancellation deferrals (masked polls) and checkpoint frequency, then there exists a computable budget that makes System’s winning strategy guaranteed.

#### CANCEL-DRAIN — Task finishes cleanup

```
Preconditions:
  T[t].state = Cancelling(reason, _)
  T[t].cont ∈ {done(_), cancelled}

Σ —[τ]→ Σ' where:
  T'[t].state = Finalizing(reason, default_finalizer_budget)
```

#### CANCEL-FINALIZE — Task runs local finalizers

```
Preconditions:
  T[t].state = Finalizing(_, _)
  // All task-local cleanup done

Σ —[complete(t, Cancelled(reason))]→ Σ' where:
  T'[t].state = Completed(Cancelled(reason))
  ∀w ∈ T[t].waiters: T'[w].cont = resume(T[w].cont, Cancelled(reason))
```

---

### 3.3 Region Lifecycle

Regions close in phases: Closing → Draining → Finalizing → Closed

#### CLOSE-BEGIN — Region starts closing

```
Preconditions:
  R[r].state = Open
  // Region body completed or explicit close

Σ —[τ]→ Σ' where:
  R'[r].state = Closing
```

#### CLOSE-CANCEL-CHILDREN — Cancel remaining children

```
Preconditions:
  R[r].state = Closing
  ∃t ∈ R[r].children: T[t].state ∉ {Completed(_)}
  The close has a reason

Σ —[cancel(r, reason)]→ Σ' where:
  R'[r].state = Draining
  // CANCEL-REQUEST(r, reason) applied to all non-complete children: the tasks of
  // r get `reason`, its subregions and their tasks get ParentCancelled
```

Closing alone is no reason to cancel. In the runtime:

- An explicit close of an owned child region (`ChildRegion::close`) has the
  reason `User`.
- `Scope::region` has the reason `FailFast` after a body that failed or
  panicked, and the reason of the body after a cancelled one.
- `Scope::region` has none after a body that returned `Ok`. This rule does not
  apply then: the region waits for its children.

The runtime also uses the state `Draining` for less than this rule does. A
closing region enters it while it has open subregions, cancelled or not. A region
that only waits for its own tasks stays in `Closing`.

#### CLOSE-CHILDREN-DONE — All children terminated

```
Preconditions:
  R[r].state ∈ {Closing, Draining}
  ∀t ∈ R[r].children: T[t].state = Completed(_)
  ∀r' ∈ R[r].subregions: R[r'].state = Closed(_)

Σ —[τ]→ Σ' where:
  R'[r].state = Finalizing
```

#### CLOSE-RUN-FINALIZER — Execute finalizer (LIFO)

```
Preconditions:
  R[r].state = Finalizing
  R[r].finalizers = f :: rest

Σ —[finalize(r, f)]→ Σ' where:
  // Run f as masked task
  R'[r].finalizers = rest
```

#### CLOSE-COMPLETE — Region fully closed

```
Preconditions:
  R[r].state = Finalizing
  R[r].finalizers = []
  // All obligations in region resolved

Σ —[close(r, outcome)]→ Σ' where:
  outcome = R[r].policy.aggregate(child_outcomes, finalizer_outcomes)
  R'[r].state = Closed(outcome)
```

---

### 3.4 Obligations (Two-Phase Effects)

The obligation registry gives operational teeth to the linear resource discipline (§1.9):

* `reserve` introduces a linear resource (a `Reserved` obligation),
* `commit/abort` resolve it,
* `leak` is the explicit error transition when a task terminates while still holding one.

#### RESERVE — Acquire obligation

```
Preconditions:
  T[t].state = Running
  T[t].cont = await(reserve(...))
  o ∉ dom(O)

Σ —[reserve(o)]→ Σ' where:
  O'[o] = { kind: k, holder: t, region: T[t].region, state: Reserved }
  T'[t].cont = resume(T[t].cont, Ok(o))
```

#### COMMIT — Fulfill obligation

```
Preconditions:
  O[o].state = Reserved
  O[o].holder = t
  T[t].cont = do(commit(o, _))

Σ —[commit(o)]→ Σ' where:
  O'[o].state = Committed
  // Effect takes place (message sent, etc.)
```

#### ABORT — Cancel obligation

```
Preconditions:
  O[o].state = Reserved
  // Either explicit abort or drop

Σ —[abort(o)]→ Σ' where:
  O'[o].state = Aborted
  // Capacity released, no effect occurred
```

#### LEAK — Obligation lost (error state)

```
Preconditions:
  O[o].state = Reserved
  T[O[o].holder].state = Completed(_)
  // Obligation not committed or aborted

Σ —[leak(o)]→ Σ' where:
  O'[o].state = Leaked
  // In lab: panic or record error
  // In prod: log, recover, continue
```

#### Obligation accounting (Petri net / VASS view)

For verification, it is often convenient to project the obligation registry into a *marking* (token counts):

```
marking(r, k) = |{ o ∈ dom(O) | O[o].region = r ∧ O[o].kind = k ∧ O[o].state = Reserved }|
```

Then:

* `reserve(kind=k)` increments `marking(r,k)`,
* `commit/abort` decrements it,
* region close requires `∀k. marking(r,k) = 0`.

This provides simple linear invariants and fast trace checks for “no leaks.”

#### 3.4.1 Linear logic view [Explanatory] (affine, single-use tokens)

We model obligations as **linear resources** in a judgmental style:

```
Γ; Δ ⊢ e ⇓ v; Δ'
```

Where:

- `Γ` is the unrestricted context (regular values),
- `Δ` is the linear context (obligation tokens),
- `Δ'` is the linear context after evaluation.

Define a linear token type `Obl(k, o)` meaning “obligation `o` of kind `k` is held”.

Rules (informal):

```
RESERVE:
  Γ; Δ ⊢ reserve(k) ⇓ o; Δ, Obl(k, o)

COMMIT:
  Γ; Δ, Obl(k, o) ⊢ commit(o) ⇓ (); Δ

ABORT:
  Γ; Δ, Obl(k, o) ⊢ abort(o) ⇓ (); Δ
```

Linearity means **no rule duplicates or discards** `Obl(k, o)` except `COMMIT` or `ABORT`.
The system is **affine** only in the sense that *leaks are explicit errors*:
attempting to terminate with a non-empty linear context triggers the `LEAK` transition.

```
LEAK:
  Γ; Δ, Obl(k, o) ⊢ return v  ⇓  error(ObligationLeak(o))
```

This matches the runtime behavior: uncommitted obligations are detected and reported
when a task completes.

#### 3.4.2 Mapping to runtime state [Implementation]

The linear context `Δ` is *represented concretely* by the obligation registry `O`:

```
Obl(k, o) ∈ Δ   ⟺   O[o] = { kind: k, state: Reserved, holder: t, ... }
```

Transitions in §3.4 correspond directly to mutations of `O`:

- `reserve` adds a `Reserved` record,
- `commit/abort` set the record state to `Committed` or `Aborted`,
- `leak` sets `Leaked` (error state) when a task completes while still holding.

This is the concrete embedding of linear logic into the runtime’s operational state.

#### 3.4.3 Mapping to oracles [Implementation] and tests

The lab runtime’s **ObligationLeakOracle** and trace checks implement the same rule:

```
Held(t) = { o | O[o].holder = t ∧ O[o].state = Reserved }
TaskComplete(t) ∧ Held(t) ≠ ∅  ⇒  ObligationLeak(o) for each o ∈ Held(t)
```

This is the runtime witness for the linearity invariant and is the test-level
assertion that "no obligation leaks" holds for any execution.

#### 3.4.4 Obligation lifecycle state machine

Obligations are **one-shot** resources with a simple state machine:

```
Reserved  ──commit──▶  Committed
    │
    ├─abort─────────▶  Aborted
    │
    └─(task completes holding)──▶  Leaked   // error
```

Legal transitions:

```
Reserved → Committed | Aborted | Leaked
Committed / Aborted / Leaked are absorbing
```

Only the **holder task** may commit/abort:

```
O[o].holder = t  ⇒  only t may trigger commit(o) or abort(o)
```

Cancellation does **not** resolve obligations; it only changes task states.
Therefore, cancellation correctness depends on draining tasks to points where
they can commit or abort any held obligations.

#### 3.4.5 Ledger view (region close precondition)

Define the region obligation ledger:

```
ledger(r) = { o | O[o].region = r ∧ O[o].state = Reserved }
```

Then a necessary precondition for `CLOSE-COMPLETE` is:

```
ledger(r) = ∅
```

This is the operational form of “no obligation leaks” at the region boundary:
region close implies all obligations have been resolved.

Lemma (sketch):

If all tasks in region `r` complete **without leak transitions**, then
`ledger(r) = ∅`. (Because every `Reserved` obligation is linearly consumed
by `commit` or `abort`, and leaks are the only way for a `Reserved` obligation
to survive task completion.)

This lemma underpins the lab-runtime oracle: when the oracle reports no leaks,
region close is safe w.r.t. obligations.

#### 3.4.6 No silent drop [Explanatory] (safety theorem, sketch)

**Theorem (No Silent Drop):** For any obligation `o`, the system records
either `commit(o)` or `abort(o)` **before** the holder task completes,
or else a `leak(o)` transition is recorded. Therefore obligations cannot
be dropped silently.

*Proof sketch:*

1. `reserve` introduces `Obl(k, o)` into the linear context `Δ` and a
   `Reserved` record in `O`.
2. The only linear eliminators are `commit` and `abort`, which change
   `O[o].state` to `Committed` or `Aborted`.
3. If a task completes while `O[o].state = Reserved`, the `LEAK` rule
   fires, recording `Leaked`.
4. Thus, every obligation is either resolved or explicitly detected
   as a leak. There is no transition path that silently discards `Obl(k, o)`.

This is precisely what the lab oracle checks: a non-empty `Held(t)` at
task completion implies a `leak(o)` witness.

#### 3.4.7 Cancellation interaction (drain requirement)

Cancellation **does not** resolve obligations. It only changes task state.
Therefore, any correct cancellation protocol must ensure that a cancelling
task reaches a point where all held obligations are committed or aborted
before completion.

Operationally:

```
T[t].state ∈ {CancelRequested, Cancelling, Finalizing}
  ∧ Held(t) ≠ ∅
  ⇒ completion triggers leak(o) for each o ∈ Held(t)
```

This is why cancellation is modeled as request → drain → finalize: the
drain phase is where obligations are resolved. Budgets provide the bound
that makes this guarantee checkable.

---

### 3.5 Joining and Waiting

#### JOIN-BLOCK — Wait for incomplete task

```
Preconditions:
  T[t1].state = Running
  T[t1].cont = await(join(t2))
  T[t2].state ≠ Completed(_)

Σ —[τ]→ Σ' where:
  T'[t2].waiters = T[t2].waiters ∪ {t1}
  // t1 is now suspended
```

#### JOIN-READY — Immediate completion

```
Preconditions:
  T[t1].state = Running
  T[t1].cont = await(join(t2))
  T[t2].state = Completed(outcome)

Σ —[τ]→ Σ' where:
  T'[t1].cont = resume(T[t1].cont, outcome)
```

---

### 3.6 Time

#### TICK — Advance virtual time

```
Preconditions:
  // No task can make immediate progress
  ∀t: T[t].state = Running ⟹ T[t].cont = await(sleep(_))

Σ —[tick]→ Σ' where:
  τ'_now = τ_now + 1
  // Wake tasks whose sleep expired
  ∀t where T[t].cont = await(sleep(d)) ∧ d ≤ τ'_now:
    T'[t].cont = resume(T[t].cont, ())
  // Check deadline expiries
  ∀r where R[r].budget.deadline = Some(d) ∧ d ≤ τ'_now:
    apply CANCEL-REQUEST(r, Timeout)
```

---

### 3.7 Remote Idempotency + Saga Semantics (distributed extensions)

We model two distributed extensions used by remote tasks:

1. **Idempotency store** for deduplicating spawn requests.
2. **Saga** for compensation-ordered rollback.

These are expressed as a small state machine that can be used in model checking
and for the lab-runtime test harness.

#### 3.7.1 Idempotency Store

Let:

```
k ∈ IdempotencyKey = {0,1}^128
rt ∈ RemoteTaskId  = ℕ
cn ∈ ComputationName = String
ri ∈ RemoteInput = Bytes
fp ∈ IdempotencyRequestFingerprint = (cn, ri)
```

Define the idempotency store state:

```
D: IdempotencyKey → IdempotencyRecord

IdempotencyRecord = {
  key: k,
  remote_task_id: rt,
  request: fp,
  created_at: τ,
  expires_at: Option<τ>,
  outcome: Option<RemoteOutcome>
}
```

Define a terminal record as expired only after its completion-relative
retention deadline:

```
terminal_expired(rec, τ_now) ≜
  rec.outcome ≠ None ∧
  rec.expires_at = Some(τ_expiry) ∧
  τ_now ≥ τ_expiry
```

Admission is one state transition. Returning `New` also reserves the key for
the canonical task; there is no observable check/record gap:

```
ADMIT-NEW:
  k ∉ dom(D) ∨ (k ∈ dom(D) ∧ terminal_expired(D[k], τ_now))
  --------------------------------------------------------
  D' = D[k ↦ { key = k, remote_task_id = rt, request = fp,
               created_at = τ_now, expires_at = None, outcome = None }]
  decision = New

DEDUP-DUPLICATE:
  k ∈ dom(D) ∧ ¬terminal_expired(D[k], τ_now) ∧ D[k].request = fp
  -----------------------------------------------------------------
  D' = D
  decision = Duplicate(D[k])

DEDUP-CONFLICT:
  k ∈ dom(D) ∧ ¬terminal_expired(D[k], τ_now) ∧ D[k].request ≠ fp
  -----------------------------------------------------------------
  D' = D
  decision = Conflict
```

Completion establishes the finite retention window; insertion does not:

```
RECORD-COMPLETE:
  k ∈ dom(D) ∧ D[k].remote_task_id = rt
  --------------------------------------------------------------
  D' = D[k ↦ D[k] with {
         outcome = Some(outcome),
         expires_at = Some(τ_now + ttl) }]
  updated = true

RECORD-COMPLETE-REJECT:
  k ∉ dom(D) ∨ (k ∈ dom(D) ∧ D[k].remote_task_id ≠ rt)
  ----------------------------------------------------------
  D' = D
  updated = false
```

The `expires_at = None` in `ADMIT-NEW` is load-bearing: an in-flight operation
cannot outlive its deduplication record. [`IdempotencyStore::check_and_record`](src/remote.rs)
implements the admission transition atomically. `RECORD-COMPLETE` sets both
the outcome and its retention deadline from the logical completion time. The
canonical task-ID premise rejects a delayed completion from an expired record's
previous generation after the same key has been admitted again.

Eviction (explicit bulk sweep, plus lazy replacement on admission):

```
EVICT:
  D' = { (k ↦ rec) ∈ D |
         rec.outcome = None ∨
         rec.expires_at = None ∨
         (rec.expires_at = Some(τ_expiry) ∧ τ_now < τ_expiry) }
```

Operational consequence:
- An in-flight record is never TTL-evicted, so a retry cannot start a second
  live execution merely because the operation runs longer than `ttl`.
- A duplicate request with the same key and fingerprint must retain the
  **canonical** `remote_task_id` internally; the protocol acknowledgement is
  correlated to the current delivery attempt while it attaches to the
  canonical task in-flight or returns the cached terminal `outcome` after
  completion.
- A conflicting request with the same key but a different fingerprint is
  rejected while the record is retained.
- A terminal record becomes reusable only at its completion-relative deadline.
- A completion whose task ID does not match the current record generation is
  rejected without changing the record.
- The guarantee is scoped to the store lifetime and terminal retention window;
  it is not durable across store reset or terminal-record eviction.

#### 3.7.2 Saga Compensation Ordering

Let a saga state be:

```
Saga = {
  state: Running | Completed | Compensating | Aborted,
  compensations: List<Compensation>,  // forward order
  completed_steps: ℕ
}
```

Transition rules:

```
SAGA-STEP-OK:
  saga.state = Running
  action(step) = Ok(value)
  --------------------------------
  saga' = saga with
    compensations = compensations ++ [comp(step)],
    completed_steps = completed_steps + 1

SAGA-STEP-FAIL:
  saga.state = Running
  action(step) = Err(msg)
  --------------------------------
  saga' = run_compensations_reverse(saga)
  saga'.state = Aborted

SAGA-ABORT:
  saga.state = Running
  --------------------------------
  saga' = run_compensations_reverse(saga)
  saga'.state = Aborted

SAGA-COMPLETE:
  saga.state = Running
  --------------------------------
  saga'.state = Completed
```

Compensation order is **reverse** (LIFO) and deterministic:

```
run_compensations_reverse([c1, c2, ..., cn]) executes cn, ..., c2, c1
```

Invariant (safety):
- Each step's compensation executes at most once.
- If a saga aborts, all completed steps are compensated in reverse order.

Invariant (determinism):
- Given the same step outcomes, the compensation sequence is identical.

---

## 4. Derived Combinators

Combinators are defined in terms of primitives:

### 4.1 join(f1, f2)

```
join(r, f1, f2) =
  t1 ← spawn(r, f1)
  t2 ← spawn(r, f2)
  o1 ← await(t1)
  o2 ← await(t2)
  return (o1, o2)
```

Policy handles fail-fast: if o1 errors and policy = FailFast, t2 is cancelled.

### 4.2 race(f1, f2)

```
race(r, f1, f2) =
  t1 ← spawn(r, f1)
  t2 ← spawn(r, f2)
  (winner, loser) ← select_first(t1, t2)
  cancel(loser, RaceLost)
  await(loser)              // IMPORTANT: drain loser
  return winner.outcome
```

**Critical invariant**: losers are always drained, never abandoned.

**Cancellation attribution**: the loser is cancelled with `CancelKind::RaceLost`
unless a stronger reason is already present (e.g., parent cancellation).

#### Lemma L-LOSER-DRAINED (Race)

Let `race(r, f1, f2)` evaluate in state `Σ` to a value `v` in state `Σ'`.
Let `t1, t2` be the tasks spawned for `f1, f2`, with `tW` the winner and `tL` the loser.
Then:

```
T'[tW].state = Completed(oW)
T'[tL].state = Completed(oL)
oL = Cancelled(RaceLost) or oL is Cancelled(r) with r ⪰ RaceLost
```

Moreover, all tasks in the race’s subregion are completed (quiescent) when
`race` returns.

*Proof sketch*: `select_first` ensures one task reaches `Completed`. The other
is cancelled via `CANCEL-REQUEST(RaceLost)` and awaited; `await` returns only
after terminal completion. Quiescence of the race subregion follows from
`INV-QUIESCENCE` and ownership of all spawned children by `r`.

#### Alignment Notes (Implementation)

- `Scope::race` and `Scope::race_all` in `src/cx/scope.rs` use
  `join_with_drop_reason(CancelReason::race_loser())`, then explicitly
  `abort_with_reason(RaceLost)` and `join` to drain losers.
- `JoinFuture::drop` in `src/runtime/task_handle.rs` aborts a task when the join
  future is dropped, preserving race safety even under early drops.
- `src/combinator/race.rs` and `src/combinator/join.rs` document the same
  loser-drain and “no abandonment” invariants; `src/combinator/timeout.rs`
  defines timeout in terms of `race`.
- `CancelKind::RaceLost` is defined in `src/types/cancel.rs` with the same
  severity as `FailFast`.

### 4.3 timeout(duration, f)

```
timeout(r, d, f) =
  race(r, f, async { sleep(d); Err(TimeoutError) })
```

---

## 5. Invariants

These must hold in all reachable states:

### INV-TREE: Ownership tree structure

```
∀r ∈ dom(R):
  r = root ∨ (R[r].parent ∈ dom(R) ∧ r ∈ R[R[r].parent].subregions)
```

### INV-TASK-OWNED: Every live task has an owner

```
∀t ∈ dom(T):
  T[t].state ≠ Completed(_) ⟹ t ∈ R[T[t].region].children
```

### INV-QUIESCENCE: Closed regions have no live children

```
∀r ∈ dom(R):
  R[r].state = Closed(_) ⟹
    (∀t ∈ R[r].children: T[t].state = Completed(_)) ∧
    (∀r' ∈ R[r].subregions: R[r'].state = Closed(_))
```

#### Proof sketch (region close ⇒ quiescence)

1. `CLOSE-BEGIN` moves a region into `Closing`.
2. `CLOSE-CANCEL-CHILDREN` cancels all non-complete children, if the close has a
   reason to. Otherwise the region waits for them.
3. `CLOSE-CHILDREN-DONE` has the **guard** that all child tasks are completed and
   all subregions are closed before the region can enter `Finalizing`.
4. `CLOSE-COMPLETE` is only enabled after finalizers are exhausted **and**
   the obligation ledger is empty (`ledger(r) = ∅`).

Thus, any region that reaches `Closed(_)` must satisfy the quiescence predicate
(`children completed ∧ subregions closed ∧ ledger empty`), which is exactly the
`Quiescent(r)` definition (§1.12). This is a safety property (invariant), and
progress (eventual closure) is handled separately in §6.

### INV-CANCEL-PROPAGATES: Cancel flows downward

```
∀r ∈ dom(R):
  R[r].cancel = Some(_) ⟹
    ∀r' ∈ R[r].subregions: R[r'].cancel = Some(_)
```

### INV-OBLIGATION-BOUNDED: Reserved obligations have live holders

```
∀o ∈ dom(O):
  O[o].state = Reserved ⟹
    T[O[o].holder].state ∈ {Running, CancelRequested(_), Cancelling(_, _), Finalizing(_, _)}
```

### INV-OBLIGATION-LINEAR: Obligations resolve at most once

```
∀o ∈ dom(O):
  O[o].state ∈ {Committed, Aborted, Leaked} is absorbing
```

Equivalently: once an obligation is resolved, it cannot be “resolved again” by any transition.

### INV-LEDGER-EMPTY-ON-CLOSE: Closed regions have no reserved obligations

```
∀r ∈ dom(R):
  R[r].state = Closed(_) ⟹ ledger(r) = ∅
```

This follows from linearity plus the `CLOSE-COMPLETE` precondition.

### INV-MASK-BOUNDED: A mask is finite and used up poll by poll

```
∀t ∈ dom(T):
  T[t].mask ∈ ℕ, and CHECKPOINT-MASKED lowers it by exactly one
  Only the program raises it, by entering a masked section
```

So one section defers a cancellation for no more than the polls it was given. A
program that enters section after section, with no checkpoint outside a mask, can
defer it for ever; PROG-CANCEL excludes such a program with its premises
`masks_eventually_end` and `eventual_cancel_checkpoint`.

The runtime bounds another number: at most `MAX_MASK_DEPTH` = 64 masks can be
nested. It has no limit for the polls of a section.

### INV-DEADLINE-MONOTONE: Children can't outlive parents

```
∀r ∈ dom(R), ∀r' ∈ R[r].subregions:
  deadline(R[r']) ≤ deadline(R[r])    // Tighter or equal
```

### INV-LOSER-DRAINED: Race losers always complete

```
After race(f1, f2) returns:
  both t1 and t2 are in Completed(_) state
```

### INV-SCHED-LANES: Runnable tasks are lane-consistent

```
∀t:
  t ∈ S.cancel_lane  ⇒ lane(t) = Cancel
  t ∈ S.timed_lane   ⇒ lane(t) = Timed
  t ∈ S.ready_lane   ⇒ lane(t) = Ready
```

### Meta: Compositional specs [Explanatory] (separation + rely/guarantee)

The invariants above are global; in practice we want *local* reasoning that composes.
A standard approach is:

* **Separation logic**: model owned runtime resources (tasks/obligations/finalizers) with separating conjunction `*` and `emp`.
  * Frame rule (informal): if command `C` doesn’t touch resource `R`, then `{P} C {Q}` implies `{P * R} C {Q * R}`.
* **Rely/Guarantee**: attach to each primitive what it assumes from the environment (rely) and what it promises (guarantee).

Example spec shape (illustrative):

* `close(r)` requires ownership of region `r` plus proofs that children are complete and obligations are zero-marked;
  it guarantees `r` becomes `Closed(_)` and transfers its owned resources back to `emp`.

This is the natural formal home for “structured concurrency is local reasoning,” and it aligns directly with the region ownership tree.

---

## 6. Progress Properties

These are conditional liveness properties, not consequences of fairness alone.
Fairness applies to runnable tasks; it cannot make a nonreturning poll finish,
create a missing wake, end an arbitrary mask body, or complete withheld I/O.
Each implication below assumes finite admitted work and the stated progress
premises. Runtime budgets and watchdogs do not prove those premises.

### PROG-TASK: Tasks eventually terminate

```
T[t].state ∈ {Created, Running} ∧ fair ∧ finite_work(t)
  ∧ returning_polls(t) ∧ eventual_required_wakes(t)
  ⟹ eventually T[t].state = Completed(_)
```

### PROG-CANCEL: Cancelled tasks drain

```
T[t].state = CancelRequested(_) ∧ fair ∧ returning_polls(t)
  ∧ eventual_required_wakes(t) ∧ eventual_cancel_checkpoint(t)
  ∧ masks_eventually_end(t) ∧ finite_progressing_cleanup(t)
  ⟹ eventually T[t].state = Completed(_)
```

The terminal outcome follows the runtime's canonical outcome rules. A prior
result or cleanup panic can affect that outcome; requesting cancellation does
not by itself prove `Completed(Cancelled(_))`. Primitive acknowledgement bounds
in `cancel::ResponsivenessRegistry` do not establish whole-task cleanup bounds.

### PROG-REGION: Closing regions close

```
R[r].state = Closing ∧ fair ∧ finite_admitted_work(r)
  ∧ all_children_eventually_complete(r)
  ∧ all_obligation_owners_eventually_resolve(r)
  ∧ all_finalizers_eventually_complete(r)
  ⟹ eventually R[r].state = Closed(_)
```

### PROG-OBLIGATION: Obligations resolve

```
O[o].state = Reserved ∧ owner_eventually_commits_or_aborts(o)
  ⟹ eventually O[o].state ∈ {Committed, Aborted}
  // Leaked is an error state that triggers detection
```

---

## 7. Algebraic Laws (Observational Equivalences)

These enable optimizations and test oracles:

### 7.0 What `≃` means (trace quotient, not raw interleavings)

When we write `p ≃ q`, we mean observational equivalence **up to**:

1. eliding silent steps (`τ`),
2. quotienting traces by swaps of independent actions (`~` from §1.8),
3. renaming fresh ids (`TaskId`, `ObligationId`) consistently.

This is the “right” notion for lawful rewrites and for schedule exploration: differences that only permute independent work should not matter.

### 7.1 Trace-equivalence for Plan IR (lab oracle target)

Fix a deterministic lab configuration `C` (seed suite, schedule policy, budget model, time model).
Two closed plans `P` and `Q` are equivalent (`P ≃ Q`) iff, under the same `C`:

1. Terminal outcomes are identical (including `CancelReason` and severity lattice position).
2. Safety invariants agree (no task leaks, no obligation leaks, region close ⇒ quiescence, losers drained).
3. Their traces are equivalent up to the Mazurkiewicz quotient (`~` from §1.8) and consistent renaming of fresh ids.

Operational oracle (what the lab checks):

* Canonicalized trace fingerprints (Foata normal form / trace monoid representative).
* Observable projections: obligation ledger summaries, region tree quiescence, cancel/drain witnesses.

We do **not** require identical step-by-step schedules; only independence-respecting equivalence.

### 7.2 Side-condition schema [Implementation] for rewrite rules

Every rewrite rule must declare the side conditions it relies on in a machine-checkable form.
This is the contract between the rule author, the analyzer, and the certificate verifier.

Minimal schema (conceptual):

```
RewriteStep = {
  rule_id: RuleId,
  lhs_hash: Hash,
  rhs_hash: Hash,
  laws: [LawFamily],
  side: SideCond
}

SideCond = {
  indep: [IndepWitness],          // commutations justified by independence
  obligations: ObligationSC,      // linearity / no-leak preservation
  cancel: CancelSC,               // loser-drain + responsiveness bounds
  budget: BudgetSC,               // deadline + quota monotonicity
  determinism: DeterminismSC      // no iteration-order dependence
}
```

Required law families (non-exhaustive):

* **Algebraic**: associativity/identity/commutativity where permitted.
* **Concurrency/trace**: commutation only when independence is proven.
* **Cancellation protocol**: request → drain → finalize (idempotent).
* **Obligations**: linearity; permits/acks/leases must be resolved.
* **Budgets**: meet/propagation monotonicity; deadlines not weakened; poll quota not increased beyond declared bound.

Verifier obligations:

* `rule_id` matches a known schema.
* `side` is well-formed and its referenced summaries/witnesses validate.
* Hashing/ordering constraints are deterministic and stable across runs.

### LAW-JOIN-ASSOC

```
join(join(a, b), c) ≃ join(a, join(b, c))
```

### LAW-JOIN-COMM (when policy allows)

```
join(a, b) ≃ join(b, a)   // Outcomes may be reordered
```

### LAW-RACE-COMM

```
race(a, b) ≃ race(b, a)   // Winner depends on schedule
```

### LAW-TIMEOUT-MIN

```
timeout(d1, timeout(d2, f)) ≃ timeout(min(d1, d2), f)
```

### LAW-RACE-NEVER

```
race(f, never) ≃ f
```

### LAW-RACE-JOIN-DIST (speculative execution)

```
race(join(a, b), join(a, c)) ≃ join(a, race(b, c))
// Don't run 'a' twice
```

### 7.8 Denotational sketch [Explanatory] (powerdomains for nondeterminism)

Operational semantics is the executable truth; still, it is useful to keep a denotational picture in mind.
Interpret a closed computation as a set of possible outcomes (nondeterminism from scheduling):

```
⟦p⟧ ⊆ Outcome
```

Then (schematically):

* `⟦join(p,q)⟧ = { (o1,o2) | o1 ∈ ⟦p⟧ ∧ o2 ∈ ⟦q⟧ }`
* `⟦race(p,q)⟧ = ⟦p⟧ ∪ ⟦q⟧` (plus the *requirement* that losers are cancelled+drained)

This is the powerdomain intuition: “programs denote sets,” and schedulers choose an element.
Adequacy (“operational steps generate exactly the denotation”) is the target property for the lab runtime and rewrite engine.

---

## 8. Test Oracle Usage [Implementation]

The lab runtime supplies executable checks for selected invariants from this
model. Passing a finite trace or seeded test does not prove exact refinement
of the complete operational semantics, all possible schedules, or the liveness
premises above. The implementation mapping and its remaining proof obligations
are tracked in `formal/lean/coverage/runtime_state_refinement_map.json`.
Representative trace predicates are:

```rust
fn test_property(trace: &[TraceEvent]) -> bool {
    no_task_leaks(trace) &&
    no_obligation_leaks(trace) &&
    all_finalizers_ran(trace) &&
    quiescence_on_close(trace) &&
    losers_always_drained(trace)
}
```

### Checking no_task_leaks

```
spawned = { t | TaskSpawned{t} ∈ trace }
completed = { t | TaskCompleted{t} ∈ trace }
spawned = completed
```

### Checking no_obligation_leaks

```
¬∃o: ObligationLeaked{o} ∈ trace
```

### Checking losers_always_drained

```
∀(t1, t2) in race:
  TaskCompleted{t1} ∈ trace ∧ TaskCompleted{t2} ∈ trace
```

### 8.1 Schedule exploration target: optimal DPOR (one trace per equivalence class)

Because `≃` quotients by independence, the right exploration target is **one execution per Mazurkiewicz trace** (not per interleaving).
This is exactly what *optimal DPOR* algorithms achieve.

Current implementation boundary: the lab ships three explorers, and none of them
is optimal DPOR. One execution per reachable class remains a design target, not a
current completeness guarantee.

* `DporExplorer` (`src/lab/explorer.rs`) detects races in a completed trace and
  hashes the parent seed plus race positions to select a new deterministic run.
  It does not restore the exact prefix at a backtracking state and force the
  alternative enabled event. Its sleep-set structure deduplicates observed race
  patterns rather than implementing a conventional state-indexed DPOR sleep set.
  It is DPOR-style, race-informed schedule fuzzing with trace-class telemetry.
* `ExactScheduleExplorer` (`src/lab/exact_explorer.rs`) does restore exact
  prefixes. It runs a fresh workload, checks every enabled set on the way against
  the one it recorded, and forces one alternative. It enumerates all schedules
  that the scheduler admits, equivalent ones included. If it reports that the
  search is exhausted, that holds for the given workload with one virtual worker
  and no chaos.
* `ExactDporExplorer` (`src/lab/exact_dpor.rs`) runs on the same engine, but forces
  only alternatives that could reverse a conflict seen in an earlier run. It has no
  source sets and no sleep sets, so equivalent schedules can run more than once. It
  sees only effects that are in the trace, so an empty queue does not prove that
  every class was covered.

At a high level:

* record a happens-before / dependence relation during an execution,
* when a dependent reordering is discovered, add a backtrack point,
* use source sets / sleep sets / wakeup trees to avoid redundant schedules.

Target result for a complete implementation: exploration cost becomes
proportional to the number of equivalence classes, not factorial in the number
of steps.

### 8.2 Static complement: abstract interpretation for obligation leaks

Dynamic traces catch real bugs; static analysis catches *likely* bugs early.
A sound (possibly conservative) abstract interpreter can track “may hold unresolved obligations” per scope/task and warn on scope exit.

### 8.3 Proof-carrying trace certificate [Implementation] (spec)

Each trace can carry a compact certificate: a machine-verifiable witness that
the run respected invariants. The certificate must be deterministic and stable
under replay.

#### Certificate schema (conceptual)

```
Certificate = {
  version: u16,
  config_hash: Hash,
  seed_hash: Hash,
  trace_hash: Hash,
  outcome: Outcome,
  invariants: {
    no_task_leaks: bool,
    no_obligation_leaks: bool,
    losers_drained: bool,
    quiescence_on_close: bool,
    cancel_protocol_respected: bool
  },
  summaries: {
    tasks: SetDigest,
    regions: TreeDigest,
    obligations: MapDigest,
    cancels: CancelDigest
  },
  witnesses: [Witness]
}
```

`Hash` is a stable hash function chosen once for the runtime; changing it is a
protocol-breaking change.

#### Trace-to-certificate mapping

Each trace event deterministically updates the certificate state:

* `TaskSpawned{t}`: add `t` to active set digest.
* `TaskCompleted{t}`: remove `t`, add to completed digest.
* `RegionOpened/Closed`: update region tree digest.
* `ObligationReserved/Committed/Aborted/Leaked`: update obligation map digest.
* `CancelRequested/DrainStarted/Finalized`: update cancel digest and witnesses.

The `trace_hash` is a hash chain over **normalized** events (IDs alpha-renamed
to a canonical order), so equivalent traces yield the same digest.

#### Verifier algorithm (high level)

1. Parse certificate header, recompute `config_hash` and `seed_hash`.
2. Replay trace events, updating digests and invariant trackers.
3. Recompute `trace_hash` and compare to certificate.
4. Check invariant flags and any recorded witnesses.

Complexity: `O(n)` time in trace length, with `O(1)` extra space beyond digests
and bounded witness lists.

#### Size bound

The certificate is bounded-size: digests are fixed-width, and witness lists are
capped (e.g., first `K` violations). Large traces do not inflate certificates.

---

## 9. Mechanization Plan (Lean)

Goal: mechanize this semantics in `formal/lean/Asupersync.lean` and prove the
core invariants that the runtime depends on. The plan below is designed to map
directly onto the existing small-step rules and the lab/runtime tests.

### 9.1 Structure map

- **State definitions**: `Task`, `Region`, `Obligation`, `Budget`, `Trace` records.
- **Step relation**: `Step : State → Action → State → Prop` mirroring the rules.
- **Invariants**: `WellFormed`, `NoLeaks`, `Quiescent`, `LosersDrained`,
  `CancelProtocol`, `NoAmbientAuthority`.
- **Trace projection**: `trace : Exec → List Label` + Mazurkiewicz equivalence.

### 9.2 Proof obligations (checklist)

1. **Preservation**: `WellFormed σ → Step σ a σ' → WellFormed σ'`.
2. **Quiescence on close**: `RegionClosed r σ → Quiescent r σ`.
3. **No obligation leaks**: `TaskCompleted t σ → Held(t, σ) = ∅`.
4. **Loser drain**: race completion implies all losers completed.
5. **Cancel protocol**: request → drain → finalize is monotone and idempotent.
6. **Deterministic trace projection**: `trace` respects label ordering and
   independence (`~`), enabling canonicalization.
7. **Bounded cancel fairness (scheduler)**: if `cancel_streak_limit = L` and
   a non-cancel task (ready or due-timed) remains continuously enabled,
   then within at most `L + 1` dispatch steps the scheduler selects a
   non-cancel task. This requires a `cancel_streak : Nat` counter in the
   scheduler state and a lemma of the form:
   `cancel_streak = L ∧ NonCancelReady σ ⇒ dispatch_non_cancel σ`.

### 9.3 Code alignment points

- Each rule has a direct Rust counterpart in `src/runtime/state.rs` and
  `src/runtime/scheduler/three_lane.rs`.
- Each invariant maps to lab oracles and property tests; proofs should cite
  the same predicates as the test harness (`no_task_leaks`, `no_obligation_leaks`,
  `losers_drained`, `quiescence_on_close`, `cancel_protocol_respected`).
- Bounded-fairness lemmas align with `cancel_streak_limit` in
  `src/runtime/scheduler/three_lane.rs` and lab fairness tests in
  `tests/scheduler_lane_fairness.rs`, `tests/cancel_lane_fairness_bounds.rs`,
  and `tests/lab_execution.rs`.
- Trace normalization rules align with `src/trace/*` (Foata, geodesic, DPOR).

### 9.4 Suggested milestone slicing

- M1: core state + Step relation + Preservation proof.
- M2: cancellation rules + cancel protocol lemma suite.
- M3: obligation rules + no-leak lemmas.
- M4: trace equivalence + canonicalization lemmas.

## 10. TLA+ Sketch [Implementation]

For model checking, translate to TLA+:

```tla
---------------------------- MODULE AsupersyncV4 ----------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS TASKS, REGIONS, MAX_TIME

VARIABLES tasks, regions, obligations, now

TaskStates == {"Created", "Running", "CancelRequested", 
               "Cancelling", "Finalizing", "Completed"}

RegionStates == {"Open", "Closing", "Draining", "Finalizing", "Closed"}

TypeInvariant ==
    /\ tasks \in [TASKS -> [state: TaskStates, region: REGIONS]]
    /\ regions \in [REGIONS -> [state: RegionStates, children: SUBSET TASKS]]
    /\ now \in 0..MAX_TIME

TreeStructure ==
    \A r \in REGIONS:
        r = "root" \/ 
        \E parent \in REGIONS: r \in regions[parent].subregions

NoOrphans ==
    \A t \in TASKS:
        tasks[t].state /= "Completed" =>
        t \in regions[tasks[t].region].children

QuiescenceOnClose ==
    \A r \in REGIONS:
        regions[r].state = "Closed" =>
        \A t \in regions[r].children: tasks[t].state = "Completed"

\* Actions...
Spawn(r, t) == ...
Complete(t, outcome) == ...
CancelRequest(r, reason) == ...
\* etc.

=============================================================================
```

---

## 11. Summary

This semantics provides:

| Goal | How Achieved |
|------|--------------|
| Precision | Every operation has one meaning |
| Testability | Lab runtime implements rules exactly |
| Verifiability | TLA+ translation for model checking |
| Practicality | Matches Rust implementation closely |

The key design invariant:

> **Never allow a primitive to stop being polled while holding an obligation**
> without transferring it, aborting it, or escalating.

This single rule, enforced by the obligation system and verified by the lab runtime,
is what makes Asupersync's cancel-correctness guarantees real.

---

## 12. Kernel Profile Annex

### 12.1 Scope

This annex names the rules that a capability kernel adds when it hosts regions under this
semantics. FrankenOS (upstream request UCR-21, bead `asupersync-fos-ucr-21-vjz`) cites these
names from its reference model and its bounded formal models.

The annex is normative for the kernel profile only. It changes none of the 47 canonical rules
and defines no behavior of the asupersync runtime: §1.4 `combine` remains the runtime rule.
Where the profile departs from §1.4, the rule says so. Annex identifiers use the `kp.` prefix
and their own numbering, K1 to K11. They are not members of the canonical rule index.

The executable statement of this annex is `tests/fixtures/kernel_profile/ucr21_cases.txt`.
`tests/kernel_profile_annex.rs` replays it, checks that every rule below is exercised by at
least one case and that every seeded defect in §12.6 is caught.

### 12.2 Domains

```
Dim        ::= cost | cpu                    -- consumables (the fixture carries two)
KBudget    ::= { amount: Dim -> ℕ,           -- carved and conserved
                 grace: ℕ,                   -- cpu set aside for user cleanup
                 priority_ceiling: ℕ,        -- attribute: orders work, never carved
                 deadline: Time ∪ {∞} }      -- attribute: absolute, never carved
Account(r) ::= { grant: KBudget,
                 free, escrow, spent: Dim -> ℕ,
                 grace_left: ℕ ∪ {⊥},
                 phase: Open | Closing | Draining | Finalizing | Closed,
                 cleanup: Untimed | Pending | Finished | Expired }
live(r)      ≡ phase(r) ≠ Closed
children(r)  = { c | parent(c) = r ∧ live(c) }
```

A consumable is spent once and never comes back. Every rule quantifies over `Dim`, so a
kernel that carries more consumables (I/O, network or audit bytes) adds dimensions, not rules.
Memory guarantees and limits are outside this annex.

### 12.3 Budget rules

#### KP-CARVE — `kp.budget.carve` (K1)

```
Preconditions:
  phase(p) = Open
  ∀d ∈ Dim: spec.amount[d] ≤ free(p)[d]
  spec.grace ≤ spec.amount[cpu]
  meet_attributes(p, spec).deadline > now

Σ —[carve(p, spec)]→ Σ' where:
  ∀d: free'(p)[d] = free(p)[d] − spec.amount[d]
  c fresh, parent(c) = p, phase(c) = Open, cleanup(c) = Untimed
  grant(c) = meet_attributes(p, spec)
  free(c)[cpu] = spec.amount[cpu] − spec.grace, free(c)[cost] = spec.amount[cost]
  grace_left(c) = spec.grace if spec.grace was requested, else ⊥
```

All dimensions are debited in one step. The child holds exactly what was carved for it.

#### KP-CARVE-REFUSED — `kp.budget.carve_refused` (K2)

```
If any precondition of K1 fails:
  carve(p, spec) returns CLOSING            if phase(p) ≠ Open
                         DEADLINE_ELAPSED   if meet_attributes(p, spec).deadline ≤ now
                         BUDGET_EXHAUSTED   otherwise
  and Σ' = Σ
```

A refused carve debits nothing, in any dimension, including dimensions that would have fit.

#### KP-MEET-ATTRIBUTES — `kp.budget.meet_attributes` (K3)

```
meet_attributes(p, spec) = spec with
  priority_ceiling = min(spec.priority_ceiling, grant(p).priority_ceiling)
  deadline         = min(spec.deadline,         grant(p).deadline)
```

A request for a higher ceiling or a later deadline than the parent holds yields the parent's
value. **Divergence from §1.4:** `combine` takes `max` of priorities, so a child can outrank its
parent. The kernel profile takes `min` at carve time. The kernel may raise priority only while a
synchronous call donates the caller's budget, and that is outside this annex.

#### KP-SPEND — `kp.budget.spend` (K4)

```
Preconditions:
  phase(r) = Open
  n ≤ free(r)[d]

Σ —[spend(r, d, n)]→ Σ' where:
  free'(r)[d] = free(r)[d] − n,  spent'(r)[d] = spent(r)[d] + n

Otherwise: spend returns BUDGET_EXHAUSTED (or CLOSING when phase(r) ≠ Open) and Σ' = Σ.
```

#### KP-RETURN — `kp.budget.return` (K5)

```
Preconditions:
  phase(c) = Finalizing, parent(c) = p
  children(c) = ∅, ∀d: escrow(c)[d] = 0

Σ —[close(c)]→ Σ' where:
  ∀d: free'(p)[d]  = free(p)[d]  + free(c)[d] + (grace_left(c) if d = cpu, else 0)
      spent'(p)[d] = spent(p)[d] + spent(c)[d]
      free'(c)[d] = 0, grace_left'(c) = ⊥
  phase'(c) = Closed
```

The child's cumulative spend is added to the parent once. Only the unspent balance returns.
A closed account keeps `spent(c)` as a record; K6 ranges over live regions, so it is counted
only in the parent.

#### KP-CONSERVATION — `kp.budget.conservation` (K6)

```
∀r live, ∀d ∈ Dim:
  grant(r).amount[d] = free(r)[d] + escrow(r)[d] + spent(r)[d]
                     + (grace_left(r) if d = cpu ∧ grace_left(r) ≠ ⊥, else 0)
                     + Σ_{c ∈ children(r)} grant(c).amount[d]
```

This holds after every transition, including refused ones.

#### KP-ATTRIBUTES-MONOTONE — `kp.budget.attributes_monotone` (K7)

```
∀c live with parent p:
  grant(c).priority_ceiling ≤ grant(p).priority_ceiling
  grant(c).deadline         ≤ grant(p).deadline
```

### 12.4 Close rules

Cancellation, drain and finalization follow §3.2 and §3.3. A kernel cannot rely on a member to
finish its cleanup, so the profile fixes what happens when the cleanup allowance runs out.

#### KP-DRAIN-EXPIRY — `kp.close.drain_expiry` (K8)

```
Preconditions:
  phase(r) = Draining, cleanup(r) = Pending, grace_left(r) = n ≥ k

Σ —[spend_cleanup(r, k)]→ Σ' where:
  grace_left'(r) = n − k,  spent'(r)[cpu] = spent(r)[cpu] + k
  cleanup'(r) = Expired if n − k = 0, else Pending
```

A request above `grace_left(r)` returns BUDGET_EXHAUSTED and changes nothing. Expiry is
sticky: no later event, including a departure, returns `cleanup(r)` to `Pending` or `Finished`.
`spend_cleanup` on an expired region returns WRONG_PHASE and changes nothing.

#### KP-FORCED-FINALIZATION-REQUIRED — `kp.close.forced_finalization_required` (K9)

```
Preconditions:
  phase(r) = Draining, cleanup(r) = Expired

finalize(r) returns FORCED_FINALIZATION_REQUIRED and Σ' = Σ
```

While `cleanup(r) = Pending` the member may still finish, so `finalize(r)` returns BUSY and
changes nothing. This is the G0 rule. A G0 subject never terminates a member or settles an
obligation on its behalf; it refuses and leaves the region in `Draining`.

**Forced retirement**, in which the kernel terminates the member and settles for it from a
kernel-only reserve, is a later-gate obligation (FrankenOS NUC.20, G1) and has no rule in this
annex. A G0 subject that finalizes an expired region violates K9.

#### KP-LEAK-ABORT — `kp.close.leak_abort` (K10)

```
Preconditions:
  phase(r) = Draining, cleanup(r) = Pending
  the member of r exits while holding Reserved obligations O_r

Σ —[exit_member(r)]→ Σ' where:
  ∀o ∈ O_r: state'(o) = Leaked,
            escrow'(r)[d] = escrow(r)[d] − amount(o),
            free'(r)[d]   = free(r)[d]   + amount(o)
  cleanup'(r) = Finished
  exit_member reports |O_r|
```

This refines `rule.obligation.leak` (#16): the capacity returns, but the leak is recorded and
reported, never silent.

#### KP-RETIRE-AUTHORITY — `kp.close.retire_authority` (K11)

```
Σ —[close(c)]→ Σ' (with K5) where:
  every handle entry owned by c is removed
  every object whose home is c is revoked
```

A transfer moves an entry, so the handle it was moved from returns STALE. A handle that was
transferred out of `c` before close stays installed in its new owner, and any use of it
returns REVOKED. This extends `rule.region.close_complete` (#26) to the authority a region
issued.

### 12.5 Worked examples [Explanatory]

**Carve, refuse, spend, return.** A parent holds 12 cost units. Carving 5 leaves the parent 7
free (K1). A second carve of 8 exceeds 7 and is refused; the parent still has 7 (K2). The child
spends 2 and holds 3 free (K4). At close the child's 3 unspent units return and its 2 spent units
are added once (K5). The parent ends with 10 free and 2 spent: 12 = 10 + 2 (K6).

**Over-carve in one dimension.** A parent holds 7 cost and 2 cpu. A carve of 1 cost and 3 cpu
fits in cost but not in cpu, so it is refused and the cost stays 7 (K2).

**Priority increase attempt.** A parent with ceiling 4 and deadline 90 receives a carve
requesting ceiling 9 and deadline 70. The child gets ceiling 4 and deadline 70 (K3). Under
§1.4 `combine` the same pair would yield priority 9.

**Expired drain.** A child carved with 3 cpu of which 2 is grace is cancelled and drains with a
pending cleanup. Spending the 2 grace units expires the drain (K8). Finalizing is then refused
with FORCED_FINALIZATION_REQUIRED, and the child stays in `Draining` with its grant still
outstanding in the parent (K9).

### 12.6 Fixture and seeded defects [Implementation]

`tests/fixtures/kernel_profile/ucr21_cases.txt` holds one case per scenario. Each case names the
rules it exercises and lists operations with their hand-computed results and balances.
`tests/kernel_profile_annex.rs` interprets the fixture under K1–K11 and checks K6 and K7 after
every step. It also runs six seeded defects, and each must be caught by at least one case:

| Defect | Rule it violates |
|---|---|
| ceiling composed by `max`, as §1.4 does | K3 |
| cost debited before the cpu check | K2 |
| full grant returned at close | K5 |
| expired region finalized in G0 | K9 |
| exit leaves the leaked escrow in place | K10 |
| close leaves homed objects usable | K11 |

The same test pins the runtime facts the annex depends on: `Budget::combine` composes priority
by `max` and deadline by `min`, `Budget::consume_cost` refuses without changing the quota, and
`CapabilityBudget::meet` keeps the tightest envelope per dimension.

K6 and K7 are proved in `formal/lean/Asupersync.lean`, namespace `KernelProfile`, for every tree
of accounts that the budget rules can reach: `kp_budget_conservation` and
`kp_budget_attributes_monotone`. That model leaves out the phases and the clock, which only
forbid steps. The proofs are about the rules. `tests/ucr04_unified_cx_budget.rs` replays the
budget cases of the fixture on `cx::kernel_bridge`.
