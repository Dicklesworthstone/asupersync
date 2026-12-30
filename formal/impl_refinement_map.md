# Asupersync v4 Formal Semantics ↔ Implementation Refinement Map

**Source spec:** `asupersync_v4_formal_semantics.md` (root, dated 2026-03-02; supersedes the older `docs/` copy).
**Last cross-checked:** 2026-05-07 (commit `ae3fb37a9`).
**Methodology:** for each small-step rule and invariant in the spec, locate the canonical Rust implementation, the lab oracle that witnesses it (when one exists), and any divergence or gap. Gaps are filed as new beads.

The "Status" column uses:

- **Implemented** — code exists and matches the rule's structure.
- **Implemented (variant)** — code exists but uses a different shape (often more conservative); see notes.
- **Partial** — only some pre/post-conditions are enforced in code; the remainder is convention.
- **Missing** — no implementation found; bead filed.

Every cited file path is a real file at HEAD. Line numbers were verified at commit `4982c3c93` and may drift; treat as anchors for grep.

---

## 1. Domains

| Spec § | Concept | Rust mirror | Status |
|---|---|---|---|
| 1.1 | `RegionId`, `TaskId`, `ObligationId`, `Time` | `src/types/{region,task,obligation,time}.rs`; concretely `RegionId(u64)`, `TaskId(u64)`, `ObligationId(u64)`, `Time` (saturating-add nanos) | Implemented |
| 1.2 | `Outcome` (4-valued, `Ok < Err < Cancelled < Panicked`) | `src/types/outcome.rs:214` `pub enum Outcome<T,E>` + severity ordering | Implemented |
| 1.3 | `CancelReason { kind, message }` and `CancelKind` tier | `src/types/cancel.rs:194` `pub enum CancelKind`; severity tiers and `strengthen()` live alongside | Implemented |
| 1.4 | `Budget { deadline, poll_quota, cost_quota, priority }` with componentwise meet | `src/types/budget.rs` (1.8K LOC) — combine = min on deadline/quota, max on priority | Implemented |
| 1.5 | `TaskState` (Created/Running/CancelRequested/Cancelling/Finalizing/Completed) | `src/record/task.rs:24` `pub enum TaskState` | Implemented |
| 1.6 | `RegionState` (Open/Closing/Draining/Finalizing/Closed) | `src/record/region.rs:72` `pub enum RegionState` | Implemented |
| 1.7 | `ObligationState` (Reserved/Committed/Aborted/Leaked) and `ObligationKind` | `src/record/obligation.rs:134` | Implemented |
| 1.8 | Mazurkiewicz traces / independence | `src/trace/{independence,canonicalize,dpor}.rs`; Foata normalization in `src/trace/canonicalize.rs` | Implemented |
| 1.9 | `Held(t)` linearity discipline | `src/obligation/leak_check.rs` + `src/lab/oracle/obligation_leak.rs` | Implemented |
| 1.10 | Distributed time / vector clocks | `src/trace/distributed/vclock.rs`, `src/trace/distributed/lattice.rs` | Implemented |
| 1.11 | `Lane ::= Cancel \| Timed \| Ready` + EDF | `src/runtime/scheduler/three_lane.rs` (worker dispatch); EDF queue in `src/runtime/scheduler/intrusive.rs` | Implemented |
| 1.12 | `Resolved`, `Quiescent`, `LoserDrained` predicates | `src/runtime/state.rs:2069 is_quiescent`; loser-drain witness in `src/lab/oracle/loser_drain.rs`; obligation-resolved check in `src/obligation/ledger.rs` | Implemented |

## 2. Global state Σ

| Spec § | Concept | Rust mirror | Status |
|---|---|---|---|
| 2.1 | `RegionRecord` (parent/children/subregions/state/budget/cancel/finalizers/policy) | `src/record/region.rs` | Implemented |
| 2.2 | `TaskRecord` (region/state/cont/mask/waiters) | `src/record/task.rs` (state at line 24, mask + waiters in same struct, `cont` represented by `StoredTask` in `src/runtime/stored_task.rs`) | Implemented |
| 2.3 | `ObligationRecord` (kind/holder/region/state) | `src/record/obligation.rs` | Implemented |
| 2.4 | `SchedulerState { cancel_lane, timed_lane, ready_lane }` | `src/runtime/scheduler/three_lane.rs` `WorkerState`; per-worker cancel+ready queues plus shared timed wheel | Implemented |
| 2 (top) | Σ aggregate | `src/runtime/state.rs` `RuntimeState` (sharded per `src/runtime/sharded_state.rs`); region/task/obligation tables in `src/runtime/{region_table,task_table,obligation_table}.rs` | Implemented |

## 3. Transition rules

### 3.0 Scheduling

| Spec rule | Rust implementation | Lab oracle | Status |
|---|---|---|---|
| `ENQUEUE` | `ThreeLaneScheduler::enqueue` family in `src/runtime/scheduler/three_lane.rs`; lane chosen by current `TaskState` | `src/lab/oracle/priority_inversion.rs` | Implemented |
| `SCHEDULE-STEP` / `pick_next` | `ThreeLaneScheduler::next_task` in `src/runtime/scheduler/three_lane.rs` (modes `MeetDeadlines` / `DrainObligations` / `DrainRegions` / `NoPreference`); cancel-streak guard at `cancel_streak < cancel_streak_limit` | `tests/scheduler_lane_fairness.rs`, `tests/cancel_lane_fairness_bounds.rs` | Implemented |
| Bounded fairness lemma | `cancel_streak_limit` field (line ~1503) + fairness-yield counters; `effective_limit` doubles under Drain* | same as above | Implemented |

#### Work-stealing composition lemma

`ThreeLaneScheduler::next_task` composes work stealing with the three-lane scheduler by making stealing a ready-lane fallback, not an independent priority source. The refinement obligation for `asupersync-l81yrd` is:

> If a worker returns a task through `try_steal`, then no dispatchable cancel/timed task was selected by that worker's earlier priority phases, and the stolen task is ready-lane work.

The implementation witnesses that obligation as follows:

- `next_task` runs timer maintenance, governor suggestion, global cancel/timed probes, local cancel/timed probes, and all local/global ready fast paths before Phase 4 calls `try_steal`. Phase 5 fallback cancel is reached only after stealing fails and only when the cancel streak limit had previously deferred cancel work.
- `try_steal` steals only ready work. Fast-queue steals use `LocalQueue::steal`, whose scan skips task records marked local; heap steals call `PriorityScheduler::steal_ready_batch_into`, not cancel/timed pop methods. Debug assertions reject stolen `!Send` local tasks in both paths.
- Batch remainders stay in ready-lane structures on the thief: either the thief's local `PriorityScheduler` when local ready work is already present, or the thief's `fast_queue` otherwise. `try_phase3_ready_work` caps consecutive `fast_queue` dispatches with `fast_queue_fairness_limit` and then checks local ready work before more stolen ready work.
- Therefore work stealing preserves global lane ordering (`cancel` / due `timed` before stolen `ready`) and preserves work conservation/no-local-steal invariants. It is not a strict total-priority proof across all ready tasks on all workers: stolen batch remainders may precede local ready work for a bounded `fast_queue_fairness_limit` prefix, with inversion telemetry recorded by `record_ready_priority_inversion`.

Current witnesses: `tests/scheduler_lane_fairness.rs::test_steal_only_from_ready_lane_deterministic`, `src/runtime/scheduler/local_queue.rs` tests `thief_steal_is_fifo`, `steal_skips_local_tasks`, `steal_batch_skips_local_without_reordering_owner_tasks`, and `task_table_backed_steal_skips_local_tasks`, plus the multi-worker fairness regression in `src/runtime/scheduler/three_lane.rs::test_work_stealer_fairness_defect`.

### 3.1 Task lifecycle

| Spec rule | Rust implementation | Status | Notes |
|---|---|---|---|
| `SPAWN` | `Scope::spawn` (`src/cx/scope.rs:348`), `Scope::spawn_task` (line 493), `RuntimeState::create_task` (`src/runtime/state.rs:1338`) | Implemented | Closing-region rejection covered: `tests::spawn_into_closing_region_should_fail` (`scope.rs:1933`). |
| `SCHEDULE` (Created → Running) | `RuntimeState::create_task` enqueues; first `poll` flips state inside `runtime/state.rs` (`mark_task_running` family) | Implemented | |
| `COMPLETE-OK` | `complete_task_ok` (`src/runtime/state.rs:7976`); waiter wake via `task_completed` (`src/runtime/state.rs:2446`) | Implemented | The region policy step is not wired: no production caller computes `Policy::on_child_outcome`, and `apply_policy_action` is exercised only by `state_tests.rs` (br-asupersync-mfqmcs). |
| `COMPLETE-ERR` | Same `task_completed` path | Partial | The error outcome completes the task, but it does not reach the region's policy, so a `FailFast` region's siblings keep running (br-asupersync-mfqmcs). `JoinSet::try_join_all` implements fail-fast for its own members. |

### 3.2 Cancellation protocol

| Spec rule | Rust implementation | Status | Notes |
|---|---|---|---|
| `CANCEL-REQUEST` (with descendant propagation) | `RuntimeState::cancel_request` (`src/runtime/state.rs:2168`); descendant traversal via `RegionRecord::subregions` | Implemented | Strengthen-over-existing handled by `CancelReason::strengthen` (`src/types/cancel.rs`). |
| `strengthen` | `CancelReason::strengthen` + `CancelKind` ordering in `src/types/cancel.rs` | Implemented | |
| `CANCEL-ACKNOWLEDGE` | `Cx::checkpoint` (`src/cx/cx.rs:1301`) when `mask = 0`; transitions `CancelRequested → Cancelling` | Implemented | |
| `CHECKPOINT-MASKED` | Same `Cx::checkpoint` under a mask: returns `Ok` and changes nothing. A mask ends with its scope: `Cx::masked` with the closure, `commit_section` (`src/combinator/bracket.rs`) after its `max_polls` polls | Implemented | Lab tests in `src/lab/cancel_mask_observation_tests.rs`, oracle `src/lab/oracle/cancellation_protocol.rs`. |
| `CANCEL-DRAIN` (Cancelling → Finalizing) | `RuntimeState::can_region_finalize` (`src/runtime/state.rs:2421`) gate; per-task transition inside `task_completed` for Cancelling tasks | Implemented | |
| `CANCEL-FINALIZE` | `task_completed` (`src/runtime/state.rs:2446`) records `Completed(Cancelled(_))`; `MaskedFinalizer` (`src/runtime/state.rs:176`) runs locally | Implemented | |
| Idempotence (3.2.2) | `strengthen` is associative/commutative/idempotent in `src/types/cancel.rs`; replayed `cancel_request` only tightens | Implemented | Tested in `tests/cancel_idempotence.rs` and `lab/oracle/cancellation_protocol.rs`. |
| Bounded cleanup (3.2.3) | `cleanup_budget` propagation in `RuntimeState::cancel_request`; finalizer time bound via `FINALIZER_TIME_BUDGET_NANOS` (`src/record/finalizer.rs:23`) | Partial | Mechanisms are implemented, but the theorem assumes cooperative checkpoints, sufficient budgets, and terminating finalizers; arbitrary futures and foreign calls have no universal bound. |
| Canonical automaton (3.2.5) | Codified by `TaskState` discriminants + transitions in `state.rs`; `state_verifier.rs` validates legal transitions | Implemented | `src/runtime/state_verifier.rs:StateTransitionVerifier`. |

### 3.3 Region lifecycle

| Spec rule | Rust implementation | Status | Notes |
|---|---|---|---|
| `CLOSE-BEGIN` | `RuntimeState` transitions inside `task_completed` when last child of root-of-scope completes; explicit close via `Scope::close` (drop path in `src/cx/scope.rs`) | Implemented | |
| `CLOSE-CANCEL-CHILDREN` (Closing → Draining) | `cancel_request` with the reason of the close: `User` from `ChildRegion::close` (`owned_region_close_reason`, `src/runtime/scheduler/three_lane.rs`); from `Scope::region` (`src/cx/scope.rs`) `FailFast` after a body that failed or panicked, and the body's reason after a cancelled one | Implemented | A body that returned `Ok` cancels nothing. The state `Draining` does not depend on the cancel: a closing region enters it while it has open subregions (`advance_region_state`), and one that only waits for its tasks goes from `Closing` to `Finalizing`. |
| `CLOSE-CHILDREN-DONE` (Draining → Finalizing) | `can_region_finalize` (`src/runtime/state.rs:2421`) checks all children completed and sub-regions closed | Implemented | |
| `CLOSE-RUN-FINALIZER` (LIFO) | `FinalizerStack` (`src/record/finalizer.rs:90`); LIFO drain via `drain_ready_async_finalizers` (`src/runtime/state.rs:2567`); per-task masked execution via `MaskedFinalizer` (`src/runtime/state.rs:176`) | Implemented | LIFO covered by `finalizer_stack_lifo_order` test (line 204 of finalizer.rs). |
| `CLOSE-COMPLETE` | Transition to `RegionState::Closed(_)` once `can_region_finalize` && `ledger(r) = ∅` (region's `pending_obligation_count_for_kind` zero across kinds — `src/runtime/state.rs:2049`) | Implemented | |

### 3.4 Obligations (two-phase)

| Spec rule | Rust implementation | Status | Notes |
|---|---|---|---|
| `RESERVE` | `RuntimeState::create_obligation` (`src/runtime/state.rs:1635`); checked against region capacity at line 1659 | Implemented | |
| `COMMIT` | `RuntimeState::commit_obligation` (`src/runtime/state.rs:1749`); `ObligationLedger::commit` (`src/obligation/ledger.rs:274`) | Implemented | Token-bound holder check enforced. |
| `ABORT` | `RuntimeState::abort_obligation` (`src/runtime/state.rs:1822`); `ObligationLedger::abort` / `abort_by_id` (`src/obligation/ledger.rs:290,312`) | Implemented | Cancel-drain path uses `abort_by_id` to release without leak accounting. |
| `LEAK` | `RuntimeState::mark_obligation_leaked` (`src/runtime/state.rs:1916`); detection in `src/obligation/leak_check.rs`; oracle `src/lab/oracle/obligation_leak.rs` | Implemented | `set_obligation_leak_response` (line 864) wires panic vs. log behavior. |
| Marking / VASS view (3.4.0 box) | `marking(r,k)` mirrored by `pending_obligation_count_for_kind` (line 2049); region close gate uses sum across kinds | Implemented | |
| Linear logic embedding (3.4.1–3.4.2) | `ObligationToken` (one-shot, holder-bound) in `src/obligation/ledger.rs`; only `commit/abort` consume it | Implemented (variant) | The token is a runtime witness rather than a typed linear handle; lint coverage via `src/obligation/no_aliasing_proof.rs`. |
| Lab oracle (3.4.3) | `Held(t) ≠ ∅ ⇒ leak` enforced in `src/lab/oracle/obligation_leak.rs` | Implemented | |
| Ledger-empty-on-close (3.4.5) | Precondition checked by `can_region_finalize` and again by `pending_obligation_count` zero check before `Closed` | Implemented | |
| No-silent-drop (3.4.6) | Combination of `mark_obligation_leaked` always firing on completion-with-Held (state.rs `task_completed` path) and `LeakDetector` in `src/obligation/leak_check.rs` | Implemented | |
| Cancel-drain interaction (3.4.7) | Documented in `src/cx/scope.rs` Drop path and exercised by `src/lab/oracle/cancel_correctness.rs` | Implemented | |

### 3.5 Joining

| Spec rule | Rust implementation | Status |
|---|---|---|
| `JOIN-BLOCK` | `JoinHandle::join` / `join_with_drop_reason` (`src/runtime/task_handle.rs:139,160`); waiter recorded via `TaskRecord.waiters` | Implemented |
| `JOIN-READY` | `JoinFuture::poll` (`src/runtime/task_handle.rs:299`) returns immediately when child already completed | Implemented |
| `JoinFuture::drop` aborts | `JoinFuture::Drop` (line 337) — preserves race-loser drain even on early drop | Implemented |

### 3.6 Time

| Spec rule | Rust implementation | Status | Notes |
|---|---|---|---|
| `TICK` (virtual time) | `LabRuntime::advance_time` / `advance_time_to` (`src/lab/runtime.rs:888,909`); deadline cancel via `DeadlineMonitor` (`src/runtime/deadline_monitor.rs`) | Implemented | Production wall clock via `time::wall_now` (`src/time/sleep.rs:98`). |
| Sleep wakeup on tick | Hierarchical wheel in `src/time/wheel.rs` (`tick_level0` line 747) collects expired timers | Implemented | |

### 3.7 Distributed extensions

| Spec rule | Rust implementation | Status | Notes |
|---|---|---|---|
| `ADMIT-NEW / DEDUP-DUPLICATE / DEDUP-CONFLICT` | `IdempotencyStore::check_and_record` (`src/remote.rs`) returns `DedupDecision::{New, Duplicate, Conflict}` | Implemented | One `Entry` transition both decides and reserves a new key. The request fingerprint covers computation plus input. |
| `RECORD-COMPLETE` | `IdempotencyStore::complete` (`src/remote.rs`) | Implemented | Completion requires the current canonical task ID, records the outcome, and starts the terminal retention TTL from logical completion time; stale generations are rejected. |
| `EVICT` | Lazy terminal replacement in `check_and_record`; explicit sweep via `IdempotencyStore::evict_expired` | Implemented | The harness sweeps on spawn admission. In-flight records have no deadline and cannot be evicted; only terminal records past their completion-relative deadline are removed. |
| `SAGA-STEP-OK` / `SAGA-STEP-FAIL` / `SAGA-ABORT` / `SAGA-COMPLETE` | `Saga` and `SagaState` in `src/remote.rs` | Implemented | LIFO compensation in `Saga::run_compensations`. |
| Compensation reverse-order invariant | `run_compensations` iterates `compensations` in reverse (verified by `tests::saga_*` in `src/obligation/saga.rs`) | Implemented | |

## 4. Derived combinators

| Spec § | Rust mirror | Status | Notes |
|---|---|---|---|
| 4.1 `join` | `Scope::join`, `Scope::join_all` (`src/cx/scope.rs`); raw `combinator/join.rs` | Implemented | Policy `FailFast` is evaluated outside `RuntimeState`; the resulting closed action is applied through `apply_policy_action`. |
| 4.2 `race` (with loser drain) | `Scope::race`, `Scope::race_all` (`src/cx/scope.rs:1314..1356`) — abort losers with `CancelReason::race_loser()`, then `join` to drain | Implemented | Spec lemma L-LOSER-DRAINED witnessed by `src/lab/oracle/loser_drain.rs`. |
| 4.3 `timeout` | `combinator/timeout.rs` defined as `race(f, sleep(d).then(Err))` | Implemented | LAW-TIMEOUT-MIN test in `combinator/timeout_metamorphic.rs`. |

## 5. Invariants

| Invariant | Enforcement site | Lab oracle / property test | Status |
|---|---|---|---|
| `INV-TREE` | `RegionTable` parent/child links (`src/runtime/region_table.rs`) | `src/lab/oracle/region_tree.rs` | Implemented |
| `INV-TASK-OWNED` | `TaskTable::insert` requires region; orphan removal on completion (`src/runtime/task_table.rs`) | `src/lab/oracle/task_leak.rs`, `src/lab/oracle/region_leak.rs` | Implemented |
| `INV-QUIESCENCE` | `can_region_finalize` precondition (`state.rs:2421`); `is_quiescent` predicate (`state.rs:2069`) | `src/lab/oracle/quiescence.rs` | Implemented |
| `INV-CANCEL-PROPAGATES` | `cancel_request` recurses descendants (`state.rs:2168..`) | `src/lab/oracle/cancel_correctness.rs`, `src/lab/oracle/cancel_signal_ordering.rs` | Implemented |
| `INV-OBLIGATION-BOUNDED` | `mark_obligation_leaked` fires whenever holder completes with Reserved → state machine prevents Reserved + Completed coexistence | `src/lab/oracle/obligation_leak.rs` | Implemented |
| `INV-OBLIGATION-LINEAR` | Absorbing terminal states enforced by `ObligationLedger` (commit/abort/leak set state once; double-resolve panics — `tests::abort_by_id_double_resolve_panics_without_pending_underflow`, ledger.rs:1580) | `src/obligation/leak_check.rs` | Implemented |
| `INV-LEDGER-EMPTY-ON-CLOSE` | `pending_obligation_count` check before `Closed` | `src/lab/oracle/quiescence.rs` | Implemented |
| `INV-MASK-BOUNDED` | `commit_section` covers exactly the polls its caller chose; `Cx::masked` ends with its closure. At most `MAX_MASK_DEPTH` = 64 masks are nested, asserted in release builds too | `src/lab/oracle/cancellation_protocol.rs` | Implemented |
| `INV-DEADLINE-MONOTONE` | `Budget::combine` componentwise meet (`src/types/budget.rs`); child region inherits via `create_child_region` (`state.rs:1147`) | `src/lab/oracle/deadline_monotone.rs` | Implemented |
| `INV-LOSER-DRAINED` | `Scope::race` always `join`s losers post-abort (`scope.rs:1314..1356`) | `src/lab/oracle/loser_drain.rs` | Implemented |
| `INV-SCHED-LANES` | `enqueue` selects lane from `TaskState`; lane invariants validated in `src/runtime/scheduler/three_lane.rs` worker dispatch | `src/lab/oracle/priority_inversion.rs` | Implemented |

## 6. Progress properties

| Property | Witness | Status |
|---|---|---|
| `PROG-TASK` | Bounded-fairness lemma + `tests/scheduler_lane_fairness.rs` | Implemented |
| `PROG-CANCEL` | `cancel_streak_limit` guard ensures cancel lane drains (`tests/cancel_lane_fairness_bounds.rs`) | Implemented |
| `PROG-REGION` | `can_region_finalize` becomes true once children quiescent + obligations resolved; `MaskedFinalizer` cannot block forever (budgeted) | Implemented |
| `PROG-OBLIGATION` | Either lab oracle leaks (forcing the LEAK transition) or the `commit/abort` paths in normal scope-close flow | Implemented |

## 7. Algebraic laws

| Law | Witness | Status |
|---|---|---|
| LAW-JOIN-ASSOC | `combinator/laws.rs` (associativity test under deterministic policy) | Implemented |
| LAW-JOIN-COMM | `combinator/laws.rs` | Implemented |
| LAW-RACE-COMM | `combinator/race_metamorphic.rs` | Implemented |
| LAW-TIMEOUT-MIN | `combinator/timeout_metamorphic.rs` | Implemented |
| LAW-RACE-NEVER | `combinator/laws.rs` (`race_with_never_*` tests) | Implemented |
| LAW-RACE-JOIN-DIST | _Not directly tested as a metamorphic equivalence_ | Partial — see new bead below. |
| 7.1 trace equivalence (Mazurkiewicz) | `src/trace/canonicalize.rs` (Foata normal form), `src/trace/dpor.rs` | Implemented |
| 7.2 side-condition schema for rewrites | `src/plan/certificate.rs` | Implemented |

## 8. Test oracle usage

| Spec § | Implementation |
|---|---|
| `no_task_leaks` | `src/lab/oracle/task_leak.rs` |
| `no_obligation_leaks` | `src/lab/oracle/obligation_leak.rs` |
| `all_finalizers_ran` | `src/lab/oracle/finalizer.rs` |
| `quiescence_on_close` | `src/lab/oracle/quiescence.rs` |
| `losers_always_drained` | `src/lab/oracle/loser_drain.rs` |
| 8.1 optimal DPOR target | Partial — `src/trace/dpor.rs` and `src/lab/explorer.rs` implement race/backtrack analysis, derived-seed exploration, and observed trace-class deduplication; exact-prefix backtracking, forced alternative transitions, conventional state-indexed sleep/wakeup sets, and completeness are not implemented. |
| 8.2 static obligation leak analysis | `src/obligation/leak_check.rs` (sound abstract tracker) |
| 8.3 trace certificate | `src/plan/certificate.rs`; serialized form in `src/trace/integrity.rs` |

## 9. Mechanization plan (Lean)

`formal/lean/` — milestones M1–M4 are tracked in the existing Lean coverage report (`formal/lean/coverage/baseline_report_v1.md`).

Code-alignment cross-references named in §9.3 of the spec (`src/runtime/state.rs`, `src/runtime/scheduler/three_lane.rs`, `tests/scheduler_lane_fairness.rs`, `tests/cancel_lane_fairness_bounds.rs`, `tests/lab_execution.rs`, `src/trace/*`) are all present.

## 10. TLA+ sketch

`formal/tla/` exists; the modules cover spawn / complete / cancel-request actions. Out of scope for this map — depth tracked separately.

---

## Gaps and follow-up beads

The cross-examination found no rule whose runtime implementation is fundamentally divergent from the spec. The gaps are mostly in **test coverage of stated equivalences**, plus a couple of doc-vs-code naming inconsistencies. Filed beads:

1. **`asupersync-lhsgh9`** — LAW-RACE-JOIN-DIST has no metamorphic test. Spec §7 calls it out as a speculative-execution rewrite; without a test we cannot certify rewrite-engine correctness for it. Add `combinator/race_join_dist_metamorphic.rs`.

2. **`asupersync-4nw2lb`** — RESOLVED. The root copy `asupersync_v4_formal_semantics.md` (1773 LOC) is the canonical formal semantics. The previously-divergent `docs/asupersync_v4_formal_semantics.md` (1577 LOC) was reduced to a redirect stub, and in-tree references in `docs/` were re-pointed to the root path.

3. **`asupersync-fy12my`** — RESOLVED and subsequently superseded by `asupersync-ugfu3g`. Admission now creates a non-expiring in-flight record, and generation-fenced `RECORD-COMPLETE` atomically records the outcome plus a completion-relative terminal deadline; the spec and implementation map above reflect that lifecycle.

4. **`asupersync-7ntvjs`** — `§3.2.5` canonical cancellation automaton has 12 transition cells; ~8 have direct property-test coverage. Fill in the four missing cells.

These have been filed via `br create` (see `.beads/issues.jsonl` in this commit).
