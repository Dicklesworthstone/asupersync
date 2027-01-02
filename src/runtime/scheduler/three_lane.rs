//! Multi-worker 3-lane scheduler with work stealing.
//!
//! This scheduler coordinates multiple worker threads while maintaining
//! strict priority ordering: cancel > timed > ready.
//!
//! # Scheduler fairness contract (bd-17uu, br-asupersync-kznrvh)
//!
//! The cancel lane has strict preemption over timed and ready lanes, but the
//! scheduler's fairness claims are deliberately worker-local and dispatch-step
//! based. They are not wall-clock latency claims and they are not a global
//! total-order proof across all workers.
//!
//! ## Vocabulary
//!
//! For a worker `w`, let `D_w(k)` be the `k`th successful return of
//! `next_task()` for that worker, and let `lane(D_w(k))` be one of:
//!
//! - `C`: cancel lane dispatch
//! - `T`: timed/deadline dispatch
//! - `R`: ready/local-ready/global-ready dispatch
//! - `S`: ready work obtained by stealing from another worker
//!
//! A lane is **eligible** at step `k` only if a task in that lane is visible to
//! this worker at the relevant probe point. For example, a timed task is
//! eligible only when its deadline is due; a `local_ready` task is eligible only
//! to its owner worker; and a task hidden behind an externally held queue lock
//! is not counted as eligible until the lock can be acquired by the scheduler
//! path that owns that queue.
//!
//! Let:
//!
//! - `L_c` be the current base cancel-streak limit.
//! - `E_c(k)` be the effective cancel limit at step `k`: `L_c` normally, or
//!   `2 * L_c` while the governor suggests `DrainObligations` or
//!   `DrainRegions`.
//! - `L_t` be the timed-lane fairness limit.
//! - `L_s` be the fast-queue stolen-work fairness limit.
//!
//! ## Dispatch bounds
//!
//! **Cancel preemption fairness.** If non-cancel work (`T`, `R`, or `S`) is
//! eligible for worker `w` and remains eligible, then after at most `E_c(k)`
//! consecutive `C` dispatches, worker `w` attempts non-cancel work before
//! accepting more cancel work. Equivalently, within the next `E_c(k) + 1`
//! successful dispatch opportunities for that worker, either a non-cancel task
//! is dispatched or non-cancel eligibility disappeared before the fairness
//! gate could observe it.
//!
//! **Timed-lane fairness.** Under `MeetDeadlines`, if ready work (`R` or `S`)
//! is eligible and remains eligible while due timed work is also available,
//! worker `w` attempts ready work after at most `L_t` consecutive timed
//! dispatches.
//!
//! **Stolen-work fairness.** If owner-local ready-heap work is eligible while
//! the fast queue contains stolen ready work, worker `w` gives owner-local work
//! a probe after at most `L_s` consecutive fast-queue dispatches. The
//! non-stealable `local_ready` deque is stronger: it is checked before the
//! fast queue on every ready phase.
//!
//! ## Explicit non-goals
//!
//! - These are dispatch-step bounds, not wall-clock or CPU-time bounds. Worker
//!   dispatch executes exactly one `Future::poll` for the selected task before
//!   returning to the scheduler. The runtime cannot preempt inside that poll, so
//!   CPU-bound futures must still reach their own cooperative yield or
//!   cancellation checkpoint. `RuntimeConfig::poll_budget` applies to direct
//!   `block_on` self-wake spin mitigation, not to worker-lane fairness.
//! - The contract does not claim a global priority total order across workers.
//!   Work stealing operates on ready work only, and owner-local `!Send` work is
//!   intentionally invisible to other workers.
//! - Adaptive cancel-streak mode may change `L_c` at epoch boundaries. Runtime
//!   certificates therefore record both the base limit and the maximum observed
//!   effective limit.
//!
//! ## Proof sketch (per-worker, single-threaded scheduling loop)
//!
//! 1. Each worker maintains a monotone counter `cancel_streak` that increments
//!    on every cancel dispatch and resets to 0 on any non-cancel dispatch (or
//!    when the cancel lane is empty).
//!
//! 2. In `next_task()`, the cancel lane is only consulted when
//!    `cancel_streak < E_c(k)`. Once the effective limit is reached, the
//!    scheduler falls through to timed, ready, and steal.
//!
//! 3. If eligible timed, ready, or stealable ready work is still visible when
//!    `cancel_streak` hits the limit, that work is dispatched next, resetting
//!    `cancel_streak` to 0. Cancel work resumes on the following call to
//!    `next_task()`.
//!
//! 4. If no timed/ready/steal work is available when the limit is hit, a
//!    fallback path allows one more cancel dispatch with cancel_streak reset
//!    to 1. This ensures cancel work is not blocked indefinitely when it is
//!    the only pending work.
//!
//! 5. On backoff/park (no work found), cancel_streak resets to 0. This
//!    prevents stale counters from deferring cancel work after an idle period.
//!
//! **Corollary**: Under sustained cancel injection and sustained non-cancel
//! eligibility, non-cancel work receives a worker-local dispatch opportunity at
//! least every `E_c(k) + 1` scheduling steps, giving a worst-case non-cancel
//! stall of O(`E_c`) dispatch cycles per worker.
//!
//! ## Cross-worker note (br-asupersync-te2u3m)
//!
//! **IMPORTANT LIMITATION**: Fairness is enforced per-worker only. These
//! worker-local bounds DO NOT guarantee global fairness due to work stealing
//! dependencies that can create cross-worker priority inversions.
//!
//! **Global Priority Inversion Risk**: A high-priority task stolen by Worker A
//! may be blocked by Worker A's local cancel streak, while a lower-priority
//! task runs on Worker B. This violates global priority order despite both
//! workers satisfying their local fairness bounds.
//!
//! **Cancel Preemption Invariant Violation**: The per-worker cancel preemption
//! guarantee does not compose globally. Priority inversions can extend beyond
//! any single worker's `E_c(k)` bound when work stealing creates dependencies
//! between workers with different cancel streak states.
//!
//! **Mitigation**: Callers requiring strict global priority order should:
//! 1. Use single-worker deployment (disables work stealing)
//! 2. Monitor global priority inversion via fairness monitoring
//! 3. Consider task affinity to reduce steal-induced dependencies
//!
//! This limitation is inherent to the load-balancing vs. strict-priority tradeoff
//! in multi-worker schedulers. Work stealing operates only on ready work for
//! performance, but sacrifices global priority guarantees.

use crate::cancel::progress_certificate::{DrainPhase, ProgressCertificate};
use crate::obligation::lyapunov::{
    LyapunovGovernor, PotentialWeights, SchedulingSuggestion, StateSnapshot,
};
use crate::observability::spectral_health::{SpectralHealthMonitor, SpectralThresholds};
use crate::observability::task_inspector::{
    SCHEDULER_SNAPSHOT_SCHEMA_V1, SchedulerQueueDepths, SchedulerSnapshot, SchedulerWorkerSnapshot,
};
use crate::runtime::config::SchedulerPlacementMode;
use crate::runtime::io_driver::IoDriverHandle;
use crate::runtime::reactor::Reactor;
use crate::runtime::scheduler::global_injector::{GlobalInjector, PriorityTask};
use crate::runtime::scheduler::local_queue::{self, LocalQueue};
use crate::runtime::scheduler::priority::Scheduler as PriorityScheduler;
use crate::runtime::scheduler::swarm_evidence::{
    SCHEDULER_EVIDENCE_SCHEMA_VERSION, SchedulerEvidenceArtifact, SchedulerEvidenceMetrics,
    SchedulerKnobProfile, SchedulerTopologyDescriptor, SchedulerWorkloadClass,
};
use crate::runtime::scheduler::worker::Parker;
use crate::runtime::stored_task::AnyStoredTask;
use crate::runtime::{RuntimeState, TaskTable};
use crate::sync::ContendedMutex;
use crate::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use crate::sync::pl::Mutex;
use crate::sync::pl::RwLock;
use crate::time::TimerDriverHandle;
#[cfg(feature = "full-runtime")]
use crate::trace::capture::ScheduleCaptureRecorder;
#[cfg(feature = "full-runtime")]
use crate::trace::{TraceBufferHandle, TraceData, TraceEvent, TraceEventKind};
use crate::tracing_compat::{error, trace};
use crate::types::task_context::CxCancellationState;
use crate::types::{CxInner, RegionId, TaskId, Time};
use crate::util::{CachePadded, DetHashMap, DetHasher, DetRng};
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

/// Identifier for a scheduler worker.
pub type WorkerId = usize;

const DEFAULT_CANCEL_STREAK_LIMIT: usize = 16;

/// Stranded-local-task set size past which entries whose record has retired
/// are pruned on insert (asupersync-xpae8x). The multi-thread flavor prunes
/// only here: its workers enter `run_loop_until` once.
const STRANDED_LOCAL_TASK_PRUNE_THRESHOLD: usize = 1_024;
const DEFAULT_BROWSER_READY_HANDOFF_LIMIT: usize = 0;
const DEFAULT_STEAL_BATCH_SIZE: usize = 4;
const GLOBAL_READY_BATCH_DRAIN_MIN_DEPTH: usize = 8;
const DEFAULT_ENABLE_PARKING: bool = true;
const LOCAL_SCHEDULER_BURST_BUDGET: usize = 2048;
const LOCAL_SCHEDULER_MIN_CAPACITY: usize = 128;
const LOCAL_SCHEDULER_MAX_CAPACITY: usize = 1024;
const ADAPTIVE_STREAK_ARMS: [usize; 5] = [4, 8, 16, 32, 64];
const ADAPTIVE_UCB_DISCOUNT: f64 = 0.95;
const ADAPTIVE_UCB_CONFIDENCE: f64 = 2.0;
const ADAPTIVE_EPROCESS_LAMBDA: f64 = 0.5;
/// Maximum successful dispatches between live fairness-certificate publications.
///
/// The worker keeps the authoritative counters in thread-local mutable state.
/// Publishing less often than every dispatch keeps the production accessor off
/// the hottest scheduling path while bounding how stale a busy worker's
/// snapshot can be. Workers also publish before idle parking and on shutdown.
const PREEMPTION_FAIRNESS_PUBLISH_INTERVAL: u64 = 64;
/// Bound reactor starvation under continuously runnable work without putting
/// a reactor syscall or driver lock on every task dispatch.
const BUSY_IO_POLL_INTERVAL: usize = 64;
// Keep a short spin/yield window for wakeup handoff while still reducing
// runaway idle burn on noisy wake paths.
const SPIN_LIMIT: u32 = 8;
const YIELD_LIMIT: u32 = 2;
const EMPTY_BACKOFF_PARK_THRESHOLD: u32 = SPIN_LIMIT + YIELD_LIMIT;
const STALE_DUE_DEADLINE_PARK_NANOS: u64 = 1;
const SHORT_WAIT_LE_5MS_NANOS: u64 = 5_000_000;
const IDLE_IO_POLL_MAX_TIMEOUT: Duration = Duration::from_millis(250);
/// Detached cleanup/cancellation completion can release its final credit on
/// another thread without publishing a runnable task or a new wake.
const HOST_CLEANUP_RECHECK_MAX_TIMEOUT: Duration = Duration::from_millis(250);
const IO_POLL_ERROR_RETRY_NANOS: u64 = 1_000_000;
#[cfg(any(test, feature = "test-internals"))]
const DEFAULT_SCHEDULER_EVIDENCE_MAX_INFLIGHT_MULTIPLIER: usize = 4;

/// Per-worker non-stealable ready queue with O(1) lazy-tombstone cancellation.
///
/// br-asupersync-ayg4ot: cancel-injection previously did `iter().position()`
/// (O(n) scan) + `VecDeque::remove(pos)` (O(n) shift) per cancel, so mass
/// cancellation (region close, FailFast, shutdown) of `K` tasks in a queue of
/// depth `n` was O(K·n) ≈ O(n²). Instead, [`Self::tombstone`] marks a cancelled
/// task O(1) (the task is authoritatively re-queued into the cancel lane by the
/// caller's `move_to_cancel_lane`), and [`Self::pop_front`] drops the stale
/// entry O(1)-amortized when it surfaces. The `present` set bounds the tombstone
/// set to tasks actually in `ready`, so it never leaks, and dedups pushes.
#[derive(Debug)]
pub(crate) struct LocalReadyQueueInner {
    /// Physical FIFO order of pending local task ids (may hold tombstoned ids
    /// until they surface in `pop_front`).
    ready: VecDeque<TaskId>,
    /// Membership index mirroring distinct ids in `ready` (O(1) presence test;
    /// keeps `ready` duplicate-free and bounds `tombstones`).
    present: HashSet<TaskId>,
    /// Cancelled ids still physically present in `ready`. A subset of `present`.
    tombstones: HashSet<TaskId>,
}

impl LocalReadyQueueInner {
    pub(crate) fn new(ready: VecDeque<TaskId>) -> Self {
        let present: HashSet<TaskId> = ready.iter().copied().collect();
        Self {
            ready,
            present,
            tombstones: HashSet::new(),
        }
    }

    /// Enqueue a local task. Duplicate-safe: a task already present is not
    /// re-pushed, but a prior tombstone on it is cleared (it is live again).
    fn push_back(&mut self, task: TaskId) {
        if self.present.insert(task) {
            self.ready.push_back(task);
        } else {
            // Already queued (a stale, possibly-tombstoned entry exists): revive it.
            self.tombstones.remove(&task);
        }
    }

    /// Dequeue the next *live* local task, dropping any tombstoned (cancelled)
    /// stale entries it skips over.
    pub(crate) fn pop_front(&mut self) -> Option<TaskId> {
        while let Some(task) = self.ready.pop_front() {
            self.present.remove(&task);
            if self.tombstones.remove(&task) {
                // Cancelled: already authoritative in the cancel lane; drop stale entry.
                continue;
            }
            return Some(task);
        }
        None
    }

    /// O(1) cancel: mark a queued task so `pop_front` drops its stale entry.
    /// Only marks tasks actually present, so the tombstone set never leaks.
    fn tombstone(&mut self, task: TaskId) {
        if self.present.contains(&task) {
            self.tombstones.insert(task);
        }
    }

    // br-asupersync MAIN-BREAKAGE fix: the only callers are in the
    // `#[cfg(test)] mod tests` below, so gate this to cfg(test). Ungated it
    // tripped `deny(dead_code)` in normal and test-internals lib builds
    // (no non-test caller), breaking every lib build tree-wide.
    #[cfg(test)]
    fn contains(&self, task: &TaskId) -> bool {
        self.present.contains(task) && !self.tombstones.contains(task)
    }

    fn iter(&self) -> impl Iterator<Item = &TaskId> {
        self.ready
            .iter()
            .filter(|task| !self.tombstones.contains(task))
    }

    // br-asupersync MAIN-BREAKAGE fix: callers live in `#[cfg(test)] mod tests`,
    // not behind the `test-internals` feature, so the prior
    // `any(test, feature = "test-internals")` gate left this dead under
    // `deny(dead_code)` in test-internals-only builds.
    #[cfg(test)]
    fn drain(&mut self, _range: std::ops::RangeFull) -> std::vec::IntoIter<TaskId> {
        let mut live = Vec::with_capacity(self.len());
        while let Some(task) = self.pop_front() {
            live.push(task);
        }
        live.into_iter()
    }

    /// Number of *live* (non-tombstoned) queued tasks.
    fn len(&self) -> usize {
        self.present.len().saturating_sub(self.tombstones.len())
    }

    /// True when there are no *live* tasks (all queued ids are tombstoned).
    pub(crate) fn is_empty(&self) -> bool {
        self.present.len() == self.tombstones.len()
    }

    /// Snapshot of the *live* queued task ids in FIFO order (for diagnostics).
    fn snapshot(&self) -> Vec<TaskId> {
        self.ready
            .iter()
            .copied()
            .filter(|t| !self.tombstones.contains(t))
            .collect()
    }
}

impl Extend<TaskId> for LocalReadyQueueInner {
    fn extend<T>(&mut self, iter: T)
    where
        T: IntoIterator<Item = TaskId>,
    {
        for task in iter {
            self.push_back(task);
        }
    }
}

impl std::ops::Index<usize> for LocalReadyQueueInner {
    type Output = TaskId;

    fn index(&self, index: usize) -> &Self::Output {
        self.iter()
            .nth(index)
            .expect("local-ready live index out of bounds")
    }
}

type LocalReadyQueue = Mutex<LocalReadyQueueInner>;

/// Construct a [`LocalReadyQueue`] seeded with `initial` pending task ids.
fn local_ready_queue(initial: VecDeque<TaskId>) -> LocalReadyQueue {
    Mutex::new(LocalReadyQueueInner::new(initial))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoPhaseOutcome {
    /// This worker made useful I/O progress (work may now be runnable).
    Progress,
    /// Another worker is currently the reactor leader.
    Follower,
    /// This worker's poll failed; no other leader is implied.
    PollError,
    /// No I/O progress from this worker (leader quick miss or no I/O driver).
    NoProgress,
}

thread_local! {
    /// Set while this thread, a worker with nothing else to run, drives its
    /// runtime's reactor: that runtime's coordinator (by address), and whether
    /// a ready wake raised during the turn was already kept for this worker
    /// (br-asupersync-issue65-criticisms-kpmoy5.1.11).
    static IDLE_REACTOR_TURN: Cell<Option<(usize, bool)>> = const { Cell::new(None) };
}

/// Ready wakes kept by an idle reactor leader, for the test that proves the
/// path runs.
#[cfg(test)]
static IDLE_TURN_KEPT_WAKES: AtomicUsize = AtomicUsize::new(0);

/// Whom a ready wake raised on this thread must notify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TurnWake {
    /// This thread is the woken task's runtime's idle reactor leader. It
    /// keeps the task wake, then promotes a reactor follower before polling
    /// the selected task. The handoff does not re-arm the reactor.
    RunHere,
    /// The idle leader already kept one wake this turn. Unpark a helper, but
    /// skip the reactor wake: the leader is the reactor and is not blocked.
    WakeHelper,
    /// Any other thread: the ordinary `wake_one`.
    Elsewhere,
}

fn claim_turn_wake(coordinator: &Arc<WorkerCoordinator>) -> TurnWake {
    let key = Arc::as_ptr(coordinator).addr();
    IDLE_REACTOR_TURN.with(|turn| match turn.get() {
        Some((owner, false)) if owner == key => {
            turn.set(Some((owner, true)));
            #[cfg(test)]
            IDLE_TURN_KEPT_WAKES.fetch_add(1, Ordering::Relaxed);
            TurnWake::RunHere
        }
        Some((owner, true)) if owner == key => TurnWake::WakeHelper,
        _ => TurnWake::Elsewhere,
    })
}

/// Marks an idle reactor turn on this thread for the guard's lifetime.
struct IdleReactorTurn {
    previous: Option<(usize, bool)>,
}

impl IdleReactorTurn {
    fn enter(coordinator: &Arc<WorkerCoordinator>) -> Self {
        let key = Arc::as_ptr(coordinator).addr();
        let previous = IDLE_REACTOR_TURN.with(|turn| turn.replace(Some((key, false))));
        Self { previous }
    }

    /// Whether a ready wake raised during the turn was kept for this worker.
    fn kept_a_wake() -> bool {
        IDLE_REACTOR_TURN.with(|turn| matches!(turn.get(), Some((_, true))))
    }
}

impl Drop for IdleReactorTurn {
    fn drop(&mut self) {
        IDLE_REACTOR_TURN.with(|turn| turn.set(self.previous));
    }
}

/// Consecutive dispatches a worker may take from its LIFO slot before the
/// slot's task goes to the global ready lane, so a chain of tasks waking each
/// other cannot starve other ready work (tokio uses the same bound).
const MAX_LIFO_DISPATCHES: u8 = 3;

/// The first interval between the looks of the idle worker that watches the
/// LIFO slots, in nanoseconds (GH #84). A task found in the same slot at two
/// consecutive looks, with the slot's owner still in the same poll, goes to
/// the watcher: a task woken by a long poll waits one to two intervals for an
/// idle worker, not for the rest of that poll.
const LIFO_WATCH_MIN_INTERVAL_NANOS: u64 = 1_000_000;
/// The interval doubles at each look that takes nothing while the owners
/// keep filling and emptying their slots, up to this bound, so steady
/// message passing costs the watcher about a hundred wakeups a second.
const LIFO_WATCH_MAX_INTERVAL_NANOS: u64 = 8_000_000;

/// [`WorkerCoordinator::lifo_watch`]: no worker watches the LIFO slots.
const LIFO_WATCH_NONE: u8 = 0;
/// An idle worker was woken to watch the slots and has not taken the role.
const LIFO_WATCH_REQUESTED: u8 = 1;
/// An idle worker watches the slots.
const LIFO_WATCH_ACTIVE: u8 = 2;

/// How long a released reactor may stay unwatched before the standby
/// follower takes it, in nanoseconds (GH #83 bounded standby). A worker that
/// leaves the reactor to run a task wakes nobody while a standby covers it,
/// so one busy connection no longer bounces between threads on every hop.
/// The price is the bound: a task poll that starts right after a reactor
/// turn can hold back other connections' readiness by up to this long plus
/// the standby's wake latency, instead of only that wake latency. Zero keeps
/// the immediate handoff (wake a follower on every release).
const REACTOR_STANDBY_NANOS: u64 = 250_000;

/// [`WorkerCoordinator::standby`]: no follower stands by.
const STANDBY_NONE: usize = 0;
/// The standby sleeps until the latest release is `T` old (`index << 2 | TIMED`).
const STANDBY_TIMED: usize = 1;
/// The standby saw a reactor turn in progress and sleeps until a release
/// wakes it (`index << 2 | WAITING`).
const STANDBY_WAITING: usize = 2;
const STANDBY_KIND_MASK: usize = 0b11;
const STANDBY_INDEX_SHIFT: u32 = 2;

/// Monotonic nanoseconds for the reactor standby: real time, whatever clock
/// the runtime's timers read (the standby parks for real durations).
#[inline]
fn reactor_standby_clock_nanos() -> u64 {
    lifo_watch_nanos()
}

/// How a follower left the standby role (GH #83).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StandbyExit {
    /// The latest release went unwatched for `T`: this worker now enters
    /// reactor election and is responsible for the reactor until it does.
    TakeOver,
    /// Work, its deadline, the LIFO watch, a stop request or shutdown; the
    /// role was handed on (`WorkerCoordinator::leave_standby`).
    Left,
}

/// Points where a test can land what another worker does at that moment: a
/// release in the standby loop, or a whole turn before a reactor election.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StandbyPoint {
    /// It read `is_polling == true` and has not stored WAITING yet.
    SawTurn,
    /// It decided to leave and has not stored NONE yet.
    BeforeLeave,
    /// An idle worker is about to try to become the poller.
    BeforeElection,
}

#[cfg(test)]
thread_local! {
    static STANDBY_TEST_HOOK: RefCell<Option<Box<dyn FnMut(StandbyPoint)>>> =
        const { RefCell::new(None) };
}

/// Installs (or with `None` removes) this thread's standby test hook.
#[cfg(test)]
pub(crate) fn set_standby_test_hook(hook: Option<Box<dyn FnMut(StandbyPoint)>>) {
    STANDBY_TEST_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[inline]
fn standby_test_point(point: StandbyPoint) {
    #[cfg(test)]
    STANDBY_TEST_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook(point);
        }
    });
    #[cfg(not(test))]
    let _ = point;
}

thread_local! {
    /// While this worker executes a task in its dispatch loop: its runtime's
    /// coordinator (by address), the worker's index and the task
    /// (br-asupersync-issue65-criticisms-kpmoy5.1.11).
    static EXECUTING: Cell<Option<(usize, usize, TaskId)>> = const { Cell::new(None) };
}

/// Ready wakes placed in a LIFO slot, for the test that proves the path runs.
#[cfg(test)]
static LIFO_SLOT_WAKES: AtomicUsize = AtomicUsize::new(0);

/// Tasks the LIFO watcher took from a slot, for the tests (GH #84).
#[cfg(test)]
static LIFO_WATCH_TAKES: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
thread_local! {
    /// The task this thread last put in its worker's LIFO slot, so a test can
    /// prove that a wake it raised took the slot (GH #84).
    static LIFO_PLACED_HERE: Cell<Option<TaskId>> = const { Cell::new(None) };
}

/// Takes the task this thread last put in its worker's LIFO slot.
#[cfg(test)]
fn take_lifo_placed_here() -> Option<TaskId> {
    LIFO_PLACED_HERE.with(Cell::take)
}

#[cfg(test)]
thread_local! {
    /// `WorkerCoordinator::wake_all` broadcasts raised on this thread, so a
    /// test can prove that a path it drives does not broadcast (counted per
    /// thread: parallel tests cannot disturb it).
    static WAKE_ALL_CALLS_HERE: Cell<usize> = const { Cell::new(0) };
}

/// `WorkerCoordinator::wake_all` broadcasts raised on this thread so far.
#[cfg(test)]
pub(crate) fn wake_all_calls_on_this_thread() -> usize {
    WAKE_ALL_CALLS_HERE.with(Cell::get)
}

/// One worker's LIFO slot (br-asupersync-issue65-criticisms-kpmoy5.1.11): a
/// ready task woken by the task the worker is executing, which the worker
/// runs next instead of sending it through the global injector and unparking
/// another worker. The slot is shared so the idle worker watching the slots
/// can run a task whose owner stays in the poll that woke it (GH #84).
#[derive(Debug, Default)]
struct LifoSlot {
    /// The task as a [`lifo_word`], 0 when empty. Only the owner fills the
    /// slot. Whoever empties it runs the task, the owner (`swap`) or the
    /// watcher (`compare_exchange`), so the task runs exactly once.
    task: AtomicU64,
    /// The task's priority. Only the owner writes or reads it.
    priority: AtomicU8,
    /// Polls the owner started in its dispatch loop. The watcher takes a task
    /// only while the owner is in the poll it saw at the previous look.
    polls: AtomicU64,
    /// Times the owner filled the slot. While these move, the watcher stays
    /// on duty (at a growing interval) instead of handing the next fill a
    /// fresh wake.
    fills: AtomicU64,
}

/// `task` as a nonzero slot word. `None` only for the one id with no such
/// word; its wakes take the global lane.
#[inline]
fn lifo_word(task: TaskId) -> Option<u64> {
    task.as_u64().checked_add(1)
}

/// The task a slot word holds, `None` for an empty slot.
#[inline]
fn lifo_word_task(word: u64) -> Option<TaskId> {
    let raw = word.checked_sub(1)?;
    // The inverse of `TaskId::as_u64`: generation high, index low.
    let (index, generation) = (raw as u32, (raw >> 32) as u32);
    Some(TaskId::from_arena(crate::util::ArenaIndex::new(
        index, generation,
    )))
}

/// Monotonic nanoseconds for the LIFO watch: real time, whatever clock the
/// runtime's timers read.
fn lifo_watch_nanos() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        u64::try_from(crate::time::process_epoch().elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    #[cfg(target_arch = "wasm32")]
    {
        crate::time::wasm_monotonic_nanos()
    }
}

/// Where a ready wake goes when the waking thread is executing a task.
enum LifoWake {
    /// Not applicable: another thread, another runtime, or a self-wake.
    NotLocal,
    /// Placed in the empty slot.
    Placed,
    /// Placed, displacing an older task that must go to the global lane.
    Displaced(TaskId, u8),
}

/// Puts `task` in the LIFO slot of the worker this thread runs when it is
/// executing a different task of the same runtime.
fn claim_lifo_wake(coordinator: &Arc<WorkerCoordinator>, task: TaskId, priority: u8) -> LifoWake {
    let key = Arc::as_ptr(coordinator).addr();
    // A self-wake (yield_now) keeps the global lane, so a task looping on it
    // cannot starve other work through the slot.
    let worker = EXECUTING.with(|executing| match executing.get() {
        Some((owner, worker, current)) if owner == key && current != task => Some(worker),
        _ => None,
    });
    let (Some(slot), Some(word)) = (
        worker.and_then(|worker| coordinator.lifo_slots.get(worker)),
        lifo_word(task),
    ) else {
        return LifoWake::NotLocal;
    };
    #[cfg(test)]
    {
        LIFO_SLOT_WAKES.fetch_add(1, Ordering::Relaxed);
        LIFO_PLACED_HERE.with(|placed| placed.set(Some(task)));
    }
    // Only this thread writes the priority and the fill count: no
    // read-modify-write needed.
    let older_priority = slot.priority.load(Ordering::Relaxed);
    slot.priority.store(priority, Ordering::Relaxed);
    let fills = slot.fills.load(Ordering::Relaxed);
    slot.fills.store(fills.wrapping_add(1), Ordering::Relaxed);
    // SeqCst: see `WorkerCoordinator::request_lifo_watch`.
    let older = slot.task.swap(word, Ordering::SeqCst);
    coordinator.request_lifo_watch();
    lifo_word_task(older).map_or(LifoWake::Placed, |older| {
        LifoWake::Displaced(older, older_priority)
    })
}

/// Marks the task this worker executes for the guard's lifetime.
struct ExecutingTask {
    previous: Option<(usize, usize, TaskId)>,
}

impl ExecutingTask {
    fn enter(coordinator: &Arc<WorkerCoordinator>, worker: usize, task: TaskId) -> Self {
        let key = Arc::as_ptr(coordinator).addr();
        if let Some(slot) = coordinator.lifo_slots.get(worker) {
            // A new poll starts: the watcher takes a task the slot still
            // holds only once it has seen this poll last a whole interval.
            let polls = slot.polls.load(Ordering::Relaxed);
            slot.polls.store(polls.wrapping_add(1), Ordering::Release);
        }
        let previous = EXECUTING.with(|executing| executing.replace(Some((key, worker, task))));
        Self { previous }
    }
}

impl Drop for ExecutingTask {
    fn drop(&mut self) {
        EXECUTING.with(|executing| executing.set(self.previous));
    }
}

/// Takes the task in `worker`'s LIFO slot, unless the watcher took it. Only
/// the thread running `worker` calls this.
fn take_lifo_task(coordinator: &WorkerCoordinator, worker: usize) -> Option<(TaskId, u8)> {
    let slot = coordinator.lifo_slots.get(worker)?;
    // Only this thread fills the slot, so reading it empty needs no
    // read-modify-write on every dispatch.
    if slot.task.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let task = lifo_word_task(slot.task.swap(0, Ordering::AcqRel))?;
    Some((task, slot.priority.load(Ordering::Relaxed)))
}

/// A dispatch loop's part in watching the LIFO slots (GH #84).
///
/// A loop is idle from the moment it finds nothing to run until it runs a
/// task or returns. At most one idle loop is the watcher: it looks at every
/// other worker's slot and runs a task that stayed in a slot from one look to
/// the next while the slot's owner stayed in the same poll. The interval
/// between looks starts at [`LIFO_WATCH_MIN_INTERVAL_NANOS`] and doubles, up
/// to [`LIFO_WATCH_MAX_INTERVAL_NANOS`], at each look that takes nothing; the
/// watcher gives the role up at a look that finds every slot empty and no
/// fill since the previous look. A wake that fills a slot while no loop
/// watches wakes an idle loop to take the role; while every worker is busy,
/// the first loop to go idle looks before it blocks.
struct LifoIdle {
    coordinator: Arc<WorkerCoordinator>,
    worker: usize,
    /// Counted in [`WorkerCoordinator::idle_workers`].
    idle: bool,
    /// Set while this loop is the watcher.
    watch: Option<LifoWatch>,
}

struct LifoWatch {
    /// Every slot's word and poll count at the previous look.
    seen: SmallVec<[(u64, u64); 16]>,
    /// The other workers' fill counts, summed, at the previous look.
    fills: u64,
    /// The current interval between looks.
    interval: u64,
    /// When the next look is due, in [`lifo_watch_nanos`].
    next_look: u64,
}

impl LifoIdle {
    fn new(coordinator: Arc<WorkerCoordinator>, worker: usize) -> Self {
        Self {
            coordinator,
            worker,
            idle: false,
            watch: None,
        }
    }

    /// The loop found nothing to run.
    #[inline]
    fn enter(&mut self) {
        if !self.idle {
            self.idle = true;
            // SeqCst: see `WorkerCoordinator::request_lifo_watch`.
            self.coordinator.idle_workers.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The loop runs a task or returns. A watcher hands the role on while a
    /// slot still holds a task, and so does a loop that leaves while a watch
    /// is requested, since the request may have woken this loop.
    #[inline]
    fn leave(&mut self) {
        if !self.idle {
            return;
        }
        self.idle = false;
        self.coordinator.idle_workers.fetch_sub(1, Ordering::SeqCst);
        let was_watching = self.watch.take().is_some();
        if was_watching {
            self.coordinator
                .lifo_watch
                .store(LIFO_WATCH_NONE, Ordering::SeqCst);
        }
        let hand_on = match self.coordinator.lifo_watch.load(Ordering::SeqCst) {
            LIFO_WATCH_REQUESTED => true,
            LIFO_WATCH_NONE => was_watching && self.coordinator.any_lifo_slot_filled(self.worker),
            _ => false,
        };
        if hand_on {
            self.coordinator.hand_on_lifo_watch();
        }
    }

    /// Takes the watch if it is wanted. When a look is due, returns a task
    /// that stayed in another worker's slot since the previous look while
    /// that worker stayed in the same poll, having emptied the slot; the
    /// caller runs it. Gives the role up once no slot holds a task and none
    /// was filled since the previous look.
    fn look(&mut self, now: u64) -> Option<TaskId> {
        if self.watch.is_none() && !self.claim(now) {
            return None;
        }
        let watch = self.watch.as_mut()?;
        if now < watch.next_look {
            return None;
        }
        let mut filled = false;
        for (index, slot) in self.coordinator.lifo_slots.iter().enumerate() {
            if index == self.worker {
                continue;
            }
            let word = slot.task.load(Ordering::SeqCst);
            let polls = slot.polls.load(Ordering::Acquire);
            let previous = std::mem::replace(&mut watch.seen[index], (word, polls));
            if word == 0 {
                continue;
            }
            if previous == (word, polls)
                && slot
                    .task
                    .compare_exchange(word, 0, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                #[cfg(test)]
                LIFO_WATCH_TAKES.fetch_add(1, Ordering::Relaxed);
                return lifo_word_task(word);
            }
            filled = true;
        }
        let fills = self.coordinator.lifo_fills(self.worker);
        let filling = std::mem::replace(&mut watch.fills, fills) != fills;
        if filled || filling {
            // The owners keep their slots moving: look less often.
            watch.interval = watch
                .interval
                .saturating_mul(2)
                .min(LIFO_WATCH_MAX_INTERVAL_NANOS);
            watch.next_look = now.saturating_add(watch.interval);
            return None;
        }
        // Give the role up, then look once more: a slot filled after the
        // look above saw a watcher and requested none.
        self.watch = None;
        self.coordinator
            .lifo_watch
            .store(LIFO_WATCH_NONE, Ordering::SeqCst);
        self.claim(now);
        None
    }

    /// Becomes the watcher if a watch was requested, or if a slot holds a
    /// task and nobody watches.
    fn claim(&mut self, now: u64) -> bool {
        let coordinator = &self.coordinator;
        let state = coordinator.lifo_watch.load(Ordering::SeqCst);
        let wanted = match state {
            LIFO_WATCH_REQUESTED => true,
            LIFO_WATCH_NONE => coordinator.any_lifo_slot_filled(self.worker),
            _ => false,
        };
        if !wanted
            || coordinator
                .lifo_watch
                .compare_exchange(
                    state,
                    LIFO_WATCH_ACTIVE,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return false;
        }
        let seen = coordinator
            .lifo_slots
            .iter()
            .map(|slot| {
                (
                    slot.task.load(Ordering::SeqCst),
                    slot.polls.load(Ordering::Acquire),
                )
            })
            .collect();
        self.watch = Some(LifoWatch {
            seen,
            fills: coordinator.lifo_fills(self.worker),
            interval: LIFO_WATCH_MIN_INTERVAL_NANOS,
            next_look: now.saturating_add(LIFO_WATCH_MIN_INTERVAL_NANOS),
        });
        true
    }

    /// While this loop watches: how long it may block before its next look.
    fn wait_cap(&self, now: u64) -> Option<Duration> {
        self.watch
            .as_ref()
            .map(|watch| Duration::from_nanos(watch.next_look.saturating_sub(now)))
    }

    /// Whether the loop must stop backing off and come back to [`Self::look`]:
    /// its look is due, or, when it does not watch, a watch was requested.
    fn must_look(&self) -> bool {
        self.watch.as_ref().map_or_else(
            || self.coordinator.lifo_watch_requested(),
            |watch| lifo_watch_nanos() >= watch.next_look,
        )
    }
}

impl Drop for LifoIdle {
    /// Only reached without [`LifoIdle::leave`] when the loop unwinds: undo
    /// the count and the role, but wake nobody from a destructor. A filled
    /// slot is then looked at by the next loop to go idle or requested by the
    /// next wake that fills a slot.
    fn drop(&mut self) {
        if self.watch.take().is_some() {
            self.coordinator
                .lifo_watch
                .store(LIFO_WATCH_NONE, Ordering::SeqCst);
        }
        if self.idle {
            self.idle = false;
            self.coordinator.idle_workers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[inline]
fn select_io_poll_timeout(
    idle_timeout: Option<Duration>,
    fast_queue_empty: bool,
    spawn_mailbox_has_work: bool,
) -> Option<Duration> {
    if fast_queue_empty && !spawn_mailbox_has_work {
        idle_timeout
    } else {
        Some(Duration::ZERO)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffTimeoutDecision {
    ParkTimeout { nanos: u64 },
    DeadlineDue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyBackoffAction {
    Spin,
    Yield,
    Park,
}

#[inline]
fn select_backoff_deadline(
    io_phase: IoPhaseOutcome,
    timer_deadline: Option<Time>,
    local_deadline: Option<Time>,
    global_deadline: Option<Time>,
) -> Option<Time> {
    if matches!(io_phase, IoPhaseOutcome::Follower) {
        // Followers should not wake on shared global/timer deadlines. The
        // leader handles those deadlines and will wake workers when work is
        // actually runnable. Followers still honor local deadlines.
        local_deadline
    } else {
        [timer_deadline, local_deadline, global_deadline]
            .into_iter()
            .flatten()
            .min()
    }
}

/// Do not let a stale due entry turn a persistent reactor error into a spin.
/// Future deadlines earlier than the retry cap still retain their wake time.
#[inline]
fn poll_error_retry_nanos(next_deadline: Option<Time>, now: Time) -> u64 {
    next_deadline
        .filter(|deadline| *deadline > now)
        .map_or(IO_POLL_ERROR_RETRY_NANOS, |deadline| {
            deadline.duration_since(now).min(IO_POLL_ERROR_RETRY_NANOS)
        })
}

#[inline]
fn record_backoff_deadline_selection(
    metrics: &mut PreemptionMetrics,
    io_phase: IoPhaseOutcome,
    timer_deadline: Option<Time>,
    global_deadline: Option<Time>,
) {
    if matches!(io_phase, IoPhaseOutcome::Follower)
        && (timer_deadline.is_some() || global_deadline.is_some())
    {
        metrics.follower_shared_deadline_ignored += 1;
    }
}

#[inline]
fn record_backoff_timeout_park(
    metrics: &mut PreemptionMetrics,
    io_phase: IoPhaseOutcome,
    nanos: u64,
) {
    metrics.backoff_parks_total += 1;
    metrics.backoff_timeout_parks_total += 1;
    metrics.backoff_timeout_nanos_total = metrics.backoff_timeout_nanos_total.saturating_add(nanos);
    if nanos <= SHORT_WAIT_LE_5MS_NANOS {
        metrics.short_wait_le_5ms += 1;
    }
    if matches!(io_phase, IoPhaseOutcome::Follower) {
        metrics.follower_timeout_parks += 1;
    }
}

#[inline]
fn classify_backoff_timeout_decision(
    _io_phase: IoPhaseOutcome,
    next_deadline: Time,
    now: Time,
) -> BackoffTimeoutDecision {
    if next_deadline <= now {
        BackoffTimeoutDecision::DeadlineDue
    } else {
        let nanos = next_deadline.duration_since(now);
        // Always park even for sub-5ms timeouts. The previous optimisation
        // (SkipShortFollowerTimeout) would `break` the inner backoff loop,
        // but the outer scheduling loop restarted with backoff=0, causing
        // full SPIN_LIMIT+YIELD_LIMIT busy-loops without ever parking.
        // A sub-5ms futex park is far cheaper than that spin storm.
        BackoffTimeoutDecision::ParkTimeout { nanos }
    }
}

#[inline]
fn record_backoff_indefinite_park(metrics: &mut PreemptionMetrics, io_phase: IoPhaseOutcome) {
    metrics.backoff_parks_total += 1;
    metrics.backoff_indefinite_parks += 1;
    if matches!(io_phase, IoPhaseOutcome::Follower) {
        metrics.follower_indefinite_parks += 1;
    }
}

#[inline]
#[allow(clippy::cast_precision_loss)]
#[allow(dead_code)]
fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

#[inline]
#[allow(clippy::cast_precision_loss)]
fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

#[inline]
#[allow(clippy::cast_precision_loss)]
fn normalized_entropy(probs: &[f64]) -> f64 {
    if probs.len() <= 1 {
        return 0.0;
    }
    let mut entropy = 0.0_f64;
    for &p in probs {
        if p > f64::EPSILON {
            entropy = p.mul_add(-p.ln(), entropy);
        }
    }
    let max_entropy = (probs.len() as f64).ln();
    if max_entropy <= f64::EPSILON {
        0.0
    } else {
        (entropy / max_entropy).clamp(0.0, 1.0)
    }
}

/// Snapshot of scheduler-relevant state at an adaptive epoch boundary.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdaptiveEpochSnapshot {
    potential: f64,
    deadline_pressure: f64,
    effective_limit_exceedances: u64,
    fallback_cancel_dispatches: u64,
}

impl AdaptiveEpochSnapshot {
    fn reward_against(self, end: Self, epoch_steps: u32) -> f64 {
        // Reward lives in [0, 1]. It mixes Lyapunov decrease with fairness and
        // deadline penalties so the online policy has a stable objective.
        let denom = self.potential.abs() + 1.0;
        let normalized_drop = ((self.potential - end.potential) / denom).clamp(-1.0, 1.0);
        let deadline_penalty = ((end.deadline_pressure - self.deadline_pressure).max(0.0)
            / (self.deadline_pressure.abs() + 1.0))
            .clamp(0.0, 1.0);
        let eps = f64::from(epoch_steps.max(1));
        let effective_exceedances = u64_to_f64(
            end.effective_limit_exceedances
                .saturating_sub(self.effective_limit_exceedances),
        );
        // `base_limit_exceedances` is redundant when no governor boost is active
        // (`effective_limit == base_limit`) and actively misleading during
        // DrainObligations/DrainRegions, where the scheduler intentionally
        // allows `cancel_streak` to run into the `(L, 2L]` window. Penalize
        // only true effective-limit violations so adaptive learning does not
        // widen the baseline limit in response to sanctioned drain-mode work.
        let fairness_penalty = effective_exceedances / eps;
        let fallback_penalty = u64_to_f64(
            end.fallback_cancel_dispatches
                .saturating_sub(self.fallback_cancel_dispatches),
        ) / eps;

        let reward = 0.5f64.mul_add(normalized_drop, 0.5);
        let reward = (-0.2f64).mul_add(deadline_penalty, reward);
        let reward = (-0.2f64).mul_add(fairness_penalty.clamp(0.0, 1.0), reward);
        let reward = (-0.1f64).mul_add(fallback_penalty.clamp(0.0, 1.0), reward);

        reward.clamp(0.0, 1.0)
    }
}

/// Discounted UCB1 policy for adaptive cancel-streak limits.
#[derive(Debug, Clone)]
pub(crate) struct AdaptiveCancelStreakPolicy {
    arms: [usize; ADAPTIVE_STREAK_ARMS.len()],
    mean_rewards: [f64; ADAPTIVE_STREAK_ARMS.len()],
    discounted_pulls: [f64; ADAPTIVE_STREAK_ARMS.len()],
    pulls: [u64; ADAPTIVE_STREAK_ARMS.len()],
    selected_arm: usize,
    epoch_steps: u32,
    steps_in_epoch: u32,
    epoch_count: u64,
    reward_ema: f64,
    e_process_log: f64,
    epoch_start: Option<AdaptiveEpochSnapshot>,
}

impl AdaptiveCancelStreakPolicy {
    fn new(epoch_steps: u32) -> Self {
        let arms = ADAPTIVE_STREAK_ARMS;
        Self {
            arms,
            mean_rewards: [0.0; ADAPTIVE_STREAK_ARMS.len()],
            discounted_pulls: [0.0; ADAPTIVE_STREAK_ARMS.len()],
            pulls: [0; ADAPTIVE_STREAK_ARMS.len()],
            selected_arm: 2, // default arm == 16
            epoch_steps: epoch_steps.max(1),
            steps_in_epoch: 0,
            epoch_count: 0,
            reward_ema: 0.5,
            e_process_log: 0.0,
            epoch_start: None,
        }
    }

    fn set_epoch_steps(&mut self, epoch_steps: u32) {
        let epoch_steps = epoch_steps.max(1);
        if self.epoch_steps == epoch_steps {
            return;
        }
        self.epoch_steps = epoch_steps;
        // Drop any in-flight epoch window when the operator changes the
        // configured length. Carrying the old snapshot/progress forward would
        // mix two different epoch regimes into one reward update and skew both
        // learning and the exposed adaptive metrics (br-asupersync-nr5uak).
        self.steps_in_epoch = 0;
        self.epoch_start = None;
    }

    fn abort_epoch(&mut self) {
        self.steps_in_epoch = 0;
        self.epoch_start = None;
    }

    fn reset_to_priors(&mut self) {
        let epoch_steps = self.epoch_steps;
        *self = Self::new(epoch_steps);
    }

    fn current_limit(&self) -> usize {
        self.arms[self.selected_arm]
    }

    fn select_arm_ucb(&self) -> usize {
        let total_discounted_pulls: f64 = self.discounted_pulls.iter().sum();

        // If no arms have been pulled, start with the default arm
        if total_discounted_pulls < f64::EPSILON {
            return 2; // default arm == 16
        }

        for (i, &n_i) in self.discounted_pulls.iter().enumerate() {
            if n_i < f64::EPSILON {
                return i;
            }
        }

        // All arms have prior mass, so the exploration term shared across the
        // scan can be hoisted out of the per-arm loop.
        let exploration_scale = ADAPTIVE_UCB_CONFIDENCE * total_discounted_pulls.ln().sqrt();

        let mut best_arm = 0;
        let mut best_ucb = f64::NEG_INFINITY;

        for i in 0..self.arms.len() {
            let n_i = self.discounted_pulls[i];
            let confidence_bound = exploration_scale / n_i.sqrt();
            let ucb_value = self.mean_rewards[i] + confidence_bound;

            if ucb_value > best_ucb {
                best_ucb = ucb_value;
                best_arm = i;
            }
        }

        best_arm
    }

    fn begin_epoch(&mut self, snapshot: AdaptiveEpochSnapshot) {
        self.epoch_start = Some(snapshot);
    }

    fn on_dispatch(&mut self) -> bool {
        self.steps_in_epoch = self.steps_in_epoch.saturating_add(1);
        self.steps_in_epoch >= self.epoch_steps
    }

    fn complete_epoch(&mut self, end: AdaptiveEpochSnapshot) -> Option<f64> {
        let start = self.epoch_start?;
        let reward = start.reward_against(end, self.epoch_steps);

        let chosen = self.selected_arm;

        // Apply discounting to all arms to handle non-stationary rewards
        for i in 0..self.arms.len() {
            self.discounted_pulls[i] *= ADAPTIVE_UCB_DISCOUNT;
        }

        // Update chosen arm with new reward using incremental mean update
        let old_n = self.discounted_pulls[chosen];
        let new_n = old_n + 1.0;
        let delta = reward - self.mean_rewards[chosen];
        self.mean_rewards[chosen] += delta / new_n;
        self.discounted_pulls[chosen] = new_n;

        self.e_process_log += ADAPTIVE_EPROCESS_LAMBDA
            .mul_add(reward - 0.5, -(ADAPTIVE_EPROCESS_LAMBDA.powi(2) / 8.0));
        self.reward_ema = 0.9f64.mul_add(self.reward_ema, 0.1 * reward);
        self.pulls[chosen] = self.pulls[chosen].saturating_add(1);
        self.epoch_count = self.epoch_count.saturating_add(1);
        self.steps_in_epoch = 0;

        // Select next arm using UCB1
        self.selected_arm = self.select_arm_ucb();

        self.epoch_start = Some(end);
        Some(reward)
    }

    fn e_value(&self) -> f64 {
        self.e_process_log.clamp(-60.0, 60.0).exp()
    }
}

/// Bench-only wrapper for constructing adaptive epoch snapshots from the
/// external `benches/` crate without exposing the internal scheduler type.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy)]
pub struct AdaptivePolicyBenchSnapshot(AdaptiveEpochSnapshot);

#[cfg(feature = "test-internals")]
impl AdaptivePolicyBenchSnapshot {
    /// Create a bench snapshot with the same fields used by the adaptive
    /// cancel-streak reward function.
    #[must_use]
    pub fn new(
        potential: f64,
        deadline_pressure: f64,
        _base_limit_exceedances: u64,
        effective_limit_exceedances: u64,
        fallback_cancel_dispatches: u64,
    ) -> Self {
        Self(AdaptiveEpochSnapshot {
            potential,
            deadline_pressure,
            effective_limit_exceedances,
            fallback_cancel_dispatches,
        })
    }
}

/// Bench-only adapter for exercising the adaptive cancel-streak policy from the
/// external Criterion target without making the policy internals part of the
/// public runtime API.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone)]
pub struct AdaptiveCancelStreakPolicyBench {
    policy: AdaptiveCancelStreakPolicy,
}

#[cfg(feature = "test-internals")]
impl AdaptiveCancelStreakPolicyBench {
    /// Create a new adaptive-policy bench harness.
    #[must_use]
    pub fn new(epoch_steps: u32) -> Self {
        Self {
            policy: AdaptiveCancelStreakPolicy::new(epoch_steps),
        }
    }

    /// Return the fixed number of adaptive cancel-streak arms.
    #[must_use]
    pub fn arm_count(&self) -> usize {
        self.policy.arms.len()
    }

    /// Force the selected arm for the next epoch.
    pub fn force_selected_arm(&mut self, arm_index: usize) {
        assert!(arm_index < self.policy.arms.len(), "arm index out of range");
        self.policy.selected_arm = arm_index;
    }

    /// Seed the policy with synthetic reward and pull history.
    pub fn seed_history(
        &mut self,
        mean_rewards: [f64; ADAPTIVE_STREAK_ARMS.len()],
        discounted_pulls: [f64; ADAPTIVE_STREAK_ARMS.len()],
    ) {
        self.policy.mean_rewards = mean_rewards;
        self.policy.discounted_pulls = discounted_pulls;
    }

    /// Begin an adaptive epoch from a bench snapshot.
    pub fn begin_epoch(&mut self, snapshot: AdaptivePolicyBenchSnapshot) {
        self.policy.begin_epoch(snapshot.0);
    }

    /// Complete an adaptive epoch from a bench snapshot.
    pub fn complete_epoch(&mut self, end: AdaptivePolicyBenchSnapshot) -> Option<f64> {
        self.policy.complete_epoch(end.0)
    }

    /// Inspect the discounted per-arm pull masses used by the adaptive policy.
    #[must_use]
    pub fn discounted_pulls(&self) -> [f64; ADAPTIVE_STREAK_ARMS.len()] {
        self.policy.discounted_pulls
    }

    /// Inspect the current per-arm mean rewards.
    #[must_use]
    pub fn mean_rewards(&self) -> [f64; ADAPTIVE_STREAK_ARMS.len()] {
        self.policy.mean_rewards
    }

    /// Return the current anytime-valid e-process value.
    #[must_use]
    pub fn e_value(&self) -> f64 {
        self.policy.e_value()
    }

    /// Select the next arm using the current UCB state.
    #[must_use]
    pub fn select_arm_ucb(&self) -> usize {
        self.policy.select_arm_ucb()
    }
}

/// Deterministic reasons for selecting a ready-lane batch size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdaptiveBatchDecisionReason {
    /// Adaptive batching is disabled; use the fixed scheduler batch size.
    Disabled,
    /// No adaptive win was detected; keep the fixed scheduler batch size.
    FixedFallback,
    /// Producer contention and backlog justify a temporary larger batch.
    ReadyContentionScaleUp,
    /// Cancel backlog is high enough that ready batching should contract.
    CancelDebtFloor,
    /// Hold the previously-selected larger batch for a short cooldown window.
    CooldownHold,
}

/// Test-facing profile for adaptive ready-batch sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveBatchSizingProfile {
    /// Enables adaptive selection when `true`.
    pub enabled: bool,
    /// Smallest batch size allowed while the profile is active.
    pub min_batch_size: usize,
    /// Largest batch size allowed while the profile is active.
    pub max_batch_size: usize,
    /// Minimum ready depth required before the scheduler can scale up.
    pub scale_up_ready_depth: usize,
    /// Minimum observed combiner in-flight depth required before scale-up.
    pub scale_up_in_flight: usize,
    /// Minimum combiner claim-failure delta required before scale-up.
    pub scale_up_claim_failures: usize,
    /// Cancel-debt floor that forces the batch size down to `min_batch_size`.
    pub cancel_debt_floor: usize,
    /// Number of subsequent batch drains that should keep the scaled-up size.
    pub cooldown_steps: usize,
}

impl AdaptiveBatchSizingProfile {
    #[inline]
    fn normalized(self, fixed_batch_size: usize) -> Self {
        let fixed_batch_size = fixed_batch_size.max(1);
        let min_batch_size = self.min_batch_size.max(1);
        let max_batch_size = self
            .max_batch_size
            .max(min_batch_size)
            .max(fixed_batch_size);
        Self {
            enabled: self.enabled,
            min_batch_size,
            max_batch_size,
            scale_up_ready_depth: self.scale_up_ready_depth,
            scale_up_in_flight: self.scale_up_in_flight,
            scale_up_claim_failures: self.scale_up_claim_failures,
            cancel_debt_floor: self.cancel_debt_floor,
            cooldown_steps: self.cooldown_steps,
        }
    }

    #[inline]
    fn contention_scale_up_batch_size(self, fixed_batch_size: usize) -> usize {
        let fixed_batch_size = fixed_batch_size.max(1).min(self.max_batch_size);
        if self.max_batch_size <= fixed_batch_size {
            return fixed_batch_size;
        }

        let headroom = self.max_batch_size.saturating_sub(fixed_batch_size);
        fixed_batch_size
            .saturating_add((headroom / 2).max(1))
            .clamp(self.min_batch_size, self.max_batch_size)
    }
}

/// Snapshot of the last adaptive ready-batch decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveBatchDecisionSnapshot {
    /// Batch size selected for the most recent global-ready drain decision.
    pub selected_batch_size: usize,
    /// Fixed scheduler batch size configured by the operator.
    pub fixed_batch_size: usize,
    /// Ready depth observed at the decision point.
    pub ready_depth: usize,
    /// Cancel backlog observed at the decision point.
    pub cancel_debt: usize,
    /// Highest observed combiner concurrency used to justify the decision.
    pub combiner_in_flight: usize,
    /// Delta in combiner claim failures since the prior decision point.
    pub combiner_claim_failures_delta: usize,
    /// Deterministic reason code for the selected batch size.
    pub reason: AdaptiveBatchDecisionReason,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AdaptiveBatchRuntimeState {
    active_batch_size: usize,
    cooldown_remaining: usize,
    last_combiner_claim_failures: usize,
    last_snapshot: Option<AdaptiveBatchDecisionSnapshot>,
}

/// Optional wake callback installed by a host pump (the browser microtask
/// pump on wasm32). Every task wake passes through `notify_wake`, so `armed`
/// gates the slot: on native no notifier is ever installed and the hottest
/// path in the runtime must not pay for a mutex round trip to learn that.
struct WakeNotifier {
    armed: crate::sync::atomic::AtomicBool,
    slot: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl WakeNotifier {
    fn new() -> Self {
        Self {
            armed: crate::sync::atomic::AtomicBool::new(false),
            slot: Mutex::new(None),
        }
    }
}

impl std::fmt::Debug for WakeNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WakeNotifier")
            .field(
                "is_set",
                &self.armed.load(crate::sync::atomic::Ordering::Relaxed),
            )
            .finish()
    }
}

/// A callback-free producer signal for deferred cancellation. The state mutex's
/// unlock hook owns the dispatch boundary; reinstalling a scheduler changes only
/// the weak target, so the hook never retains an obsolete coordinator.
#[derive(Debug, Default)]
pub(crate) struct DeferredCancelWake {
    pending: AtomicBool,
    coordinator: Mutex<Option<Weak<WorkerCoordinator>>>,
}

impl DeferredCancelWake {
    pub(crate) fn request(&self) {
        self.pending.store(true, Ordering::Release);
    }

    pub(crate) fn install(&self, coordinator: &Arc<WorkerCoordinator>) {
        // Replacing a Weak cannot run the coordinator's captured destructors.
        *self.coordinator.lock() = Some(Arc::downgrade(coordinator));
    }

    pub(crate) fn is_installed(&self) -> bool {
        self.coordinator.lock().is_some()
    }

    pub(crate) fn dispatch(&self) {
        // Claim before callbacks: a notifier may lock and unlock RuntimeState
        // again, which must not recursively deliver this same notification.
        if !self.pending.load(Ordering::Acquire) || !self.pending.swap(false, Ordering::AcqRel) {
            return;
        }
        let coordinator = self.coordinator.lock().clone();
        let Some(coordinator) = coordinator.and_then(|coordinator| coordinator.upgrade()) else {
            return;
        };
        // No state or signal-slot lock remains, including when the final
        // coordinator reference (and its user captures) is retired below.
        if coordinator.wake_one_parker_prefer_waiter() {
            ThreeLaneScheduler::contain_publication_effect(|| coordinator.wake_io_driver());
        }
        // A hostile reactor must not suppress the browser/embedding wake, and
        // a hostile embedding must not lose the native reactor notification.
        ThreeLaneScheduler::contain_publication_effect(|| coordinator.notify_wake());
    }
}

/// Coordination for waking workers.
#[derive(Debug)]
pub(crate) struct WorkerCoordinator {
    parkers: SmallVec<[Parker; 16]>,
    next_wake: CachePadded<AtomicUsize>,
    /// Bitmask for power-of-two worker counts (replaces IDIV with AND).
    /// `None` when the count is zero or non-power-of-two.
    mask: Option<usize>,
    /// Wake the runtime's polling participant without owning its dispatcher.
    /// Registered task wakers retain this coordinator; a strong driver here
    /// would keep the driver and its waker table alive through each other.
    io_reactor: Option<Weak<dyn Reactor>>,
    wake_notifier: WakeNotifier,
    /// Installed with the deferred-cancellation hook, before workers start.
    heap_retirements: OnceLock<Arc<crate::runtime::spawn_mailbox::RegionHeapRetirementMailbox>>,
    /// Queue-only hint installed at the existing post-construction state seam.
    /// Workers do not acquire RuntimeState when no prepared retirement exists.
    prepared_cleanup_retirement_ready: OnceLock<Arc<AtomicBool>>,
    /// One LIFO slot per worker, indexed like `parkers`.
    lifo_slots: Box<[CachePadded<LifoSlot>]>,
    /// Dispatch loops that found nothing to run and have not run a task or
    /// returned since ([`LifoIdle`]).
    idle_workers: CachePadded<AtomicUsize>,
    /// Who watches the LIFO slots: [`LIFO_WATCH_NONE`],
    /// [`LIFO_WATCH_REQUESTED`] or [`LIFO_WATCH_ACTIVE`].
    lifo_watch: CachePadded<AtomicU8>,
    /// Bumped by every reactor release while the standby is enabled (GH #83).
    release_epoch: CachePadded<AtomicU64>,
    /// [`reactor_standby_clock_nanos`] of the latest release.
    released_at: CachePadded<AtomicU64>,
    /// Which follower watches a released reactor: [`STANDBY_NONE`], or a
    /// worker index with [`STANDBY_TIMED`] or [`STANDBY_WAITING`]. Only the
    /// standby itself changes a non-NONE word; a follower claims NONE by CAS.
    standby: CachePadded<AtomicUsize>,
    /// `T` for this runtime's tests; production reads [`REACTOR_STANDBY_NANOS`].
    #[cfg(test)]
    standby_nanos_for_test: AtomicU64,
}

impl WorkerCoordinator {
    pub(crate) fn new(parkers: SmallVec<[Parker; 16]>, io_driver: Option<IoDriverHandle>) -> Self {
        let count = parkers.len();
        let mask = if count > 0 && count.is_power_of_two() {
            Some(count - 1)
        } else {
            None
        };
        Self {
            parkers,
            next_wake: CachePadded::new(AtomicUsize::new(0)),
            mask,
            io_reactor: io_driver.map(|driver| driver.downgrade_reactor()),
            wake_notifier: WakeNotifier::new(),
            heap_retirements: OnceLock::new(),
            prepared_cleanup_retirement_ready: OnceLock::new(),
            lifo_slots: (0..count).map(|_| CachePadded::default()).collect(),
            idle_workers: CachePadded::new(AtomicUsize::new(0)),
            lifo_watch: CachePadded::new(AtomicU8::new(LIFO_WATCH_NONE)),
            release_epoch: CachePadded::new(AtomicU64::new(0)),
            released_at: CachePadded::new(AtomicU64::new(0)),
            standby: CachePadded::new(AtomicUsize::new(STANDBY_NONE)),
            #[cfg(test)]
            standby_nanos_for_test: AtomicU64::new(REACTOR_STANDBY_NANOS),
        }
    }

    /// `T`: how long a released reactor may stay unwatched (GH #83).
    #[inline]
    fn standby_nanos(&self) -> u64 {
        #[cfg(test)]
        {
            self.standby_nanos_for_test.load(Ordering::Relaxed)
        }
        #[cfg(not(test))]
        {
            REACTOR_STANDBY_NANOS
        }
    }

    /// Runs this runtime's handoff with another `T`; zero restores the
    /// immediate follower handoff. Set before the workers start.
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(crate) fn set_standby_nanos_for_test(&self, nanos: u64) {
        self.standby_nanos_for_test.store(nanos, Ordering::Relaxed);
    }

    /// Whether released reactors are covered by a standby follower instead of
    /// an immediate wake. One parker has no follower to stand by.
    #[inline]
    fn standby_enabled(&self) -> bool {
        self.standby_nanos() != 0 && self.parkers.len() >= 2
    }

    /// A worker left the reactor (its own turn) and will run a task, or its
    /// dispatch loop ends (GH #83). With `T = 0` this is the immediate handoff.
    ///
    /// With a standby: record the release, then the Dekker pair with the
    /// standby's WAITING store and with a leaving standby's NONE store.
    /// Release side: store `released_at`, bump `release_epoch`, fence R, load
    /// `standby`. Standby side: store `standby`, fence S or L, load
    /// `release_epoch` / `is_polling`. R and S/L are SeqCst fences, each
    /// between a store and a load of the other side's variable, so in their
    /// total order one side sees the other's store: either this load reads
    /// WAITING and unparks the standby (or NONE and promotes a follower), or
    /// the standby reads the new epoch and re-arms without sleeping (a leaving
    /// standby reads the cleared `is_polling` and promotes a follower itself).
    /// A TIMED standby needs no wake: its deadline is re-derived from
    /// `released_at` each time it wakes, and a later release only moves it
    /// later, never past that release plus `T`.
    #[inline]
    fn release_reactor(&self) {
        if !self.standby_enabled() {
            self.promote_follower();
            return;
        }
        self.released_at
            .store(reactor_standby_clock_nanos(), Ordering::Relaxed);
        self.release_epoch.fetch_add(1, Ordering::Release);
        crate::sync::atomic::fence(Ordering::SeqCst); // R
        self.cover_released_reactor();
    }

    /// After fence R: make sure someone watches the released reactor.
    #[inline]
    fn cover_released_reactor(&self) {
        let word = self.standby.load(Ordering::Relaxed);
        match word & STANDBY_KIND_MASK {
            STANDBY_TIMED => {}
            STANDBY_WAITING => self.parkers[word >> STANDBY_INDEX_SHIFT].unpark(),
            _ => {
                self.promote_follower();
            }
        }
    }

    /// A follower that found the reactor free, or a standby that took it over,
    /// is about to run a task before it reaches election: the reactor must
    /// not stay unwatched behind that task (GH #83). The standby, a reactor
    /// turn or a promoted follower covers it.
    #[inline]
    fn cover_free_reactor(&self, io: &IoDriverHandle) {
        crate::sync::atomic::fence(Ordering::SeqCst);
        if self.standby.load(Ordering::Relaxed) == STANDBY_NONE && !io.is_polling() {
            self.promote_follower();
        }
    }

    /// Makes `worker` the standby if no follower is.
    #[inline]
    fn claim_standby(&self, worker: usize) -> bool {
        self.standby
            .compare_exchange(
                STANDBY_NONE,
                (worker << STANDBY_INDEX_SHIFT) | STANDBY_TIMED,
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    /// The standby leaves for work, shutdown or a stop request, before its
    /// deadline (GH #83). It abandons the release it was covering, and a
    /// release may race this exit having read TIMED, so it hands the role on
    /// through the pairing with fence R: store NONE, fence L, then promote a
    /// follower unless a turn is running (its release will read NONE) or
    /// another follower already claimed the role. A turn's release clears
    /// `is_polling` before its fence R, so either that release reads NONE and
    /// promotes, or this load reads the cleared flag and promotes.
    #[cold]
    #[inline(never)]
    fn leave_standby(&self, io: &IoDriverHandle) {
        self.standby.store(STANDBY_NONE, Ordering::Relaxed);
        crate::sync::atomic::fence(Ordering::SeqCst); // L
        if !io.is_polling() && self.standby.load(Ordering::Relaxed) == STANDBY_NONE {
            self.promote_follower();
        }
    }

    /// After a wake filled a LIFO slot: wakes an idle loop to watch the slots
    /// unless one watches or was woken to (GH #84). With every worker busy
    /// nothing is woken; the first loop to go idle looks before it blocks.
    ///
    /// The slot fill, these loads, an idle loop's count and a watcher's
    /// release are all SeqCst, so either this sees that loop (or the
    /// watcher), or that loop's next look sees the filled slot.
    #[inline]
    fn request_lifo_watch(&self) {
        if self.lifo_watch.load(Ordering::SeqCst) != LIFO_WATCH_NONE
            || self.idle_workers.load(Ordering::SeqCst) == 0
        {
            return;
        }
        if self
            .lifo_watch
            .compare_exchange(
                LIFO_WATCH_NONE,
                LIFO_WATCH_REQUESTED,
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            self.wake_lifo_watcher();
        }
    }

    /// A loop left idle while a watch was requested, or as the watcher while
    /// a slot still holds a task: wakes another idle loop to watch. With no
    /// loop idle, the next one to go idle looks first.
    fn hand_on_lifo_watch(&self) {
        if self.idle_workers.load(Ordering::SeqCst) == 0 {
            return;
        }
        let requested = match self.lifo_watch.load(Ordering::SeqCst) {
            LIFO_WATCH_REQUESTED => true,
            LIFO_WATCH_NONE => self
                .lifo_watch
                .compare_exchange(
                    LIFO_WATCH_NONE,
                    LIFO_WATCH_REQUESTED,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                )
                .is_ok(),
            _ => false,
        };
        if requested {
            self.wake_lifo_watcher();
        }
    }

    fn wake_lifo_watcher(&self) {
        // Pairs with the fence in `Parker::park_inner` before an idle loop's
        // readiness check reads `lifo_watch`: the loop either sees the
        // request and does not sleep, or `wake_one` sees it waiting.
        crate::sync::atomic::fence(Ordering::SeqCst);
        self.wake_one();
    }

    /// Whether a watch was requested and no loop has taken it yet.
    #[inline]
    fn lifo_watch_requested(&self) -> bool {
        self.lifo_watch.load(Ordering::SeqCst) == LIFO_WATCH_REQUESTED
    }

    /// Whether a LIFO slot other than `worker`'s holds a task.
    fn any_lifo_slot_filled(&self, worker: usize) -> bool {
        self.lifo_slots
            .iter()
            .enumerate()
            .any(|(index, slot)| index != worker && slot.task.load(Ordering::SeqCst) != 0)
    }

    /// The fill counts of the LIFO slots other than `worker`'s, summed: a
    /// change means some owner filled its slot.
    fn lifo_fills(&self, worker: usize) -> u64 {
        self.lifo_slots
            .iter()
            .enumerate()
            .filter(|&(index, _)| index != worker)
            .fold(0_u64, |sum, (_, slot)| {
                sum.wrapping_add(slot.fills.load(Ordering::Relaxed))
            })
    }

    /// Hand reactor responsibility to one idle peer before executing a task. A waiter whose
    /// wake is already pending counts, so no second peer is woken (olysw5 F2). No fallback
    /// permit, reactor wake or host callback: a handoff only gives a parked peer a poll turn.
    #[inline]
    fn promote_follower(&self) -> bool {
        let count = self.parkers.len();
        if count < 2 {
            return false;
        }

        // Paired with Parker's waiter-publication fence. The old poll flag
        // was released before this scan; a late follower either participates
        // in the scan or observes that release in park[_timeout]_unless.
        crate::sync::atomic::fence(Ordering::SeqCst);
        let start = self.next_wake.fetch_add(1, Ordering::Relaxed);
        let mut slot = self.mask.map_or_else(|| start % count, |mask| start & mask);
        for _ in 0..count {
            if self.parkers[slot].wake_waiter_or_pending() {
                return true;
            }
            // Normalize before incrementing, also covering cursor wrap for
            // non-power-of-two worker counts.
            slot = if slot + 1 == count { 0 } else { slot + 1 };
        }
        false
    }

    /// Wakes one worker. True when the reactor needs a wake too: only for the permit fallback,
    /// which may reach a busy worker while the idle one is blocked in the reactor (kpmoy5.1).
    #[inline]
    fn wake_one_parker_prefer_waiter(&self) -> bool {
        let count = self.parkers.len();
        if count == 0 {
            return false;
        }

        let start = self.next_wake.fetch_add(1, Ordering::AcqRel);
        let slot_for = |index: usize| {
            // Use bitmask (AND) when worker count is power-of-two to avoid IDIV.
            self.mask.map_or_else(|| index % count, |mask| index & mask)
        };

        // br-asupersync-ppdgkg: a permit sent to a busy worker can be absorbed
        // while another sleeps indefinitely, so search from the round-robin
        // cursor for a Parker that is actually waiting and has no permit yet.
        for offset in 0..count {
            let slot = slot_for(start.wrapping_add(offset));
            if self.parkers[slot].unpark_if_waiting() {
                return false;
            }
        }

        // Nobody is observably parked: keep the permit model and round-robin, so
        // a worker racing into park consumes this wake instead of missing work.
        self.parkers[slot_for(start)].unpark();
        true
    }

    #[inline]
    pub(crate) fn wake_one(&self) {
        if !self.wake_one_parker_prefer_waiter() {
            self.notify_wake();
            return;
        }
        self.wake_io_driver();
        self.notify_wake();
    }

    /// Wakes the I/O driver, so a worker blocked in the reactor as its idle
    /// leader returns and re-checks its queues.
    #[inline]
    pub(crate) fn wake_io_driver(&self) {
        if let Some(io) = self.io_reactor.as_ref().and_then(Weak::upgrade) {
            let _ = io.wake();
        }
    }

    /// Publishes one concrete Parker permit and notifies the host, without
    /// waking the reactor. The dispatch-loop helper uses this after releasing
    /// runtime locks; its host notifier can invoke arbitrary embedding code.
    #[inline]
    pub(crate) fn wake_one_parker(&self) {
        self.wake_one_parker_prefer_waiter();
        self.notify_wake();
    }

    #[inline]
    pub(crate) fn wake_many(&self, num_wakes: usize) {
        let count = self.parkers.len();
        if count == 0 || num_wakes == 0 {
            self.notify_wake();
            return;
        }
        if num_wakes >= count {
            self.wake_all();
            return;
        }
        let needs_reactor = (0..num_wakes).fold(false, |needs, _| {
            self.wake_one_parker_prefer_waiter() || needs
        });
        if needs_reactor {
            self.wake_io_driver();
        }
        self.notify_wake();
    }

    #[inline]
    pub(crate) fn wake_worker(&self, worker_id: WorkerId) {
        if let Some(parker) = self.parkers.get(worker_id) {
            parker.unpark();
        }
        self.wake_io_driver();
        self.notify_wake();
    }

    #[inline]
    pub(crate) fn wake_all(&self) {
        #[cfg(test)]
        WAKE_ALL_CALLS_HERE.with(|calls| calls.set(calls.get().saturating_add(1)));
        for parker in &self.parkers {
            parker.unpark();
        }
        self.wake_io_driver();
        self.notify_wake();
    }

    pub(crate) fn set_wake_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        let previous = self.wake_notifier.slot.lock().replace(notifier);
        self.wake_notifier
            .armed
            .store(true, crate::sync::atomic::Ordering::Release);
        // Captured destructors may wake tasks and reenter the notifier. Publish
        // the replacement first, then retire the old callback outside its lock.
        drop(previous);
    }

    #[inline]
    pub(crate) fn notify_wake(&self) {
        if !self
            .wake_notifier
            .armed
            .load(crate::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let notifier = self.wake_notifier.slot.lock().clone();
        if let Some(notifier) = notifier {
            notifier();
        }
    }
}

thread_local! {
    static CURRENT_LOCAL: RefCell<Option<Arc<Mutex<PriorityScheduler>>>> =
        const { RefCell::new(None) };
    /// Non-stealable queue for local (`!Send`) tasks.
    ///
    /// Local tasks must never be stolen across workers. This queue is only
    /// drained by the owner worker, never exposed to stealers.
    static CURRENT_LOCAL_READY: RefCell<Option<Arc<LocalReadyQueue>>> =
        const { RefCell::new(None) };
    /// Thread-local worker id for routing local tasks.
    static CURRENT_WORKER_ID: RefCell<Option<WorkerId>> = const { RefCell::new(None) };
    /// Set while a scheduler that is not a runtime worker (the deterministic
    /// lab) polls a task on this thread.
    static SCHEDULER_DRIVEN: Cell<bool> = const { Cell::new(false) };
}

/// Marks the current thread as driven by a scheduler for the guard's lifetime.
///
/// The lab sets this around each task poll so that drain-correct combinators
/// await their losers exactly as they do on a runtime worker
/// (asupersync-bi2462.101).
pub(crate) struct ScopedSchedulerDriven {
    prev: bool,
}

impl ScopedSchedulerDriven {
    pub(crate) fn enter() -> Self {
        let prev = SCHEDULER_DRIVEN.with(|cell| cell.replace(true));
        Self { prev }
    }
}

impl Drop for ScopedSchedulerDriven {
    fn drop(&mut self) {
        let prev = self.prev;
        let _ = SCHEDULER_DRIVEN.try_with(|cell| cell.set(prev));
    }
}

/// Whether the current task is polled by a scheduler that keeps driving other
/// tasks while it waits: a runtime worker or the lab. Without one (a stored
/// task polled directly under `block_on`), awaiting another task can deadlock.
#[inline]
pub(crate) fn scheduler_drives_current_task() -> bool {
    current_worker_id().is_some() || SCHEDULER_DRIVEN.with(Cell::get)
}

/// Spends one poll from a task's budget before a worker polls it, so a
/// `Budget::with_poll_quota` bound holds on the production runtime as it does
/// in the lab. `polls_remaining` mirrors the budget's quota; a task without a
/// quota (`u32::MAX`) pays only this comparison. Post-poll reconciliation
/// refreshes this cache when a lifecycle phase tightens or restores the live
/// budget. When the quota is already spent, cancellation is requested with a
/// `PollQuota` reason, as the lab does, so the task's next checkpoint or
/// cancel-aware await observes it.
///
/// A task in cancellation or terminal lifecycle cleanup is not charged here.
/// Its cleanup budget stays advisory on the production runtime: enforcing it
/// would rewrite the reason of a long graceful drain to `PollQuota`. The same
/// holds once cancellation is requested on the task's `Cx` but the task record
/// has not caught up yet (`TaskHandle::abort`, `Cx::cancel_with`): that
/// request already owns the reason (br-asupersync-0fvvq9).
/// Observed poll-quota charge emitted by [`consume_budget_poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BudgetPollCharge {
    pub(crate) remaining_polls: u32,
    pub(crate) remaining_cost: Option<u64>,
    pub(crate) exhausted: bool,
}

#[inline]
pub(crate) fn consume_budget_poll(
    record: &mut crate::record::TaskRecord,
) -> Option<BudgetPollCharge> {
    if record.polls_remaining == u32::MAX || record.state.is_cancelling() {
        return None;
    }
    let inner = record.cx_inner.as_ref()?;
    let mut guard = inner.write();
    if guard.cancel_requested || guard.cleanup_phase || guard.caller_owned_poll_quota {
        return None;
    }
    // An unlimited budget may have been restored since the cached snapshot.
    if guard.budget.poll_quota == u32::MAX {
        record.polls_remaining = u32::MAX;
        return None;
    }
    let exhausted = guard.budget.consume_poll().is_none();
    if exhausted {
        guard.set_cancel_requested(true);
        let quota = crate::types::CancelReason::poll_quota();
        if let Some(existing) = &mut guard.cancel_reason {
            existing.strengthen(&quota);
        } else {
            guard.cancel_reason = Some(quota);
        }
    }
    record.polls_remaining = guard.budget.poll_quota;
    Some(BudgetPollCharge {
        remaining_polls: guard.budget.poll_quota,
        remaining_cost: guard.budget.cost_quota,
        exhausted: exhausted || guard.budget.poll_quota == 0,
    })
}

/// Scoped setter for the thread-local scheduler pointer.
///
/// When active, [`ThreeLaneScheduler::spawn`] will schedule onto this local
/// scheduler instead of injecting into the global ready queue.
#[derive(Debug)]
pub(crate) struct ScopedLocalScheduler {
    prev: Option<Arc<Mutex<PriorityScheduler>>>,
}

impl ScopedLocalScheduler {
    pub(crate) fn new(local: Arc<Mutex<PriorityScheduler>>) -> Self {
        let prev = CURRENT_LOCAL.with(|cell| cell.replace(Some(local)));
        Self { prev }
    }
}

impl Drop for ScopedLocalScheduler {
    fn drop(&mut self) {
        let prev = self.prev.take();
        CURRENT_LOCAL.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

/// Scoped setter for the thread-local worker id.
pub(crate) struct ScopedWorkerId {
    prev: Option<WorkerId>,
}

impl ScopedWorkerId {
    pub(crate) fn new(id: WorkerId) -> Self {
        let prev = CURRENT_WORKER_ID.with(|cell| cell.replace(Some(id)));
        Self { prev }
    }
}

impl Drop for ScopedWorkerId {
    fn drop(&mut self) {
        let prev = self.prev.take();
        let _ = CURRENT_WORKER_ID.try_with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

pub(crate) struct ScopedLocalReady {
    prev: Option<Arc<LocalReadyQueue>>,
}

impl ScopedLocalReady {
    pub(crate) fn new(queue: Arc<LocalReadyQueue>) -> Self {
        let prev = CURRENT_LOCAL_READY.with(|cell| cell.replace(Some(queue)));
        Self { prev }
    }
}

impl Drop for ScopedLocalReady {
    fn drop(&mut self) {
        CURRENT_LOCAL_READY.with(|cell| {
            *cell.borrow_mut() = self.prev.take();
        });
    }
}

/// Whether this thread is running the dispatch loop of the worker that owns
/// `queue`. That loop checks `local_ready` before it waits again, so a wake
/// raised here needs no reactor wake (br-asupersync-kopidb H1).
#[inline]
fn thread_drives_local_ready(queue: &Arc<LocalReadyQueue>) -> bool {
    CURRENT_LOCAL_READY
        .try_with(|cell| {
            cell.borrow()
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, queue))
        })
        .unwrap_or(false)
}

/// Whether this thread is running the dispatch loop of a worker that owns
/// one of `queues`.
#[inline]
fn thread_drives_any_local_ready(queues: &[Arc<LocalReadyQueue>]) -> bool {
    CURRENT_LOCAL_READY
        .try_with(|cell| {
            cell.borrow()
                .as_ref()
                .is_some_and(|current| queues.iter().any(|queue| Arc::ptr_eq(current, queue)))
        })
        .unwrap_or(false)
}

/// Schedules a local (`!Send`) task on the current thread's non-stealable queue.
///
/// Returns `true` if a local-ready queue was available on this thread.
#[inline]
pub(crate) fn schedule_local_task(task: TaskId) -> bool {
    CURRENT_LOCAL_READY.with(|cell| {
        cell.borrow().as_ref().is_some_and(|queue| {
            queue.lock().push_back(task);
            true
        })
    })
}

#[inline]
pub(crate) fn current_worker_id() -> Option<WorkerId> {
    CURRENT_WORKER_ID.with(|cell| *cell.borrow())
}

fn trapped_scc_with_edge_observer<F>(
    adjacency: &[Vec<usize>],
    mut observe_edge: F,
) -> Option<Vec<usize>>
where
    F: FnMut(usize, usize),
{
    struct Tarjan<'a, F> {
        adjacency: &'a [Vec<usize>],
        observe_edge: &'a mut F,
        index: usize,
        stack: Vec<usize>,
        on_stack: Vec<bool>,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        trapped: Option<Vec<usize>>,
    }

    impl<F: FnMut(usize, usize)> Tarjan<'_, F> {
        fn strongconnect(&mut self, v: usize) {
            if self.trapped.is_some() {
                return;
            }

            self.indices[v] = Some(self.index);
            self.lowlink[v] = self.index;
            self.index += 1;
            self.stack.push(v);
            self.on_stack[v] = true;

            for &w in &self.adjacency[v] {
                if self.trapped.is_some() {
                    return;
                }

                (self.observe_edge)(v, w);

                if self.indices[w].is_none() {
                    self.strongconnect(w);
                    if self.trapped.is_some() {
                        return;
                    }
                    self.lowlink[v] = self.lowlink[v].min(self.lowlink[w]);
                } else if self.on_stack[w] {
                    self.lowlink[v] = self.lowlink[v].min(self.indices[w].unwrap_or(usize::MAX));
                }
            }

            if self.lowlink[v] == self.indices[v].unwrap_or(usize::MAX) {
                let mut component = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack[w] = false;
                    component.push(w);
                    if w == v {
                        break;
                    }
                }

                let cyclic = component.len() > 1
                    || component
                        .first()
                        .is_some_and(|n| self.adjacency[*n].contains(n));
                if cyclic {
                    let component_set: BTreeSet<usize> = component.iter().copied().collect();
                    let mut has_egress = false;
                    for &u in &component {
                        if self.adjacency[u].iter().any(|v| !component_set.contains(v)) {
                            has_egress = true;
                            break;
                        }
                    }
                    if !has_egress {
                        component.sort_unstable();
                        self.trapped = Some(component);
                    }
                }
            }
        }
    }

    let n = adjacency.len();
    let mut tarjan = Tarjan {
        adjacency,
        observe_edge: &mut observe_edge,
        index: 0,
        stack: Vec::new(),
        on_stack: vec![false; n],
        indices: vec![None; n],
        lowlink: vec![0; n],
        trapped: None,
    };

    for v in 0..n {
        if tarjan.indices[v].is_none() {
            tarjan.strongconnect(v);
            if tarjan.trapped.is_some() {
                return tarjan.trapped;
            }
        }
    }

    None
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "full-serialization", derive(serde::Serialize))]
#[cfg_attr(feature = "full-serialization", serde(rename_all = "snake_case"))]
// Precise causes are populated as wait-site registration paths are wired up;
// current production snapshots fall back to Unknown.
#[allow(dead_code)]
enum WaitCause {
    Lock,
    Channel,
    Notify,
    Join,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "full-serialization", derive(serde::Serialize))]
struct WaitLocation {
    file: Option<&'static str>,
    line: Option<u32>,
    label: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(serde::Serialize))]
struct WaitGraphEdgeSnapshot {
    waiter: TaskId,
    cause: WaitCause,
    location: WaitLocation,
}

#[derive(Debug, Clone)]
struct WaitGraphTaskSnapshot {
    id: TaskId,
    waiters: Vec<TaskId>,
    wait_edges: Vec<WaitGraphEdgeSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(serde::Serialize))]
struct DeadlockWaitEdgeReport {
    waiter: TaskId,
    blocked_on: TaskId,
    cause: WaitCause,
    location: WaitLocation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(serde::Serialize))]
struct DeadlockCycleReport {
    tasks: Vec<TaskId>,
    edges: Vec<DeadlockWaitEdgeReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(serde::Serialize))]
struct WaitGraphSignalReport {
    node_count: usize,
    undirected_edges: Vec<(usize, usize)>,
    trapped_wait_cycle: bool,
    trapped_cycle: Option<DeadlockCycleReport>,
}

fn wait_graph_snapshot_from_state(state: &RuntimeState) -> Vec<WaitGraphTaskSnapshot> {
    wait_graph_snapshot_from_tasks(&state.tasks)
}

/// Wait-graph extraction from an explicit task table (E1.2 subsystem 3d;
/// E1.1 row T14). Workers dispatching against an external shard pass that
/// table (locked B → A) so the spectral monitor sees the live tasks the
/// scheduler actually runs, not the embedded table.
fn wait_graph_snapshot_from_tasks(tasks: &TaskTable) -> Vec<WaitGraphTaskSnapshot> {
    // br-asupersync-1ckzhy: minimize allocations under state lock by
    // avoiding filter_map chains and using direct iteration.
    let mut snapshots = Vec::new();

    for (_, task) in tasks.iter() {
        if !task.state.is_terminal() {
            let wait_edges = task
                .waiters
                .iter()
                .copied()
                .map(|waiter| WaitGraphEdgeSnapshot {
                    waiter,
                    cause: WaitCause::Unknown,
                    location: WaitLocation::default(),
                })
                .collect();
            snapshots.push(WaitGraphTaskSnapshot {
                id: task.id,
                waiters: task.waiters.to_vec(),
                wait_edges,
            });
        }
    }
    snapshots
}

fn wait_graph_signal_report_from_snapshot(
    tasks: &[WaitGraphTaskSnapshot],
) -> WaitGraphSignalReport {
    let mut live_tasks: Vec<TaskId> = tasks.iter().map(|task| task.id).collect();
    live_tasks.sort();
    let index_by_task: BTreeMap<TaskId, usize> = live_tasks
        .iter()
        .enumerate()
        .map(|(idx, id)| (*id, idx))
        .collect();
    let mut undirected_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut adjacency = vec![Vec::new(); live_tasks.len()];

    for task in tasks {
        let Some(&task_idx) = index_by_task.get(&task.id) else {
            continue;
        };
        for edge in &task.wait_edges {
            if let Some(&waiter_idx) = index_by_task.get(&edge.waiter) {
                adjacency[waiter_idx].push(task_idx);
                if waiter_idx == task_idx {
                    continue;
                }
                undirected_edges.insert(if waiter_idx < task_idx {
                    (waiter_idx, task_idx)
                } else {
                    (task_idx, waiter_idx)
                });
            }
        }
        if task.wait_edges.is_empty() {
            for waiter in &task.waiters {
                if let Some(&waiter_idx) = index_by_task.get(waiter) {
                    adjacency[waiter_idx].push(task_idx);
                    if waiter_idx == task_idx {
                        continue;
                    }
                    undirected_edges.insert(if waiter_idx < task_idx {
                        (waiter_idx, task_idx)
                    } else {
                        (task_idx, waiter_idx)
                    });
                }
            }
        }
    }

    for edges in &mut adjacency {
        edges.sort_unstable();
        edges.dedup();
    }
    let trapped_scc = trapped_scc_with_edge_observer(&adjacency, |_, _| {});
    let trapped_cycle = trapped_scc.as_ref().map(|component| {
        let component_set: BTreeSet<usize> = component.iter().copied().collect();
        let cycle_tasks: Vec<TaskId> = component.iter().map(|idx| live_tasks[*idx]).collect();
        let mut edges = Vec::new();

        for snapshot in tasks {
            let Some(&task_idx) = index_by_task.get(&snapshot.id) else {
                continue;
            };
            if !component_set.contains(&task_idx) {
                continue;
            }

            for edge in &snapshot.wait_edges {
                let Some(&waiter_idx) = index_by_task.get(&edge.waiter) else {
                    continue;
                };
                if component_set.contains(&waiter_idx) {
                    edges.push(DeadlockWaitEdgeReport {
                        waiter: edge.waiter,
                        blocked_on: snapshot.id,
                        cause: edge.cause,
                        location: edge.location,
                    });
                }
            }
            if snapshot.wait_edges.is_empty() {
                for waiter in &snapshot.waiters {
                    let Some(&waiter_idx) = index_by_task.get(waiter) else {
                        continue;
                    };
                    if component_set.contains(&waiter_idx) {
                        edges.push(DeadlockWaitEdgeReport {
                            waiter: *waiter,
                            blocked_on: snapshot.id,
                            cause: WaitCause::Unknown,
                            location: WaitLocation::default(),
                        });
                    }
                }
            }
        }

        edges.sort_by_key(|edge| (edge.waiter, edge.blocked_on, edge.cause, edge.location));
        DeadlockCycleReport {
            tasks: cycle_tasks,
            edges,
        }
    });

    WaitGraphSignalReport {
        node_count: live_tasks.len(),
        undirected_edges: undirected_edges.into_iter().collect(),
        trapped_wait_cycle: trapped_cycle.is_some(),
        trapped_cycle,
    }
}

fn wait_graph_signals_from_snapshot(
    tasks: &[WaitGraphTaskSnapshot],
) -> (usize, Vec<(usize, usize)>, bool) {
    let report = wait_graph_signal_report_from_snapshot(tasks);
    (
        report.node_count,
        report.undirected_edges,
        report.trapped_wait_cycle,
    )
}

#[cfg(test)]
fn wait_graph_signals_from_state(state: &RuntimeState) -> (usize, Vec<(usize, usize)>, bool) {
    let snapshot = wait_graph_snapshot_from_state(state);
    wait_graph_signals_from_snapshot(&snapshot)
}

#[inline]
fn move_local_ready_task_to_cancel_lane(
    local: &Mutex<PriorityScheduler>,
    local_ready: &LocalReadyQueue,
    task: TaskId,
    priority: u8,
) {
    let mut local_guard = local.lock();
    // br-asupersync-ayg4ot: O(1) tombstone instead of O(n) position-scan + O(n)
    // VecDeque::remove. The task is authoritatively re-queued into the cancel
    // lane below; pop_front drops its stale local_ready entry when it surfaces.
    local_ready.lock().tombstone(task);
    local_guard.move_to_cancel_lane(task, priority);
}

#[inline]
pub(crate) fn schedule_cancel_on_current_local(task: TaskId, priority: u8) -> bool {
    CURRENT_LOCAL.with(|cell| {
        let borrow = cell.borrow();
        let Some(local) = borrow.as_ref() else {
            return false;
        };
        // LOCK ORDER: local (A) then local_ready (B) - fixes E→D→B→A→C ordering violation
        // br-asupersync-3hazwm: Corrected lock ordering to prevent deadlock
        let mut local_guard = local.lock();
        CURRENT_LOCAL_READY.with(|lr_cell| {
            if let Some(queue) = lr_cell.borrow().as_ref() {
                // br-asupersync-ayg4ot: O(1) tombstone, not O(n) scan + remove.
                queue.lock().tombstone(task);
            }
        });
        local_guard.move_to_cancel_lane(task, priority);
        drop(local_guard);
        true
    })
}

/// A multi-worker scheduler with 3-lane priority support.
///
/// Each worker maintains a local `PriorityScheduler` for tasks spawned within
/// that worker. Cross-thread wakeups go through the shared `GlobalInjector`.
/// Workers strictly process cancel work before timed, and timed before ready.
///
/// All scheduling paths go through `wake_state.notify()` to provide centralized
/// deduplication, preventing the same task from being scheduled in multiple queues.
#[derive(Debug)]
pub struct ThreeLaneScheduler {
    /// Shared before workers are moved to their execution threads; publication
    /// is one-time and occurs before RuntimeBuilder exposes the runtime.
    #[cfg(feature = "full-runtime")]
    schedule_capture: Arc<OnceLock<Arc<ScheduleCaptureRecorder>>>,
    /// Opt-in bounded formal lifecycle observer shared with workers.
    lifecycle_observer: Arc<OnceLock<crate::trace::LifecycleObserverHandle>>,
    /// Global injection queue for cross-thread wakeups.
    global: Arc<GlobalInjector>,
    /// Per-worker local schedulers for routing pinned local tasks.
    local_schedulers: Vec<Arc<Mutex<PriorityScheduler>>>,
    /// Per-worker non-stealable queues for local (`!Send`) tasks.
    local_ready: SmallVec<[Arc<LocalReadyQueue>; 16]>,
    /// Existing fast-queue length counters retained for inspection after workers
    /// move to threads. These handles retain no task source or queue entries.
    fast_queue_lengths: Vec<Arc<AtomicUsize>>,
    /// Per-worker parkers for targeted wakeups.
    parkers: SmallVec<[Parker; 16]>,
    /// Worker handles for thread spawning.
    workers: SmallVec<[ThreeLaneWorker; 16]>,
    /// Live per-worker fairness certificates retained after workers move into
    /// their execution threads. Entries are ordered by worker id.
    preemption_fairness_snapshots: SmallVec<[Arc<RwLock<PreemptionFairnessCertificate>>; 16]>,
    /// Shutdown signal.
    shutdown: Arc<AtomicBool>,
    /// Coordination for waking workers.
    coordinator: Arc<WorkerCoordinator>,
    /// Browser-style ready dispatch burst limit before a host-turn handoff.
    ///
    /// `0` disables forced handoff behavior.
    browser_ready_handoff_limit: usize,
    /// Maximum number of ready tasks to steal in one batch.
    steal_batch_size: usize,
    /// Whether workers are allowed to park when idle.
    enable_parking: bool,
    /// Timer driver for processing timer wakeups.
    #[allow(dead_code)] // Timer integration in progress
    timer_driver: Option<TimerDriverHandle>,
    /// Shared runtime state for accessing task records and wake_state.
    state: Arc<ContendedMutex<RuntimeState>>,
    /// Process-unique key of this runtime's per-thread local-task stores
    /// (GH#58, asupersync-1fyc8f): shared by every worker of the runtime and
    /// by the current-thread driver, never reused by a later runtime.
    local_store_key: usize,
    /// Optional sharded task table for hot-path task operations.
    ///
    /// When present, inject/spawn methods use this instead of the full
    /// RuntimeState lock for task record lookups (wake_state, is_local, etc.).
    task_table: Option<Arc<ContendedMutex<TaskTable>>>,
    /// Maximum global ready queue depth (0 = unbounded).
    global_queue_limit: usize,
    /// Optional shared collector for runtime scheduler evidence snapshots.
    scheduler_evidence: Option<Arc<Mutex<SchedulerEvidenceCollector>>>,
    /// Deterministic placement mode for cohort-aware stealing.
    placement_mode: SchedulerPlacementMode,
    /// Explicit worker-to-cohort map currently applied to the scheduler.
    worker_cohort_map: Option<Vec<usize>>,
    /// Number of configured worker cohorts used for locality-aware stealing.
    cohort_count: usize,
    /// Lock-free spawn intake drained by workers at dispatch time
    /// (br-asupersync-dx-core-api-v2-u1z5hn.1.3). `None` in direct mode.
    spawn_mailbox: Option<Arc<crate::runtime::spawn_mailbox::SpawnMailbox>>,
}

/// Discriminator for [`ThreeLaneScheduler::schedule_internal`]
/// (br-asupersync-unay5q).
///
/// `spawn` and `wake` share an identical scheduling body; the only
/// caller-visible divergence is the diagnostic strings emitted when a
/// `!Send` task fails to route. This enum carries those strings so a
/// single hot-path implementation services both entry points.
#[derive(Copy, Clone)]
enum ScheduleIntent {
    Spawn,
    Wake,
}

impl ScheduleIntent {
    /// Message for the `debug_assert!(false, ...)` panic in debug builds when
    /// a `!Send` task cannot be routed. Matches the strings the original
    /// split `spawn` / `wake` functions emitted byte-for-byte.
    fn local_route_failure_assert(self, task: TaskId) -> String {
        match self {
            Self::Spawn => format!(
                "Attempted to spawn local task {task:?} from non-owner thread or outside worker context"
            ),
            Self::Wake => format!(
                "Attempted to wake local task {task:?} via scheduler from non-owner thread. Use Waker instead."
            ),
        }
    }

    /// Message for the `error!(...)` log line in release builds when a
    /// `!Send` task cannot be routed. Matches the original `spawn` / `wake`
    /// strings byte-for-byte.
    fn local_route_failure_log(self) -> &'static str {
        match self {
            Self::Spawn => {
                "spawn: local task cannot be scheduled from non-owner thread, spawn skipped"
            }
            Self::Wake => "wake: local task cannot be woken from non-owner thread, wake skipped",
        }
    }
}

/// Construction-time handles extracted from the runtime state ahead of
/// scheduler construction (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 /
/// E1.2, inventory rows T01/T02).
///
/// The E/D shards (config + instrumentation) are lock-free handles in the
/// sharded runtime-state model, so scheduler construction must not need a
/// whole-state mutex acquisition merely to clone them. Callers extract this
/// bundle once — from the unified state via
/// [`SchedulerConstructionHandles::extract_from_unified`], or in a future
/// sharded construction path from `ShardedState`'s lock-free accessors — and
/// pass it to
/// [`ThreeLaneScheduler::new_with_options_task_table_and_handles`], which
/// performs zero `RuntimeState` mutex acquisitions.
#[derive(Clone)]
pub struct SchedulerConstructionHandles {
    /// I/O driver handle used for reactor-integrated parking and polling.
    pub io_driver: Option<IoDriverHandle>,
    /// Timer driver handle used for deadline-aware parking.
    pub timer_driver: Option<TimerDriverHandle>,
    /// Lock-free readiness hint for deferred cancellation batches parked in
    /// the runtime state. Workers poll this flag on the empty hot path; the
    /// flag itself remains owned by the runtime state (the deferred-dispatch
    /// queue still lives there — see the T02 residual note on
    /// [`ThreeLaneScheduler::install_pending_cancel_dispatch_coordinator`]).
    pub pending_cancel_dispatch_ready: Arc<AtomicBool>,
}

impl std::fmt::Debug for SchedulerConstructionHandles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchedulerConstructionHandles")
            .field("has_io_driver", &self.io_driver.is_some())
            .field("has_timer_driver", &self.timer_driver.is_some())
            .field(
                "pending_cancel_dispatch_ready",
                &self
                    .pending_cancel_dispatch_ready
                    .load(crate::sync::atomic::Ordering::Relaxed),
            )
            .finish()
    }
}

impl SchedulerConstructionHandles {
    /// Extracts the construction handle bundle from a unified runtime state
    /// in one brief mutex acquisition.
    ///
    /// This is the single unified-state read that replaces the two
    /// constructor-internal acquisitions inventoried as T01 (I/O + timer
    /// handle clones) and the read half of T02 (readiness-handle clone).
    #[must_use]
    pub fn extract_from_unified(state: &Arc<ContendedMutex<RuntimeState>>) -> Self {
        let guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self {
            io_driver: guard.io_driver_handle(),
            timer_driver: guard.timer_driver_handle(),
            pending_cancel_dispatch_ready: guard.pending_cancel_dispatch_ready_handle(),
        }
    }

    /// Extracts the construction handle bundle for a `ShardedState`-backed
    /// scheduler (E1.2 subsystem 3c,
    /// br-asupersync-sched-hot-path-perf-bt4y5f.2.2).
    ///
    /// The E/D halves come from shard E's lock-free config accessors — no
    /// shard lock (A/B/C) is acquired. The deferred-cancel readiness flag is
    /// the T02 residual: the deferred-dispatch queue still lives in the
    /// unified `RuntimeState`, so the flag is cloned out in the same single
    /// brief state acquisition [`Self::extract_from_unified`] performs.
    #[must_use]
    pub fn extract_from_sharded(
        shards: &crate::runtime::sharded_state::ShardedState,
        state: &Arc<ContendedMutex<RuntimeState>>,
    ) -> Self {
        let pending_cancel_dispatch_ready = {
            let guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending_cancel_dispatch_ready_handle()
        };
        Self {
            io_driver: shards.io_driver_handle(),
            timer_driver: shards.timer_driver_handle(),
            pending_cancel_dispatch_ready,
        }
    }
}

impl ThreeLaneScheduler {
    #[cfg(feature = "full-runtime")]
    pub(crate) fn enable_schedule_capture(&self, trace: TraceBufferHandle) {
        let _ = self
            .schedule_capture
            .set(Arc::new(ScheduleCaptureRecorder::new(
                trace,
                self.parkers.len(),
            )));
    }

    #[cfg(feature = "full-runtime")]
    pub(crate) fn schedule_capture_snapshot(
        &self,
    ) -> Option<crate::trace::ScheduleCaptureSnapshot> {
        self.schedule_capture
            .get()
            .map(|capture| capture.snapshot())
    }

    pub(crate) fn attach_lifecycle_observer(
        &self,
        observer: crate::trace::LifecycleObserverHandle,
    ) {
        let _ = self.lifecycle_observer.set(observer);
    }

    /// Tells an enabled schedule capture that `task` owns a `block_on`
    /// caller's root future, which no worker dispatches.
    pub(crate) fn note_caller_task(&self, task: TaskId) {
        #[cfg(feature = "full-runtime")]
        if let Some(capture) = self.schedule_capture.get() {
            capture.note_caller_task(task);
        }
        #[cfg(not(feature = "full-runtime"))]
        let _ = task;
    }

    /// Process-unique key of this runtime's per-thread local-task stores
    /// (GH#58, asupersync-1fyc8f); every worker and the current-thread driver
    /// use this same key.
    #[must_use]
    pub(crate) fn local_store_key(&self) -> usize {
        self.local_store_key
    }

    #[inline]
    fn current_worker_owns_tasks(&self) -> bool {
        LocalQueue::current_is_backed_by(&self.state, self.task_table.as_ref())
    }

    #[inline]
    fn schedule_on_current_local(&self, task: TaskId, priority: u8) -> bool {
        if !self.current_worker_owns_tasks() {
            return false;
        }
        // Fast path: O(1) push to LocalQueue VecDeque.
        if LocalQueue::schedule_local(task) {
            return true;
        }
        // Slow path: O(log n) push to PriorityScheduler BinaryHeap.
        CURRENT_LOCAL.with(|cell| {
            if let Some(local) = cell.borrow().as_ref() {
                local.lock().schedule(task, priority);
                return true;
            }
            false
        })
    }

    #[inline]
    fn initial_local_scheduler_capacity(worker_count: usize) -> usize {
        let workers = worker_count.max(1);
        let per_worker = LOCAL_SCHEDULER_BURST_BUDGET.div_ceil(workers);
        per_worker.clamp(LOCAL_SCHEDULER_MIN_CAPACITY, LOCAL_SCHEDULER_MAX_CAPACITY)
    }

    /// Creates a new 3-lane scheduler with the given number of workers.
    ///
    /// br-asupersync-niczb3: `worker_count` MUST be `>= 1`. The
    /// infallible constructors clamp `0` to `1` internally — see
    /// the underlying `new_with_options_and_task_table` — but
    /// callers that want explicit failure on a misconfigured
    /// zero-worker count should prefer
    /// [`try_new_with_options_and_task_table`](Self::try_new_with_options_and_task_table)
    /// or [`try_new`](Self::try_new) which return
    /// `Err(ErrorKind::ConfigError)` instead of clamping. A
    /// zero-worker scheduler can never dispatch any task; pre-fix
    /// the silent clamp existed only to clamp `cancel_streak_limit`,
    /// and `worker_count == 0` produced an empty `workers` Vec that
    /// silently hung `block_on` forever.
    pub fn new(worker_count: usize, state: &Arc<ContendedMutex<RuntimeState>>) -> Self {
        Self::new_with_options(worker_count, state, DEFAULT_CANCEL_STREAK_LIMIT, false, 32)
    }

    /// br-asupersync-niczb3: fallible variant of [`Self::new`] that
    /// rejects `worker_count == 0` with `ErrorKind::ConfigError`
    /// instead of silently clamping.
    pub fn try_new(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
    ) -> Result<Self, crate::error::Error> {
        Self::try_new_with_options_and_task_table(
            worker_count,
            state,
            None,
            DEFAULT_CANCEL_STREAK_LIMIT,
            false,
            32,
        )
    }

    /// Creates a new 3-lane scheduler with a configurable cancel streak limit.
    pub fn new_with_cancel_limit(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
        cancel_streak_limit: usize,
    ) -> Self {
        Self::new_with_options(worker_count, state, cancel_streak_limit, false, 32)
    }

    /// Creates a new 3-lane scheduler with full configuration options.
    ///
    /// When `enable_governor` is true, each worker maintains a
    /// [`LyapunovGovernor`] that periodically snapshots runtime state and
    /// produces scheduling suggestions. When false, behavior is identical
    /// to the ungoverned baseline.
    pub fn new_with_options(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
        cancel_streak_limit: usize,
        enable_governor: bool,
        governor_interval: u32,
    ) -> Self {
        Self::new_with_options_and_task_table(
            worker_count,
            state,
            None,
            cancel_streak_limit,
            enable_governor,
            governor_interval,
        )
    }

    /// Creates a new 3-lane scheduler with full configuration and a sharded task table.
    ///
    /// When `task_table` is `Some`, hot-path operations (task record lookups,
    /// future storage/retrieval, LocalQueue push/pop) lock only the task table
    /// instead of the full RuntimeState. Cross-cutting operations
    /// (`task_completed`, `drain_ready_async_finalizers`) still use RuntimeState.
    /// This constructor is currently a direct integration seam used by tests
    /// and fuzzing; `RuntimeBuilder` still gates the sharded state shape.
    /// Mailbox admission (Send and owner-pinned local lanes) mints newly
    /// admitted records, their `Cx` wiring, and their stored futures directly
    /// into this external table
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2), taken under
    /// the unified state lock in the canonical B → A order. Async-finalizer
    /// tasks scheduled by this scheduler's own completion and
    /// `schedule_ready_finalizers` paths mint into the external table the
    /// same way, so every task this scheduler injects into its own lanes is
    /// resolvable by its workers. Direct `create_task` callers and the
    /// legacy builder spawn fallback still mint into the embedded table;
    /// dispatching those embedded-minted task ids through an external-table
    /// scheduler remains outside this seam's contract until the sharded
    /// construction work converts them (B09/B10 in the E1.1 inventory).
    ///
    /// br-asupersync-niczb3: `worker_count == 0` is silently clamped
    /// to `1` here so existing infallible callers do not regress.
    /// New callers that want strict validation should use
    /// [`try_new_with_options_and_task_table`](Self::try_new_with_options_and_task_table)
    /// which returns `Err(ErrorKind::ConfigError)` for the same
    /// input.
    pub fn new_with_options_and_task_table(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
        task_table: Option<Arc<ContendedMutex<TaskTable>>>,
        cancel_streak_limit: usize,
        enable_governor: bool,
        governor_interval: u32,
    ) -> Self {
        // E1.2 T01/T02: extract the E/D handle bundle in one brief
        // acquisition, build the scheduler without touching the state mutex,
        // then install the parked-worker notifier. Behavior-identical to the
        // previous constructor-internal acquisitions: the readiness flag is
        // the same state-owned Arc, and worker threads cannot be running
        // before this constructor returns, so installing the coordinator
        // after construction cannot lose a wake (pre-install enqueues leave
        // the readiness flag set, which workers check before parking).
        let handles = SchedulerConstructionHandles::extract_from_unified(state);
        let scheduler = Self::new_with_options_task_table_and_handles(
            worker_count,
            state,
            task_table,
            handles,
            cancel_streak_limit,
            enable_governor,
            governor_interval,
        );
        scheduler.install_pending_cancel_dispatch_coordinator(state);
        scheduler
    }

    /// Returns the external dispatch task table, if this scheduler runs
    /// against one (E1.2 subsystem 3d).
    ///
    /// Runtime-level surfaces that create or count tasks (legacy spawn
    /// fallback, liveness/diagnostic reads) consult this so their task
    /// operations target the table worker dispatch resolves against.
    #[must_use]
    pub(crate) fn dispatch_task_table(&self) -> Option<Arc<ContendedMutex<TaskTable>>> {
        self.task_table.clone()
    }

    /// Creates a scheduler that dispatches against `ShardedState`'s shard-A
    /// task table (E1.2 subsystem 3c,
    /// br-asupersync-sched-hot-path-perf-bt4y5f.2.2).
    ///
    /// The external-table seam receives an alias of shard A
    /// ([`crate::runtime::sharded_state::ShardedState::task_shard_handle`]),
    /// so every seam landed in E1.2 subsystems 1-3b — mailbox-admission
    /// minting, finalizer minting, the zero-acquisition construction
    /// handles, and the ordered completion backing — operates directly on
    /// shard A. Construction acquires no shard lock (A/B/C): the E/D handles
    /// come from shard E's lock-free accessors, and the single brief unified
    /// acquisition is the T02 deferred-cancel residual. The unified `state`
    /// remains the region/obligation lifecycle owner (B/C) until the
    /// remaining E1.2 rows convert it.
    pub fn new_with_sharded_state(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
        shards: &crate::runtime::sharded_state::ShardedState,
        cancel_streak_limit: usize,
        enable_governor: bool,
        governor_interval: u32,
    ) -> Self {
        let handles = SchedulerConstructionHandles::extract_from_sharded(shards, state);
        let scheduler = Self::new_with_options_task_table_and_handles(
            worker_count,
            state,
            Some(shards.task_shard_handle()),
            handles,
            cancel_streak_limit,
            enable_governor,
            governor_interval,
        );
        scheduler.install_pending_cancel_dispatch_coordinator(state);
        scheduler
    }

    /// Zero-acquisition core constructor taking pre-extracted E/D handles
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2, rows T01/T02).
    ///
    /// This constructor performs **no `RuntimeState` mutex acquisitions**:
    /// the `state` Arc is only cloned into workers for their runtime-table
    /// fallback paths. That makes construction safe while a caller holds the
    /// state lock, and it is the construction shape a `ShardedState`-backed
    /// scheduler needs (E/D live as lock-free handles there).
    ///
    /// # Caller contract (liveness)
    ///
    /// The caller MUST call
    /// [`install_pending_cancel_dispatch_coordinator`](Self::install_pending_cancel_dispatch_coordinator)
    /// **before worker threads start parking**. This installs both the weak
    /// coordinator target and the owning state mutex's post-unlock hook.
    /// Without that hook, a deferred cancel batch would publish readiness
    /// without waking a parked worker, a blocked reactor, or a host pump.
    /// The convenience constructors perform both parts automatically.
    #[allow(clippy::too_many_lines)]
    pub fn new_with_options_task_table_and_handles(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
        task_table: Option<Arc<ContendedMutex<TaskTable>>>,
        handles: SchedulerConstructionHandles,
        cancel_streak_limit: usize,
        enable_governor: bool,
        governor_interval: u32,
    ) -> Self {
        // br-asupersync-niczb3: clamp worker_count >= 1 so the
        // infallible path can never silently produce a zero-worker
        // scheduler that hangs block_on. Callers that want strict
        // rejection of zero use try_new_with_options_and_task_table.
        let worker_count = worker_count.max(1);
        let cancel_streak_limit = cancel_streak_limit.max(1);
        let browser_ready_handoff_limit = DEFAULT_BROWSER_READY_HANDOFF_LIMIT;
        let governor_interval = governor_interval.max(1);
        let steal_batch_size = DEFAULT_STEAL_BATCH_SIZE;
        let enable_parking = DEFAULT_ENABLE_PARKING;
        let global = Arc::new(GlobalInjector::new());
        let scheduler_evidence = None;
        #[cfg(feature = "full-runtime")]
        let schedule_capture = Arc::new(OnceLock::new());
        let lifecycle_observer = Arc::new(OnceLock::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut workers = SmallVec::<[ThreeLaneWorker; 16]>::with_capacity(worker_count);
        let mut preemption_fairness_snapshots = SmallVec::<
            [Arc<RwLock<PreemptionFairnessCertificate>>; 16],
        >::with_capacity(worker_count);
        let mut parkers = SmallVec::<[Parker; 16]>::with_capacity(worker_count);
        let mut local_schedulers: Vec<Arc<Mutex<PriorityScheduler>>> =
            Vec::with_capacity(worker_count);
        let mut local_ready = SmallVec::<[Arc<LocalReadyQueue>; 16]>::with_capacity(worker_count);
        let local_scheduler_capacity = Self::initial_local_scheduler_capacity(worker_count);

        // E/D handles arrive pre-extracted (T01): no state acquisition here.
        let SchedulerConstructionHandles {
            io_driver,
            timer_driver,
            pending_cancel_dispatch_ready,
        } = handles;

        // Followers leave shared timer deadlines to the reactor leader. A
        // timer published after that leader selected its timeout must wake the
        // reactor so the deadline is recomputed before it can oversleep.
        if let (Some(io), Some(timer)) = (&io_driver, &timer_driver) {
            timer.register_deadline_reactor(io.downgrade_reactor());
        }

        // Create local schedulers first so we can share references for stealing
        for _ in 0..worker_count {
            local_schedulers.push(Arc::new(Mutex::new(PriorityScheduler::with_capacity(
                local_scheduler_capacity,
            ))));
        }
        // Create non-stealable local queues for !Send tasks
        for _ in 0..worker_count {
            local_ready.push(Arc::new(local_ready_queue(VecDeque::with_capacity(32))));
        }

        // Create parkers first
        for _ in 0..worker_count {
            parkers.push(Parker::new());
        }
        let coordinator = Arc::new(WorkerCoordinator::new(parkers.clone(), io_driver.clone()));
        // T02: the coordinator install into the deferred-cancel minting state
        // is now the caller's explicit post-construction step
        // (`install_pending_cancel_dispatch_coordinator`); the readiness flag
        // arrived in the extracted handle bundle above.

        // Create fast queues (O(1) VecDeque) for ready-lane fast path.
        // When a sharded TaskTable is available, back the queues directly
        // against it so push/pop/steal avoid the full RuntimeState lock.
        let fast_queues: Vec<LocalQueue> = (0..worker_count)
            .map(|_| {
                task_table.as_ref().map_or_else(
                    || LocalQueue::new(Arc::clone(state)),
                    |tt| LocalQueue::new_with_task_table(Arc::clone(tt)),
                )
            })
            .collect();
        let fast_queue_lengths = fast_queues.iter().map(LocalQueue::len_counter).collect();

        // One process-unique local-store key per runtime, shared by all its
        // workers (GH#58, asupersync-1fyc8f).
        let local_store_key = crate::runtime::local::allocate_local_store_key();

        // Create workers with references to all other workers' schedulers
        for id in 0..worker_count {
            let parker = parkers[id].clone();
            let preemption_fairness_snapshot = Arc::new(RwLock::new(
                PreemptionFairnessCertificate::initial(cancel_streak_limit),
            ));
            preemption_fairness_snapshots.push(Arc::clone(&preemption_fairness_snapshot));

            // Stealers: all other workers' local schedulers (excluding self)
            let stealers: SmallVec<[Arc<Mutex<PriorityScheduler>>; 16]> = local_schedulers
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != id)
                .map(|(_, sched)| Arc::clone(sched))
                .collect();
            let heap_stealer_locality: SmallVec<[StealerLocality; 16]> = (0..stealers.len())
                .map(|_| StealerLocality::SameCohort)
                .collect();

            // Fast stealers: O(1) steal from other workers' LocalQueues
            let fast_stealers: SmallVec<[local_queue::Stealer; 16]> = fast_queues
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != id)
                .map(|(_, q)| q.stealer())
                .collect();
            let fast_stealer_locality: SmallVec<[StealerLocality; 16]> = (0..fast_stealers.len())
                .map(|_| StealerLocality::SameCohort)
                .collect();

            workers.push(ThreeLaneWorker {
                id,
                #[cfg(feature = "full-runtime")]
                schedule_capture: Arc::clone(&schedule_capture),
                lifecycle_observer: Arc::clone(&lifecycle_observer),
                local_store_key,
                local: Arc::clone(&local_schedulers[id]),
                stealers,
                preferred_heap_stealer_count: worker_count.saturating_sub(1),
                heap_stealer_locality,
                fast_queue: fast_queues[id].clone(),
                global_ready_buffer: Vec::with_capacity(steal_batch_size),
                fast_stealers,
                preferred_fast_stealer_count: worker_count.saturating_sub(1),
                fast_stealer_locality,
                local_ready: Arc::clone(&local_ready[id]),
                all_local_ready: local_ready.clone(),
                all_local_schedulers: local_schedulers.iter().cloned().collect(),
                global: Arc::clone(&global),
                state: Arc::clone(state),
                pending_cancel_dispatch_ready: Arc::clone(&pending_cancel_dispatch_ready),
                task_table: task_table.clone(),
                parker,
                coordinator: Arc::clone(&coordinator),
                spawn_mailbox: None,
                obligation_mailbox: None,
                rng: DetRng::new(id as u64),
                shutdown: Arc::clone(&shutdown),
                io_driver: io_driver.clone(),
                timer_driver: timer_driver.clone(),
                steal_buffer: Vec::new(),
                stranded_local_tasks: std::collections::BTreeSet::new(),
                scheduler_ticks: SchedulerTicks::default(),
                steal_batch_size,
                enable_parking,
                empty_backoff: 0,
                busy_turns_since_io: 0,
                cancel_streak: 0,
                owed_after_streak: 0,
                ready_dispatch_streak: 0,
                browser_ready_handoff_limit,
                cancel_streak_limit,
                governor: if enable_governor {
                    Some(LyapunovGovernor::with_defaults())
                } else {
                    None
                },
                cached_suggestion: SchedulingSuggestion::NoPreference,
                // Prime the counter so the very first governor consultation
                // snapshots live state instead of replaying the default
                // `NoPreference` cache for `governor_interval - 1` steps.
                steps_since_snapshot: governor_interval.saturating_sub(1),
                governor_interval,
                preemption_metrics: PreemptionMetrics {
                    adaptive_current_limit: cancel_streak_limit,
                    adaptive_e_value: 1.0,
                    ..PreemptionMetrics::default()
                },
                preemption_fairness_snapshot,
                last_published_preemption_dispatches: 0,
                #[cfg(feature = "full-runtime")]
                evidence_sink: None,
                #[cfg(feature = "full-runtime")]
                decision_contract: if enable_governor {
                    Some(super::decision_contract::SchedulerDecisionContract::new())
                } else {
                    None
                },
                #[cfg(feature = "full-runtime")]
                decision_posterior: if enable_governor {
                    Some(franken_decision::Posterior::uniform(
                        super::decision_contract::state::COUNT,
                    ))
                } else {
                    None
                },
                adaptive_cancel_policy: None,
                spectral_monitor: if enable_governor {
                    Some(SpectralHealthMonitor::new(SpectralThresholds::default()))
                } else {
                    None
                },
                drain_certificate: if enable_governor {
                    Some(ProgressCertificate::with_defaults())
                } else {
                    None
                },
                decision_sequence: 0,
                fairness_monitor: Mutex::new(FairnessMonitor::new(FairnessConfig {
                    enable_per_task_tracking: SCHEDULER_VERIFICATION_DEFAULT,
                    ..FairnessConfig::default()
                })),
                invariant_monitor: Mutex::new(
                    super::invariant_monitor::SchedulerInvariantMonitor::new(
                        super::invariant_monitor::InvariantConfig {
                            enable_verification: SCHEDULER_VERIFICATION_DEFAULT,
                            ..super::invariant_monitor::InvariantConfig::default()
                        },
                    ),
                ),
                scheduler_verification: SCHEDULER_VERIFICATION_DEFAULT,
                fast_queue_dispatch_streak: 0,
                lifo_streak: 0,
                lifo_enabled: false,
                fast_queue_fairness_limit: 4, // Allow max 4 consecutive stolen work dispatches
                timed_dispatch_streak: 0,
                timed_fairness_limit: 6, // Allow max 6 consecutive EDF dispatches before FIFO fairness
                adaptive_batch_profile: None,
                adaptive_batch_state: AdaptiveBatchRuntimeState::default(),
                steal_locality_counters: StealLocalityCounters::default(),
                scheduler_evidence: scheduler_evidence.clone(),
                hot_scratch: WorkerHotScratch::new(),
            });
        }

        Self {
            global,
            #[cfg(feature = "full-runtime")]
            schedule_capture,
            lifecycle_observer,
            local_schedulers,
            local_ready,
            fast_queue_lengths,
            parkers,
            workers,
            preemption_fairness_snapshots,
            shutdown,
            coordinator,
            spawn_mailbox: None,
            timer_driver,
            state: Arc::clone(state),
            local_store_key,
            task_table,
            browser_ready_handoff_limit,
            steal_batch_size,
            enable_parking,
            global_queue_limit: 0,
            scheduler_evidence,
            placement_mode: SchedulerPlacementMode::default(),
            worker_cohort_map: None,
            cohort_count: 1,
        }
    }

    /// br-asupersync-niczb3: fallible variant of
    /// [`new_with_options_and_task_table`](Self::new_with_options_and_task_table)
    /// that rejects `worker_count == 0` with
    /// `ErrorKind::ConfigError` instead of silently clamping to
    /// `1`. Returns `Ok(Self)` for any valid `worker_count >= 1`,
    /// and propagates the same clamp-to-`>=1` rule for
    /// `cancel_streak_limit` and `governor_interval` (those clamps
    /// stay infallible because their default values fall in the
    /// valid range — only an EXPLICITLY-supplied `0` for
    /// `cancel_streak_limit` could be questionable, and the existing
    /// behaviour treats `0` as "fall back to `1`" which is sane).
    ///
    /// New callers that want strict validation against
    /// misconfigured worker counts should prefer this constructor
    /// over the infallible variants. RuntimeBuilder's eventual
    /// migration target is to surface ConfigError through its own
    /// build error path so a typo in `workers = 0` (config file)
    /// produces a clear builder error rather than a silent clamp.
    ///
    /// # Errors
    ///
    /// Returns `ErrorKind::ConfigError` when `worker_count == 0`.
    pub fn try_new_with_options_and_task_table(
        worker_count: usize,
        state: &Arc<ContendedMutex<RuntimeState>>,
        task_table: Option<Arc<ContendedMutex<TaskTable>>>,
        cancel_streak_limit: usize,
        enable_governor: bool,
        governor_interval: u32,
    ) -> Result<Self, crate::error::Error> {
        if worker_count == 0 {
            return Err(
                crate::error::Error::new(crate::error::ErrorKind::ConfigError).with_message(
                    "ThreeLaneScheduler requires worker_count >= 1; \
                 a zero-worker scheduler cannot dispatch any task and \
                 silently hangs block_on. Use try_new_with_options_and_task_table \
                 to surface this as ConfigError; the infallible \
                 constructors clamp to 1 instead.",
                ),
            );
        }
        Ok(Self::new_with_options_and_task_table(
            worker_count,
            state,
            task_table,
            cancel_streak_limit,
            enable_governor,
            governor_interval,
        ))
    }

    /// Installs this scheduler's deferred-cancellation target and the owning
    /// state mutex's post-unlock notification hook. Wakes reach parked workers,
    /// the reactor, and an embedding host without running beneath RuntimeState
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2, row T02).
    ///
    /// Must run before worker threads start parking when the scheduler was
    /// built through
    /// [`new_with_options_task_table_and_handles`](Self::new_with_options_task_table_and_handles);
    /// the convenience constructors call it automatically. Idempotent:
    /// re-installing replaces the stored `Weak` with an equivalent one.
    ///
    /// T02 residual (deliberately bounded): the deferred-dispatch queue and
    /// its readiness flag remain owned by `RuntimeState`. Moving that queue
    /// into scheduler-owned control state — so a sharded runtime does not
    /// route cancel batches through a unified table object — is part of the
    /// remaining sharded-backing conversion, not this seam.
    pub fn install_pending_cancel_dispatch_coordinator(
        &self,
        state: &Arc<ContendedMutex<RuntimeState>>,
    ) {
        let (signal, heap_retirements, prepared_retirement_ready) = {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_pending_cancel_dispatch_coordinator(&self.coordinator);
            (
                guard.pending_cancel_dispatch_wake_handle(),
                guard.heap_retirement_mailbox(),
                guard.prepared_cleanup_retirement_ready_handle(),
            )
        };
        // This existing post-construction seam may acquire state. Preserve the
        // public handle bundle and the constructor's zero-acquisition contract.
        heap_retirements.install_coordinator(&self.coordinator);
        let _ = self
            .coordinator
            .heap_retirements
            .set(Arc::clone(&heap_retirements));
        if !heap_retirements.is_empty() {
            Self::contain_publication_effect(|| self.coordinator.wake_one());
        }
        let _ = self
            .coordinator
            .prepared_cleanup_retirement_ready
            .set(prepared_retirement_ready);
        let hook_signal = Arc::clone(&signal);
        state.install_post_unlock_hook(Arc::new(move || hook_signal.dispatch()));
        // A manual state owner may have queued cancellation or prepared cleanup
        // before the first scheduler was installed. Deliver that signal too.
        signal.dispatch();
    }

    /// Sets the maximum number of ready tasks to steal in one batch.
    ///
    /// Values less than 1 are clamped to 1 to preserve progress guarantees.
    pub fn set_steal_batch_size(&mut self, size: usize) {
        let size = size.max(1);
        self.steal_batch_size = size;
        for worker in &mut self.workers {
            worker.steal_batch_size = size;
            if worker.steal_buffer.capacity() < size {
                worker
                    .steal_buffer
                    .reserve(size - worker.steal_buffer.capacity());
            }
            if worker.global_ready_buffer.capacity() < size {
                worker
                    .global_ready_buffer
                    .reserve(size - worker.global_ready_buffer.capacity());
            }
            worker.reset_adaptive_batch_state();
        }
    }

    /// Installs or removes the adaptive ready-batch sizing profile.
    pub fn set_adaptive_batch_profile(&mut self, profile: Option<AdaptiveBatchSizingProfile>) {
        for worker in &mut self.workers {
            worker.adaptive_batch_profile = profile;
            worker.reset_adaptive_batch_state();
            worker.preemption_metrics.adaptive_batch_scale_up_events = 0;
            worker.preemption_metrics.adaptive_batch_cancel_floor_hits = 0;
            worker.preemption_metrics.adaptive_batch_cooldown_holds = 0;
            worker.preemption_metrics.adaptive_batch_max_selected = worker.fixed_ready_batch_size();
        }
    }

    /// Test and smoke-contract alias for adaptive ready-batch sizing.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-internals"))]
    pub fn set_adaptive_batch_profile_for_test(
        &mut self,
        profile: Option<AdaptiveBatchSizingProfile>,
    ) {
        self.set_adaptive_batch_profile(profile);
    }

    /// Seeds ready-combiner contention counters for deterministic adaptive-batch tests.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-internals"))]
    pub fn seed_ready_combiner_pressure_for_test(
        &self,
        max_in_flight: usize,
        combiner_claim_failures: usize,
    ) {
        self.global
            .seed_ready_combiner_pressure_for_test(max_in_flight, combiner_claim_failures);
    }

    fn ordered_steal_peers(
        worker_id: usize,
        worker_to_cohort: &[usize],
        mode: SchedulerPlacementMode,
    ) -> Vec<usize> {
        let worker_count = worker_to_cohort.len();
        let my_cohort = worker_to_cohort[worker_id];
        let mut peers = (0..worker_count)
            .filter(|&peer_id| peer_id != worker_id)
            .collect::<Vec<_>>();

        match mode {
            SchedulerPlacementMode::LocalityFirst => {
                peers.sort_by_key(|&peer_id| (worker_to_cohort[peer_id] != my_cohort, peer_id));
            }
            SchedulerPlacementMode::LatencyFirst => {
                peers.sort_by_key(|&peer_id| {
                    (
                        worker_to_cohort[peer_id] != my_cohort,
                        Self::worker_slot_distance(worker_id, peer_id, worker_count),
                        peer_id,
                    )
                });
            }
            SchedulerPlacementMode::ThroughputFirst => {
                peers.sort_unstable();
            }
        }

        peers
    }

    #[inline]
    fn preferred_stealer_count(
        mode: SchedulerPlacementMode,
        my_cohort: usize,
        worker_to_cohort: &[usize],
        ordered_peers: &[usize],
    ) -> usize {
        if matches!(mode, SchedulerPlacementMode::ThroughputFirst) {
            return ordered_peers.len();
        }
        ordered_peers
            .iter()
            .take_while(|&&peer_id| worker_to_cohort[peer_id] == my_cohort)
            .count()
    }

    #[inline]
    fn worker_slot_distance(lhs: usize, rhs: usize, worker_count: usize) -> usize {
        let forward = if rhs >= lhs {
            rhs - lhs
        } else {
            worker_count - (lhs - rhs)
        };
        forward.min(worker_count.saturating_sub(forward))
    }

    /// Applies an explicit worker-to-cohort map for locality-aware stealing.
    ///
    /// The active [`SchedulerPlacementMode`] determines whether same-cohort
    /// peers are preferred first or all peers share one randomized steal set.
    pub fn set_worker_cohort_map(
        &mut self,
        worker_to_cohort: &[usize],
    ) -> Result<(), crate::error::Error> {
        let worker_count = self.workers.len();
        if worker_count == 0 {
            return Err(
                crate::error::Error::new(crate::error::ErrorKind::ConfigError)
                    .with_message("worker cohort map requires at least one worker"),
            );
        }
        if worker_to_cohort.len() != worker_count {
            return Err(
                crate::error::Error::new(crate::error::ErrorKind::ConfigError)
                    .with_message("worker cohort map length must match worker_threads".to_string()),
            );
        }

        self.rebuild_worker_stealers(worker_to_cohort);
        self.worker_cohort_map = Some(worker_to_cohort.to_vec());
        self.cohort_count = worker_to_cohort
            .iter()
            .copied()
            .max()
            .map_or(1, |max_cohort| max_cohort.saturating_add(1));

        Ok(())
    }

    /// Sets the scheduler placement mode and rebuilds cohort steal order.
    pub fn set_scheduler_placement_mode(&mut self, mode: SchedulerPlacementMode) {
        self.placement_mode = mode;
        if let Some(worker_to_cohort) = self.worker_cohort_map.clone() {
            self.rebuild_worker_stealers(&worker_to_cohort);
        }
    }

    /// Returns the active scheduler placement mode.
    #[must_use]
    pub const fn scheduler_placement_mode(&self) -> SchedulerPlacementMode {
        self.placement_mode
    }

    fn rebuild_worker_stealers(&mut self, worker_to_cohort: &[usize]) {
        let worker_count = self.workers.len();
        let fast_queues: Vec<_> = self
            .workers
            .iter()
            .map(|worker| worker.fast_queue.clone())
            .collect();
        let local_schedulers = self.local_schedulers.clone();

        for (worker_id, worker) in self.workers.iter_mut().enumerate() {
            let my_cohort = worker_to_cohort[worker_id];
            let ordered_peers =
                Self::ordered_steal_peers(worker_id, worker_to_cohort, self.placement_mode);
            let preferred_count = Self::preferred_stealer_count(
                self.placement_mode,
                my_cohort,
                worker_to_cohort,
                &ordered_peers,
            );

            let mut fast_stealers = SmallVec::<[local_queue::Stealer; 16]>::new();
            let mut fast_stealer_locality = SmallVec::<[StealerLocality; 16]>::new();
            let mut heap_stealers = SmallVec::<[Arc<Mutex<PriorityScheduler>>; 16]>::new();
            let mut heap_stealer_locality = SmallVec::<[StealerLocality; 16]>::new();

            for peer_id in ordered_peers {
                let locality =
                    StealerLocality::from_same_cohort(worker_to_cohort[peer_id] == my_cohort);
                fast_stealers.push(fast_queues[peer_id].stealer());
                fast_stealer_locality.push(locality);
                heap_stealers.push(Arc::clone(&local_schedulers[peer_id]));
                heap_stealer_locality.push(locality);
            }

            debug_assert_eq!(fast_stealers.len(), worker_count.saturating_sub(1));
            debug_assert_eq!(heap_stealers.len(), worker_count.saturating_sub(1));

            worker.fast_stealers = fast_stealers;
            worker.preferred_fast_stealer_count = preferred_count;
            worker.fast_stealer_locality = fast_stealer_locality;
            worker.stealers = heap_stealers;
            worker.preferred_heap_stealer_count = preferred_count;
            worker.heap_stealer_locality = heap_stealer_locality;
            worker.steal_locality_counters = StealLocalityCounters::default();
        }
    }

    #[doc(hidden)]
    #[cfg(feature = "test-internals")]
    pub fn seed_worker_fast_ready_for_test(&mut self, worker_id: usize, task: TaskId) {
        self.workers[worker_id].fast_queue.push(task);
    }

    #[doc(hidden)]
    #[cfg(feature = "test-internals")]
    pub fn seed_worker_priority_ready_for_test(
        &mut self,
        worker_id: usize,
        task: TaskId,
        priority: u8,
    ) {
        self.workers[worker_id]
            .local
            .lock()
            .schedule(task, priority);
    }

    /// Enables or disables worker parking when idle.
    pub fn set_enable_parking(&mut self, enable: bool) {
        self.enable_parking = enable;
        for worker in &mut self.workers {
            worker.enable_parking = enable;
        }
    }

    /// Sets the browser-style ready dispatch burst handoff limit.
    ///
    /// When non-zero, workers force a one-shot handoff after `limit`
    /// consecutive ready-lane dispatches. This is intended for browser
    /// event-loop adapters that need bounded host-turn monopolization.
    pub fn set_browser_ready_handoff_limit(&mut self, limit: usize) {
        self.browser_ready_handoff_limit = limit;
        for worker in &mut self.workers {
            worker.browser_ready_handoff_limit = limit;
            if limit == 0 {
                worker.ready_dispatch_streak = 0;
            }
        }
    }

    /// Enables/disables adaptive cancel-streak selection for all workers.
    ///
    /// When enabled, each worker uses a deterministic discounted-UCB1 policy
    /// over fixed candidate streak limits and updates the selected arm at epoch
    /// boundaries.
    pub fn set_adaptive_cancel_streak(&mut self, enable: bool, epoch_steps: u32) {
        let epoch_steps = epoch_steps.max(1);
        for worker in &mut self.workers {
            if enable {
                if let Some(policy) = worker.adaptive_cancel_policy.as_mut() {
                    policy.set_epoch_steps(epoch_steps);
                } else {
                    worker.adaptive_cancel_policy =
                        Some(AdaptiveCancelStreakPolicy::new(epoch_steps));
                }
                if let Some(policy) = worker.adaptive_cancel_policy.as_ref() {
                    worker.preemption_metrics.adaptive_current_limit = policy.current_limit();
                    worker.preemption_metrics.adaptive_reward_ema = policy.reward_ema;
                    worker.preemption_metrics.adaptive_e_value = policy.e_value();
                }
            } else {
                worker.adaptive_cancel_policy = None;
                worker.preemption_metrics.adaptive_epochs = 0;
                worker.preemption_metrics.adaptive_current_limit = worker.cancel_streak_limit;
                worker.preemption_metrics.adaptive_reward_ema = 0.0;
                worker.preemption_metrics.adaptive_e_value = 1.0;
            }
            worker.publish_preemption_fairness_certificate();
        }
    }

    /// Sets the global ready queue depth limit (0 = unbounded).
    ///
    /// When the limit is non-zero and the global ready queue reaches this
    /// depth, new injections emit a trace warning. The task is still
    /// scheduled (dropping it would violate structured concurrency) but the
    /// warning signals backpressure to the caller.
    pub fn set_global_queue_limit(&mut self, limit: usize) {
        self.global_queue_limit = limit;
    }

    #[inline]
    fn record_scheduler_evidence_enqueue(&self, task: TaskId) {
        let Some(collector) = &self.scheduler_evidence else {
            return;
        };
        let timestamp_ns = crate::time::wall_now().as_nanos();
        collector.lock().record_task_enqueue(task, timestamp_ns);
    }

    /// Scheduler publication diagnostics and notifiers are observer boundaries.
    /// Once a lane is physically visible, neither a hostile tracing subscriber
    /// nor a fallible wake hook may unwind past the caller and strand the spawn
    /// observer that must run next.
    #[inline]
    fn contain_publication_effect(effect: impl FnOnce()) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(effect)) {
            std::mem::forget(payload);
        }
    }

    #[inline]
    fn finish_global_ready_publication(
        &self,
        task: TaskId,
        priority: u8,
        ready_count_before: usize,
    ) {
        let _ = priority;
        Self::contain_publication_effect(|| self.record_scheduler_evidence_enqueue(task));
        if self.global_queue_limit > 0 && ready_count_before >= self.global_queue_limit {
            Self::contain_publication_effect(|| {
                crate::tracing_compat::warn!(
                    ?task,
                    priority,
                    limit = self.global_queue_limit,
                    current = ready_count_before,
                    "inject_ready: global ready queue at capacity, scheduling anyway"
                );
            });
        }
        Self::contain_publication_effect(|| self.wake_one());
    }

    fn scheduler_evidence_remote_steal_ratio_pct(&self) -> Option<u8> {
        let (preferred, remote) =
            self.workers
                .iter()
                .fold((0_u64, 0_u64), |(preferred, remote), worker| {
                    let counters = worker.steal_locality_counters;
                    (
                        preferred
                            .saturating_add(counters.preferred_fast_steals)
                            .saturating_add(counters.preferred_heap_steals),
                        remote
                            .saturating_add(counters.remote_fast_steals)
                            .saturating_add(counters.remote_heap_steals),
                    )
                });
        let total = preferred.saturating_add(remote);
        if total == 0 {
            return None;
        }
        let pct = remote.saturating_mul(100).saturating_add(total / 2) / total;
        Some(u8::try_from(pct.min(100)).expect("remote steal ratio should fit in u8"))
    }

    /// Enables or disables runtime scheduler evidence capture.
    ///
    /// A `sample_window` of `0` disables the collector. Any positive value
    /// installs a shared bounded collector and propagates it to all workers.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn set_scheduler_evidence_window(&mut self, sample_window: usize) {
        let collector = (sample_window > 0)
            .then(|| Arc::new(Mutex::new(SchedulerEvidenceCollector::new(sample_window))));
        self.scheduler_evidence.clone_from(&collector);
        for worker in &mut self.workers {
            worker.scheduler_evidence.clone_from(&collector);
        }
    }

    /// Builds a live scheduler evidence artifact from the current collector snapshot.
    #[must_use]
    pub fn scheduler_evidence_artifact(
        &self,
        run_label: &str,
        workload_class: SchedulerWorkloadClass,
        memory_budget_gib: usize,
    ) -> Option<SchedulerEvidenceArtifact> {
        if self.workers.is_empty() {
            return None;
        }
        let collector = self.scheduler_evidence.as_ref()?;
        let remote_steal_ratio_pct = self.scheduler_evidence_remote_steal_ratio_pct();
        let collector = collector.lock();
        let sample_window = collector.sample_window();
        let (wake_to_run_samples, queue_residency_samples, ready_backlog_samples, cancel_samples) =
            collector.sample_counts();
        let metrics = collector.snapshot_metrics(remote_steal_ratio_pct);
        drop(collector);

        let cancel_streak_limit = self
            .workers
            .first()
            .map_or(DEFAULT_CANCEL_STREAK_LIMIT, |worker| {
                worker.cancel_streak_limit
            });

        Some(SchedulerEvidenceArtifact {
            schema_version: SCHEDULER_EVIDENCE_SCHEMA_VERSION.to_string(),
            run_label: run_label.to_string(),
            workload_class,
            topology: SchedulerTopologyDescriptor {
                worker_threads: self.workers.len(),
                cohort_count: self.cohort_count.max(1),
                memory_budget_gib,
            },
            current_knobs: SchedulerKnobProfile {
                worker_threads: self.workers.len(),
                steal_batch_size: self.steal_batch_size,
                cancel_streak_limit,
                global_queue_limit: self.global_queue_limit,
                parking_enabled: self.enable_parking,
            },
            metrics,
            notes: vec![
                "runtime_capture".to_string(),
                format!("placement_mode={}", self.placement_mode.as_str()),
                format!("sample_window={sample_window}"),
                format!(
                    "sample_counts=wake_to_run:{wake_to_run_samples},queue_residency:{queue_residency_samples},ready_backlog:{ready_backlog_samples},cancel_debt:{cancel_samples}"
                ),
            ],
        })
    }

    #[doc(hidden)]
    #[cfg(any(test, feature = "test-internals"))]
    pub fn worker_mut_for_test(&mut self, worker_id: usize) -> &mut ThreeLaneWorker {
        &mut self.workers[worker_id]
    }

    /// Returns a reference to the global injector.
    #[must_use]
    pub fn global_injector(&self) -> Arc<GlobalInjector> {
        self.global.clone()
    }

    /// Installs the native embedding notification boundary without exposing
    /// the coordinator or transferring ownership of a scheduler worker.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_host_wake_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        self.coordinator.set_wake_notifier(notifier);
    }

    /// The clock [`Self::host_next_wake_after`] measures a deadline against, or
    /// zero for a runtime without a timer driver.
    pub(crate) fn host_clock_now(&self) -> Time {
        self.timer_driver
            .as_ref()
            .map_or(Time::ZERO, TimerDriverHandle::now)
    }

    /// A conservative host sleep bound after a caller-driven scheduling turn or a
    /// browser pump turn.
    /// The host must also observe its wake notifier before sleeping: this is
    /// a snapshot, not an atomic subscription to future work.
    pub(crate) fn host_next_wake_after(&self, io_pending: bool) -> Option<Duration> {
        // An idle pump can still have lifecycle work left after a bounded
        // admission/cancellation batch. None of it is necessarily represented
        // by a runnable task yet. A contended state snapshot must also keep
        // the host awake rather than blocking an embedding event loop.
        let (state_now, cleanup_pending) = {
            let state = match self.state.try_lock() {
                Ok(state) => state,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return Some(Duration::ZERO),
            };
            if state.has_deferred_cancel_dispatches()
                || state.has_pending_obligation_posts()
                || state.has_ready_async_finalizers()
                || state.has_queued_prepared_cleanup_retirements()
            {
                return Some(Duration::ZERO);
            }
            (
                state.now,
                state.has_outstanding_cancel_dispatches()
                    || state.has_prepared_cleanup_retirements(),
            )
        };
        let now = self
            .timer_driver
            .as_ref()
            .map_or(state_now, TimerDriverHandle::now);
        if self.global.has_runnable_work(now)
            || self
                .fast_queue_lengths
                .iter()
                .any(|length| length.load(Ordering::Acquire) != 0)
            || self
                .local_ready
                .iter()
                .any(|queue| !queue.lock().is_empty())
            || self
                .coordinator
                .lifo_slots
                .iter()
                .any(|slot| slot.task.load(Ordering::Acquire) != 0)
            || self
                .coordinator
                .heap_retirements
                .get()
                .is_some_and(|mailbox| !mailbox.is_empty())
            || self.spawn_mailbox.as_ref().is_some_and(|mailbox| {
                // Includes handle cancels, region commands and local-task
                // retirements as well as ordinary Send spawn requests.
                if !mailbox.is_empty() {
                    return true;
                }
                // run_pump_step restores the ambient owner on return.
                // Select this runtime's retained !Send admissions without
                // draining them or counting another nested runtime's lane.
                let _owner = crate::runtime::spawn_mailbox::ScopedLocalSpawnLaneOwner::new(
                    Arc::clone(mailbox),
                );
                !crate::runtime::spawn_mailbox::local_spawn_lane_is_empty()
            })
        {
            return Some(Duration::ZERO);
        }
        let mut deadline = self
            .timer_driver
            .as_ref()
            .and_then(TimerDriverHandle::next_deadline);
        deadline = deadline
            .into_iter()
            .chain(self.global.peek_earliest_deadline())
            .min();
        for scheduler in &self.local_schedulers {
            let mut scheduler = scheduler.lock();
            if scheduler.has_runnable_work(now) {
                return Some(Duration::ZERO);
            }
            deadline = deadline.into_iter().chain(scheduler.next_deadline()).min();
        }
        let timer_wait = deadline.map(|deadline| {
            Duration::from_nanos(deadline.as_nanos().saturating_sub(now.as_nanos()))
        });
        // No native worker is waiting in the reactor for a caller-driven
        // runtime. Keep readiness observable even when the host has no way
        // to integrate the platform poller into its own event loop.
        let io_wait = io_pending.then_some(IDLE_IO_POLL_MAX_TIMEOUT);
        let cleanup_wait = cleanup_pending.then_some(HOST_CLEANUP_RECHECK_MAX_TIMEOUT);
        timer_wait
            .into_iter()
            .chain(io_wait)
            .chain(cleanup_wait)
            .min()
    }

    /// Read-only task table access for inject/spawn methods.
    ///
    /// Uses the sharded task table when available, otherwise falls back to
    /// RuntimeState's embedded table.
    #[inline]
    fn with_task_table_ref<R, F: FnOnce(&TaskTable) -> R>(&self, f: F) -> R {
        if let Some(tt) = &self.task_table {
            let guard = tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&guard)
        } else {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&state.tasks)
        }
    }

    #[inline]
    fn clear_task_wake_state(&self, task: TaskId) {
        self.with_task_table_ref(|tt| {
            if let Some(record) = tt.task(task) {
                record.wake_state.clear();
            }
        });
    }

    /// Injects a task into the cancel lane for cross-thread wakeup.
    ///
    /// Uses `wake_state.notify()` for centralized deduplication.
    /// If the task is already scheduled, this is a no-op.
    /// If the task record doesn't exist (e.g., in tests), allows injection.
    pub fn inject_cancel(&self, task: TaskId, priority: u8) {
        let (is_local, pinned_worker) = self.with_task_table_ref(|tt| {
            tt.task(task).map_or((false, None), |record| {
                if record.is_local() {
                    record.wake_state.notify();
                }
                (record.is_local(), record.pinned_worker())
            })
        });

        if is_local {
            if let Some(worker_id) = pinned_worker {
                if let Some(local) = self.local_schedulers.get(worker_id) {
                    // LOCK ORDER: local (A) then local_ready (B) - fixes E→D→B→A→C ordering
                    // br-asupersync-3hazwm: Corrected lock ordering to prevent deadlock
                    let mut local_guard = local.lock();
                    if let Some(local_ready) = self.local_ready.get(worker_id) {
                        // br-asupersync-ayg4ot: O(1) tombstone, not O(n) scan + remove.
                        local_ready.lock().tombstone(task);
                    }
                    local_guard.move_to_cancel_lane(task, priority);
                    drop(local_guard);
                    Self::contain_publication_effect(|| {
                        self.record_scheduler_evidence_enqueue(task);
                    });
                    if let Some(parker) = self.parkers.get(worker_id) {
                        Self::contain_publication_effect(|| parker.unpark());
                    }
                    return;
                }
            }
            if self.current_worker_owns_tasks() && schedule_cancel_on_current_local(task, priority)
            {
                Self::contain_publication_effect(|| {
                    self.record_scheduler_evidence_enqueue(task);
                });
                return;
            }
            // SAFETY: Local (!Send) tasks must only be polled on their owner
            // worker. If we can't route to the correct worker, skipping cancel
            // injection may cause a hang but avoids UB from wrong-thread polling.
            self.clear_task_wake_state(task);
            debug_assert!(
                false,
                "Attempted to inject_cancel local task {task:?} without owner worker"
            );
            Self::contain_publication_effect(|| {
                error!(
                    ?task,
                    "inject_cancel: cannot route local task to owner worker, cancel skipped"
                );
            });
            return;
        }

        // Cancel is the highest-priority lane and PROMOTES a task that may
        // already be queued in a lower lane (ready/timed). Unlike ready/timed
        // injection, cancel injection is NOT gated on `wake_state.notify()`:
        // a task that is already "notified" because it sits in the ready or
        // timed lane must still be promoted into the cancel lane, otherwise a
        // cancel request issued for an already-scheduled task would be silently
        // dropped. We still call `notify()` for wake bookkeeping (it is
        // idempotent), but we always inject into the cancel lane.
        //
        // To avoid a duplicate dispatch (the same task firing from both the
        // cancel and the timed lane), we drop any pending timed entry for this
        // task. An entry in a ready queue stays, because taking it out would be
        // a search. It costs the task one more poll, and it cannot use a step
        // that a full cancel lane owes to other work: see
        // `ThreeLaneWorker::gives_step_back`. The whole sequence runs under the
        // task-table lock so the notify/inject pair stays atomic against
        // concurrent injectors.
        self.with_task_table_ref(|tt| {
            if let Some(record) = tt.task(task) {
                record.wake_state.notify();
            }
            self.global.remove_timed(task);
            self.global.inject_cancel(task, priority);
        });

        Self::contain_publication_effect(|| self.record_scheduler_evidence_enqueue(task));
        Self::contain_publication_effect(|| self.wake_one());
    }

    /// Injects a task into the timed lane for cross-thread wakeup.
    ///
    /// Uses `wake_state.notify()` for centralized deduplication.
    /// If the task is already scheduled, this is a no-op.
    /// If the task record doesn't exist (e.g., in tests), allows injection.
    pub fn inject_timed(&self, task: TaskId, deadline: Time) {
        // Atomic check-and-inject: both the wake_state check and injection happen
        // under the same task table lock to prevent TOCTOU races.
        let injected = self.with_task_table_ref(|tt| {
            match tt.task(task) {
                Some(record) => {
                    if record.wake_state.notify() {
                        // Task state allows scheduling, inject while holding lock
                        self.global.inject_timed(task, deadline);
                        true
                    } else {
                        // Task already scheduled or completed, skip injection
                        false
                    }
                }
                None => {
                    // Task record doesn't exist (e.g., in tests), allow injection
                    self.global.inject_timed(task, deadline);
                    true
                }
            }
        });

        if injected {
            self.record_scheduler_evidence_enqueue(task);
            self.wake_one();
        }
    }

    /// Injects an admitted task into the ready lane with queue-limit diagnostics.
    ///
    /// Admission policy belongs before task creation and must return an explicit
    /// rejection or backpressure result. Once `wake_state.notify()` succeeds,
    /// this path must publish the task: silently dropping it would strand its
    /// join state and any obligations it owns.
    #[inline]
    fn inject_global_ready_checked(&self, task: TaskId, priority: u8) {
        let ready_count_before = self.global.ready_count();
        self.global.inject_ready(task, priority);
        self.finish_global_ready_publication(task, priority, ready_count_before);
    }

    /// Injects a task into the ready lane for cross-thread wakeup.
    ///
    /// Uses `wake_state.notify()` for centralized deduplication.
    /// Timed tasks are promoted to ready; other scheduled tasks remain deduplicated.
    /// If the task record doesn't exist (e.g., in tests), allows injection.
    ///
    /// # Panics
    ///
    /// Panics if the task is a local (`!Send`) task. Local tasks must be
    /// scheduled via their `Waker` (which knows the owner) or `spawn` on the
    /// owner thread. Injecting them globally would allow them to be stolen
    /// by the wrong worker, causing data loss.
    pub fn inject_ready(&self, task: TaskId, priority: u8) {
        // Atomic check-and-inject: both the wake_state check and injection happen
        // under the same task table lock to prevent TOCTOU races.
        let (injected, is_local, ready_count_before) = self.with_task_table_ref(|tt| {
            match tt.task(task) {
                Some(record) => {
                    let is_local = record.is_local();
                    if is_local {
                        // Local tasks cannot be globally injected
                        (false, true, 0)
                    } else if record.wake_state.notify() || self.global.remove_timed(task) {
                        // Newly notified, or promoted from timed after a real wake.
                        let ready_count_before = self.global.ready_count();
                        self.global.inject_ready(task, priority);
                        (true, false, ready_count_before)
                    } else {
                        // Task already scheduled or completed, skip injection
                        (false, false, 0)
                    }
                }
                None => {
                    // Task record doesn't exist (e.g., in tests), allow injection
                    let ready_count_before = self.global.ready_count();
                    self.global.inject_ready(task, priority);
                    (true, false, ready_count_before)
                }
            }
        });

        // SAFETY: Local (!Send) tasks must only be polled on their owner worker.
        // Injecting globally would allow wrong-thread polling = UB.
        debug_assert!(
            !is_local,
            "Attempted to globally inject local task {task:?}. Local tasks must be scheduled on their owner thread."
        );
        if is_local {
            error!(
                ?task,
                "inject_ready: refusing to globally inject local task, scheduling skipped"
            );
            return;
        }

        if injected {
            self.finish_global_ready_publication(task, priority, ready_count_before);
            Self::contain_publication_effect(|| {
                trace!(
                    ?task,
                    priority, "inject_ready: task injected into global ready queue"
                );
            });
        } else {
            Self::contain_publication_effect(|| {
                trace!(
                    ?task,
                    priority, "inject_ready: task NOT scheduled (should_schedule=false)"
                );
            });
        }
    }

    /// Spawns a task (shorthand for inject_ready).
    ///
    /// Fast path: when called on one of this scheduler's worker threads,
    /// pushes to that worker's `LocalQueue` (O(1) VecDeque) instead of the
    /// global injector or the PriorityScheduler heap. A foreign runtime's
    /// worker-local queue is never used; those calls fall back to global
    /// injection.
    ///
    /// # Local Tasks
    ///
    /// If the task is local (`!Send`), it attempts to schedule it on the current
    /// thread if it matches the owner. If called from a non-owner thread, it
    /// attempts to route the task to the pinned worker's `local_ready` queue.
    #[inline]
    pub fn spawn(&self, task: TaskId, priority: u8) {
        self.schedule_internal(task, priority, ScheduleIntent::Spawn);
    }

    /// Wakes a task by injecting it into the ready lane.
    ///
    /// Fast path: when called on one of this scheduler's worker threads,
    /// pushes to that worker's `LocalQueue` (O(1)) or `PriorityScheduler`
    /// instead of the global injector. A foreign runtime's worker-local queue
    /// is never used. For cancel wakeups, use `inject_cancel` instead.
    ///
    /// # Local Tasks
    ///
    /// If the task is local (`!Send`), it attempts to schedule it on the current
    /// thread if it matches the owner. If called from a non-owner thread, it
    /// attempts to route the task to the pinned worker's `local_ready` queue.
    #[inline]
    pub fn wake(&self, task: TaskId, priority: u8) {
        self.schedule_internal(task, priority, ScheduleIntent::Wake);
    }

    /// Common scheduling path for `spawn` and `wake` (br-asupersync-unay5q).
    ///
    /// Body is byte-identical between the two callers; the only divergence is
    /// the diagnostic strings emitted when a `!Send` task cannot be routed
    /// (different verbs, plus the wake-path's "use Waker instead" hint).
    /// Those strings come from [`ScheduleIntent`] so a single body services
    /// both entry points — keeping the hot scheduling path in one I-cache
    /// line and removing the maintenance hazard that any future
    /// cancel-vs-spawn divergence would otherwise have to be implemented
    /// twice.
    fn schedule_internal(&self, task: TaskId, priority: u8, intent: ScheduleIntent) {
        // Dedup: check wake_state before scheduling anywhere.
        // KNOWN RACE CONDITION (TOCTOU): Same issue as injection methods - race window
        // between checking wake_state.notify() and subsequent scheduling operations.
        let (should_schedule, is_local, pinned_worker) = self.with_task_table_ref(|tt| {
            tt.task(task).map_or((true, false, None), |record| {
                (
                    record.wake_state.notify(),
                    record.is_local(),
                    record.pinned_worker(),
                )
            })
        });

        if !should_schedule {
            return;
        }

        if is_local {
            let current_worker = current_worker_id();
            let is_pinned_here = match (pinned_worker, current_worker) {
                (Some(pw), Some(cw)) => pw == cw,
                (None, Some(_)) => true,
                _ => false,
            };

            // 1. Try scheduling on current thread (fastest, no locks if TLS setup)
            // ONLY if this thread is the owner.
            if is_pinned_here && self.current_worker_owns_tasks() && schedule_local_task(task) {
                self.record_scheduler_evidence_enqueue(task);
                return;
            }

            // 2. Try routing to pinned worker (cross-thread spawn / wake).
            if let Some(worker_id) = pinned_worker {
                if let Some(queue) = self.local_ready.get(worker_id) {
                    queue.lock().push_back(task);
                    self.record_scheduler_evidence_enqueue(task);
                    self.coordinator.wake_worker(worker_id);
                    return;
                }
            }

            // 3. Failure: Cannot route local task. Diagnostic strings vary by
            //    intent (spawn vs wake) — see `ScheduleIntent` for the exact
            //    text the original split functions emitted.
            let assert_msg = intent.local_route_failure_assert(task);
            let _error_msg = intent.local_route_failure_log();
            self.clear_task_wake_state(task);
            debug_assert!(false, "{}", assert_msg);
            error!(?task, "{}", _error_msg);
            return;
        }

        // Fast path 1 & 2: Try local queue (O(1)) then local scheduler (O(log n)) via TLS.
        if self.schedule_on_current_local(task, priority) {
            self.record_scheduler_evidence_enqueue(task);
            return;
        }

        // Slow path: global injector (off worker thread).
        self.inject_global_ready_checked(task, priority);
    }

    /// Wakes one idle worker.
    #[inline]
    fn wake_one(&self) {
        self.coordinator.wake_one();
    }

    /// Wakes all idle workers.
    pub fn wake_all(&self) {
        self.coordinator.wake_all();
    }

    /// Extract workers to run them in threads.
    /// Attaches the spawn mailbox to this scheduler and all not-yet-taken
    /// workers (br-asupersync-dx-core-api-v2-u1z5hn.1.3). Call before
    /// [`Self::take_workers`].
    pub fn attach_spawn_mailbox(
        &mut self,
        mailbox: Arc<crate::runtime::spawn_mailbox::SpawnMailbox>,
    ) {
        for worker in &mut self.workers {
            worker.spawn_mailbox = Some(Arc::clone(&mailbox));
        }
        self.spawn_mailbox = Some(mailbox);
    }

    /// Gives every worker the runtime's obligation-post mailbox so an idle
    /// dispatch checks it with one atomic load instead of locking
    /// RuntimeState (br-asupersync-issue65-criticisms-kpmoy5.1.2). Workers
    /// without it keep the locked check.
    pub fn attach_obligation_mailbox(
        &mut self,
        mailbox: &Arc<crate::runtime::obligation_mailbox::ObligationMailbox>,
    ) {
        for worker in &mut self.workers {
            worker.obligation_mailbox = Some(Arc::clone(mailbox));
        }
    }

    /// Wakes one worker after a producer enqueued a spawn request, closing
    /// the lost-wakeup race against a fully parked fleet (enqueue happens
    /// outside the scheduler, so park-side rechecks alone cannot see it).
    pub fn notify_spawn_enqueued(&self) {
        self.coordinator.wake_one();
    }

    /// Returns a detachable notifier equivalent to
    /// [`Self::notify_spawn_enqueued`], for storage inside the producer-side
    /// spawn gateway (br-asupersync-hwjqyo / A2.2).
    #[must_use]
    pub fn spawn_enqueued_notifier(&self) -> Arc<dyn Fn() + Send + Sync> {
        let coordinator = Arc::clone(&self.coordinator);
        Arc::new(move || coordinator.wake_one())
    }

    /// Returns the notifier the obligation gateway calls after each post.
    /// Call before [`Self::take_workers`].
    ///
    /// A post made inside the dispatch loop of one of this scheduler's
    /// workers wakes nobody: that worker applies obligation posts on its next
    /// dispatch and does not park or block in the reactor while any remain.
    /// mpsc reserve + send and `Semaphore::acquire` post twice per operation,
    /// and each wake was an unpark plus an eventfd write that got an idle
    /// worker up to take the state lock (br-asupersync-e6igie M1). A post
    /// from any other thread wakes one worker as before.
    #[must_use]
    pub(crate) fn obligation_posted_notifier(&self) -> Arc<dyn Fn() + Send + Sync> {
        let coordinator = Arc::clone(&self.coordinator);
        let worker_queues: Vec<Arc<LocalReadyQueue>> = self
            .workers
            .iter()
            .map(|worker| Arc::clone(&worker.local_ready))
            .collect();
        Arc::new(move || {
            if !thread_drives_any_local_ready(&worker_queues) {
                coordinator.wake_one();
            }
        })
    }

    pub fn take_workers(&mut self) -> Vec<ThreeLaneWorker> {
        std::mem::take(&mut self.workers).into_vec()
    }

    /// Returns the latest production-runtime fairness certificate for each worker.
    ///
    /// Entries are ordered by worker id. A busy worker publishes at least once
    /// every 64 successful dispatches; workers also publish after their final
    /// dispatch before going idle and when their run loop shuts down.
    ///
    /// Each certificate remains a worker-local dispatch-step observation. This
    /// aggregate does not prove wall-clock latency, bounded task poll duration,
    /// global priority ordering, or cross-worker fairness.
    #[must_use]
    pub fn preemption_fairness_certificates(&self) -> Vec<PreemptionFairnessCertificate> {
        self.preemption_fairness_snapshots
            .iter()
            .map(|snapshot| snapshot.read().clone())
            .collect()
    }

    /// Captures scheduler configuration, approximate lane depths, and live
    /// worker-local fairness certificates in O(workers) time and space.
    ///
    /// This works after [`Self::take_workers`]. It reads existing counters and
    /// queue sizes without visiting task records, draining work, or pruning
    /// stale entries. Each lock is released before the next is acquired;
    /// queues and certificates are independent observations, not an atomic
    /// runnable-task census or a proof of quiescence.
    #[must_use]
    pub fn scheduler_snapshot(&self) -> SchedulerSnapshot {
        let global_queues = SchedulerQueueDepths {
            cancel: self.global.cancel_count(),
            timed: self.global.timed_count(),
            ready: self.global.ready_count(),
        };
        let ready_combiner_pending = self.global.ready_combiner_snapshot().pending_len;
        let workers = self
            .local_schedulers
            .iter()
            .enumerate()
            .map(|(worker_id, scheduler)| {
                let priority_queues = {
                    let scheduler = scheduler.lock();
                    SchedulerQueueDepths {
                        cancel: scheduler.approx_cancel_len(),
                        timed: scheduler.approx_timed_len(),
                        ready: scheduler.approx_ready_len(),
                    }
                };
                let local_ready = self.local_ready[worker_id].lock().len();
                let fairness = self.preemption_fairness_snapshots[worker_id].read().clone();
                SchedulerWorkerSnapshot {
                    worker_id,
                    cohort: self
                        .worker_cohort_map
                        .as_ref()
                        .map_or(0, |map| map[worker_id]),
                    priority_queues,
                    fast_ready: self.fast_queue_lengths[worker_id].load(Ordering::Relaxed),
                    local_ready,
                    lifo_occupied: self.coordinator.lifo_slots[worker_id]
                        .task
                        .load(Ordering::Relaxed)
                        != 0,
                    fairness,
                }
            })
            .collect();
        SchedulerSnapshot {
            schema_version: SCHEDULER_SNAPSHOT_SCHEMA_V1.to_string(),
            queue_depths_approximate: true,
            atomic_snapshot: false,
            fairness_publish_interval_dispatches: PREEMPTION_FAIRNESS_PUBLISH_INTERVAL,
            worker_count: self.local_schedulers.len(),
            idle_workers: self.coordinator.idle_workers.load(Ordering::Relaxed),
            shutdown_requested: self.is_shutdown(),
            placement_mode: self.placement_mode.as_str().to_string(),
            cohort_count: self.cohort_count,
            parking_enabled: self.enable_parking,
            steal_batch_size: self.steal_batch_size,
            global_ready_queue_warning_threshold: self.global_queue_limit,
            global_queues,
            ready_combiner_pending,
            workers,
        }
    }

    /// Signals all workers to shutdown.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.wake_all();
    }

    /// Returns true if shutdown has been signaled.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    /// Shared stop signal for native infrastructure that must not retain the
    /// runtime itself, including the optional background I/O driver.
    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn shutdown_signal(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Shared shutdown flag, so a test task can hold a worker until the
    /// runtime begins stopping without retaining the runtime itself.
    #[cfg(test)]
    pub(crate) fn shutdown_signal_for_test(&self) -> Arc<AtomicBool> {
        self.shutdown_signal()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StealerLocality {
    SameCohort,
    CrossCohort,
}

impl StealerLocality {
    #[inline]
    const fn from_same_cohort(same_cohort: bool) -> Self {
        if same_cohort {
            Self::SameCohort
        } else {
            Self::CrossCohort
        }
    }

    #[inline]
    const fn is_same_cohort(self) -> bool {
        matches!(self, Self::SameCohort)
    }
}

/// Whether workers run the fairness and invariant monitors per task.
///
/// Both monitors are verification instruments: nothing in the runtime acts on
/// what they record, and their reports are read only by tests and
/// diagnostics. Recording costs two mutex acquisitions, map updates (the
/// invariant monitor allocates per new task), and a clock read on every local
/// enqueue. Worse, the fairness map is per worker while tasks migrate by
/// stealing, so entries of stolen tasks are never removed; once the map hits
/// its 10,000-entry cap, every new enqueue scans the whole map to evict.
/// They therefore run in this crate's tests and in debug builds, and stay off
/// in release builds (br-asupersync-issue65-criticisms-kpmoy5.1.6).
const SCHEDULER_VERIFICATION_DEFAULT: bool = cfg!(any(test, debug_assertions));

/// Where a worker reports each task poll: the runtime's metrics provider
/// (`MetricsProvider::scheduler_tick`, br-asupersync-x9mmxl). The provider is
/// read when the worker's loop first starts and kept only if it wants ticks,
/// so a runtime without metrics times no polls.
#[derive(Default)]
struct SchedulerTicks {
    resolved: bool,
    timing: bool,
    provider: Option<Arc<dyn crate::observability::metrics::MetricsProvider>>,
}

impl std::fmt::Debug for SchedulerTicks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchedulerTicks")
            .field("timing", &self.timing)
            .finish()
    }
}

impl SchedulerTicks {
    fn resolve(&mut self, state: &Arc<ContendedMutex<RuntimeState>>) {
        if std::mem::replace(&mut self.resolved, true) {
            return;
        }
        let provider = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .metrics_provider();
        // User code: a panicking provider gets no ticks, and the worker lives.
        let wants = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            provider.wants_scheduler_ticks()
        })) {
            Ok(wants) => wants,
            Err(payload) => {
                std::mem::forget(payload);
                false
            }
        };
        self.timing = wants;
        self.provider = Some(provider);
    }

    fn timing(&self) -> bool {
        self.timing
    }

    /// Reports one task poll and its duration, so the provider's poll-time
    /// histogram holds one sample per poll, as with the legacy worker.
    /// Callers hold no runtime lock; a panicking provider is contained like
    /// the runtime's other metrics callbacks.
    fn record(&self, nanos: u64) {
        if self.timing
            && let Some(provider) = &self.provider
            && let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                provider.scheduler_tick(1, Duration::from_nanos(nanos));
            }))
        {
            std::mem::forget(payload);
        }
    }

    /// Reports a task execution panic with the canonical "task_execution" tag.
    /// Callers hold no execution or runtime locks; a panicking provider is
    /// contained like the runtime's other metrics callbacks (asupersync-vp02m5).
    fn record_panic(&self, location: &'static str) {
        if let Some(provider) = &self.provider
            && let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                provider.record_panic(location);
            }))
        {
            std::mem::forget(payload);
        }
    }
}

/// A worker thread for the 3-lane scheduler.
#[derive(Debug)]
pub struct ThreeLaneWorker {
    /// Unique worker ID.
    pub id: WorkerId,
    /// Empty in the default configuration; no recorder or Waker adapter exists.
    #[cfg(feature = "full-runtime")]
    schedule_capture: Arc<OnceLock<Arc<ScheduleCaptureRecorder>>>,
    /// Opt-in bounded formal lifecycle observer (unset when disabled).
    lifecycle_observer: Arc<OnceLock<crate::trace::LifecycleObserverHandle>>,
    /// Process-unique key of this runtime's per-thread local-task stores
    /// (GH#58, asupersync-1fyc8f); see [`ThreeLaneScheduler::local_store_key`].
    local_store_key: usize,
    /// Local 3-lane scheduler for this worker.
    pub local: Arc<Mutex<PriorityScheduler>>,
    /// References to other workers' local schedulers for stealing.
    pub stealers: SmallVec<[Arc<Mutex<PriorityScheduler>>; 16]>,
    /// Number of heap stealers in the first randomized placement segment.
    ///
    /// Locality/latency modes use same-cohort peers for this segment;
    /// throughput mode includes every peer in one load-balancing segment.
    preferred_heap_stealer_count: usize,
    /// Locality classification matching each heap stealer slot.
    heap_stealer_locality: SmallVec<[StealerLocality; 16]>,
    /// O(1) local queue for ready tasks (work-stealing fast path).
    ///
    /// Ready tasks spawned/woken on the worker thread are pushed here
    /// (VecDeque, O(1)) instead of the PriorityScheduler (BinaryHeap,
    /// O(log n)). Stealers use FIFO ordering for cache-friendliness.
    pub fast_queue: LocalQueue,
    /// Scratch space for a batch drained from the global ready queue.
    ///
    /// When the shared ready queue is deep, the worker drains a bounded batch
    /// in one pass to avoid repeatedly contending on the injector atomics,
    /// dispatches the oldest task and moves the rest to its stealable
    /// `fast_queue`. The buffer is empty between dispatches.
    global_ready_buffer: Vec<PriorityTask>,
    /// Stealers for other workers' fast queues (O(1) steal).
    fast_stealers: SmallVec<[local_queue::Stealer; 16]>,
    /// Number of fast stealers in the first randomized placement segment.
    ///
    /// Locality/latency modes use same-cohort peers for this segment;
    /// throughput mode includes every peer in one load-balancing segment.
    preferred_fast_stealer_count: usize,
    /// Locality classification matching each fast stealer slot.
    fast_stealer_locality: SmallVec<[StealerLocality; 16]>,
    /// Non-stealable queue for local (`!Send`) tasks.
    ///
    /// Local tasks are pinned to their owner worker and must never be stolen.
    /// This queue is only drained by the owner worker during `try_ready_work()`.
    local_ready: Arc<LocalReadyQueue>,
    /// References to all workers' non-stealable local queues.
    ///
    /// Used to route local waiters to their owner worker's queue when a task
    /// completes and needs to wake a pinned waiter on a different worker.
    all_local_ready: SmallVec<[Arc<LocalReadyQueue>; 16]>,
    /// Every worker's priority scheduler, indexed by pinned worker id, for
    /// publishing deferred cancellation before any Waker callback runs.
    all_local_schedulers: SmallVec<[Arc<Mutex<PriorityScheduler>>; 16]>,
    /// Global injection queue.
    pub global: Arc<GlobalInjector>,
    /// Shared runtime state.
    pub state: Arc<ContendedMutex<RuntimeState>>,
    /// Lock-free hint for the exceptional deferred-cancellation queue.
    pending_cancel_dispatch_ready: Arc<AtomicBool>,
    /// Optional sharded task table for hot-path task operations.
    ///
    /// When present, `execute()` and scheduling helpers lock this instead
    /// of the full RuntimeState for task record access, future storage,
    /// and wake_state operations.
    pub task_table: Option<Arc<ContendedMutex<TaskTable>>>,
    /// Parking mechanism for idle workers.
    pub parker: Parker,
    /// Coordination for waking other workers.
    pub(crate) coordinator: Arc<WorkerCoordinator>,
    /// Lock-free spawn intake to drain at dispatch time (mailbox mode only).
    pub(crate) spawn_mailbox: Option<Arc<crate::runtime::spawn_mailbox::SpawnMailbox>>,
    /// Obligation-post mailbox checked lock-free before draining posts.
    pub(crate) obligation_mailbox:
        Option<Arc<crate::runtime::obligation_mailbox::ObligationMailbox>>,
    /// Deterministic RNG for stealing decisions.
    pub rng: DetRng,
    /// Shutdown signal.
    pub shutdown: Arc<AtomicBool>,
    /// I/O driver handle for polling the reactor (optional).
    pub io_driver: Option<IoDriverHandle>,
    /// Timer driver for processing timer wakeups (optional).
    pub timer_driver: Option<TimerDriverHandle>,
    /// Scratch buffer for stolen tasks (avoid per-steal allocations).
    steal_buffer: Vec<(TaskId, u8)>,
    /// Maximum number of ready tasks to steal in one batch.
    steal_batch_size: usize,
    /// Whether this worker is allowed to park when idle.
    enable_parking: bool,
    /// Persistent empty-work backoff state across idle outer-loop iterations.
    empty_backoff: u32,
    /// Scheduling turns since the last periodic reactor poll, including root pumps.
    busy_turns_since_io: usize,
    /// Number of consecutive cancel-lane dispatches.
    cancel_streak: usize,
    /// The cancel streak that reached the limit while the current dispatch step
    /// is owed to other work. 0: no step is owed.
    owed_after_streak: usize,
    /// Number of consecutive ready-lane dispatches.
    ready_dispatch_streak: usize,
    /// Browser-style ready dispatch burst limit before yielding host turn.
    ///
    /// `0` disables host-turn handoff gating.
    browser_ready_handoff_limit: usize,
    /// Maximum consecutive cancel-lane dispatches before yielding.
    ///
    /// Fairness guarantee: if timed or ready work is pending, it will be
    /// dispatched after at most `cancel_streak_limit` cancel dispatches.
    cancel_streak_limit: usize,
    /// Lyapunov governor for policy-controlled scheduling suggestions.
    ///
    /// When `Some`, the worker periodically snapshots runtime state and
    /// consults the governor for lane-ordering hints.
    governor: Option<LyapunovGovernor>,
    /// Cached scheduling suggestion from the governor.
    cached_suggestion: SchedulingSuggestion,
    /// Number of scheduling steps since last governor snapshot.
    steps_since_snapshot: u32,
    /// Steps between governor snapshots.
    governor_interval: u32,
    /// Preemption fairness metrics (cancel-lane preemption tracking).
    preemption_metrics: PreemptionMetrics,
    /// Latest fairness certificate published for production runtime accessors.
    preemption_fairness_snapshot: Arc<RwLock<PreemptionFairnessCertificate>>,
    /// Total lane dispatches included in the latest published certificate.
    last_published_preemption_dispatches: u64,
    /// Optional evidence sink for scheduler decision tracing (bd-1e2if.3).
    #[cfg(feature = "full-runtime")]
    evidence_sink: Option<Arc<dyn crate::evidence_sink::EvidenceSink>>,
    /// Decision contract for principled scheduler action selection (bd-1e2if.6).
    #[cfg(feature = "full-runtime")]
    decision_contract: Option<super::decision_contract::SchedulerDecisionContract>,
    /// Posterior maintained across governor invocations (bd-1e2if.6).
    #[cfg(feature = "full-runtime")]
    decision_posterior: Option<franken_decision::Posterior>,
    /// Optional adaptive policy for selecting the cancel streak limit.
    adaptive_cancel_policy: Option<AdaptiveCancelStreakPolicy>,
    /// Spectral monitor for topology-aware early warning and overrides.
    spectral_monitor: Option<SpectralHealthMonitor>,
    /// Auditable drain progress certificate.
    ///
    /// When the governor is active, the certificate tracks Lyapunov potential
    /// descent during drain phases and reports empirical trend, deterministic
    /// stall state, conditional range-bounded tails, and phase classification
    /// (Warmup / RapidDrain / SlowTail / Stalled / Quiescent).
    drain_certificate: Option<ProgressCertificate>,
    /// Monotone sequence for deterministic decision IDs and timestamps.
    decision_sequence: u64,
    /// Enhanced fairness monitoring for starvation and priority inversion detection.
    fairness_monitor: Mutex<FairnessMonitor>,
    /// Scheduler invariant monitor for comprehensive correctness verification.
    invariant_monitor: Mutex<super::invariant_monitor::SchedulerInvariantMonitor>,
    /// Whether the fairness and invariant monitors record per-task events
    /// ([`SCHEDULER_VERIFICATION_DEFAULT`]). When false, enqueue, steal and
    /// completion paths skip both monitor mutexes and the clock read.
    scheduler_verification: bool,
    /// Number of consecutive fast_queue (stolen work) dispatches.
    ///
    /// Tracks fairness between stolen work and local work to prevent starvation.
    /// When this counter exceeds a threshold, local work gets priority.
    fast_queue_dispatch_streak: usize,
    /// Consecutive dispatches taken from this worker's LIFO slot; bounded by
    /// [`MAX_LIFO_DISPATCHES`] (br-asupersync-issue65-criticisms-kpmoy5.1.11).
    lifo_streak: u8,
    /// Whether tasks an execution wakes may go to the LIFO slot. Only
    /// `run_loop_until` sets it: its next dispatch always follows an
    /// execution, and it empties the slot when it stops. `run_once` and other
    /// direct `execute` callers decide whether to park from queues that
    /// cannot see the slot, so they keep the ordinary path.
    lifo_enabled: bool,
    /// Maximum consecutive fast_queue dispatches before yielding to local work.
    ///
    /// Fairness guarantee: local work will be checked after at most this many
    /// consecutive stolen work dispatches.
    fast_queue_fairness_limit: usize,
    /// Number of consecutive timed-lane (EDF) dispatches.
    ///
    /// Tracks fairness between EDF and FIFO work to prevent FIFO starvation.
    /// When this counter exceeds a threshold, ready (FIFO) work gets priority.
    timed_dispatch_streak: usize,
    /// Maximum consecutive timed-lane dispatches before yielding to FIFO work.
    ///
    /// Fairness guarantee: FIFO work will be checked after at most this many
    /// consecutive EDF dispatches, ensuring 1/N quantum fairness invariant.
    timed_fairness_limit: usize,
    /// Optional adaptive profile for ready-lane batch sizing.
    adaptive_batch_profile: Option<AdaptiveBatchSizingProfile>,
    /// Runtime state for the adaptive ready-batch controller.
    adaptive_batch_state: AdaptiveBatchRuntimeState,
    /// Counters tracking preferred-vs-remote steal outcomes.
    steal_locality_counters: StealLocalityCounters,
    /// Optional shared collector for runtime scheduler evidence snapshots.
    scheduler_evidence: Option<Arc<Mutex<SchedulerEvidenceCollector>>>,
    /// Local (`!Send`) tasks woken while this worker ran on a thread other
    /// than the one holding their future (GH#58: a current-thread worker is
    /// driven by `block_on` callers). Every such wake is kept (one entry per
    /// task, never capped) until the thread that owns the task runs this
    /// worker and re-schedules it.
    stranded_local_tasks: std::collections::BTreeSet<TaskId>,
    /// Where each task poll is reported (`MetricsProvider::scheduler_tick`).
    scheduler_ticks: SchedulerTicks,
    /// Per-worker reusable pools and drain buffers (zero locks, zero `unsafe`).
    hot_scratch: WorkerHotScratch,
}

struct WorkerHotScratch {
    /// Uniquely-owned `Arc<ThreeLaneWaker>` pool reused via `Arc::get_mut`
    /// only when strong_count == 1 && weak_count == 0 (ABA-free, zero allocs).
    waker_pool: Vec<Arc<ThreeLaneWaker>>,
    /// Static idle sentinels parked inside pooled wakers so completed tasks'
    /// `TaskWakeState` and `CxCancellationState` drop to refcount 1 immediately.
    idle_wake_state: Arc<crate::record::task::TaskWakeState>,
    idle_cancellation: Arc<CxCancellationState>,
    /// Cleaned `TaskRecord`s waiting to be flushed into `TaskTable`'s pool
    /// under the next already-acquired `TaskTable` lock. Wrapped in `Mutex`
    /// only so `ThreeLaneWorker` remains `Sync`; accessed via zero-cost
    /// `Mutex::get_mut()` under `&mut self`.
    recycled_records: Mutex<Vec<crate::record::task::TaskRecord>>,
    /// Reusable drain buffer for `drain_spawn_admissions`. Wrapped in `Mutex`
    /// only so `ThreeLaneWorker` remains `Sync` (since `SpawnRequest: Send + !Sync`);
    /// accessed via zero-cost `Mutex::get_mut()` under `&mut self`.
    spawn_drain_buf: Mutex<Vec<crate::runtime::spawn_mailbox::SpawnRequest>>,
}

impl WorkerHotScratch {
    const WAKER_POOL_CAP: usize = 64;
    const RECYCLED_RECORDS_CAP: usize = 16;

    fn new() -> Self {
        Self {
            waker_pool: Vec::new(),
            idle_wake_state: Arc::new(crate::record::task::TaskWakeState::new()),
            idle_cancellation: Arc::new(CxCancellationState::new(false)),
            recycled_records: Mutex::new(Vec::new()),
            spawn_drain_buf: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    fn flush_recycled_into_table(&mut self, tt: &mut TaskTable) {
        let records = self.recycled_records.get_mut();
        for record in records.drain(..) {
            tt.recycle_detached_record(record);
        }
    }
}

impl std::fmt::Debug for WorkerHotScratch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerHotScratch")
            .field("waker_pool_len", &self.waker_pool.len())
            .finish_non_exhaustive()
    }
}

/// Worker-local counters for preferred-vs-remote steal outcomes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StealLocalityCounters {
    /// Successful same-cohort fast-queue steals.
    pub preferred_fast_steals: u64,
    /// Successful cross-cohort fast-queue steals.
    pub remote_fast_steals: u64,
    /// Successful same-cohort heap-batch steals.
    pub preferred_heap_steals: u64,
    /// Successful cross-cohort heap-batch steals.
    pub remote_heap_steals: u64,
}

#[derive(Debug)]
struct SchedulerEvidenceCollector {
    sample_window: usize,
    max_inflight: usize,
    next_sequence: u64,
    pending_enqueue: DetHashMap<TaskId, (u64, u64)>,
    pending_wake: DetHashMap<TaskId, (u64, u64)>,
    wake_order: VecDeque<(TaskId, u64)>,
    enqueue_order: VecDeque<(TaskId, u64)>,
    wake_to_run_samples_ns: VecDeque<u64>,
    queue_residency_samples_ns: VecDeque<u64>,
    ready_backlog_samples: VecDeque<usize>,
    cancel_debt_samples: VecDeque<usize>,
}

impl SchedulerEvidenceCollector {
    #[cfg(any(test, feature = "test-internals"))]
    fn new(sample_window: usize) -> Self {
        let sample_window = sample_window.max(1);
        Self {
            sample_window,
            max_inflight: sample_window
                .saturating_mul(DEFAULT_SCHEDULER_EVIDENCE_MAX_INFLIGHT_MULTIPLIER)
                .max(sample_window),
            next_sequence: 0,
            pending_enqueue: DetHashMap::default(),
            pending_wake: DetHashMap::default(),
            wake_order: VecDeque::with_capacity(sample_window),
            enqueue_order: VecDeque::with_capacity(sample_window),
            wake_to_run_samples_ns: VecDeque::with_capacity(sample_window),
            queue_residency_samples_ns: VecDeque::with_capacity(sample_window),
            ready_backlog_samples: VecDeque::with_capacity(sample_window),
            cancel_debt_samples: VecDeque::with_capacity(sample_window),
        }
    }

    fn record_task_enqueue(&mut self, task_id: TaskId, timestamp_ns: u64) {
        self.next_sequence = self.next_sequence.saturating_add(1);
        let sequence = self.next_sequence;
        self.pending_enqueue
            .insert(task_id, (timestamp_ns, sequence));
        self.enqueue_order.push_back((task_id, sequence));
        self.pending_wake.insert(task_id, (timestamp_ns, sequence));
        self.wake_order.push_back((task_id, sequence));
        self.trim_pending();
    }

    fn record_task_dispatch(
        &mut self,
        task_id: TaskId,
        dispatch_time_ns: u64,
        ready_backlog: usize,
        cancel_debt: usize,
    ) {
        let sample_window = self.sample_window;
        if let Some((enqueue_time_ns, _)) = self.pending_enqueue.remove(&task_id) {
            Self::push_u64_sample(
                &mut self.queue_residency_samples_ns,
                dispatch_time_ns.saturating_sub(enqueue_time_ns),
                sample_window,
            );
        }
        if let Some((wake_time_ns, _)) = self.pending_wake.remove(&task_id) {
            Self::push_u64_sample(
                &mut self.wake_to_run_samples_ns,
                dispatch_time_ns.saturating_sub(wake_time_ns),
                sample_window,
            );
        }
        Self::push_usize_sample(
            &mut self.ready_backlog_samples,
            ready_backlog,
            sample_window,
        );
        Self::push_usize_sample(&mut self.cancel_debt_samples, cancel_debt, sample_window);
    }

    fn sample_window(&self) -> usize {
        self.sample_window
    }

    fn sample_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.wake_to_run_samples_ns.len(),
            self.queue_residency_samples_ns.len(),
            self.ready_backlog_samples.len(),
            self.cancel_debt_samples.len(),
        )
    }

    fn snapshot_metrics(&self, remote_steal_ratio_pct: Option<u8>) -> SchedulerEvidenceMetrics {
        SchedulerEvidenceMetrics {
            wake_to_run_p50_ns: percentile_u64(&self.wake_to_run_samples_ns, 50),
            wake_to_run_p95_ns: percentile_u64(&self.wake_to_run_samples_ns, 95),
            wake_to_run_p99_ns: percentile_u64(&self.wake_to_run_samples_ns, 99),
            queue_residency_p50_ns: percentile_u64(&self.queue_residency_samples_ns, 50),
            queue_residency_p95_ns: percentile_u64(&self.queue_residency_samples_ns, 95),
            queue_residency_p99_ns: percentile_u64(&self.queue_residency_samples_ns, 99),
            ready_backlog_p95: percentile_usize(&self.ready_backlog_samples, 95),
            ready_backlog_p99: percentile_usize(&self.ready_backlog_samples, 99),
            cancel_debt_p95: percentile_usize(&self.cancel_debt_samples, 95),
            cancel_debt_p99: percentile_usize(&self.cancel_debt_samples, 99),
            remote_steal_ratio_pct,
            cross_cohort_wake_p99_ns: None,
        }
    }

    fn trim_pending(&mut self) {
        while self.pending_enqueue.len() > self.max_inflight {
            let Some((task_id, sequence)) = self.enqueue_order.pop_front() else {
                break;
            };
            if self
                .pending_enqueue
                .get(&task_id)
                .is_some_and(|(_, current_sequence)| *current_sequence == sequence)
            {
                self.pending_enqueue.remove(&task_id);
            }
        }
        while self.pending_wake.len() > self.max_inflight {
            let Some((task_id, sequence)) = self.wake_order.pop_front() else {
                break;
            };
            if self
                .pending_wake
                .get(&task_id)
                .is_some_and(|(_, current_sequence)| *current_sequence == sequence)
            {
                self.pending_wake.remove(&task_id);
            }
        }
    }

    fn push_u64_sample(samples: &mut VecDeque<u64>, value: u64, sample_window: usize) {
        if samples.len() == sample_window {
            samples.pop_front();
        }
        samples.push_back(value);
    }

    fn push_usize_sample(samples: &mut VecDeque<usize>, value: usize, sample_window: usize) {
        if samples.len() == sample_window {
            samples.pop_front();
        }
        samples.push_back(value);
    }
}

fn percentile_index(len: usize, percentile: usize) -> usize {
    debug_assert!(len > 0);
    let percentile = percentile.clamp(1, 100);
    percentile
        .saturating_mul(len)
        .div_ceil(100)
        .saturating_sub(1)
        .min(len.saturating_sub(1))
}

fn percentile_u64(samples: &VecDeque<u64>, percentile: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut values = samples.iter().copied().collect::<Vec<_>>();
    values.sort_unstable();
    values[percentile_index(values.len(), percentile)]
}

fn percentile_usize(samples: &VecDeque<usize>, percentile: usize) -> usize {
    if samples.is_empty() {
        return 0;
    }
    let mut values = samples.iter().copied().collect::<Vec<_>>();
    values.sort_unstable();
    values[percentile_index(values.len(), percentile)]
}

#[derive(Debug, Clone)]
struct WaiterWakeMetadata {
    priority: u8,
    is_local: bool,
    pinned_worker: Option<WorkerId>,
    wake_state: Arc<crate::record::task::TaskWakeState>,
    notified: bool,
}

/// Per-worker metrics tracking cancel-lane preemption and fairness.
#[derive(Debug, Clone, Default)]
pub struct PreemptionMetrics {
    /// Total cancel-lane dispatches.
    pub cancel_dispatches: u64,
    /// Total timed-lane dispatches.
    pub timed_dispatches: u64,
    /// Total ready-lane dispatches.
    pub ready_dispatches: u64,
    /// Browser host-turn handoffs forced by ready-burst fairness controls.
    pub browser_ready_handoff_yields: u64,
    /// Times the cancel streak hit the fairness limit.
    pub fairness_yields: u64,
    /// Worst observed cancel streak immediately before a ready dispatch.
    ///
    /// This records the largest number of consecutive cancel dispatches that a
    /// ready task actually waited through before being selected.
    pub max_ready_dispatch_stall: usize,
    /// Worst observed cancel streak immediately before a timed dispatch.
    ///
    /// This records the largest number of consecutive cancel dispatches that a
    /// due timed task actually waited through before being selected.
    pub max_timed_dispatch_stall: usize,
    /// Number of times a lower-priority global ready dispatch bypassed a
    /// higher-priority local ready task.
    pub ready_priority_inversions: u64,
    /// Largest observed priority gap for a ready-lane inversion.
    pub max_ready_priority_inversion_gap: u8,
    /// Maximum cancel streak observed.
    pub max_cancel_streak: usize,
    /// Fallback cancel dispatches (after limit, no other work available).
    pub fallback_cancel_dispatches: u64,
    /// Number of cancel dispatches where streak exceeded the base limit `L`.
    ///
    /// This can be non-zero when boosted fairness mode is active
    /// (`DrainObligations`/`DrainRegions`), where the effective limit becomes `2L`.
    pub base_limit_exceedances: u64,
    /// Number of cancel dispatches where streak exceeded the effective limit.
    ///
    /// This should remain zero for a healthy scheduler run.
    pub effective_limit_exceedances: u64,
    /// Maximum effective limit observed during dispatch.
    ///
    /// In unboosted mode this is `L`; with drain boosts this can be `2L`.
    pub max_effective_limit_observed: usize,
    /// Number of completed adaptive policy epochs.
    pub adaptive_epochs: u64,
    /// Most recently selected adaptive base cancel streak limit.
    pub adaptive_current_limit: usize,
    /// Exponential moving average of adaptive rewards.
    pub adaptive_reward_ema: f64,
    /// Anytime-valid e-process value for the adaptive reward stream.
    pub adaptive_e_value: f64,
    /// Total backoff parks performed.
    pub backoff_parks_total: u64,
    /// Backoff parks that armed a timeout.
    pub backoff_timeout_parks_total: u64,
    /// Backoff parks with indefinite sleep (no deadline armed).
    pub backoff_indefinite_parks: u64,
    /// Sum of timeout durations armed for backoff parks (nanoseconds).
    pub backoff_timeout_nanos_total: u64,
    /// Timeout parks with short waits (<= 5ms).
    pub short_wait_le_5ms: u64,
    /// Follower loops where shared timer/global deadlines were ignored.
    pub follower_shared_deadline_ignored: u64,
    /// Timeout parks performed while in follower I/O phase.
    pub follower_timeout_parks: u64,
    /// Indefinite parks performed while in follower I/O phase.
    pub follower_indefinite_parks: u64,
    /// Follower short-timeout (<= 5ms) parks intentionally skipped to avoid
    /// wake-timeout futex churn.
    pub follower_short_wait_skip_le_5ms: u64,
    /// Number of times a worker prefetched a bounded FIFO slice from the
    /// global ready queue.
    pub global_ready_batch_drains: u64,
    /// Total ready tasks drained through the global prefetch path.
    pub global_ready_batch_tasks: u64,
    /// Number of times adaptive ready batching scaled above the fixed size.
    pub adaptive_batch_scale_up_events: u64,
    /// Number of times cancel debt forced the batch size down to the floor.
    pub adaptive_batch_cancel_floor_hits: u64,
    /// Number of cooldown windows that held the prior larger batch size.
    pub adaptive_batch_cooldown_holds: u64,
    /// Largest batch size selected by the adaptive ready-batch controller.
    pub adaptive_batch_max_selected: usize,
}

impl PreemptionMetrics {
    const RATIO_BPS_SCALE: u64 = 10_000;

    #[inline]
    fn ratio_bps(numerator: u64, denominator: u64) -> u16 {
        if denominator == 0 {
            return 0;
        }
        let raw = numerator
            .saturating_mul(Self::RATIO_BPS_SCALE)
            .saturating_div(denominator)
            .min(Self::RATIO_BPS_SCALE);
        raw as u16
    }

    /// Returns the average timeout-park duration in nanoseconds.
    ///
    /// Returns `0` when no timeout parks have been recorded.
    #[must_use]
    pub fn avg_timeout_park_nanos(&self) -> u64 {
        if self.backoff_timeout_parks_total == 0 {
            return 0;
        }
        self.backoff_timeout_nanos_total
            .saturating_div(self.backoff_timeout_parks_total)
    }

    /// Returns the proportion of timeout parks that were short waits
    /// (<= 5ms) in basis points.
    ///
    /// `10_000` means 100%.
    #[must_use]
    pub fn short_wait_ratio_bps(&self) -> u16 {
        Self::ratio_bps(self.short_wait_le_5ms, self.backoff_timeout_parks_total)
    }

    /// Returns the follower short-wait avoidance rate in basis points.
    ///
    /// This compares follower short-timeout skips vs follower short-timeout
    /// opportunities (skip + timeout park).
    #[must_use]
    pub fn follower_short_wait_avoidance_bps(&self) -> u16 {
        let opportunities = self
            .follower_short_wait_skip_le_5ms
            .saturating_add(self.follower_timeout_parks);
        Self::ratio_bps(self.follower_short_wait_skip_le_5ms, opportunities)
    }

    /// Returns the worst observed cancel-induced stall across ready/timed lanes.
    #[must_use]
    pub fn max_non_cancel_dispatch_stall(&self) -> usize {
        self.max_ready_dispatch_stall
            .max(self.max_timed_dispatch_stall)
    }
}

/// Configuration for fairness monitoring and starvation detection.
#[derive(Debug, Clone)]
pub struct FairnessConfig {
    /// Maximum time a task can wait before being considered starved (nanoseconds).
    pub starvation_threshold_ns: u64,
    /// Size of the moving window for temporal pattern analysis.
    pub analysis_window_size: usize,
    /// Threshold for detecting priority inversion patterns.
    pub priority_inversion_threshold: u8,
    /// Maximum number of tasks to track for starvation monitoring.
    pub max_tracked_tasks: usize,
    /// Enable detailed per-task tracking (impacts performance).
    pub enable_per_task_tracking: bool,
}

impl Default for FairnessConfig {
    fn default() -> Self {
        Self {
            starvation_threshold_ns: 100_000_000, // 100ms
            analysis_window_size: 1000,
            priority_inversion_threshold: 5,
            max_tracked_tasks: 10_000,
            enable_per_task_tracking: true,
        }
    }
}

/// Per-task tracking information for starvation detection.
#[derive(Debug, Clone)]
struct TaskStarvationInfo {
    /// Task ID being tracked.
    task_id: TaskId,
    /// Priority of the task.
    priority: u8,
    /// Timestamp when task was first enqueued (nanoseconds).
    enqueue_time_ns: u64,
    /// Number of times this task was skipped for higher-priority work.
    skip_count: u32,
    /// Last time this task was skipped (nanoseconds).
    last_skip_time_ns: u64,
    /// Current queue lane (Cancel=0, Timed=1, Ready=2).
    current_lane: u8,
    /// Total time spent waiting across all queue entries.
    total_wait_time_ns: u64,
}

impl TaskStarvationInfo {
    fn new(task_id: TaskId, priority: u8, current_time_ns: u64, lane: u8) -> Self {
        Self {
            task_id,
            priority,
            enqueue_time_ns: current_time_ns,
            skip_count: 0,
            last_skip_time_ns: 0,
            current_lane: lane,
            total_wait_time_ns: 0,
        }
    }

    fn refresh_queue_membership(&mut self, priority: u8, current_time_ns: u64, lane: u8) {
        self.priority = priority;
        self.current_lane = lane;
        self.total_wait_time_ns = self
            .total_wait_time_ns
            .max(self.current_wait_time_ns(current_time_ns));
    }

    fn record_skip(&mut self, current_time_ns: u64) {
        self.skip_count = self.skip_count.saturating_add(1);
        self.last_skip_time_ns = current_time_ns;
        self.total_wait_time_ns = self.current_wait_time_ns(current_time_ns);
    }

    fn current_wait_time_ns(&self, current_time_ns: u64) -> u64 {
        current_time_ns.saturating_sub(self.enqueue_time_ns)
    }

    fn is_starved(&self, threshold_ns: u64, current_time_ns: u64) -> bool {
        self.current_wait_time_ns(current_time_ns) >= threshold_ns
    }
}

/// Priority inversion detection entry.
#[derive(Debug, Clone)]
struct PriorityInversionEvent {
    /// High-priority task that was blocked.
    blocked_task_id: TaskId,
    /// Priority of the blocked task.
    blocked_priority: u8,
    /// Low-priority task that was executed instead.
    executing_task_id: TaskId,
    /// Priority of the executing task.
    executing_priority: u8,
    /// Timestamp when the inversion occurred.
    timestamp_ns: u64,
    /// Duration of the inversion (nanoseconds).
    duration_ns: u64,
}

/// Moving window for temporal pattern analysis.
#[derive(Debug, Clone)]
struct StarvationAnalysisWindow {
    /// Circular buffer of starvation events.
    events: Vec<u64>,
    /// Current write position in the circular buffer.
    write_pos: usize,
    /// Total number of events recorded.
    total_events: u64,
    /// Window size.
    size: usize,
}

impl StarvationAnalysisWindow {
    fn new(size: usize) -> Self {
        Self {
            events: vec![0; size.max(1)],
            write_pos: 0,
            size: size.max(1),
            total_events: 0,
        }
    }

    fn record_event(&mut self, timestamp_ns: u64) {
        self.events[self.write_pos] = timestamp_ns;
        self.write_pos = (self.write_pos + 1) % self.size;
        self.total_events = self.total_events.saturating_add(1);
    }

    fn events_in_window(&self, window_duration_ns: u64, current_time_ns: u64) -> u32 {
        let threshold_time = current_time_ns.saturating_sub(window_duration_ns);
        let mut count = 0;
        let recorded_events = usize::try_from(self.total_events)
            .unwrap_or(usize::MAX)
            .min(self.size);

        for &event_time in self.events.iter().take(recorded_events) {
            if event_time >= threshold_time && event_time <= current_time_ns {
                count += 1;
            }
        }
        count
    }

    fn is_pattern_detected(
        &self,
        min_events: u32,
        window_duration_ns: u64,
        current_time_ns: u64,
    ) -> bool {
        self.events_in_window(window_duration_ns, current_time_ns) >= min_events
    }
}

/// Enhanced fairness monitoring framework for starvation and priority inversion detection.
#[derive(Debug)]
pub struct FairnessMonitor {
    /// Configuration for fairness monitoring.
    config: FairnessConfig,
    /// Per-task starvation tracking information.
    ///
    /// br-asupersync-ks0t6j: BTreeMap (was std::collections::HashMap)
    /// for replay-stable iteration AND deterministic eviction. With
    /// std HashMap's randomised iteration order, two tasks that
    /// share the same `enqueue_time_ns` (common under high-resolution
    /// clocks AND under lab-runtime virtual time that advances in
    /// fixed steps) had their `min_by_key` tiebreak resolved by
    /// per-process iteration order — making the fairness report
    /// non-deterministic across replays and crash-pack hashes
    /// instable. BTreeMap iterates in TaskId order, so eviction is
    /// `(enqueue_time_ns, TaskId)` deterministic even when timestamps
    /// tie. Memory cost is negligible at the documented
    /// `max_tracked_tasks=10_000` cap; lookup is O(log N) ≈ 14 vs
    /// HashMap's amortised O(1) — irrelevant on the bookkeeping path.
    /// Also closes the hash-DoS surface: a multi-tenant deployment
    /// could otherwise influence TaskId allocation order to cluster
    /// HashMap buckets and amplify the per-record_task_enqueue cost.
    tracked_tasks: BTreeMap<TaskId, TaskStarvationInfo>,
    /// Recent priority inversion events.
    priority_inversions: Vec<PriorityInversionEvent>,
    /// Moving window for starvation pattern analysis.
    starvation_window: StarvationAnalysisWindow,
    /// Total starvation events detected.
    total_starvation_events: u64,
    /// Total priority inversion events detected.
    total_priority_inversions: u64,
    /// Maximum observed task wait time.
    max_task_wait_time_ns: u64,
    /// Last cleanup timestamp to prevent unbounded growth.
    last_cleanup_time_ns: u64,
}

impl FairnessMonitor {
    /// Creates a new fairness monitor with the given configuration.
    #[must_use]
    pub fn new(config: FairnessConfig) -> Self {
        let window_size = config.analysis_window_size;
        Self {
            config,
            tracked_tasks: BTreeMap::new(),
            priority_inversions: Vec::new(),
            starvation_window: StarvationAnalysisWindow::new(window_size),
            total_starvation_events: 0,
            total_priority_inversions: 0,
            max_task_wait_time_ns: 0,
            last_cleanup_time_ns: 0,
        }
    }

    /// Creates a new fairness monitor with default configuration.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(FairnessConfig::default())
    }

    /// Records a task entering a queue for starvation tracking.
    ///
    /// If the task is already being tracked, preserve its accumulated wait/skip
    /// history and only refresh the current lane + priority metadata.
    pub fn record_task_enqueue(
        &mut self,
        task_id: TaskId,
        priority: u8,
        current_time_ns: u64,
        lane: u8,
    ) {
        if !self.config.enable_per_task_tracking {
            return;
        }

        if let Some(info) = self.tracked_tasks.get_mut(&task_id) {
            info.refresh_queue_membership(priority, current_time_ns, lane);
            return;
        }

        // Cleanup old entries if needed
        self.cleanup_if_needed(current_time_ns);

        // Only track up to max_tracked_tasks to prevent unbounded growth.
        //
        // br-asupersync-ks0t6j: tiebreak ties on enqueue_time_ns by
        // TaskId so eviction is fully deterministic across replays
        // even before BTreeMap's sorted-iteration guarantee buys us
        // determinism. The (enqueue_time_ns, *id) key form makes the
        // intent explicit at the call site and survives any future
        // refactor that swaps the storage backend.
        if self.tracked_tasks.len() >= self.config.max_tracked_tasks {
            // Remove oldest entry
            if let Some((oldest_task_id, _)) = self
                .tracked_tasks
                .iter()
                .min_by_key(|(id, info)| (info.enqueue_time_ns, **id))
                .map(|(id, info)| (*id, info.clone()))
            {
                self.tracked_tasks.remove(&oldest_task_id);
            }
        }

        let info = TaskStarvationInfo::new(task_id, priority, current_time_ns, lane);
        self.tracked_tasks.insert(task_id, info);
    }

    /// Records a task being dispatched (removes from tracking).
    pub fn record_task_dispatch(&mut self, task_id: TaskId, current_time_ns: u64) -> Option<u64> {
        if let Some(info) = self.tracked_tasks.remove(&task_id) {
            let wait_time = info.current_wait_time_ns(current_time_ns);
            if wait_time > self.max_task_wait_time_ns {
                self.max_task_wait_time_ns = wait_time;
            }
            Some(wait_time)
        } else {
            None
        }
    }

    /// Records a task being skipped in favor of higher-priority work.
    pub fn record_task_skip(
        &mut self,
        skipped_task_id: TaskId,
        executing_task_id: TaskId,
        executing_priority: u8,
        current_time_ns: u64,
    ) {
        let (should_record_starvation, should_record_inversion, blocked_priority) = {
            if let Some(info) = self.tracked_tasks.get_mut(&skipped_task_id) {
                info.record_skip(current_time_ns);

                let is_starved =
                    info.is_starved(self.config.starvation_threshold_ns, current_time_ns);
                let is_inversion = info.priority > executing_priority;
                let priority = info.priority;

                (is_starved, is_inversion, priority)
            } else {
                (false, false, 0)
            }
        };

        // Record events after releasing the borrow
        if should_record_starvation {
            self.record_starvation_event(current_time_ns);
        }

        if should_record_inversion {
            self.record_priority_inversion(
                skipped_task_id,
                blocked_priority,
                executing_task_id,
                executing_priority,
                current_time_ns,
            );
        }
    }

    /// Records a starvation event for pattern analysis.
    fn record_starvation_event(&mut self, timestamp_ns: u64) {
        self.total_starvation_events = self.total_starvation_events.saturating_add(1);
        self.starvation_window.record_event(timestamp_ns);
    }

    /// Records a priority inversion event.
    fn record_priority_inversion(
        &mut self,
        blocked_task: TaskId,
        blocked_priority: u8,
        executing_task: TaskId,
        executing_priority: u8,
        timestamp_ns: u64,
    ) {
        self.total_priority_inversions = self.total_priority_inversions.saturating_add(1);

        let inversion = PriorityInversionEvent {
            blocked_task_id: blocked_task,
            blocked_priority,
            executing_task_id: executing_task,
            executing_priority,
            timestamp_ns,
            duration_ns: 0, // Will be updated when inversion ends
        };

        self.priority_inversions.push(inversion);

        // Keep only recent inversions to prevent unbounded growth
        const MAX_TRACKED_INVERSIONS: usize = 1000;
        if self.priority_inversions.len() > MAX_TRACKED_INVERSIONS {
            self.priority_inversions
                .drain(0..self.priority_inversions.len() - MAX_TRACKED_INVERSIONS);
        }
    }

    /// Detects if there's a starvation pattern in the current window.
    #[must_use]
    pub fn detect_starvation_pattern(&self, current_time_ns: u64) -> bool {
        const PATTERN_WINDOW_NS: u64 = 1_000_000_000; // 1 second
        const MIN_EVENTS_FOR_PATTERN: u32 = 10;

        self.starvation_window.is_pattern_detected(
            MIN_EVENTS_FOR_PATTERN,
            PATTERN_WINDOW_NS,
            current_time_ns,
        )
    }

    /// Returns the number of currently starved tasks.
    #[must_use]
    pub fn count_starved_tasks(&self, current_time_ns: u64) -> u32 {
        self.tracked_tasks
            .values()
            .filter(|info| info.is_starved(self.config.starvation_threshold_ns, current_time_ns))
            .count() as u32
    }

    /// Returns starvation statistics for monitoring.
    #[must_use]
    pub fn starvation_stats(&self, current_time_ns: u64) -> StarvationStats {
        let currently_starved = self.count_starved_tasks(current_time_ns);
        let total_tracked_wait_time_ns = self
            .tracked_tasks
            .values()
            .map(|info| {
                info.total_wait_time_ns
                    .max(info.current_wait_time_ns(current_time_ns))
            })
            .sum::<u64>();
        let avg_wait_time_ns = if self.tracked_tasks.is_empty() {
            0
        } else {
            total_tracked_wait_time_ns / self.tracked_tasks.len() as u64
        };
        let oldest_tracked_task = self
            .tracked_tasks
            .values()
            .max_by_key(|info| info.current_wait_time_ns(current_time_ns))
            .map(|info| StarvedTaskSummary {
                task_id: info.task_id,
                priority: info.priority,
                current_lane: info.current_lane,
                skip_count: info.skip_count,
                wait_time_ns: info.current_wait_time_ns(current_time_ns),
                total_wait_time_ns: info
                    .total_wait_time_ns
                    .max(info.current_wait_time_ns(current_time_ns)),
            });
        let latest_priority_inversion =
            self.priority_inversions
                .last()
                .map(|event| PriorityInversionSummary {
                    blocked_task_id: event.blocked_task_id,
                    blocked_priority: event.blocked_priority,
                    executing_task_id: event.executing_task_id,
                    executing_priority: event.executing_priority,
                    priority_gap: event
                        .blocked_priority
                        .saturating_sub(event.executing_priority),
                    timestamp_ns: event.timestamp_ns,
                    duration_ns: event.duration_ns,
                });
        let max_priority_inversion_gap = self
            .priority_inversions
            .iter()
            .map(|event| {
                event
                    .blocked_priority
                    .saturating_sub(event.executing_priority)
            })
            .max()
            .unwrap_or(0);

        StarvationStats {
            total_starvation_events: self.total_starvation_events,
            currently_starved_tasks: currently_starved,
            max_task_wait_time_ns: self.max_task_wait_time_ns,
            avg_task_wait_time_ns: avg_wait_time_ns,
            total_priority_inversions: self.total_priority_inversions,
            tracked_tasks_count: self.tracked_tasks.len() as u32,
            pattern_detected: self.detect_starvation_pattern(current_time_ns),
            total_tracked_wait_time_ns,
            oldest_tracked_task,
            max_priority_inversion_gap,
            latest_priority_inversion,
        }
    }

    /// Cleans up old tracking entries to prevent unbounded growth.
    fn cleanup_if_needed(&mut self, current_time_ns: u64) {
        const CLEANUP_INTERVAL_NS: u64 = 60_000_000_000; // 60 seconds
        const MAX_TASK_AGE_NS: u64 = 300_000_000_000; // 5 minutes

        if current_time_ns.saturating_sub(self.last_cleanup_time_ns) < CLEANUP_INTERVAL_NS {
            return;
        }

        self.last_cleanup_time_ns = current_time_ns;

        // Remove tasks that are too old
        let cutoff_time = current_time_ns.saturating_sub(MAX_TASK_AGE_NS);
        self.tracked_tasks
            .retain(|_, info| info.enqueue_time_ns >= cutoff_time);
    }
}

/// Starvation monitoring statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StarvedTaskSummary {
    /// Identifier of the oldest currently tracked task.
    pub task_id: TaskId,
    /// Priority assigned to the tracked task.
    pub priority: u8,
    /// Queue lane where the task is currently tracked (Cancel=0, Timed=1, Ready=2).
    pub current_lane: u8,
    /// Number of times the task has been skipped.
    pub skip_count: u32,
    /// Current wait time for the task.
    pub wait_time_ns: u64,
    /// Total accumulated wait time snapshot recorded for the task.
    pub total_wait_time_ns: u64,
}

/// Summary of the latest observed priority inversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityInversionSummary {
    /// High-priority task that was blocked.
    pub blocked_task_id: TaskId,
    /// Priority of the blocked task.
    pub blocked_priority: u8,
    /// Lower-priority task that executed instead.
    pub executing_task_id: TaskId,
    /// Priority of the executing task.
    pub executing_priority: u8,
    /// Difference between blocked and executing priorities.
    pub priority_gap: u8,
    /// Timestamp when the inversion was observed.
    pub timestamp_ns: u64,
    /// Recorded duration of the inversion.
    pub duration_ns: u64,
}

/// Starvation monitoring statistics.
#[derive(Debug, Clone, Default)]
pub struct StarvationStats {
    /// Total starvation events detected.
    pub total_starvation_events: u64,
    /// Number of tasks currently experiencing starvation.
    pub currently_starved_tasks: u32,
    /// Maximum observed task wait time (nanoseconds).
    pub max_task_wait_time_ns: u64,
    /// Average task wait time across all tracked tasks (nanoseconds).
    pub avg_task_wait_time_ns: u64,
    /// Total priority inversion events detected.
    pub total_priority_inversions: u64,
    /// Number of tasks currently being tracked.
    pub tracked_tasks_count: u32,
    /// Whether a starvation pattern has been detected.
    pub pattern_detected: bool,
    /// Sum of the current wait times for all tracked tasks.
    pub total_tracked_wait_time_ns: u64,
    /// Oldest task currently tracked by the monitor.
    pub oldest_tracked_task: Option<StarvedTaskSummary>,
    /// Largest priority gap observed across retained inversion events.
    pub max_priority_inversion_gap: u8,
    /// Most recent priority inversion retained by the monitor.
    pub latest_priority_inversion: Option<PriorityInversionSummary>,
}

/// Deterministic witness for the worker-local cancel-lane fairness contract.
///
/// This compiles the runtime fairness argument into an auditable artifact:
/// if `invariant_holds()` is true, then observed dispatches for one worker
/// respected the maximum effective cancel-streak bound recorded in this
/// certificate.
///
/// This is an observed dispatch-step certificate. It does not prove wall-clock
/// latency, bounded task poll duration, or global priority ordering across
/// workers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct PreemptionFairnessCertificate {
    /// Worker-local baseline cancel streak limit `L`.
    pub base_limit: usize,
    /// Largest effective limit observed during the run (`L` or `2L`).
    pub effective_limit: usize,
    /// Observed maximum cancel streak in this run.
    pub observed_max_cancel_streak: usize,
    /// Total cancel dispatches.
    pub cancel_dispatches: u64,
    /// Total timed dispatches.
    pub timed_dispatches: u64,
    /// Total ready dispatches.
    pub ready_dispatches: u64,
    /// Times the fairness gate forced a non-cancel attempt.
    pub fairness_yields: u64,
    /// Largest observed cancel streak immediately before a ready dispatch.
    pub observed_max_ready_stall_steps: usize,
    /// Largest observed cancel streak immediately before a timed dispatch.
    pub observed_max_timed_stall_steps: usize,
    /// Number of observed ready-lane priority inversions.
    pub ready_priority_inversions: u64,
    /// Largest observed ready-lane priority gap when an inversion occurred.
    pub max_ready_priority_inversion_gap: u8,
    /// Fallback cancel dispatches used when no other work existed.
    pub fallback_cancel_dispatches: u64,
    /// Count of streak samples above baseline `L`.
    pub base_limit_exceedances: u64,
    /// Count of streak samples above effective limit.
    pub effective_limit_exceedances: u64,
    /// Whether adaptive cancel-streak policy was active.
    pub adaptive_enabled: bool,
    /// Current adaptive base limit (if enabled), otherwise equals `base_limit`.
    pub adaptive_current_limit: usize,
}

impl PreemptionFairnessCertificate {
    fn initial(base_limit: usize) -> Self {
        let base_limit = base_limit.max(1);
        Self {
            base_limit,
            effective_limit: base_limit,
            observed_max_cancel_streak: 0,
            cancel_dispatches: 0,
            timed_dispatches: 0,
            ready_dispatches: 0,
            fairness_yields: 0,
            observed_max_ready_stall_steps: 0,
            observed_max_timed_stall_steps: 0,
            ready_priority_inversions: 0,
            max_ready_priority_inversion_gap: 0,
            fallback_cancel_dispatches: 0,
            base_limit_exceedances: 0,
            effective_limit_exceedances: 0,
            adaptive_enabled: false,
            adaptive_current_limit: base_limit,
        }
    }

    /// Returns the worker-local non-cancel dispatch-opportunity bound.
    ///
    /// Under this run's observed policy envelope, sustained eligible
    /// ready/timed/stealable-ready work gets a scheduling opportunity within
    /// `effective_limit + 1` successful dispatch steps by the same worker.
    #[must_use]
    pub fn ready_stall_bound_steps(&self) -> usize {
        self.effective_limit.saturating_add(1)
    }

    /// Returns the largest observed cancel-induced stall across ready/timed work.
    #[must_use]
    pub fn observed_non_cancel_stall_steps(&self) -> usize {
        self.observed_max_ready_stall_steps
            .max(self.observed_max_timed_stall_steps)
    }

    /// Returns `true` when fairness invariants hold for observed dispatches.
    #[must_use]
    pub fn invariant_holds(&self) -> bool {
        self.effective_limit_exceedances == 0
            && self.observed_max_cancel_streak <= self.effective_limit
            && self.ready_priority_inversions == 0
    }

    /// Deterministic hash of the certificate contents for replay/audit linkage.
    #[must_use]
    pub fn witness_hash(&self) -> u64 {
        use std::hash::{Hash, Hasher};

        let mut h = DetHasher::default();
        self.base_limit.hash(&mut h);
        self.effective_limit.hash(&mut h);
        self.observed_max_cancel_streak.hash(&mut h);
        self.cancel_dispatches.hash(&mut h);
        self.timed_dispatches.hash(&mut h);
        self.ready_dispatches.hash(&mut h);
        self.fairness_yields.hash(&mut h);
        self.observed_max_ready_stall_steps.hash(&mut h);
        self.observed_max_timed_stall_steps.hash(&mut h);
        self.ready_priority_inversions.hash(&mut h);
        self.max_ready_priority_inversion_gap.hash(&mut h);
        self.fallback_cancel_dispatches.hash(&mut h);
        self.base_limit_exceedances.hash(&mut h);
        self.effective_limit_exceedances.hash(&mut h);
        self.adaptive_enabled.hash(&mut h);
        self.adaptive_current_limit.hash(&mut h);
        h.finish()
    }
}

/// br-asupersync-9nn568: fired-once warn flag for the
/// `current_time_ns` fallback path. The pre-fix shape silently
/// returned 0 when `timer_driver` was None — the FairnessMonitor
/// then computed every wait_time as 0 - 0 = 0, never crossed the
/// starvation_threshold, never reported priority inversions, never
/// evicted aged-out entries (max_tracked_tasks cap still applied
/// but with meaningless ages), and `starvation_stats()` reported
/// `starvation_events: 0, priority_inversions: 0` to the operator.
/// Production deployments alerting on those counters silently lost
/// their DoS-detection surface. The fix routes through `wall_now()`
/// when no driver is attached and emits a one-time WARN so
/// operators can see the fallback in their logs.
static THREE_LANE_TIME_FALLBACK_WARNED: AtomicBool = AtomicBool::new(false);

/// Closed receipt for a delegated first cancel-lane insertion. It contains no
/// callbacks or owned user data and may safely cross the record-lock boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeferredCancelLanePublication {
    priority: u8,
    wake_target: DeferredCancelWakeTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferredCancelWakeTarget {
    AnyWorker,
    PinnedWorker(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferredCancelLaneError {
    MissingPinnedWorker,
    PinnedWorkerUnavailable(usize),
}

/// What publishing one task of a deferred cancellation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferredCancelPublish {
    /// The task is in a cancel lane.
    Published,
    /// The task finished and left the table after the cancellation was
    /// taken, so there is nothing to publish.
    Finished,
    /// The cancel lane refused the task.
    Failed,
}

/// Ready finalizer tasks reserved into the global injector, awaiting the
/// post-lock enqueue-evidence/wake/spawn-effect half of publication.
type ReadyFinalizerPublication = (
    smallvec::SmallVec<[TaskId; 2]>,
    smallvec::SmallVec<[crate::runtime::state::TaskSpawnEffects; 2]>,
);

/// How a polled task's record reaches its terminal state at the ordered
/// completion boundary (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 /
/// E1.2 subsystem 3b).
enum PolledCompletion {
    /// `Poll::Ready` outcome: reconcile checkpoint-cancel phases through
    /// [`ThreeLaneWorker::complete_polled_record`].
    Ready(crate::types::Outcome<(), crate::error::Error>),
    /// Panic outcome (caught unwind or unwind-guard synthesis): complete the
    /// record only if it has not already reached a terminal state. The
    /// checkpoint-cancel acknowledgement is deliberately not consulted — a
    /// panic wins over cancellation reconciliation.
    Panicked(crate::types::Outcome<(), crate::error::Error>),
    /// The owner thread destroyed a parked !Send future. No cancellation
    /// checkpoint is fabricated; terminal record completion strengthens any
    /// existing cancellation, and a destructor panic takes precedence.
    AbandonedLocal {
        panic: Option<crate::types::PanicPayload>,
        barrier: Option<Arc<crate::runtime::task_handle::RetirementBarrier>>,
    },
}

/// Owned effects a polled-task ordered completion hands back for post-lock
/// dispatch. Everything here is callback-free to move; dispatch order is
/// fixed by [`Self::dispatch_post_lock`].
struct PolledCompletionArtifacts {
    obligation_observers: crate::runtime::state::LifecycleObserverBatch,
    completion_observer: crate::runtime::state::TaskCompletionObserver,
    cancel_wakes: crate::types::task_context::CancelWakeEffects,
    detached_record: Option<crate::record::task::TaskRecord>,
    /// The completed task's `CxInner`, captured as a cheap `Arc` clone under
    /// the runtime lock so the retirement barrier can be opened post-lock. The
    /// unified table layout never detaches the record, so it cannot be reached
    /// through `detached_record` there; capturing the `CxInner` handle covers
    /// both layouts uniformly (br-asupersync-yhueis).
    retirement_cx_inner: Option<Arc<RwLock<CxInner>>>,
    finalizer_publication: ReadyFinalizerPublication,
}

impl PolledCompletionArtifacts {
    /// Dispatches completion effects after every runtime lock is released:
    /// detached-record destruction, finalizer publication, then the observer
    /// and cancellation wakes (which may run foreign callbacks).
    #[allow(dead_code)]
    fn dispatch_post_lock(self, worker: &ThreeLaneWorker) {
        // Open the task's retirement barrier before retiring the record, so a
        // consumer that received the terminal result early can now surface
        // completion — the record has committed terminal. Post-lock, because
        // `open_and_wake` may run a foreign consumer waker (br-asupersync-yhueis).
        ThreeLaneWorker::open_retirement_barrier(self.retirement_cx_inner.as_ref());
        worker.retire_and_recycle_detached_task_record(self.detached_record);
        worker.finish_ready_finalizer_publication(self.finalizer_publication);
        self.obligation_observers.dispatch();
        self.completion_observer.dispatch();
        self.cancel_wakes.dispatch();
    }

    /// Mutable-worker hot path: opens the retirement barrier, publishes
    /// finalizers, and dispatches observers/wakes while the caller keeps any
    /// LIFO execution guard active, then hands back `detached_record` so the
    /// worker can clean and buffer it into `hot_scratch.recycled_records`
    /// without taking a third `TaskTable` lock.
    fn dispatch_post_lock_returning_record(
        self,
        worker: &ThreeLaneWorker,
    ) -> Option<crate::record::task::TaskRecord> {
        ThreeLaneWorker::open_retirement_barrier(self.retirement_cx_inner.as_ref());
        let detached = ThreeLaneWorker::clean_detached_task_record(self.detached_record);
        worker.finish_ready_finalizer_publication(self.finalizer_publication);
        self.obligation_observers.dispatch();
        self.completion_observer.dispatch();
        self.cancel_wakes.dispatch();
        detached
    }
}

/// Owned effects an unwind-guard ordered completion hands back for post-lock
/// dispatch. The completion metric and trace are suppressed; the retirements
/// deliver its lifecycle and monitor/link effects after the lock (909482).
struct UnwindCompletionArtifacts {
    obligation_observers: crate::runtime::state::LifecycleObserverBatch,
    cancel_waker_retirements: crate::runtime::state::TaskCompletionRetirements,
    detached_record: Option<crate::record::task::TaskRecord>,
    /// The panicked task's `CxInner`, captured under the runtime lock so its
    /// retirement barrier can be opened post-lock across both table layouts
    /// (br-asupersync-yhueis).
    retirement_cx_inner: Option<Arc<RwLock<CxInner>>>,
    finalizer_publication: ReadyFinalizerPublication,
}

impl UnwindCompletionArtifacts {
    /// Dispatches unwind-cleanup effects after the state lock is released:
    /// finalizer publication, cancellation-Waker retirement, then detached
    /// record destruction.
    fn dispatch_post_lock(self, worker: &ThreeLaneWorker) {
        // Functional region-close Wakers may immediately join this task.
        // Publish its committed retirement before dispatching those callbacks.
        ThreeLaneWorker::open_retirement_barrier(self.retirement_cx_inner.as_ref());
        worker.finish_ready_finalizer_publication(self.finalizer_publication);
        self.obligation_observers.dispatch();
        self.cancel_waker_retirements.retire();
        worker.retire_and_recycle_detached_task_record(self.detached_record);
    }
}

impl ThreeLaneWorker {
    fn capture_waker(&self, waker: Waker, task: TaskId, region: Option<RegionId>) -> Waker {
        #[cfg(feature = "full-runtime")]
        {
            match (self.schedule_capture.get(), region) {
                (Some(capture), Some(region)) => Waker::from(Arc::new(CaptureWake {
                    inner: waker,
                    capture: Arc::clone(capture),
                    task,
                    region,
                })),
                _ => waker,
            }
        }
        #[cfg(not(feature = "full-runtime"))]
        {
            let _ = (task, region);
            waker
        }
    }

    fn capture_now(&self) -> Time {
        self.timer_driver
            .as_ref()
            .map_or_else(crate::time::wall_now, TimerDriverHandle::now)
    }

    fn record_lifecycle_budget_charge(
        &self,
        task: TaskId,
        region: RegionId,
        charge: BudgetPollCharge,
    ) {
        if let Some(observer) = self.lifecycle_observer.get() {
            observer.record(
                self.capture_now(),
                crate::trace::LifecycleEventKind::BudgetCharged {
                    task: crate::trace::SlotIdentity::from_task(task),
                    region: crate::trace::SlotIdentity::from_region(region),
                    kind: crate::trace::BudgetChargeKind::PollQuota,
                    remaining_polls: charge.remaining_polls,
                    remaining_cost: charge.remaining_cost,
                    exhausted: charge.exhausted,
                },
            );
        }
    }

    /// Consumes the acknowledgement of a pending poll and puts it on record.
    ///
    /// The caller holds the task-table lock under which it gives the future
    /// back. From then on another worker may finish the task: a cancel lane
    /// entry can have been waiting since the middle of the poll. Its report of
    /// the end must not overtake this one. `observed_at` is `None` when nobody
    /// observes; the caller reads the clock before it takes the lock.
    fn consume_and_record_cancel_ack(
        &self,
        task: TaskId,
        record: &mut crate::record::task::TaskRecord,
        observed_at: Option<Time>,
    ) -> crate::types::task_context::CancellationEffects<
        Option<crate::record::task::CheckpointCancelAck>,
    > {
        let (receipt, wakes) = record.consume_checkpoint_cancel_ack().into_parts();
        if let (Some(receipt), Some(now)) = (receipt.as_ref(), observed_at) {
            self.record_lifecycle_cancel_ack(task, receipt, now);
            #[cfg(feature = "full-runtime")]
            self.capture_cancel_ack(task, receipt, now);
        }
        crate::types::task_context::CancellationEffects::new(receipt, wakes)
    }

    fn record_lifecycle_cancel_ack(
        &self,
        task: TaskId,
        receipt: &crate::record::task::CheckpointCancelAck,
        now: Time,
    ) {
        if let Some(observer) = self.lifecycle_observer.get() {
            if receipt.newly_materialized() {
                let cleanup_budget = receipt.effective_reason.cleanup_budget();
                observer.record(
                    now,
                    crate::trace::LifecycleEventKind::TaskCancelRequested {
                        task: crate::trace::SlotIdentity::from_task(task),
                        region: crate::trace::SlotIdentity::from_region(receipt.region_id),
                        reason_kind: receipt.effective_reason.kind.into(),
                        cleanup_poll_quota: cleanup_budget.poll_quota,
                        cleanup_cost_quota: cleanup_budget.cost_quota,
                    },
                );
            }
            observer.record(
                now,
                crate::trace::LifecycleEventKind::TaskCancelAcknowledged {
                    task: crate::trace::SlotIdentity::from_task(task),
                    region: crate::trace::SlotIdentity::from_region(receipt.region_id),
                    reason_kind: receipt.effective_reason.kind.into(),
                },
            );
        }
    }

    #[cfg(feature = "full-runtime")]
    fn capture_cancel_ack(
        &self,
        task: TaskId,
        receipt: &crate::record::task::CheckpointCancelAck,
        now: Time,
    ) {
        if let Some(capture) = self.schedule_capture.get() {
            capture.record(Some(self.id), |seq| {
                TraceEvent::new(
                    seq,
                    now,
                    TraceEventKind::CancelAck,
                    TraceData::Cancel {
                        task,
                        region: receipt.region_id,
                        reason: receipt.effective_reason.clone(),
                    },
                )
            });
        }
    }

    /// Returns the current time in nanoseconds for fairness monitoring.
    ///
    /// br-asupersync-9nn568: when the worker has a TimerDriverHandle
    /// attached, use it (replay-deterministic in the lab runtime).
    /// When it does not — a permitted RuntimeBuilder configuration
    /// for minimal-runtime callers — fall back to
    /// [`crate::time::wall_now`] (the same fallback the worker.rs
    /// poll path uses, see br-asupersync-qdkyqs). The previous shape
    /// returned 0, which silently disabled the FairnessMonitor's
    /// starvation + priority-inversion detection — a security-relevant
    /// DoS-detection bypass with no operator-visible warning. We now
    /// emit a one-time WARN through `tracing` so the fallback is at
    /// least surfaced in logs.
    #[inline]
    fn current_time_ns(&self) -> u64 {
        if let Some(timer) = self.timer_driver.as_ref() {
            return timer.now().as_nanos();
        }
        if !THREE_LANE_TIME_FALLBACK_WARNED.swap(true, Ordering::Relaxed) {
            crate::tracing_compat::warn!(
                target: "asupersync::runtime::scheduler::three_lane",
                "br-asupersync-9nn568: ThreeLaneWorker has no TimerDriverHandle attached; \
                 FairnessMonitor falling back to wall_now() for current_time_ns. Replay \
                 determinism in the lab runtime requires a timer driver."
            );
        }
        crate::time::wall_now().as_nanos()
    }

    #[inline]
    fn record_scheduler_evidence_enqueue_at(&self, task: TaskId, timestamp_ns: u64) {
        let Some(collector) = &self.scheduler_evidence else {
            return;
        };
        collector.lock().record_task_enqueue(task, timestamp_ns);
    }

    #[inline]
    fn record_scheduler_evidence_enqueue(&self, task: TaskId) {
        self.record_scheduler_evidence_enqueue_at(task, self.current_time_ns());
    }

    /// Bookkeeping for a task this worker just queued locally: the
    /// fairness and invariant monitors when [`Self::scheduler_verification`]
    /// is on, and the opt-in scheduler-evidence collector. The clock is read
    /// only when one of them consumes it. `requeue` selects the invariant
    /// monitor's requeue record (cancel promotion) over a fresh enqueue.
    #[inline]
    fn note_local_enqueue(
        &self,
        task: TaskId,
        priority: u8,
        lane: u8,
        queue: &'static str,
        requeue: bool,
    ) {
        if !self.scheduler_verification {
            if self.scheduler_evidence.is_some() {
                self.record_scheduler_evidence_enqueue(task);
            }
            return;
        }
        let current_time = self.current_time_ns();
        self.fairness_monitor
            .lock()
            .record_task_enqueue(task, priority, current_time, lane);
        let at = Time::from_nanos(current_time);
        if requeue {
            self.invariant_monitor
                .lock()
                .record_task_requeue(task, queue, priority, at);
        } else {
            self.invariant_monitor
                .lock()
                .record_task_enqueue(task, queue, priority, at);
        }
        self.record_scheduler_evidence_enqueue_at(task, current_time);
    }

    /// Executes a closure with access to the fairness monitor for this worker.
    pub fn with_fairness_monitor<T>(&self, f: impl FnOnce(&FairnessMonitor) -> T) -> T {
        f(&self.fairness_monitor.lock())
    }

    /// Returns starvation statistics from the fairness monitor.
    #[must_use]
    pub fn starvation_stats(&self) -> StarvationStats {
        let current_time = self.current_time_ns();
        self.fairness_monitor.lock().starvation_stats(current_time)
    }

    /// Returns invariant statistics from the monitor.
    #[must_use]
    pub fn invariant_stats(&self) -> super::invariant_monitor::InvariantStats {
        self.invariant_monitor.lock().stats()
    }

    /// Returns all recorded invariant violations.
    #[must_use]
    pub fn invariant_violations(
        &self,
    ) -> std::collections::VecDeque<super::invariant_monitor::InvariantViolation> {
        self.invariant_monitor.lock().violations().clone()
    }

    /// Performs comprehensive scheduler invariant verification.
    ///
    /// This method checks queue consistency, task ownership, and other scheduler
    /// invariants that can be verified from current state. Should be called
    /// periodically in production to catch invariant violations.
    pub fn verify_scheduler_invariants(&mut self) {
        if !self.invariant_monitor.lock().is_enabled() {
            return;
        }

        let current_time = Time::from_nanos(self.current_time_ns());

        // Verify local queue consistency
        {
            let local_ready_guard = self.local_ready.lock();
            let local_ready_tasks: Vec<_> = local_ready_guard.snapshot();

            let ready_snapshot = super::invariant_monitor::QueueSnapshot {
                name: "local_ready_queue".to_string(),
                reported_depth: local_ready_tasks.len(),
                actual_tasks: local_ready_tasks,
                priority_range: if local_ready_guard.is_empty() {
                    None
                } else {
                    Some((0, 255)) // Conservative range for local tasks
                },
                time_range: Some((current_time, current_time)), // Snapshot time
            };

            drop(local_ready_guard);

            self.invariant_monitor
                .lock()
                .verify_queue_consistency(&ready_snapshot, current_time);
        }

        // Verify fast queue consistency
        let fast_queue_tasks = self.fast_queue.snapshot_tasks();
        let fast_snapshot = super::invariant_monitor::QueueSnapshot {
            name: "fast_queue".to_string(),
            reported_depth: fast_queue_tasks.len(),
            actual_tasks: fast_queue_tasks.to_vec(),
            priority_range: None,
            time_range: Some((current_time, current_time)),
        };
        self.invariant_monitor
            .lock()
            .verify_queue_consistency(&fast_snapshot, current_time);
    }

    /// Records task completion for invariant monitoring.
    ///
    /// This should be called when a task finishes execution to track
    /// task lifecycle and detect any invariant violations related
    /// to task completion.
    pub fn record_task_completion(&mut self, task: TaskId) {
        if !self.invariant_monitor.lock().is_enabled() {
            return;
        }

        let current_time = Time::from_nanos(self.current_time_ns());
        self.invariant_monitor
            .lock()
            .record_task_complete(task, self.id, current_time);
    }

    /// Records task cancellation for invariant monitoring.
    ///
    /// This should be called when a task is cancelled to track
    /// cancellation handling and detect leaked cancelled tasks.
    pub fn record_task_cancellation(&mut self, task: TaskId) {
        if !self.invariant_monitor.lock().is_enabled() {
            return;
        }

        let current_time = Time::from_nanos(self.current_time_ns());
        self.invariant_monitor
            .lock()
            .record_task_cancel(task, current_time);
    }

    /// Runs a closure against the task table, using the sharded task table
    /// when available, otherwise falling back to RuntimeState's embedded table.
    ///
    /// This is the hot-path accessor: when `task_table` is `Some`, only the
    /// task shard lock is acquired, avoiding contention with region/obligation
    /// mutations.
    #[inline]
    fn with_task_table<R, F: FnOnce(&mut TaskTable) -> R>(&self, f: F) -> R {
        if let Some(tt) = &self.task_table {
            let mut guard = tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&mut guard)
        } else {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&mut state.tasks)
        }
    }

    /// Read-only version of [`with_task_table`] for task record lookups.
    #[inline]
    fn with_task_table_ref<R, F: FnOnce(&TaskTable) -> R>(&self, f: F) -> R {
        if let Some(tt) = &self.task_table {
            let guard = tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&guard)
        } else {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&state.tasks)
        }
    }

    /// Returns the preemption fairness metrics for this worker.
    #[must_use]
    pub fn preemption_metrics(&self) -> &PreemptionMetrics {
        &self.preemption_metrics
    }

    /// Returns preferred-vs-remote steal counters for this worker.
    #[must_use]
    pub fn steal_locality_counters(&self) -> StealLocalityCounters {
        self.steal_locality_counters
    }

    /// Applies a runtime regime-shift receipt to the adaptive cancel-streak policy.
    ///
    /// The conservative response to a scheduler metric change-point is to
    /// forget stale EXP3/UCB learning and restart from priors. This method does
    /// not alter queue contents or take an aggressive scheduling action; it only
    /// resets the adaptive controller when it is enabled for a known runtime
    /// series.
    #[must_use]
    pub fn apply_changepoint_detection_to_adaptive_cancel_streak(
        &mut self,
        detection: crate::runtime::changepoint::ChangePointDetection,
    ) -> bool {
        if matches!(
            detection.series,
            crate::runtime::changepoint::RuntimeMetricSeries::Custom(_)
        ) {
            return false;
        }

        let Some(policy) = self.adaptive_cancel_policy.as_mut() else {
            return false;
        };

        policy.reset_to_priors();
        self.preemption_metrics.adaptive_epochs = policy.epoch_count;
        self.preemption_metrics.adaptive_current_limit = policy.current_limit();
        self.preemption_metrics.adaptive_reward_ema = policy.reward_ema;
        self.preemption_metrics.adaptive_e_value = policy.e_value();

        trace!(
            worker_id = self.id,
            series = detection.series.as_str(),
            detector = ?detection.detector,
            direction = ?detection.direction,
            sample_index = detection.sample_index,
            adaptive_limit = self.preemption_metrics.adaptive_current_limit,
            "changepoint reset adaptive cancel-streak policy to priors"
        );

        true
    }

    /// Builds a deterministic fairness certificate from current metrics.
    ///
    /// This certificate is intended for invariant auditing and replay reports.
    #[must_use]
    pub fn preemption_fairness_certificate(&self) -> PreemptionFairnessCertificate {
        let adaptive_current_limit = self.adaptive_cancel_policy.as_ref().map_or(
            self.cancel_streak_limit,
            AdaptiveCancelStreakPolicy::current_limit,
        );
        let effective_limit = self
            .preemption_metrics
            .max_effective_limit_observed
            .max(adaptive_current_limit)
            .max(1);

        PreemptionFairnessCertificate {
            base_limit: adaptive_current_limit,
            effective_limit,
            observed_max_cancel_streak: self.preemption_metrics.max_cancel_streak,
            cancel_dispatches: self.preemption_metrics.cancel_dispatches,
            timed_dispatches: self.preemption_metrics.timed_dispatches,
            ready_dispatches: self.preemption_metrics.ready_dispatches,
            fairness_yields: self.preemption_metrics.fairness_yields,
            observed_max_ready_stall_steps: self.preemption_metrics.max_ready_dispatch_stall,
            observed_max_timed_stall_steps: self.preemption_metrics.max_timed_dispatch_stall,
            ready_priority_inversions: self.preemption_metrics.ready_priority_inversions,
            max_ready_priority_inversion_gap: self
                .preemption_metrics
                .max_ready_priority_inversion_gap,
            fallback_cancel_dispatches: self.preemption_metrics.fallback_cancel_dispatches,
            base_limit_exceedances: self.preemption_metrics.base_limit_exceedances,
            effective_limit_exceedances: self.preemption_metrics.effective_limit_exceedances,
            adaptive_enabled: self.adaptive_cancel_policy.is_some(),
            adaptive_current_limit,
        }
    }

    #[inline]
    fn preemption_dispatches(&self) -> u64 {
        self.preemption_metrics
            .cancel_dispatches
            .saturating_add(self.preemption_metrics.timed_dispatches)
            .saturating_add(self.preemption_metrics.ready_dispatches)
    }

    fn publish_preemption_fairness_certificate(&mut self) {
        let dispatches = self.preemption_dispatches();
        let certificate = self.preemption_fairness_certificate();
        *self.preemption_fairness_snapshot.write() = certificate;
        self.last_published_preemption_dispatches = dispatches;
    }

    #[inline]
    fn publish_preemption_fairness_certificate_if_due(&mut self) {
        if self
            .preemption_dispatches()
            .saturating_sub(self.last_published_preemption_dispatches)
            >= PREEMPTION_FAIRNESS_PUBLISH_INTERVAL
        {
            self.publish_preemption_fairness_certificate();
        }
    }

    #[inline]
    fn publish_preemption_fairness_certificate_before_idle(&mut self) {
        if self.preemption_dispatches() != self.last_published_preemption_dispatches {
            self.publish_preemption_fairness_certificate();
        }
    }

    /// Attaches an evidence sink for scheduler decision tracing.
    #[cfg(feature = "full-runtime")]
    pub fn set_evidence_sink(&mut self, sink: Arc<dyn crate::evidence_sink::EvidenceSink>) {
        self.evidence_sink = Some(sink);
    }

    /// Force the cached scheduling suggestion for testing the boosted 2L+1
    /// fairness bound under `DrainObligations`/`DrainRegions`.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn set_cached_suggestion(&mut self, suggestion: SchedulingSuggestion) {
        self.cached_suggestion = suggestion;
    }

    /// Disable the Bayesian decision-contract modulation layer so tests can
    /// observe the raw Lyapunov governor suggestion. The contract's default
    /// near-uniform prior biases toward CONSERVATIVE (=> MeetDeadlines), which
    /// masks the governor's potential-driven DrainObligations/DrainRegions
    /// signal in unit tests that set up an explicit drain scenario.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn disable_decision_contract_for_test(&mut self) {
        #[cfg(feature = "full-runtime")]
        {
            self.decision_contract = None;
            self.decision_posterior = None;
        }
    }

    #[cfg(feature = "full-runtime")]
    fn emit_scheduler_evidence_for_suggestion(&self, suggestion: SchedulingSuggestion) {
        let Some(ref sink) = self.evidence_sink else {
            return;
        };

        let snapshot = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.lyapunov_snapshot_locked(&state)
        };
        let ready_queue_depth = self.ready_queue_depth_signal();
        #[allow(clippy::cast_possible_truncation)]
        let ready_queue_depth = ready_queue_depth as u32;
        let suggestion_str = match suggestion {
            SchedulingSuggestion::MeetDeadlines => "meet_deadlines",
            SchedulingSuggestion::DrainObligations => "drain_obligations",
            SchedulingSuggestion::DrainRegions => "drain_regions",
            SchedulingSuggestion::NoPreference => "no_preference",
        };
        let cancel_depth =
            snapshot.cancel_requested_tasks + snapshot.cancelling_tasks + snapshot.finalizing_tasks;
        crate::evidence_sink::emit_scheduler_evidence(
            sink.as_ref(),
            suggestion_str,
            cancel_depth,
            snapshot.draining_regions,
            ready_queue_depth,
            self.decision_contract
                .as_ref()
                .is_some_and(|_| self.decision_posterior.is_some()),
        );
    }

    #[inline]
    fn current_base_cancel_limit(&self) -> usize {
        self.adaptive_cancel_policy
            .as_ref()
            .map_or(
                self.cancel_streak_limit,
                AdaptiveCancelStreakPolicy::current_limit,
            )
            .max(1)
    }

    fn potential_from_snapshot(snapshot: &StateSnapshot) -> f64 {
        let w = PotentialWeights::default();
        let task_component = w.w_tasks * f64::from(snapshot.live_tasks);
        #[allow(clippy::cast_precision_loss)]
        let obligation_age_seconds = snapshot.obligation_age_sum_ns as f64 / 1_000_000_000.0;
        let obligation_component = w.w_obligation_age * obligation_age_seconds;
        let region_component = w.w_draining_regions * f64::from(snapshot.draining_regions);
        let deadline_component = w.w_deadline_pressure * snapshot.deadline_pressure;
        task_component + obligation_component + region_component + deadline_component
    }

    /// Ordered minimal Lyapunov snapshot (E1.2 subsystem 3d; E1.1 rows
    /// T06/T07/T14): the caller holds the unified state lock; task counters
    /// come from the dispatch table (B → A canonical, A released before B)
    /// when this worker runs against an external shard, otherwise from the
    /// embedded table.
    fn lyapunov_snapshot_locked(&self, state: &RuntimeState) -> StateSnapshot {
        // Production effects are timestamped by the runtime timer driver;
        // state.now is advanced only by logical/lab callers. Use one sample
        // for all pressure and age terms, preserving logical time when no
        // driver is installed.
        let now = state
            .timer_driver()
            .map_or(state.now, TimerDriverHandle::now);
        match &self.task_table {
            Some(tt) => {
                let table = tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                StateSnapshot::from_runtime_state_with_tasks_at(state, &table, now)
            }
            None => StateSnapshot::from_runtime_state_at(state, now),
        }
    }

    fn capture_adaptive_snapshot(&self) -> AdaptiveEpochSnapshot {
        let snapshot = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.lyapunov_snapshot_locked(&state)
        };
        AdaptiveEpochSnapshot {
            potential: Self::potential_from_snapshot(&snapshot),
            deadline_pressure: snapshot.deadline_pressure,
            effective_limit_exceedances: self.preemption_metrics.effective_limit_exceedances,
            fallback_cancel_dispatches: self.preemption_metrics.fallback_cancel_dispatches,
        }
    }

    fn ensure_adaptive_epoch_started(&mut self) {
        if self
            .adaptive_cancel_policy
            .as_ref()
            .is_none_or(|p| p.epoch_start.is_some())
        {
            return;
        }
        let snap = self.capture_adaptive_snapshot();
        if let Some(policy) = self.adaptive_cancel_policy.as_mut() {
            policy.begin_epoch(snap);
        }
    }

    fn adaptive_on_dispatch(&mut self) {
        self.ensure_adaptive_epoch_started();
        let should_close_epoch = self
            .adaptive_cancel_policy
            .as_mut()
            .is_some_and(AdaptiveCancelStreakPolicy::on_dispatch);
        if !should_close_epoch {
            return;
        }

        let snapshot_end = self.capture_adaptive_snapshot();
        let reward = self
            .adaptive_cancel_policy
            .as_mut()
            .and_then(|p| p.complete_epoch(snapshot_end));

        if let Some(policy) = self.adaptive_cancel_policy.as_ref() {
            self.preemption_metrics.adaptive_epochs = policy.epoch_count;
            self.preemption_metrics.adaptive_current_limit = policy.current_limit();
            self.preemption_metrics.adaptive_reward_ema = policy.reward_ema;
            self.preemption_metrics.adaptive_e_value = policy.e_value();
        }

        if let Some(reward_value) = reward {
            let _ = reward_value;
            // Log the unwrapped f64 directly. The previous form was
            // `if let Some(_reward) = reward { trace!(reward = reward, ...) }`
            // which bound `_reward` but referenced the outer `Option<f64>` —
            // so the emitted field went through tracing's `Value` impl for
            // `Option<T>` rather than for `f64`, leaving the rendering
            // dependent on which adapter is active and producing a
            // `Some(...)`-shaped value when fallbacks pick the Debug path.
            trace!(
                worker_id = self.id,
                reward = reward_value,
                adaptive_limit = self.preemption_metrics.adaptive_current_limit,
                adaptive_epochs = self.preemption_metrics.adaptive_epochs,
                adaptive_e_value = self.preemption_metrics.adaptive_e_value,
                "adaptive cancel-streak epoch update"
            );
        }
    }

    fn abort_adaptive_epoch(&mut self) {
        if let Some(policy) = self.adaptive_cancel_policy.as_mut() {
            policy.abort_epoch();
        }
    }

    /// The follower park when the reactor standby is enabled (GH #83, T > 0).
    ///
    /// Claims the standby role when no follower holds it. Otherwise parks as
    /// an idle loop does, without the `!is_polling` predicate: only the
    /// standby watches a free reactor. A wake with nothing to run tries the
    /// role again before reactor election, so a promote (from a release that
    /// read NONE, or from a leaving standby) produces a standby, not an
    /// immediate poller. Returns whether this worker leaves responsible for a
    /// free reactor (`carried_reactor`): it took the reactor over, or woke to
    /// work with the reactor free.
    fn follow_with_standby(
        &mut self,
        io: &IoDriverHandle,
        next_deadline: Option<Time>,
        watch_cap: Option<Duration>,
        lifo_idle: &LifoIdle,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> bool {
        let coordinator = Arc::clone(&self.coordinator);
        let capped = |wait: Duration| watch_cap.map_or(wait, |cap| wait.min(cap));
        loop {
            if coordinator.claim_standby(self.id) {
                return matches!(
                    self.stand_by(io, next_deadline, watch_cap, lifo_idle, should_stop),
                    StandbyExit::TakeOver
                );
            }
            // Another follower stands by.
            let io_phase = IoPhaseOutcome::Follower;
            if let Some(deadline) = next_deadline {
                let now = self.current_scheduler_time();
                let nanos = if deadline > now {
                    deadline.duration_since(now)
                } else {
                    STALE_DUE_DEADLINE_PARK_NANOS
                };
                record_backoff_timeout_park(&mut self.preemption_metrics, io_phase, nanos);
                self.parker
                    .park_timeout_unless(capped(Duration::from_nanos(nanos)), || {
                        coordinator.lifo_watch_requested()
                    });
            } else if let Some(cap) = watch_cap {
                record_backoff_timeout_park(
                    &mut self.preemption_metrics,
                    io_phase,
                    u64::try_from(cap.as_nanos()).unwrap_or(u64::MAX),
                );
                self.parker.park_timeout(cap);
            } else {
                record_backoff_indefinite_park(&mut self.preemption_metrics, io_phase);
                self.parker
                    .park_unless(|| coordinator.lifo_watch_requested());
            }
            // Woken by work, a promote, the LIFO watch, its deadline or
            // shutdown. Back to dispatch unless there is nothing to run and
            // the standby role may be free.
            if watch_cap.is_some()
                || self.standby_must_return(next_deadline, lifo_idle, should_stop)
            {
                return !io.is_polling();
            }
        }
    }

    /// Whether the standby, or a follower about to re-park, must go back to
    /// dispatch: shutdown, a stop request, the LIFO watch, its own deadline,
    /// or queued work. The queue checks are the idle loop's (the lock-free
    /// probe, then the mutex-backed checks it makes before parking); a
    /// merely-due global timed entry is the reactor leader's to drive.
    fn standby_must_return(
        &self,
        next_deadline: Option<Time>,
        lifo_idle: &LifoIdle,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> bool {
        if self.shutdown.load(Ordering::Relaxed)
            || should_stop()
            || lifo_idle.must_look()
            || self.coordinator.lifo_watch_requested()
        {
            return true;
        }
        let now = self.current_scheduler_time();
        next_deadline.is_some_and(|deadline| deadline <= now) || self.has_queued_work(now)
    }

    /// Whether a queue that this worker dispatches from holds work.
    fn has_queued_work(&self, now: Time) -> bool {
        !self.fast_queue.is_empty()
            || !self.global_ready_buffer.is_empty()
            || self.global.has_cancel_work()
            || self.global.has_ready_work()
            || self.pending_cancel_dispatch_ready.load(Ordering::Acquire)
            || self.prepared_cleanup_retirements_queued()
            || self.heap_retirements_queued()
            || self
                .spawn_mailbox
                .as_ref()
                .is_some_and(|mailbox| !mailbox.is_empty())
            || self.obligation_posts_queued()
            || !crate::runtime::spawn_mailbox::local_spawn_lane_is_empty()
            || !self.local_ready.lock().is_empty()
            || self.local.lock().has_runnable_work(now)
    }

    /// The reactor standby (GH #83): one follower watches a released reactor
    /// and takes it over once the latest release is `T` old with no turn
    /// running. It leaves before that, handing the role on, for work, its
    /// deadline, the LIFO watch, a stop request or shutdown.
    ///
    /// TIMED: sleeps until `released_at + T`, re-derived after every wake, so
    /// a later release only moves the deadline later and never past that
    /// release plus `T`; a stale read only makes it earlier. WAITING: a turn
    /// is running, so it sleeps until a release; the store of WAITING, fence
    /// S and the epoch re-read pair with the releaser's fence R (see
    /// [`WorkerCoordinator::release_reactor`]): either the releaser reads
    /// WAITING and unparks it, or this re-read sees the new epoch.
    fn stand_by(
        &self,
        io: &IoDriverHandle,
        next_deadline: Option<Time>,
        watch_cap: Option<Duration>,
        lifo_idle: &LifoIdle,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> StandbyExit {
        let coordinator = &*self.coordinator;
        let timed = (self.id << STANDBY_INDEX_SHIFT) | STANDBY_TIMED;
        let waiting = (self.id << STANDBY_INDEX_SHIFT) | STANDBY_WAITING;
        let standby_nanos = coordinator.standby_nanos();
        let deadline_cap = |wait: Option<Duration>| {
            let own = next_deadline.map(|deadline| {
                let now = self.current_scheduler_time();
                Duration::from_nanos(if deadline > now {
                    deadline.duration_since(now)
                } else {
                    STALE_DUE_DEADLINE_PARK_NANOS
                })
            });
            [wait, own, watch_cap].into_iter().flatten().min()
        };
        loop {
            if self.standby_must_return(next_deadline, lifo_idle, should_stop) {
                standby_test_point(StandbyPoint::BeforeLeave);
                coordinator.leave_standby(io);
                return StandbyExit::Left;
            }
            let epoch = coordinator.release_epoch.load(Ordering::Acquire);
            if io.is_polling() {
                standby_test_point(StandbyPoint::SawTurn);
                coordinator.standby.store(waiting, Ordering::Relaxed);
                crate::sync::atomic::fence(Ordering::SeqCst); // S
                if coordinator.release_epoch.load(Ordering::Relaxed) != epoch {
                    continue;
                }
                match deadline_cap(None) {
                    Some(wait) => self
                        .parker
                        .park_timeout_unless(wait, || coordinator.lifo_watch_requested()),
                    None => self
                        .parker
                        .park_unless(|| coordinator.lifo_watch_requested()),
                }
                continue;
            }
            let due = coordinator
                .released_at
                .load(Ordering::Relaxed)
                .saturating_add(standby_nanos);
            let now = reactor_standby_clock_nanos();
            if now >= due {
                // The latest release has been unwatched for T: take it over.
                coordinator.standby.store(STANDBY_NONE, Ordering::Relaxed);
                return StandbyExit::TakeOver;
            }
            coordinator.standby.store(timed, Ordering::Relaxed);
            let wait = deadline_cap(Some(Duration::from_nanos(due - now)))
                .unwrap_or_else(|| Duration::from_nanos(due - now));
            self.parker
                .park_timeout_unless(wait, || coordinator.lifo_watch_requested());
        }
    }

    /// How long this worker, now the poller, may block in the reactor.
    ///
    /// Decided only after the election: a wake ends just the turn that
    /// receives it. Work, a stop request or an earlier timer that arrived
    /// before the election may have had its wake taken by another worker's
    /// turn, and that worker, a follower now, leaves shared timers to this
    /// one (br-asupersync-bi2462.356). Nothing here runs foreign code, which
    /// could hold up the reactor for every worker.
    fn idle_io_timeout(
        &self,
        quick_poll: bool,
        wait_cap: Option<Duration>,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> Option<Duration> {
        if quick_poll {
            return Some(Duration::ZERO);
        }

        let now = self.current_scheduler_time();
        let local_deadline = self.local.lock().next_deadline();
        let timer_deadline = self
            .timer_driver
            .as_ref()
            .and_then(TimerDriverHandle::observed_deadline);
        let global_deadline = self.global.peek_earliest_deadline();

        let next_deadline = [timer_deadline, local_deadline, global_deadline]
            .into_iter()
            .flatten()
            .min();

        let timeout = next_deadline
            .map(|deadline| {
                if deadline > now {
                    Duration::from_nanos(deadline.duration_since(now))
                } else {
                    Duration::ZERO
                }
            })
            .or(Some(IDLE_IO_POLL_MAX_TIMEOUT));

        // Do not block in I/O while spawn admission work remains. A denied
        // request produces no runnable task; without this mailbox check, the
        // next request could wait for the full idle I/O timeout before the
        // scheduler loop revisits admission. Obligation posts left over from
        // this worker's own polls woke nobody, so they count as work too.
        let io_timeout = select_io_poll_timeout(
            timeout,
            self.fast_queue.is_empty(),
            self.shutdown.load(Ordering::Acquire) || should_stop() || self.has_queued_work(now),
        );
        match (io_timeout, wait_cap) {
            (Some(timeout), Some(cap)) => Some(timeout.min(cap)),
            (None, cap) => cap,
            (timeout, None) => timeout,
        }
    }

    /// `quick_poll` (GH#58, idle-return mode) turns the reactor without
    /// blocking so already-arrived readiness becomes runnable work. A
    /// `wait_cap` bounds how long the turn may block: the LIFO watcher's next
    /// look (GH #84). With `should_stop` true the turn does not block.
    fn drive_io_phase(
        &self,
        quick_poll: bool,
        wait_cap: Option<Duration>,
        should_stop: &mut dyn FnMut() -> bool,
    ) -> IoPhaseOutcome {
        let Some(io) = &self.io_driver else {
            return IoPhaseOutcome::NoProgress;
        };

        if self.shutdown.load(Ordering::Acquire) {
            return IoPhaseOutcome::NoProgress;
        }

        // The exact next deadline, asked before the election because it can
        // drop the wakers of cancelled timers. The poller then only needs the
        // driver's bound, which every timer registered from here on lowers.
        if let Some(timer) = &self.timer_driver {
            let _ = timer.next_deadline();
        }
        standby_test_point(StandbyPoint::BeforeElection);
        // This worker has nothing else to run, so the first task the turn wakes
        // is kept for it instead of unparking another worker and re-arming the
        // reactor (br-asupersync-issue65-criticisms-kpmoy5.1.11). A kept wake
        // always reports Progress, so the loop dispatches it before parking.
        let mut io_timeout = None;
        let turn = IdleReactorTurn::enter(&self.coordinator);
        let turned = io.try_turn_deciding(
            || {
                io_timeout = self.idle_io_timeout(quick_poll, wait_cap, should_stop);
                io_timeout
            },
            |_, _| {},
        );
        let kept_a_wake = IdleReactorTurn::kept_a_wake();
        drop(turn);
        match turned {
            Ok(Some(n)) => {
                // We successfully polled the reactor (we are the leader for this turn).
                // If n > 0, we woke some tasks.
                // If n == 0 but we had a non-zero timeout, we spent time blocking,
                // so we should continue the loop to check queues again.
                // If n == 0 and timeout was ZERO, we did a quick poll and found nothing.
                if n > 0 || io_timeout != Some(Duration::ZERO) || kept_a_wake {
                    IoPhaseOutcome::Progress
                } else {
                    IoPhaseOutcome::NoProgress
                }
            }
            Ok(None) | Err(_) if kept_a_wake => IoPhaseOutcome::Progress,
            Ok(None) => {
                // Another thread is already polling (we are a follower).
                // Do not busy loop. Proceed to backoff/park logic.
                IoPhaseOutcome::Follower
            }
            Err(_) => IoPhaseOutcome::PollError,
        }
    }

    #[inline]
    fn reset_empty_backoff(&mut self) {
        self.empty_backoff = 0;
    }

    #[inline]
    fn advance_empty_backoff(&mut self) -> EmptyBackoffAction {
        if self.empty_backoff < SPIN_LIMIT {
            self.empty_backoff += 1;
            EmptyBackoffAction::Spin
        } else if self.empty_backoff < EMPTY_BACKOFF_PARK_THRESHOLD {
            self.empty_backoff += 1;
            EmptyBackoffAction::Yield
        } else {
            EmptyBackoffAction::Park
        }
    }

    /// Runs the worker scheduling loop.
    ///
    /// The loop maintains strict priority ordering:
    /// 1. Process expired timers (wakes tasks via their wakers)
    /// 2. Cancel work (global then local)
    /// 3. Timed work (global then local)
    /// 4. Ready work (global then local)
    /// 5. Steal from other workers
    /// 6. Park (with timeout based on next timer deadline)
    pub fn run_loop(&mut self) {
        self.run_loop_until(&mut || false, false);
    }

    /// A native worker thread's whole run: [`Self::run_loop`] until shutdown.
    /// Then, on this thread and before it exits, this runtime's `spawn_local`
    /// requests still queued on the thread's lane resolve as cancelled, also
    /// when the loop unwinds (br-asupersync-01oghn M1).
    #[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
    pub(crate) fn run_worker_thread(&mut self) {
        let _cancel_on_exit = self.spawn_mailbox.as_ref().map(|mailbox| {
            crate::runtime::spawn_mailbox::CancelLocalSpawnsOnExit(Arc::clone(mailbox))
        });
        self.run_loop();
    }

    /// [`Self::run_loop`] with additional stop conditions (GH#58: the
    /// current-thread driver borrows the worker for `Runtime::block_on`).
    ///
    /// Returns when shutdown is signalled, or when `should_stop` returns
    /// true, even if this thread's local-spawn lane is not empty. The predicate is
    /// checked between dispatches and before every park, so a caller that
    /// raises a flag and wakes this worker (parker + reactor) regains the
    /// thread at the next dispatch boundary. Pending `!Send` spawns stay on
    /// this thread's lane for its next dispatch loop; the loan protocol refuses
    /// a worker handover while that lane remains non-empty.
    ///
    /// With `return_when_idle` the loop also returns instead of parking once
    /// nothing is runnable: no dispatchable task, no ready finalizer, no
    /// queued cancel/ready work, no pending spawn or cancel command, and a
    /// zero-timeout reactor poll found nothing. Timers due at that moment
    /// have already fired; tasks parked on later timers or external events
    /// stay parked.
    pub(crate) fn run_loop_until(
        &mut self,
        should_stop: &mut dyn FnMut() -> bool,
        return_when_idle: bool,
    ) {
        // Set thread-local scheduler for this worker thread.
        let _guard = ScopedLocalScheduler::new(Arc::clone(&self.local));
        // Set thread-local fast queue for O(1) ready-lane operations.
        let _queue_guard = LocalQueue::set_current(self.fast_queue.clone());
        // Set thread-local non-stealable queue for local (!Send) tasks.
        let _local_ready_guard = ScopedLocalReady::new(Arc::clone(&self.local_ready));
        // Set thread-local worker id for routing pinned local tasks.
        let _worker_guard = ScopedWorkerId::new(self.id);
        // Bind the process-thread-local spawn lane to this runtime instance.
        // Numeric worker ids and ambient RuntimeHandles are not authoritative:
        // both can describe another runtime during nested execution.
        let _local_spawn_owner_guard = self.spawn_mailbox.as_ref().map(|mailbox| {
            crate::runtime::spawn_mailbox::ScopedLocalSpawnLaneOwner::new(Arc::clone(mailbox))
        });

        // GH#58: `!Send` futures are kept per runtime on this thread, so a
        // thread that drives several runtimes never mixes their task ids.
        let _store_key_guard =
            crate::runtime::local::ScopedLocalStoreKey::new(self.local_store_key());
        // GH#58: local tasks whose future lives on this thread but that were
        // woken while the worker ran elsewhere are runnable again here.
        self.rescue_stranded_local_tasks();
        self.scheduler_ticks.resolve(&self.state);
        let lifo_was_enabled = std::mem::replace(&mut self.lifo_enabled, true);
        // Also carried by a promoted follower while the reactor is free:
        // its next dispatch can select owner-local work before re-election.
        let mut left_reactor = false;
        // With the reactor standby (GH #83, T > 0): this follower found the
        // reactor free, or took it over as the standby, and has not reached
        // election yet. Owner-local work selected first must not leave the
        // reactor unwatched behind its poll. `left_reactor` stays this
        // worker's own released turn.
        let mut carried_reactor = false;
        // This loop's part in watching the LIFO slots (GH #84).
        let mut lifo_idle = LifoIdle::new(Arc::clone(&self.coordinator), self.id);

        'dispatch: loop {
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            // The stop predicate is authoritative even while the local spawn
            // lane holds requests: waiting for the lane to drain let a local
            // task that re-spawns its successor on every poll keep the loop
            // (and a `block_on` in its bounded post-root drain) running
            // forever (asupersync-e74m5x). Requests still on the lane are
            // admitted by the next dispatch loop on this thread; the loan
            // protocol refuses a handover while the lane is non-empty.
            if should_stop() {
                break;
            }
            if let Some(retirement) = self.take_prepared_cleanup_retirement() {
                lifo_idle.leave();
                self.reset_empty_backoff();
                // Storage destructors can run user code. Release carried
                // reactor ownership just as before an ordinary task poll.
                if std::mem::take(&mut left_reactor) {
                    self.coordinator.release_reactor();
                } else if std::mem::take(&mut carried_reactor) {
                    if let Some(io) = self.io_driver.as_ref() {
                        self.coordinator.cover_free_reactor(io);
                    }
                }
                if let Some(timer) = &self.timer_driver {
                    let _ = timer.process_timers();
                }
                drop(retirement);
                self.poll_busy_io_if_due();
                continue;
            }
            if let Some(task) = self.next_task() {
                lifo_idle.leave();
                self.reset_empty_backoff();
                if std::mem::take(&mut left_reactor) {
                    // The selected task can spend arbitrarily long in poll.
                    // Keeping its first wake locally must not strand I/O or
                    // shared timers behind that task (GH #83).
                    self.coordinator.release_reactor();
                } else if std::mem::take(&mut carried_reactor) {
                    if let Some(io) = self.io_driver.as_ref() {
                        self.coordinator.cover_free_reactor(io);
                    }
                }
                self.execute(task);
                self.publish_preemption_fairness_certificate_if_due();
                self.poll_busy_io_if_due();
                continue;
            }

            lifo_idle.enter();
            if let Some(task) = lifo_idle.look(lifo_watch_nanos()) {
                // Its worker is still in the poll that woke it: run it here
                // through the ordinary selection (GH #84).
                self.fast_queue.push(task);
                continue;
            }

            self.publish_preemption_fairness_certificate_before_idle();

            if self.schedule_ready_finalizers() {
                continue;
            }

            // PHASE 5: Drive I/O (Leader/Follower pattern).
            self.busy_turns_since_io = 0;
            let io_phase = self.drive_io_phase(
                return_when_idle,
                lifo_idle.wait_cap(lifo_watch_nanos()),
                should_stop,
            );
            // Include a successful zero-timeout miss: runnable work can race
            // the idle probe. Only a follower knows another poller owns I/O.
            left_reactor =
                self.io_driver.is_some() && !matches!(io_phase, IoPhaseOutcome::Follower);
            // Election ran: a turn of its own, or another poller owns I/O.
            carried_reactor = false;
            if matches!(io_phase, IoPhaseOutcome::Progress) {
                // We polled I/O, so we might have woken tasks. Continue loop.
                continue;
            }

            // PHASE 6: Backoff before parking
            // Keep this cheap fast-queue probe before the idle loop, then
            // re-check it alongside global work without resetting the
            // persistent empty backoff budget on spurious runnable flicker.
            if !self.fast_queue.is_empty() {
                continue;
            }

            loop {
                // Check shutdown (or a stop request) before parking to avoid
                // hanging in the backoff loop.
                if self.shutdown.load(Ordering::Relaxed) || should_stop() {
                    break;
                }
                // The LIFO watch needs this loop at its look (GH #84).
                if lifo_idle.must_look() {
                    break;
                }

                // Get current time for runnable checks
                let now = self.current_scheduler_time();

                // Lock-free check: ready/cancel queues and the fast queue are
                // concrete runnable work. A merely-due timed entry is only a
                // maybe-runnable signal; after `next_task()` found no task, it
                // must consume the empty backoff budget instead of keeping the
                // worker out of the park branch forever.
                if !self.fast_queue.is_empty()
                    || !self.global_ready_buffer.is_empty()
                    || self.global.has_cancel_work()
                    || self.global.has_ready_work()
                    || self.pending_cancel_dispatch_ready.load(Ordering::Acquire)
                    || self.prepared_cleanup_retirements_queued()
                    || self.heap_retirements_queued()
                    || self
                        .spawn_mailbox
                        .as_ref()
                        .is_some_and(|mailbox| !mailbox.is_empty())
                    || self.obligation_posts_queued()
                {
                    break;
                }

                if self.global.has_runnable_work(now) {
                    match self.advance_empty_backoff() {
                        EmptyBackoffAction::Spin => {
                            crate::runtime::metrics::record_worker_spin();
                            std::hint::spin_loop();
                            break;
                        }
                        EmptyBackoffAction::Yield => {
                            crate::runtime::metrics::record_sched_yield();
                            std::thread::yield_now();
                            break;
                        }
                        EmptyBackoffAction::Park => {}
                    }
                }

                match self.advance_empty_backoff() {
                    EmptyBackoffAction::Spin => {
                        crate::runtime::metrics::record_worker_spin();
                        std::hint::spin_loop();
                    }
                    EmptyBackoffAction::Yield => {
                        crate::runtime::metrics::record_sched_yield();
                        std::thread::yield_now();
                    }
                    EmptyBackoffAction::Park if self.enable_parking || return_when_idle => {
                        // About to park: now check mutex-backed local queues.
                        // Deferred from the spin/yield phases to avoid 160 mutex
                        // round-trips per backoff cycle.
                        let (local_has_runnable, local_deadline) = {
                            let mut local = self.local.lock();
                            (local.has_runnable_work(now), local.next_deadline())
                        };
                        let local_ready_has_work = !self.local_ready.lock().is_empty();
                        let spawn_mailbox_has_work = self
                            .spawn_mailbox
                            .as_ref()
                            .is_some_and(|mailbox| !mailbox.is_empty());
                        let local_spawn_lane_has_work =
                            !crate::runtime::spawn_mailbox::local_spawn_lane_is_empty();
                        if local_has_runnable
                            || local_ready_has_work
                            || self.pending_cancel_dispatch_ready.load(Ordering::Acquire)
                            || self.prepared_cleanup_retirements_queued()
                            || self.heap_retirements_queued()
                            || spawn_mailbox_has_work
                            || local_spawn_lane_has_work
                        {
                            break;
                        }
                        if return_when_idle {
                            // Nothing is runnable: hand the thread back to
                            // the caller instead of parking (GH#58).
                            self.reset_empty_backoff();
                            break 'dispatch;
                        }
                        // The LIFO watcher sleeps no longer than until its
                        // next look, and no loop sleeps through a requested
                        // watch (GH #84).
                        let watch_cap = lifo_idle.wait_cap(lifo_watch_nanos());
                        let capped = |wait: Duration| watch_cap.map_or(wait, |cap| wait.min(cap));
                        let coordinator = &self.coordinator;
                        // Followers keep only their owner-local deadline;
                        // the current reactor leader drives shared deadlines.
                        let timer_deadline = self
                            .timer_driver
                            .as_ref()
                            .and_then(TimerDriverHandle::next_deadline);
                        let global_deadline = self.global.peek_earliest_deadline();
                        record_backoff_deadline_selection(
                            &mut self.preemption_metrics,
                            io_phase,
                            timer_deadline,
                            global_deadline,
                        );

                        let next_deadline = select_backoff_deadline(
                            io_phase,
                            timer_deadline,
                            local_deadline,
                            global_deadline,
                        );

                        if matches!(io_phase, IoPhaseOutcome::NoProgress)
                            && self.io_driver.is_some()
                        {
                            // Work that forced a quick poll can disappear
                            // while it runs. Re-elect instead of parking with
                            // no poller, but retain the exhausted-backoff
                            // kernel wait for a due/stale deadline signal.
                            let now = self.current_scheduler_time();
                            if next_deadline.is_some_and(|deadline| deadline <= now) {
                                record_backoff_timeout_park(
                                    &mut self.preemption_metrics,
                                    io_phase,
                                    STALE_DUE_DEADLINE_PARK_NANOS,
                                );
                                self.parker.park_timeout(Duration::from_nanos(
                                    STALE_DUE_DEADLINE_PARK_NANOS,
                                ));
                                // Keep the spent spin/yield budget until work
                                // actually dispatches or this signal clears.
                            } else {
                                self.reset_empty_backoff();
                            }
                            break;
                        }

                        if matches!(io_phase, IoPhaseOutcome::Follower)
                            && coordinator.standby_enabled()
                        {
                            // GH #83 bounded standby (T > 0): one follower
                            // watches a free reactor for at most T; the others
                            // sleep until work or a promote wakes them.
                            let io = self.io_driver.clone().expect("follower has an I/O driver");
                            carried_reactor = self.follow_with_standby(
                                &io,
                                next_deadline,
                                watch_cap,
                                &lifo_idle,
                                should_stop,
                            );
                            self.reset_empty_backoff();
                            break;
                        }

                        if matches!(io_phase, IoPhaseOutcome::Follower) {
                            let io = self.io_driver.as_ref().expect("follower has an I/O driver");
                            if let Some(deadline) = next_deadline {
                                let now = self.current_scheduler_time();
                                let nanos = if deadline > now {
                                    deadline.duration_since(now)
                                } else {
                                    STALE_DUE_DEADLINE_PARK_NANOS
                                };
                                record_backoff_timeout_park(
                                    &mut self.preemption_metrics,
                                    io_phase,
                                    nanos,
                                );
                                self.parker.park_timeout_unless(
                                    capped(Duration::from_nanos(nanos)),
                                    || !io.is_polling() || coordinator.lifo_watch_requested(),
                                );
                            } else if let Some(cap) = watch_cap {
                                record_backoff_timeout_park(
                                    &mut self.preemption_metrics,
                                    io_phase,
                                    u64::try_from(cap.as_nanos()).unwrap_or(u64::MAX),
                                );
                                self.parker.park_timeout_unless(cap, || !io.is_polling());
                            } else {
                                record_backoff_indefinite_park(
                                    &mut self.preemption_metrics,
                                    io_phase,
                                );
                                self.parker.park_unless(|| {
                                    !io.is_polling() || coordinator.lifo_watch_requested()
                                });
                            }
                            // The next selection may find owner-local work
                            // before this follower gets to reactor election.
                            // Carry the handoff forward so that work cannot
                            // strand another idle peer behind its task poll.
                            // An existing poller already owns responsibility;
                            // it will hand off when it leaves its own turn.
                            left_reactor = !io.is_polling();
                            // A handoff may carry no runnable task at all.
                            // Re-enter timer processing and reactor election,
                            // not the inner queue-only backoff loop.
                            self.reset_empty_backoff();
                            break;
                        }

                        if matches!(io_phase, IoPhaseOutcome::PollError) {
                            // A persistent poll failure must neither park
                            // forever as a follower nor spin on is_polling.
                            // Honor a nearer future deadline; a stale due
                            // entry still gets a finite error cooldown.
                            let now = self.current_scheduler_time();
                            let nanos = poll_error_retry_nanos(next_deadline, now);
                            record_backoff_timeout_park(
                                &mut self.preemption_metrics,
                                io_phase,
                                nanos,
                            );
                            self.parker
                                .park_timeout_unless(capped(Duration::from_nanos(nanos)), || {
                                    coordinator.lifo_watch_requested()
                                });
                            self.reset_empty_backoff();
                            break;
                        }

                        if let Some(next_deadline) = next_deadline {
                            // Re-fetch now to ensure we don't sleep if deadline passed during logic
                            let now = self.current_scheduler_time();
                            match classify_backoff_timeout_decision(io_phase, next_deadline, now) {
                                BackoffTimeoutDecision::ParkTimeout { nanos } => {
                                    record_backoff_timeout_park(
                                        &mut self.preemption_metrics,
                                        io_phase,
                                        nanos,
                                    );
                                    self.parker.park_timeout_unless(
                                        capped(Duration::from_nanos(nanos)),
                                        || coordinator.lifo_watch_requested(),
                                    );
                                    // br-asupersync-rr849p: this park was sized
                                    // by the nearest timer/EDF deadline, so on
                                    // wake that deadline is (close to) due.
                                    // Expired wheel timers only fire inside
                                    // `next_task()` (PHASE 0 `process_timers`);
                                    // the inner backoff loop re-checks queues
                                    // but never pumps the wheel, so looping
                                    // here strands due wheel timers (e.g. the
                                    // ~1ms fallback-rewake re-poll chain behind
                                    // every reactor-less read) until another
                                    // thread happens to pump it. Break to the
                                    // outer loop so this worker fires the
                                    // now-due deadline itself.
                                    self.reset_empty_backoff();
                                    break;
                                }
                                BackoffTimeoutDecision::DeadlineDue => {
                                    // `next_task()` already failed to dispatch
                                    // from this due signal. Treat it as a stale
                                    // timed-deadline flicker after the bounded
                                    // busy budget is exhausted, and enter the
                                    // kernel instead of burning another full
                                    // outer-loop spin/yield cycle.
                                    record_backoff_timeout_park(
                                        &mut self.preemption_metrics,
                                        io_phase,
                                        STALE_DUE_DEADLINE_PARK_NANOS,
                                    );
                                    self.parker.park_timeout(Duration::from_nanos(
                                        STALE_DUE_DEADLINE_PARK_NANOS,
                                    ));
                                    // br-asupersync-rr849p: the due signal may
                                    // be an unprocessed WHEEL timer rather than
                                    // a stale timed-lane entry. Only
                                    // `next_task()` can fire wheel timers, so
                                    // break out when the wheel itself is due;
                                    // genuine timed-lane flicker (wheel not
                                    // due) keeps the bounded inner-loop
                                    // behavior.
                                    let wheel_due = self
                                        .timer_driver
                                        .as_ref()
                                        .and_then(TimerDriverHandle::next_deadline)
                                        .is_some_and(|deadline| {
                                            deadline <= self.current_scheduler_time()
                                        });
                                    if wheel_due {
                                        self.reset_empty_backoff();
                                        break;
                                    }
                                }
                            }
                        } else if let Some(cap) = watch_cap {
                            record_backoff_timeout_park(
                                &mut self.preemption_metrics,
                                io_phase,
                                u64::try_from(cap.as_nanos()).unwrap_or(u64::MAX),
                            );
                            self.parker.park_timeout(cap);
                        } else {
                            // Followers park indefinitely.
                            record_backoff_indefinite_park(&mut self.preemption_metrics, io_phase);
                            self.parker
                                .park_unless(|| coordinator.lifo_watch_requested());
                        }
                        // After waking, re-check queues by continuing the loop.
                        // This fixes a lost-wakeup race where work arrives right as we park.
                        // Reset backoff to spin briefly before parking again (spurious wakeups).
                        self.reset_empty_backoff();
                        // Continue loop to re-check condition (no break!)
                    }
                    EmptyBackoffAction::Park => {
                        // Parking disabled; preserve the historical spin/yield cadence.
                        self.reset_empty_backoff();
                        break;
                    }
                }
            }

            // After backoff/park, reset the consecutive cancel counter.
            // We've given other work a chance during the backoff period.
            self.cancel_streak = 0;
            self.ready_dispatch_streak = 0;
        }
        lifo_idle.leave();
        if left_reactor {
            self.coordinator.release_reactor();
        } else if carried_reactor {
            if let Some(io) = self.io_driver.as_ref() {
                self.coordinator.cover_free_reactor(io);
            }
        }
        // The loop can stop between an execution and the next dispatch. A
        // task still in this worker's LIFO slot then goes to the global lane,
        // so it is neither stranded on this thread nor seen by a later
        // runtime (br-asupersync-issue65-criticisms-kpmoy5.1.11).
        self.lifo_enabled = lifo_was_enabled;
        if let Some((task, priority)) = take_lifo_task(&self.coordinator, self.id) {
            self.global.inject_ready(task, priority);
            self.coordinator.wake_one();
        }
        self.publish_preemption_fairness_certificate();
    }

    #[inline]
    fn fixed_ready_batch_size(&self) -> usize {
        self.steal_batch_size.max(1)
    }

    #[inline]
    fn reset_adaptive_batch_state(&mut self) {
        let fixed_batch_size = self.fixed_ready_batch_size();
        let last_combiner_claim_failures = self
            .global
            .ready_combiner_snapshot()
            .combiner_claim_failures;
        self.adaptive_batch_state = AdaptiveBatchRuntimeState {
            active_batch_size: fixed_batch_size,
            cooldown_remaining: 0,
            last_combiner_claim_failures,
            last_snapshot: None,
        };
    }

    #[doc(hidden)]
    #[cfg(any(test, feature = "test-internals"))]
    pub fn adaptive_batch_snapshot_for_test(&self) -> Option<AdaptiveBatchDecisionSnapshot> {
        self.adaptive_batch_state.last_snapshot
    }

    #[inline]
    fn select_ready_batch_decision(&mut self) -> AdaptiveBatchDecisionSnapshot {
        let fixed_batch_size = self.fixed_ready_batch_size();
        let ready_depth = self.global.ready_count();
        let combiner = self.global.ready_combiner_snapshot();
        let cancel_debt = self.cancel_debt_signal();
        let claim_failures_delta = combiner
            .combiner_claim_failures
            .saturating_sub(self.adaptive_batch_state.last_combiner_claim_failures);
        self.adaptive_batch_state.last_combiner_claim_failures = combiner.combiner_claim_failures;

        let mut selected_batch_size = fixed_batch_size;
        let mut reason = AdaptiveBatchDecisionReason::Disabled;

        if let Some(profile) = self.adaptive_batch_profile {
            let profile = profile.normalized(fixed_batch_size);
            if profile.enabled {
                if self.adaptive_batch_state.cooldown_remaining > 0 {
                    selected_batch_size = self
                        .adaptive_batch_state
                        .active_batch_size
                        .max(fixed_batch_size)
                        .clamp(profile.min_batch_size, profile.max_batch_size);
                    self.adaptive_batch_state.cooldown_remaining = self
                        .adaptive_batch_state
                        .cooldown_remaining
                        .saturating_sub(1);
                    self.preemption_metrics.adaptive_batch_cooldown_holds += 1;
                    reason = AdaptiveBatchDecisionReason::CooldownHold;
                } else if cancel_debt >= profile.cancel_debt_floor
                    && fixed_batch_size > profile.min_batch_size
                {
                    selected_batch_size = profile.min_batch_size;
                    self.adaptive_batch_state.active_batch_size = selected_batch_size;
                    self.preemption_metrics.adaptive_batch_cancel_floor_hits += 1;
                    reason = AdaptiveBatchDecisionReason::CancelDebtFloor;
                } else {
                    let combiner_ready = combiner.max_in_flight >= profile.scale_up_in_flight
                        || combiner.current_in_flight >= profile.scale_up_in_flight;
                    let claim_ready = claim_failures_delta >= profile.scale_up_claim_failures;
                    if ready_depth >= profile.scale_up_ready_depth
                        && combiner_ready
                        && claim_ready
                        && profile.max_batch_size > fixed_batch_size
                    {
                        selected_batch_size =
                            profile.contention_scale_up_batch_size(fixed_batch_size);
                        self.adaptive_batch_state.active_batch_size = selected_batch_size;
                        self.adaptive_batch_state.cooldown_remaining = profile.cooldown_steps;
                        self.preemption_metrics.adaptive_batch_scale_up_events += 1;
                        reason = AdaptiveBatchDecisionReason::ReadyContentionScaleUp;
                    } else {
                        selected_batch_size = fixed_batch_size;
                        self.adaptive_batch_state.active_batch_size = selected_batch_size;
                        reason = AdaptiveBatchDecisionReason::FixedFallback;
                    }
                }
            }
        }

        self.preemption_metrics.adaptive_batch_max_selected = self
            .preemption_metrics
            .adaptive_batch_max_selected
            .max(selected_batch_size);

        let snapshot = AdaptiveBatchDecisionSnapshot {
            selected_batch_size,
            fixed_batch_size,
            ready_depth,
            cancel_debt,
            combiner_in_flight: combiner.max_in_flight.max(combiner.current_in_flight),
            combiner_claim_failures_delta: claim_failures_delta,
            reason,
        };
        self.adaptive_batch_state.last_snapshot = Some(snapshot);
        snapshot
    }

    /// Inserts a delegated task's first cancel lane without consulting the task
    /// table, emitting evidence, or waking a worker. Its caller owns the
    /// authoritative record and Cx publication gates, so even an already-awake
    /// worker blocks at record lookup until the caller marks the lane Published.
    fn insert_deferred_cancel_lane_without_wake(
        &self,
        task_id: TaskId,
        priority: u8,
        is_local: bool,
        pinned_worker: Option<usize>,
    ) -> Result<DeferredCancelLanePublication, DeferredCancelLaneError> {
        if is_local {
            let Some(worker_id) = pinned_worker else {
                return Err(DeferredCancelLaneError::MissingPinnedWorker);
            };
            let Some(local) = self.all_local_schedulers.get(worker_id) else {
                return Err(DeferredCancelLaneError::PinnedWorkerUnavailable(worker_id));
            };
            let mut local = local.lock();
            if let Some(local_ready) = self.all_local_ready.get(worker_id) {
                local_ready.lock().tombstone(task_id);
            }
            local.move_to_cancel_lane(task_id, priority);
            drop(local);
            return Ok(DeferredCancelLanePublication {
                priority,
                wake_target: DeferredCancelWakeTarget::PinnedWorker(worker_id),
            });
        }

        self.global.remove_timed(task_id);
        self.global.inject_cancel(task_id, priority);
        Ok(DeferredCancelLanePublication {
            priority,
            wake_target: DeferredCancelWakeTarget::AnyWorker,
        })
    }

    /// Runs subscriber/time-source evidence and worker notification only after
    /// the record and Cx publication gates have been released.
    fn finish_deferred_cancel_lane_publication(
        &self,
        task_id: TaskId,
        publication: DeferredCancelLanePublication,
    ) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.record_scheduler_evidence_enqueue(task_id);
        })) {
            // Evidence collection can reach a tracing subscriber or time
            // source. The lane and Cx handoff are already authoritative; leak
            // an opaque panic payload rather than skipping the only worker
            // permit that makes the publication live.
            std::mem::forget(payload);
        }
        match publication.wake_target {
            DeferredCancelWakeTarget::AnyWorker => self.coordinator.wake_one(),
            DeferredCancelWakeTarget::PinnedWorker(worker_id) => {
                self.coordinator.wake_worker(worker_id);
            }
        }
    }

    /// Contains diagnostics on the cancellation consumer so a hostile tracing
    /// subscriber cannot abort the rest of an already-dequeued command batch.
    fn emit_cancel_diagnostic(diagnostic: impl FnOnce()) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(diagnostic)) {
            std::mem::forget(payload);
        }
    }

    fn publish_deferred_cancel_task(&self, task_id: TaskId, priority: u8) -> DeferredCancelPublish {
        let task_location = self.with_task_table_ref(|tasks| {
            tasks.task(task_id).map(|record| {
                record.wake_state.notify();
                (record.is_local(), record.pinned_worker())
            })
        });
        let Some((is_local, pinned_worker)) = task_location else {
            // A task completes and leaves the table on its own worker, so one
            // can finish between the cancellation and this publication.
            Self::emit_cancel_diagnostic(|| {
                trace!(?task_id, "deferred cancellation task already finished");
            });
            return DeferredCancelPublish::Finished;
        };

        match self.insert_deferred_cancel_lane_without_wake(
            task_id,
            priority,
            is_local,
            pinned_worker,
        ) {
            Ok(publication) => {
                self.finish_deferred_cancel_lane_publication(task_id, publication);
                DeferredCancelPublish::Published
            }
            Err(error) => {
                Self::emit_cancel_diagnostic(|| {
                    let _ = &error;
                    error!(
                        ?task_id,
                        ?error,
                        "deferred cancellation lane insertion failed"
                    );
                });
                DeferredCancelPublish::Failed
            }
        }
    }

    /// Applies task-handle cancellation commands on the runtime-owned side of
    /// the scheduler boundary. Producers mutate only checkpoint-visible Cx
    /// state and enqueue plain data; this consumer performs the authoritative
    /// TaskRecord transition, physically publishes every required lane, and
    /// only then dispatches the captured Wakers.
    fn drain_handle_cancel_requests(&self) {
        const HANDLE_CANCEL_BATCH: usize = 16;

        let Some(mailbox) = self.spawn_mailbox.as_ref() else {
            return;
        };
        if mailbox.handle_cancels_are_empty() {
            return;
        }
        let mut requests =
            SmallVec::<[crate::runtime::spawn_mailbox::HandleCancelRequest; HANDLE_CANCEL_BATCH]>::new();
        if mailbox.dequeue_handle_cancels_into_smallvec(HANDLE_CANCEL_BATCH, &mut requests) == 0 {
            return;
        }

        crate::runtime::spawn_mailbox::coalesce_handle_cancel_requests_in_place(&mut requests);
        let (tasks, delegated, immediate_wakes, immediate_admitted_slots) = if self
            .task_table
            .is_some()
        {
            let (tasks, delegated, mut immediate_wakes, immediate_admitted_slots, new_requests) =
                self.with_task_table(|tt| {
                    let mut tasks = SmallVec::<
                        [(
                            TaskId,
                            u8,
                            crate::types::task_context::CancelWakeEffects,
                            Option<Arc<crate::runtime::spawn_mailbox::AdmittedTaskSlot>>,
                        ); HANDLE_CANCEL_BATCH],
                    >::new();
                    let mut delegated = SmallVec::<
                        [(
                            TaskId,
                            u8,
                            crate::types::task_context::CancelWakeEffects,
                            Option<Arc<crate::runtime::spawn_mailbox::AdmittedTaskSlot>>,
                        ); 4],
                    >::new();
                    let mut immediate_wakes =
                        SmallVec::<[crate::types::task_context::CancelWakeEffects; 4]>::new();
                    let mut immediate_admitted_slots =
                        SmallVec::<[Arc<crate::runtime::spawn_mailbox::AdmittedTaskSlot>; 4]>::new(
                        );
                    let mut new_requests =
                        SmallVec::<[(TaskId, RegionId, Time); HANDLE_CANCEL_BATCH]>::new();
                    for request in requests {
                        let task_id = request.task_id;
                        let reason = request.reason;
                        let admitted_slot = request.admitted_slot;
                        let Some((effects, region_id, spawned_at)) =
                            tt.update_task(task_id, |record| {
                                let effects = record.request_cancel_for_handle_owned(reason);
                                (effects, record.owner, record.created_at)
                            })
                        else {
                            continue;
                        };
                        let (update, task_wakes) = effects.into_parts();
                        if cfg!(any(test, debug_assertions)) && update.newly_cancelled {
                            new_requests.push((task_id, region_id, spawned_at));
                        }
                        match update.route {
                            Some(route) if route.delegated_initial => delegated.push((
                                task_id,
                                route.priority,
                                task_wakes,
                                admitted_slot,
                            )),
                            Some(route) => {
                                tasks.push((task_id, route.priority, task_wakes, admitted_slot));
                            }
                            None => {
                                immediate_wakes.push(task_wakes);
                                if let Some(admitted_slot) = admitted_slot {
                                    immediate_admitted_slots.push(admitted_slot);
                                }
                            }
                        }
                    }
                    (
                        tasks,
                        delegated,
                        immediate_wakes,
                        immediate_admitted_slots,
                        new_requests,
                    )
                });
            if cfg!(any(test, debug_assertions)) && !new_requests.is_empty() {
                let mut checked =
                    SmallVec::<[(TaskId, RegionId, Time, bool); HANDLE_CANCEL_BATCH]>::new();
                self.with_task_table_ref(|tt| {
                    for (task_id, region_id, spawned_at) in new_requests {
                        let task_still_live = tt.task(task_id).is_some();
                        checked.push((task_id, region_id, spawned_at, !task_still_live));
                    }
                });
                let state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (task_id, region_id, spawned_at, allow_retired_noop) in checked {
                    if let Some(validation_result) = state.external_handle_cancel_request_violation(
                        task_id,
                        region_id,
                        spawned_at,
                        allow_retired_noop,
                    ) {
                        let mut diagnostic = crate::types::task_context::CancelWakeEffects::empty();
                        diagnostic.push_cancel_protocol_violation(
                            "external-shard task-handle cancellation",
                            validation_result,
                        );
                        immediate_wakes.push(diagnostic);
                    }
                }
            }
            (tasks, delegated, immediate_wakes, immediate_admitted_slots)
        } else {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut tasks = SmallVec::<
                [(
                    TaskId,
                    u8,
                    crate::types::task_context::CancelWakeEffects,
                    Option<Arc<crate::runtime::spawn_mailbox::AdmittedTaskSlot>>,
                ); HANDLE_CANCEL_BATCH],
            >::new();
            let mut delegated = SmallVec::<
                [(
                    TaskId,
                    u8,
                    crate::types::task_context::CancelWakeEffects,
                    Option<Arc<crate::runtime::spawn_mailbox::AdmittedTaskSlot>>,
                ); 4],
            >::new();
            let mut immediate_wakes =
                SmallVec::<[crate::types::task_context::CancelWakeEffects; 4]>::new();
            let mut immediate_admitted_slots =
                SmallVec::<[Arc<crate::runtime::spawn_mailbox::AdmittedTaskSlot>; 4]>::new();
            for request in requests {
                let task_id = request.task_id;
                let reason = request.reason;
                let admitted_slot = request.admitted_slot;
                let task_exists = state.task(task_id).is_some();
                let effects = state.cancel_task_for_handle(task_id, &reason);
                let (route, task_wakes) = effects.into_parts();
                match route {
                    Some(route) if route.delegated_initial => {
                        delegated.push((task_id, route.priority, task_wakes, admitted_slot))
                    }
                    Some(route) => {
                        tasks.push((task_id, route.priority, task_wakes, admitted_slot));
                    }
                    None => {
                        immediate_wakes.push(task_wakes);
                        if task_exists && let Some(admitted_slot) = admitted_slot {
                            immediate_admitted_slots.push(admitted_slot);
                        }
                    }
                }
            }
            drop(state);
            (tasks, delegated, immediate_wakes, immediate_admitted_slots)
        };

        let mut wakes_to_dispatch = immediate_wakes;
        let mut spawn_effects_to_dispatch =
            SmallVec::<[crate::runtime::state::TaskSpawnEffects; HANDLE_CANCEL_BATCH]>::new();
        for admitted_slot in immediate_admitted_slots {
            if let Some(effects) = admitted_slot.take_spawn_effects_if_lane_published() {
                spawn_effects_to_dispatch.push(effects);
            }
        }
        for (task_id, priority, task_wakes, admitted_slot) in tasks {
            task_wakes.stamp_drains();
            if self.publish_deferred_cancel_task(task_id, priority)
                == DeferredCancelPublish::Published
            {
                wakes_to_dispatch.push(task_wakes);
                if let Some(admitted_slot) = admitted_slot
                    && let Some(effects) = admitted_slot.publish_spawn_lane_and_take_effects()
                {
                    spawn_effects_to_dispatch.push(effects);
                }
            } else {
                Self::emit_cancel_diagnostic(|| {
                    error!(
                        ?task_id,
                        priority,
                        "handle cancellation promotion failed; suppressing only this task's \
                         Wakers fail-closed"
                    );
                });
                task_wakes.suppress();
            }
        }

        // A managed pre-admission abort owns the first physical lane. Keep the
        // authoritative record locked while its Cx gate computes the strongest
        // reason, inserts that lane without waking, and transitions to Published.
        // An already-awake worker may pop the queue entry, but it cannot remove
        // or poll the task until this record critical section completes.
        for (task_id, requested_priority, mut task_wakes, admitted_slot) in delegated {
            task_wakes.stamp_drains();
            let mut lane_error = None;
            let effects = if self.task_table.is_some() {
                self.with_task_table(|tt| {
                    tt.update_task(task_id, |record| {
                        record.publish_delegated_cancel_lane(|priority, is_local, pinned_worker| {
                            match self.insert_deferred_cancel_lane_without_wake(
                                task_id,
                                priority,
                                is_local,
                                pinned_worker,
                            ) {
                                Ok(publication) => Some(publication),
                                Err(error) => {
                                    lane_error = Some(error);
                                    None
                                }
                            }
                        })
                    })
                    .unwrap_or_else(|| crate::types::task_context::CancellationEffects::ready(None))
                })
            } else {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.publish_handle_cancel_lane(task_id, |priority, is_local, pinned_worker| {
                    match self.insert_deferred_cancel_lane_without_wake(
                        task_id,
                        priority,
                        is_local,
                        pinned_worker,
                    ) {
                        Ok(publication) => Some(publication),
                        Err(error) => {
                            lane_error = Some(error);
                            None
                        }
                    }
                })
            };
            let (publication, publication_wakes) = effects.into_parts();

            if let Some(publication) = publication {
                // Publish the concrete worker permit before any allocation in
                // effect merging/vector growth can unwind. Cx and TaskRecord
                // are already authoritative, so an early worker is safe.
                self.finish_deferred_cancel_lane_publication(task_id, publication);
                let spawn_effects = admitted_slot
                    .as_ref()
                    .and_then(|slot| slot.publish_spawn_lane_and_take_effects());
                debug_assert!(publication.priority >= requested_priority);
                task_wakes.merge(publication_wakes);
                wakes_to_dispatch.push(task_wakes);
                if let Some(effects) = spawn_effects {
                    spawn_effects_to_dispatch.push(effects);
                }
                continue;
            }

            // Missing/unavailable pinned-worker routes are structural topology
            // errors. Do not internally requeue them: an unchanged command
            // would keep the mailbox permanently nonempty and starve unrelated
            // work. Cx remains DelegatedCancel with its original Wakers pending,
            // so a fresh producer command can retry after repair.
            if let Some(error) = lane_error {
                Self::emit_cancel_diagnostic(|| {
                    let _ = &error;
                    error!(
                        ?task_id,
                        requested_priority,
                        ?error,
                        "delegated handle cancellation lane insertion failed; suppressing only \
                         this attempt's Wakers without an internal retry loop"
                    );
                });
            }
            task_wakes.suppress();
            // The failed delegated attempt left the authoritative registry
            // pending for retry/no-op resolution. Retire only its duplicate
            // snapshot now that TaskTable/RuntimeState and Cx are unlocked.
            publication_wakes.retire_without_dispatch();
        }

        // Every callback-free lane publication above has completed before the
        // first potentially hostile spawn observer, RawWaker callback, or
        // destructor runs. Spawn observers stay ahead of cancellation Wakers.
        for effects in spawn_effects_to_dispatch {
            effects.dispatch();
        }
        for wakes in wakes_to_dispatch {
            wakes.dispatch();
        }
    }

    /// Publishes cancellation routes accumulated by Drop/error paths, then
    /// invokes their auxiliary cancellation Wakers after the runtime-state
    /// lock is gone.
    ///
    /// This boundary does not cover other synchronous callbacks a producer may
    /// reach before it enqueues the returned cancellation effects.
    fn drain_deferred_cancel_dispatches(&self) {
        if !self.pending_cancel_dispatch_ready.load(Ordering::Acquire) {
            return;
        }
        let batches = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.take_deferred_cancel_dispatches()
        };
        let mut wakes = Vec::with_capacity(batches.len());
        for batch in batches {
            let (tasks, batch_wakes) = batch.into_parts();
            // Before the tasks can run elsewhere and close their region.
            batch_wakes.stamp_drains();
            let mut batch_published = true;
            for (task_id, priority) in tasks {
                // A task that already finished takes nothing from the rest of
                // its batch, whose Wakers must still fire (asupersync-exeimj).
                batch_published &= self.publish_deferred_cancel_task(task_id, priority)
                    != DeferredCancelPublish::Failed;
            }
            wakes.push((batch_published, batch_wakes));
        }
        for (batch_published, batch_wakes) in wakes {
            if batch_published {
                batch_wakes.dispatch();
            } else {
                Self::emit_cancel_diagnostic(|| {
                    error!(
                        "deferred cancellation batch publication was incomplete; suppressing \
                         only that batch's Wakers fail-closed"
                    );
                });
                batch_wakes.suppress();
            }
        }
    }

    /// Select the next task to dispatch, respecting lane priorities and fairness.
    ///
    /// Returns `None` when no work is available across any lane or steal target.
    ///
    /// # Dispatch phases (br-asupersync-uzt6xo)
    ///
    /// The previous documentation listed five phases but the implementation
    /// has grown to seven discrete sections (a Phase 0 timer pre-step, the
    /// original five priority phases, and a Phase 3b local-ready fall-through
    /// that runs only when the fast ready paths in Phase 3 returned nothing).
    /// The doc below now enumerates all seven in execution order, with a
    /// short rationale for why each exists separately.
    ///
    /// **Phase 0 — Timer maintenance**
    /// Process expired timers via the timer-driver handle. This fires wakers
    /// which inject newly-ready tasks into the queues consulted below;
    /// running it FIRST keeps just-expired timer waiters from waiting an
    /// extra dispatch slot. Cheap (no-op when no timer driver is wired).
    ///
    /// **Phase 1 — Highest-priority global queue (suggestion-ordered)**
    /// Single global-queue probe at the top priority dictated by the
    /// governor's `SchedulingSuggestion`: timed-first under
    /// `MeetDeadlines`, otherwise cancel-first. The hot path for
    /// dispatch — most workers exit here when queues are non-empty.
    /// Subject to the cancel-streak fairness bound documented at the
    /// top of this module.
    ///
    /// **Phase 2 — Interleaved local + global priority lanes**
    /// Acquire the local `PriorityScheduler` lock once and check the
    /// remaining cancel/timed lanes in strict suggestion order. The
    /// invariant the prior 5-phase doc claimed (one lock acquisition for
    /// all three lanes) lives here. Drops the lock as soon as a task
    /// is dispatched OR all lanes are empty.
    ///
    /// **Phase 3 — Fast ready paths (no PriorityScheduler lock)**
    /// Lock-free `local_ready` deque pop, then `fast_queue` atomic pop,
    /// then global ready-queue pop. These three queues are checked
    /// without re-acquiring the local lock — ready dispatch should not
    /// pay the priority-scheduler-lock cost when the fast paths can
    /// satisfy it.
    ///
    /// **Phase 3b — Local ready lane (PriorityScheduler-locked)**
    /// When all fast ready paths are empty, fall back to the local
    /// `PriorityScheduler::pop_ready_only_with_hint` which DOES acquire
    /// the lock. Split out from Phase 3 because it has a different
    /// contention profile (mutating, not lock-free) and observability
    /// path (no priority-inversion check is recorded here — the local
    /// path's priorities are already canonical).
    ///
    /// **Phase 4 — Steal from other workers**
    /// `try_steal` walks peer workers' deques. Last resort before
    /// considering the fallback-cancel path; preserves the work-stealing
    /// invariant that idle workers help busy ones before parking.
    ///
    /// **Phase 5 — Fallback cancel (streak-limit-deferred path)**
    /// When `cancel_streak` hit the fairness limit AND no other lane had
    /// work, allow one more cancel dispatch (global + local). The
    /// fairness mechanism prefers blocking cancels over starving
    /// readers; this phase re-admits cancel work only when no fairer
    /// option exists, then resets `cancel_streak = 1` so the next call
    /// re-evaluates after at most `cancel_streak_limit − 1` more cancel
    /// dispatches.
    ///
    /// # Lock-reduction provenance
    ///
    /// Phases 1–2 collapse the previous 3-lock-acquisition path
    /// (`try_cancel_work` → `try_timed_work` → `try_ready_work`) into a
    /// single Phase-2 acquisition for the local fallback. Phases 3 and
    /// 3b together replace the older third sequential probe — fast
    /// paths dispatch most ready work without ever taking the local
    /// lock; only when the fast paths are empty does the lock cost
    /// reappear at Phase 3b.
    #[allow(clippy::too_many_lines)]
    /// Drains a bounded batch from the spawn mailbox and admits each
    /// request under the state lock (br-asupersync-dx-core-api-v2-u1z5hn.1.3).
    ///
    /// Admission failures resolve *after* the lock is released: completion
    /// slots are user code and must not run under the runtime lock.
    /// Admitted tasks are injected into the global ready lane so any worker
    /// can pick them up.
    fn drain_spawn_admissions(&mut self) -> usize {
        #[cfg(target_arch = "wasm32")]
        const SPAWN_ADMISSION_BATCH: usize = 32;
        #[cfg(not(target_arch = "wasm32"))]
        const SPAWN_ADMISSION_BATCH: usize = 8;
        const OBLIGATION_POST_BATCH: usize = 64;

        // Obligation posts (br-asupersync-bi2462.13) are applied here, next
        // to spawn admissions, so a token's reserve/commit/abort/leak reaches
        // `RuntimeState` in post order on the same cadence as spawns. With the
        // mailbox attached, an empty queue skips the RuntimeState lock: this
        // runs on every dispatch of every worker, so locking unconditionally
        // serialized the whole fleet on one mutex
        // (br-asupersync-issue65-criticisms-kpmoy5.1.2). A post racing this
        // check is applied on a later dispatch, as with the locked check.
        let obligation_posts_may_be_pending = self
            .obligation_mailbox
            .as_ref()
            .is_none_or(|mailbox| !mailbox.is_empty());
        if obligation_posts_may_be_pending {
            let mut observers = crate::runtime::state::LifecycleObserverBatch::default();
            // A configured leak-policy panic still propagates. Retain earlier
            // successfully applied posts' observations until the state guard
            // has unwound, then deliver them before resuming that panic.
            let drained = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.has_pending_obligation_posts() {
                    let _ = state.drain_obligation_posts_deferred(
                        OBLIGATION_POST_BATCH,
                        self.task_table.as_ref(),
                        &mut observers,
                    );
                }
            }));
            // Posts made on a worker wake nobody (see
            // `ThreeLaneScheduler::obligation_posted_notifier`). When one burst
            // outgrows this batch, wake a worker for the rest, so a pump step
            // that reports idle does not leave them behind.
            if self.obligation_posts_queued() {
                self.coordinator.wake_one();
            }
            observers.dispatch();
            if let Err(payload) = drained {
                std::panic::resume_unwind(payload);
            }
        }

        let Some(mailbox) = self.spawn_mailbox.as_ref() else {
            return 0;
        };
        if mailbox.spawn_requests_are_empty() {
            return 0;
        }
        let mailbox = Arc::clone(mailbox);
        let drain_buf = self.hot_scratch.spawn_drain_buf.get_mut();
        drain_buf.clear();
        if mailbox.dequeue_batch_into(SPAWN_ADMISSION_BATCH, drain_buf) == 0 {
            return 0;
        }
        let count = drain_buf.len();

        let mut admitted: SmallVec<
            [(
                TaskId,
                u8,
                crate::runtime::spawn_mailbox::AdmissionPublication,
                crate::runtime::state::TaskSpawnEffects,
            ); 16],
        > = SmallVec::new();
        let mut denied: SmallVec<
            [(
                crate::runtime::spawn_mailbox::SpawnRequestParts,
                crate::runtime::state::SpawnError,
            ); 4],
        > = SmallVec::new();
        let mut region_observers = crate::runtime::state::LifecycleObserverBatch::default();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // E1.2 (br-asupersync-sched-hot-path-perf-bt4y5f.2.2): admission
            // mints records in the table worker poll paths consult. Lock
            // order is unified state (B) then external table (A); scope exit
            // releases A before B.
            let mut admission_tasks = self.task_table.as_ref().map_or(
                crate::runtime::state::AdmissionTaskTarget::Embedded,
                |tt| {
                    crate::runtime::state::AdmissionTaskTarget::External(
                        tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                    )
                },
            );
            if !self.hot_scratch.recycled_records.get_mut().is_empty() {
                self.hot_scratch
                    .flush_recycled_into_table(admission_tasks.resolve(&mut state.tasks));
            }
            for request in self.hot_scratch.spawn_drain_buf.get_mut().drain(..) {
                match state.admit_spawn_request_in(
                    request.into_parts(),
                    &mut admission_tasks,
                    &crate::runtime::state::AdmissionRegionTarget::Embedded,
                    Some(&mut region_observers),
                ) {
                    crate::runtime::state::SpawnAdmission::Admitted {
                        task_id,
                        priority,
                        cancel_publication,
                        spawn_effects,
                    } => {
                        admitted.push((task_id, priority, cancel_publication, spawn_effects));
                    }
                    crate::runtime::state::SpawnAdmission::Denied { parts, error } => {
                        denied.push((parts, error));
                    }
                }
            }
        }
        // A race branch's region is reported before its task can run. Later, a
        // sibling could close the region first, and a provider that counts open
        // regions would go below zero.
        region_observers.dispatch();

        // Publish every successfully admitted task before running any other callback.
        // A cached cancellation Waker may reenter the scheduler and must see
        // the complete admission batch already visible in a runnable lane.
        let admitted_count = admitted.len();
        let mut cancel_wakes = SmallVec::<
            [crate::types::task_context::CancelWakeEffects; SPAWN_ADMISSION_BATCH],
        >::new();
        let mut spawn_effects =
            SmallVec::<[crate::runtime::state::TaskSpawnEffects; SPAWN_ADMISSION_BATCH]>::new();
        for (task_id, priority, publication, effects) in admitted {
            let (wakes, effects) =
                publication.publish_with_spawn_effects(effects, |cancel_priority| {
                    if let Some(cancel_priority) = cancel_priority {
                        self.global.inject_cancel(task_id, cancel_priority);
                    } else {
                        self.global.inject_ready(task_id, priority);
                    }
                });
            cancel_wakes.push(wakes);
            if let Some(effects) = effects {
                spawn_effects.push(effects);
            }
        }
        // Wake sibling workers for the additional tasks published by this batch
        // (asupersync-bi2462.271). Skip on 1-worker runtimes so we never
        // escalate `wake_many` into `wake_all` (which wakes the reactor and
        // host notifier on every batch), and cap wakes at `worker_count - 1` so
        // the draining worker never spends a wake permit on itself.
        let worker_count = self.coordinator.parkers.len();
        let sibling_wakes = if admitted_count > 1 && worker_count > 1 {
            let wakes = (admitted_count - 1).min(worker_count - 1);
            self.coordinator.wake_many(wakes);
            wakes
        } else {
            0
        };
        let _ = sibling_wakes;
        crate::tracing_compat::trace!(
            worker = self.id,
            batch_size = admitted_count,
            workers = worker_count,
            wakes = sibling_wakes,
            "drained spawn admission batch"
        );
        // Every task in the admitted batch is now executable. Spawn observers
        // may reenter admission and must see the whole batch already published.
        for effects in spawn_effects {
            effects.dispatch();
        }
        let denied_regions: SmallVec<[crate::types::RegionId; 4]> =
            denied.iter().map(|(parts, _)| parts.region).collect();
        for (parts, error) in denied {
            match error {
                crate::runtime::state::SpawnError::RegionClosed(_)
                | crate::runtime::state::SpawnError::RegionNotFound(_) => {
                    parts.resolve_cancelled(crate::types::CancelReason::new(
                        crate::types::CancelKind::ParentCancelled,
                    ));
                }
                other => parts.resolve_failed(other),
            }
        }
        self.advance_released_spawn_regions(&denied_regions);
        for wakes in cancel_wakes {
            wakes.dispatch();
        }
        count
    }

    /// Admits owner-pinned local spawn requests parked on this worker's
    /// thread-local lane (br-asupersync-i9y5wb / A2.2a).
    ///
    /// Mirrors [`Self::drain_spawn_admissions`]: admission under one state
    /// lock acquisition, denial slots resolved after release. Admitted
    /// tasks are pinned to this worker, stored in the thread-local task
    /// slot, and scheduled on the non-stealable local queue — they are
    /// never exposed to stealers.
    fn drain_local_spawn_admissions(&mut self) -> usize {
        const LOCAL_SPAWN_ADMISSION_BATCH: usize = 16;

        if crate::runtime::spawn_mailbox::local_spawn_lane_is_empty() {
            return 0;
        }
        let mut requests = Vec::with_capacity(LOCAL_SPAWN_ADMISSION_BATCH);
        if crate::runtime::spawn_mailbox::drain_local_spawn_lane(
            LOCAL_SPAWN_ADMISSION_BATCH,
            &mut requests,
        ) == 0
        {
            return 0;
        }
        let count = requests.len();

        let mut admitted: SmallVec<
            [(
                TaskId,
                u8,
                crate::runtime::stored_task::LocalStoredTask,
                crate::runtime::spawn_mailbox::AdmissionPublication,
                crate::runtime::state::TaskSpawnEffects,
            ); LOCAL_SPAWN_ADMISSION_BATCH],
        > = SmallVec::new();
        let mut denied: SmallVec<
            [(
                crate::runtime::spawn_mailbox::LocalSpawnRequest,
                crate::runtime::state::SpawnError,
            ); 4],
        > = SmallVec::new();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // E1.2 (br-asupersync-sched-hot-path-perf-bt4y5f.2.2): same
            // B → A acquisition order as `drain_spawn_admissions`.
            let mut admission_tasks = self.task_table.as_ref().map_or(
                crate::runtime::state::AdmissionTaskTarget::Embedded,
                |tt| {
                    crate::runtime::state::AdmissionTaskTarget::External(
                        tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                    )
                },
            );
            if !self.hot_scratch.recycled_records.get_mut().is_empty() {
                self.hot_scratch
                    .flush_recycled_into_table(admission_tasks.resolve(&mut state.tasks));
            }
            for request in requests {
                match state.admit_local_spawn_request_in(
                    request,
                    &mut admission_tasks,
                    &crate::runtime::state::AdmissionRegionTarget::Embedded,
                ) {
                    crate::runtime::state::LocalSpawnAdmission::Admitted {
                        task_id,
                        priority,
                        stored,
                        cancel_publication,
                        spawn_effects,
                    } => {
                        // Admission already pinned the record to this
                        // worker (`admit_local_spawn_request_in` requires the
                        // owner thread); publish the wake state so the
                        // first schedule is not coalesced away. The record
                        // lives in whichever table admission minted it in.
                        match &mut admission_tasks {
                            crate::runtime::state::AdmissionTaskTarget::Embedded => {
                                if let Some(record) = state.task_mut(task_id) {
                                    record.wake_state.notify();
                                }
                            }
                            crate::runtime::state::AdmissionTaskTarget::External(tt) => {
                                if let Some(record) = tt.task_mut(task_id) {
                                    record.wake_state.notify();
                                }
                            }
                        }
                        admitted.push((
                            task_id,
                            priority,
                            stored,
                            cancel_publication,
                            spawn_effects,
                        ));
                    }
                    crate::runtime::state::LocalSpawnAdmission::Denied { request, error } => {
                        denied.push((request, error));
                    }
                }
            }
        }

        let mut cancel_wakes = SmallVec::<
            [crate::types::task_context::CancelWakeEffects; LOCAL_SPAWN_ADMISSION_BATCH],
        >::new();
        let mut spawn_effects = SmallVec::<
            [crate::runtime::state::TaskSpawnEffects; LOCAL_SPAWN_ADMISSION_BATCH],
        >::new();
        for (task_id, _priority, stored, publication, effects) in admitted {
            crate::runtime::local::store_local_task(task_id, stored);
            let (wakes, effects) =
                publication.publish_with_spawn_effects(effects, |cancel_priority| {
                    if let Some(cancel_priority) = cancel_priority {
                        self.local.lock().schedule_cancel(task_id, cancel_priority);
                    } else {
                        // This worker owns both the thread-local task slot and this
                        // non-stealable queue. Publishing directly cannot take the
                        // missing-TLS failure path of the generic helper.
                        self.local_ready.lock().push_back(task_id);
                    }
                });
            cancel_wakes.push(wakes);
            if let Some(effects) = effects {
                spawn_effects.push(effects);
            }
        }
        // All owner-local task slots and queues are visible before observers
        // can reenter runtime or scheduler state.
        for effects in spawn_effects {
            effects.dispatch();
        }
        let denied_regions: SmallVec<[crate::types::RegionId; 4]> =
            denied.iter().map(|(request, _)| request.region).collect();
        for (request, error) in denied {
            match error {
                crate::runtime::state::SpawnError::RegionClosed(_)
                | crate::runtime::state::SpawnError::RegionNotFound(_) => {
                    request.resolve_cancelled(crate::types::CancelReason::new(
                        crate::types::CancelKind::ParentCancelled,
                    ));
                }
                other => request.resolve_failed(other),
            }
        }
        self.advance_released_spawn_regions(&denied_regions);
        for wakes in cancel_wakes {
            wakes.dispatch();
        }
        count
    }

    pub(crate) fn advance_released_spawn_regions(&self, regions: &[RegionId]) {
        if regions.is_empty() {
            return;
        }
        let mut observers = crate::runtime::state::LifecycleObserverBatch::default();
        self.prepare_completion_time(&mut observers);
        let advanced = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut state = observers.completion_time_guard(
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            for &region in regions {
                state.advance_region_state_deferred(
                    region,
                    self.task_table.as_ref(),
                    &mut observers,
                );
            }
            self.drain_ready_finalizers_locked(&mut state)
        }));
        let finalizers = match advanced {
            Ok(finalizers) => finalizers,
            Err(panic) => {
                observers.dispatch();
                std::panic::resume_unwind(panic);
            }
        };
        let publication = self.publish_ready_finalizers(finalizers);
        self.finish_ready_finalizer_publication(publication);
        observers.dispatch();
    }

    fn prepared_cleanup_retirements_queued(&self) -> bool {
        self.coordinator
            .prepared_cleanup_retirement_ready
            .get()
            .is_some_and(|ready| ready.load(Ordering::Acquire))
    }

    /// Takes one storage-retirement payload, preserving its outstanding credit
    /// until the caller drops it after every runtime/table lock is released.
    fn take_prepared_cleanup_retirement(
        &self,
    ) -> Option<crate::runtime::state::PreparedCleanupRetirement> {
        if !self.prepared_cleanup_retirements_queued() {
            return None;
        }
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_prepared_cleanup_retirement()
    }

    fn heap_retirements_queued(&self) -> bool {
        self.coordinator
            .heap_retirements
            .get()
            .is_some_and(|mailbox| !mailbox.is_empty())
    }

    /// Applies generation-owned heap acknowledgements without cancellation.
    fn drain_heap_retirements(&self) -> usize {
        const HEAP_RETIREMENT_BATCH: usize = 8;
        let Some(mailbox) = self.coordinator.heap_retirements.get() else {
            return 0;
        };
        let mut count = 0;
        for _ in 0..HEAP_RETIREMENT_BATCH {
            if mailbox.is_empty() {
                break;
            }
            let mut observers = crate::runtime::state::LifecycleObserverBatch::default();
            // Clock callbacks run before taking ownership of an acknowledgement.
            // A clock panic therefore leaves the continuation queued for retry.
            self.prepare_completion_time(&mut observers);
            let Some(retired) = mailbox.dequeue() else {
                break;
            };
            let applied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut state = observers.completion_time_guard(
                    self.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                state.resume_region_heap_retirement_deferred(
                    retired,
                    self.task_table.as_ref(),
                    &mut observers,
                );
                self.drain_ready_finalizers_locked(&mut state)
            }));
            mailbox.finish();
            let finalizers = match applied {
                Ok(finalizers) => finalizers,
                Err(panic) => {
                    observers.dispatch();
                    std::panic::resume_unwind(panic);
                }
            };
            let publication = self.publish_ready_finalizers(finalizers);
            self.finish_ready_finalizer_publication(publication);
            // Closing this child can detach its parent's heap. Retire that
            // token at the same post-lock boundary, including during unwind.
            observers.dispatch();
            count += 1;
        }
        count
    }

    /// Applies region lifecycle commands (bd-asupersync-ambient-child-region-0fm8l)
    /// on the runtime-owned side of the scheduler boundary. Producers holding
    /// only an ambient `&Cx` enqueue plain data; this consumer performs the
    /// authoritative record transitions under the runtime lock and publishes
    /// mint outcomes into caller-shared slots strictly after the lock drops,
    /// mirroring the "publish lanes, then dispatch Wakers" spawn discipline.
    fn drain_region_commands(&mut self) -> usize {
        const REGION_COMMAND_BATCH: usize = 8;

        let Some(mailbox) = self.spawn_mailbox.as_ref() else {
            return 0;
        };
        if mailbox.region_commands_are_empty() {
            return 0;
        }
        let mut commands = Vec::with_capacity(REGION_COMMAND_BATCH);
        if mailbox.dequeue_region_commands_into(REGION_COMMAND_BATCH, &mut commands) == 0 {
            return 0;
        }
        let count = commands.len();
        // A cancel or close stamps its regions' drains with this time, read
        // before the state lock (br-asupersync-x9mmxl).
        let drain_now = commands
            .iter()
            .any(|command| {
                matches!(
                    command,
                    crate::runtime::spawn_mailbox::RegionCommand::Cancel { .. }
                        | crate::runtime::spawn_mailbox::RegionCommand::CancelWithBudget { .. }
                        | crate::runtime::spawn_mailbox::RegionCommand::Close { .. }
                )
            })
            .then(|| self.capture_now());

        let mut publications: Vec<(
            std::sync::Arc<crate::runtime::spawn_mailbox::AdmittedRegionSlot>,
            Result<
                crate::runtime::spawn_mailbox::AdmittedRegion,
                crate::runtime::region_table::RegionCreateError,
            >,
        )> = Vec::with_capacity(commands.len());
        let mut finalizer_publications = Vec::new();
        let mut live_task_publications = Vec::new();
        let mut released_spawn_regions = Vec::new();
        let mut watch_wakers = Vec::new();
        let mut watch_retries = Vec::new();
        let mut observers = crate::runtime::state::LifecycleObserverBatch::default();
        // Keep the iterator outside the caught lock scope too: unprocessed
        // commands may own foreign finalizer payloads. Their retirement must
        // not precede delivery of close tokens captured before a leak panic.
        let mut commands = commands.into_iter();
        let applied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for command in commands.by_ref() {
                match command {
                    crate::runtime::spawn_mailbox::RegionCommand::Create(request) => {
                        let (slot, outcome) =
                            state.open_child_region_command_deferred(request, &mut observers);
                        publications.push((slot, outcome));
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::Watch(command) => {
                        match state.apply_watch_command(command, self.task_table.as_ref()) {
                            crate::monitor::WatchApply::Done(waker) => watch_wakers.extend(waker),
                            crate::monitor::WatchApply::Retry(command) => {
                                watch_retries.push(command);
                            }
                        }
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::RegisterFinalizer(request) => {
                        finalizer_publications.push(request.apply(&mut state));
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::LiveTasks(query) => {
                        live_task_publications.push(query.apply(&state));
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::Advance { region_id } => {
                        released_spawn_regions.push(region_id);
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::Cancel { region_id, reason } => {
                        state.close_region_command_deferred(
                            region_id,
                            &reason,
                            None,
                            self.task_table.as_ref(),
                            drain_now,
                            &mut observers,
                        );
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::CancelWithBudget {
                        region_id,
                        reason,
                        shutdown_budget,
                    } => {
                        state.close_region_command_deferred(
                            region_id,
                            &reason,
                            Some(shutdown_budget),
                            self.task_table.as_ref(),
                            drain_now,
                            &mut observers,
                        );
                    }
                    crate::runtime::spawn_mailbox::RegionCommand::Close { region_id } => {
                        // Never earlier than the reasons it races with (pz66t0).
                        let completion = owned_region_close_reason(drain_now);
                        state.close_region_command_deferred(
                            region_id,
                            &completion,
                            None,
                            self.task_table.as_ref(),
                            drain_now,
                            &mut observers,
                        );
                    }
                }
            }
        }));
        // Functional close callbacks run first, after RuntimeState/A/C have
        // all been released. Ordinary command publications can themselves
        // wake user code, so they must not strand these one-shot close tokens.
        observers.dispatch();
        if let Err(payload) = applied {
            std::panic::resume_unwind(payload);
        }
        // Owner-thread retirement releases pending-spawn credits without
        // touching RuntimeState. Recheck those regions through the same
        // post-lock lifecycle path used for denied admissions, including
        // finalizer publication and close observers. Do not request a new
        // cancellation or alter an already published cancellation reason.
        self.advance_released_spawn_regions(&released_spawn_regions);
        // Publication wakes producer futures; it runs only after the runtime
        // lock is released so a woken opener never contends mid-transition.
        for (slot, outcome) in publications {
            slot.publish(outcome);
        }
        for publication in finalizer_publications {
            publication.publish();
        }
        for publication in live_task_publications {
            publication.publish();
        }
        for waker in watch_wakers {
            waker.wake();
        }
        // A watch on a spawn that is not admitted yet goes to the back of
        // the lane; the spawn's admission is drained ahead of it.
        for command in watch_retries {
            mailbox.enqueue_region_command(crate::runtime::spawn_mailbox::RegionCommand::Watch(
                command,
            ));
        }
        if drain_now.is_some() {
            // Close/cancel can make cleanup ready after the last body retired.
            // Admit it before selecting more work: an unrelated runnable task
            // must not keep a close waiter dependent on global idleness.
            self.schedule_ready_finalizers();
        }
        count
    }

    /// Retires local futures already destroyed on their owner thread. This
    /// lane is separate from region commands because ordered task completion
    /// must acquire its own task/state locks and dispatch all effects after
    /// releasing them. One command per pop preserves the rest if completion
    /// unwinds under the configured obligation-leak policy.
    fn drain_local_task_retirements(&self) -> usize {
        const LOCAL_RETIREMENT_BATCH: usize = 8;

        let Some(mailbox) = self.spawn_mailbox.as_ref() else {
            return 0;
        };
        if mailbox.local_task_retirements_are_empty() {
            return 0;
        }
        let mut count = 0;
        while count < LOCAL_RETIREMENT_BATCH {
            let Some(retirement) = mailbox.dequeue_local_task_retirement() else {
                break;
            };
            count += 1;
            // TaskTable lookup checks the complete arena generation. A late
            // or duplicate command must not retire a reused slot or Send task.
            let Some(cx_inner) = self.with_task_table_ref(|table| {
                table
                    .task(retirement.task_id)
                    .filter(|record| record.is_local)
                    .map(|record| record.cx_inner.clone())
            }) else {
                continue;
            };
            // Cx reads belong outside both the state and external task locks.
            let barrier = cx_inner.and_then(|inner| inner.read().retirement_barrier.clone());
            let mut observers = crate::runtime::state::LifecycleObserverBatch::default();
            let completed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.complete_polled_task_ordered(
                    retirement.task_id,
                    PolledCompletion::AbandonedLocal {
                        panic: retirement.panic,
                        barrier: barrier.clone(),
                    },
                    &mut observers,
                )
            }));
            match completed {
                Ok(effects) => effects.dispatch_post_lock(self),
                Err(payload) => {
                    // Match the poll execution guard: a leak-policy panic may
                    // interrupt embedded-table completion after its terminal
                    // transition. Resume retirement before propagating it.
                    // The external path's own detach guard is idempotent here.
                    if let Err(cleanup_panic) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            self.complete_task_after_unwind_ordered_with_closed_error(
                                retirement.task_id,
                                &mut observers,
                                barrier.as_deref(),
                            )
                            .dispatch_post_lock(self);
                        }))
                    {
                        std::mem::forget(cleanup_panic);
                    }
                    observers.dispatch();
                    std::panic::resume_unwind(payload);
                }
            }
        }
        count
    }

    pub fn next_task(&mut self) -> Option<TaskId> {
        // PHASE -0.6: TaskHandle abort/JoinFuture Drop enqueue callback-free
        // commands. Apply their authoritative task-state transition here.
        self.drain_handle_cancel_requests();

        // PHASE -0.5: Drop/error paths park auxiliary cancellation effects in
        // RuntimeState. Publish every task before dispatching those Wakers.
        self.drain_deferred_cancel_dispatches();

        // PHASE 0: Process expired timers (fires wakers, which may inject tasks).
        if let Some(timer) = &self.timer_driver {
            let _ = timer.process_timers();
        }

        // PHASE 0.5: Admit pending spawn-mailbox requests
        // (br-asupersync-dx-core-api-v2-u1z5hn.1.3). One atomic emptiness
        // check in direct mode / idle mailbox; bounded batch otherwise.
        self.drain_spawn_admissions();
        // PHASE 0.6: Admit owner-pinned local spawns parked on this
        // worker's thread-local lane (br-asupersync-i9y5wb / A2.2a). One
        // TLS emptiness check when idle.
        self.drain_local_spawn_admissions();

        // PHASE 0.7: Region lifecycle commands from ambient-&Cx producers
        // (bd-asupersync-ambient-child-region-0fm8l). Runs AFTER spawn
        // admission so a Close/Cancel observed while a body spawn is still
        // in-flight sees the admitted task record (or has its pending-spawn
        // credit released by the denial path) before the close protocol
        // advances — otherwise the credit strands the region in Closing.
        self.drain_region_commands();
        self.drain_heap_retirements();
        self.drain_local_task_retirements();

        // Admission publication can run a retained cancellation Waker after
        // making the new task visible. If that callback aborts another managed
        // task, consume its plain command before selecting any runnable work.
        self.drain_handle_cancel_requests();
        self.drain_deferred_cancel_dispatches();
        if self.pending_cancel_dispatch_ready.load(Ordering::Acquire)
            || self
                .spawn_mailbox
                .as_ref()
                .is_some_and(|mailbox| !mailbox.handle_cancels_are_empty())
        {
            // A just-dispatched Waker requested more cancellation. Yield this
            // selection turn so no ordinary ready task is polled ahead of the
            // runtime-owned command/deferred publication on the next turn.
            self.spill_lifo_slot();
            return None;
        }

        // Consult the governor for scheduling suggestion (amortised).
        let suggestion = self.governor_suggest();
        let base_limit = self.current_base_cancel_limit();
        self.preemption_metrics.adaptive_current_limit = base_limit;

        // Cancel eligibility: effective limit depends on suggestion.
        let effective_limit = match suggestion {
            SchedulingSuggestion::DrainObligations | SchedulingSuggestion::DrainRegions => {
                base_limit.saturating_mul(2)
            }
            _ => base_limit,
        };
        if effective_limit > self.preemption_metrics.max_effective_limit_observed {
            self.preemption_metrics.max_effective_limit_observed = effective_limit;
        }
        let check_cancel = self.cancel_streak < effective_limit;
        self.owed_after_streak = if check_cancel { 0 } else { self.cancel_streak };
        if !check_cancel {
            self.preemption_metrics.fairness_yields += 1;
        }

        // ── TIMED FAIRNESS: Prevent EDF starvation of FIFO work ──────────
        let check_timed = self.timed_dispatch_streak < self.timed_fairness_limit;
        if !check_timed && suggestion == SchedulingSuggestion::MeetDeadlines {
            // Timed fairness limit exceeded - force FIFO work to be checked
            // before more EDF dispatches to ensure 1/N quantum fairness
            if let Some(task) = self.try_phase3_ready_work() {
                self.timed_dispatch_streak = 0; // Reset EDF streak
                return Some(task);
            }
            // If no FIFO work available, allow EDF to continue but log fairness yield
            self.preemption_metrics.fairness_yields += 1;
        }

        // Current time for EDF (computed once, reused for global + local).
        let now = self.current_scheduler_time();

        // ── PHASE 1: Highest Priority Global Queue ───────────────────────
        if suggestion == SchedulingSuggestion::MeetDeadlines && check_timed {
            // Deadline pressure: global timed first (if fairness allows).
            if let Some(tt) = self.global.pop_timed_if_due(now) {
                self.record_timed_dispatch();
                self.timed_dispatch_streak += 1; // Track EDF streak
                return Some(self.dispatch_with_adaptive_epoch(tt.task));
            }
        } else {
            // Default / drain: cancel > timed.
            if check_cancel {
                if let Some(pt) = self.global.pop_cancel() {
                    self.cancel_streak += 1;
                    self.ready_dispatch_streak = 0;
                    self.record_cancel_dispatch(base_limit, effective_limit);
                    return Some(self.dispatch_with_adaptive_epoch(pt.task));
                }
            }
        }

        // ── PHASE 2: Interleaved Local and Global Priority Lanes ────────
        // We acquire the local `PriorityScheduler` lock once and check
        // the remaining cancel/timed lanes in strict suggestion order.
        let mut local = self.local.lock();
        let rng_hint = self.rng.next_u64();

        if suggestion == SchedulingSuggestion::MeetDeadlines && check_timed {
            // MeetDeadlines: Timed > Cancel (global timed already checked)
            if let Some(task) = local.pop_timed_only_with_hint(rng_hint, now) {
                drop(local);
                self.record_timed_dispatch();
                self.timed_dispatch_streak += 1; // Track EDF streak
                return Some(self.dispatch_with_adaptive_epoch(task));
            }
            if check_cancel {
                if let Some(pt) = self.global.pop_cancel() {
                    drop(local);
                    self.cancel_streak += 1;
                    self.ready_dispatch_streak = 0;
                    self.record_cancel_dispatch(base_limit, effective_limit);
                    return Some(self.dispatch_with_adaptive_epoch(pt.task));
                }
                if let Some(task) = local.pop_cancel_only_with_hint(rng_hint) {
                    drop(local);
                    self.cancel_streak += 1;
                    self.ready_dispatch_streak = 0;
                    self.record_cancel_dispatch(base_limit, effective_limit);
                    return Some(self.dispatch_with_adaptive_epoch(task));
                }
            }
        } else {
            // Default: Cancel > Timed (global cancel already checked)
            if check_cancel {
                if let Some(task) = local.pop_cancel_only_with_hint(rng_hint) {
                    drop(local);
                    self.cancel_streak += 1;
                    self.ready_dispatch_streak = 0;
                    self.record_cancel_dispatch(base_limit, effective_limit);
                    return Some(self.dispatch_with_adaptive_epoch(task));
                }
            }
            if let Some(tt) = self.global.pop_timed_if_due(now) {
                drop(local);
                self.record_timed_dispatch();
                return Some(self.dispatch_with_adaptive_epoch(tt.task));
            }
            if let Some(task) = local.pop_timed_only_with_hint(rng_hint, now) {
                drop(local);
                self.record_timed_dispatch();
                return Some(self.dispatch_with_adaptive_epoch(task));
            }
        }
        drop(local);

        if self.should_force_ready_handoff() {
            self.preemption_metrics.browser_ready_handoff_yields += 1;
            self.cancel_streak = 0;
            self.ready_dispatch_streak = 0;
            self.spill_lifo_slot();
            return None;
        }

        if let Some(task) = self.take_lifo_dispatch() {
            return Some(task);
        }

        if let Some(task) = self.try_phase3_ready_work() {
            return Some(task);
        }

        // ── PHASE 4: Steal from other workers ────────────────────────
        while let Some(task) = self.try_steal() {
            if self.gives_step_back(task) {
                continue;
            }
            self.record_ready_dispatch();
            return Some(self.dispatch_with_adaptive_epoch(task));
        }

        // ── PHASE 5: Fallback cancel ─────────────────────────────────
        // The streak limit was hit but no other lanes had work.  Allow
        // one more cancel dispatch (global + local).  Sets streak to 1
        // so the next call re-checks ready/timed after at most
        // cancel_streak_limit − 1 more cancel dispatches.
        if !check_cancel {
            if let Some(task) = self.try_cancel_work() {
                self.preemption_metrics.fallback_cancel_dispatches += 1;
                self.cancel_streak = 1;
                self.ready_dispatch_streak = 0;
                self.record_cancel_dispatch(base_limit, effective_limit);
                return Some(self.dispatch_with_adaptive_epoch(task));
            }
            self.cancel_streak = 0;
        }

        self.ready_dispatch_streak = 0;
        None
    }

    #[inline]
    fn should_force_ready_handoff(&self) -> bool {
        let limit = self.browser_ready_handoff_limit;
        if limit == 0 || self.ready_dispatch_streak < limit {
            return false;
        }

        if !self.fast_queue.is_empty()
            || !self.global_ready_buffer.is_empty()
            || self.global.has_ready_work()
        {
            return true;
        }
        if self
            .local_ready
            .try_lock()
            .is_some_and(|queue| !queue.is_empty())
        {
            return true;
        }
        self.local.lock().has_ready_work()
    }

    #[inline]
    fn peek_blocked_local_ready_for_inversion(&self) -> Option<(TaskId, u8)> {
        // Inversion accounting is observability-only. If another path currently
        // owns the local ready heap, do not block the hot fast/global ready
        // dispatch branches just to snapshot the blocked task.
        self.local
            .try_lock()
            .and_then(|mut local| local.peek_ready_task())
    }

    #[inline]
    fn take_global_ready_task(&mut self) -> Option<PriorityTask> {
        if let Some(prefetched) = self.global_ready_buffer.pop() {
            return Some(prefetched);
        }

        let decision = self.select_ready_batch_decision();
        let batch_size = decision.selected_batch_size.max(1);
        let batch_threshold = batch_size
            .saturating_mul(2)
            .max(GLOBAL_READY_BATCH_DRAIN_MIN_DEPTH);
        if batch_size > 1 && self.global.ready_count() >= batch_threshold {
            self.global_ready_buffer.clear();
            let drained = self
                .global
                .pop_ready_batch_into(batch_size, &mut self.global_ready_buffer);
            if drained > 0 {
                self.preemption_metrics.global_ready_batch_drains += 1;
                self.preemption_metrics.global_ready_batch_tasks += drained as u64;
                // With no peer, nobody can steal the rest of the batch, so it
                // stays in the private buffer: the stealable queue costs a
                // lock and a presence-set update per task.
                if self.fast_stealers.is_empty() {
                    self.global_ready_buffer.reverse();
                    return self.global_ready_buffer.pop();
                }
                // The rest of the batch goes to this worker's stealable queue,
                // not a private buffer: held privately it was invisible to idle
                // peers, which parked while this worker ran a long poll
                // (br-asupersync-5khftq M2). Pushed newest first, so the
                // owner's LIFO pops still dispatch the batch oldest first.
                let first = self.global_ready_buffer[0];
                let rest: SmallVec<[TaskId; 16]> = self.global_ready_buffer[1..]
                    .iter()
                    .rev()
                    .map(|prefetched| prefetched.task)
                    .collect();
                self.global_ready_buffer.clear();
                self.fast_queue.push_many(&rest);
                return Some(first);
            }
        }

        self.global.pop_ready()
    }

    /// The task a just-executed task woke on this worker (its LIFO slot),
    /// unless the worker already took [`MAX_LIFO_DISPATCHES`] from the slot in
    /// a row: then the task goes to the global ready lane and the ordinary
    /// phases choose, so other ready work is reached
    /// (br-asupersync-issue65-criticisms-kpmoy5.1.11).
    fn take_lifo_dispatch(&mut self) -> Option<TaskId> {
        let Some((task, priority)) = take_lifo_task(&self.coordinator, self.id) else {
            self.lifo_streak = 0;
            return None;
        };
        if self.gives_step_back(task) {
            return None;
        }
        if self.lifo_streak >= MAX_LIFO_DISPATCHES {
            self.lifo_streak = 0;
            self.global.inject_ready(task, priority);
            return None;
        }
        self.lifo_streak += 1;
        self.record_ready_dispatch();
        Some(self.dispatch_with_adaptive_epoch(task))
    }

    /// Moves the task in this worker's LIFO slot to the global ready lane and
    /// wakes a worker for it, as the dispatch loop does when it stops.
    /// `next_task` calls it before an early `None`: neither the park checks
    /// nor the idle I/O turn look at this worker's own slot, so the task would
    /// wait for some unrelated wake or for the LIFO watch (GH #77,
    /// br-asupersync-0khxcu).
    fn spill_lifo_slot(&mut self) {
        if let Some((task, priority)) = take_lifo_task(&self.coordinator, self.id) {
            self.lifo_streak = 0;
            self.global.inject_ready(task, priority);
            self.coordinator.wake_one();
        }
    }

    /// Whether `task`, just taken from a ready queue, leaves this step to the
    /// next entry. A `Send` task that is cancelled while it is queued as ready
    /// keeps that entry. When the cancel lane has reached its limit, the step
    /// is owed to other work, and `task` goes back to the cancel lane. It is
    /// never dropped: after a wake that raced with the cancellation this can be
    /// its only entry (br-asupersync-bi2462.340).
    #[inline]
    fn gives_step_back(&self, task: TaskId) -> bool {
        self.owed_after_streak > 0 && self.return_to_cancel_lane(task)
    }

    /// Called when the dispatched task had no future to poll: it has finished,
    /// or another worker polls it. A step that was owed to other work has not
    /// been used then and stays owed.
    fn keep_owed_step(&mut self) {
        if self.owed_after_streak > 0 {
            self.cancel_streak = self.owed_after_streak;
        }
    }

    /// Queues `task` in the global cancel lane if its cancellation has been
    /// requested. `false` for any other task and for a local (`!Send`) one,
    /// whose old ready entry [`LocalReadyQueueInner::tombstone`] removes.
    fn return_to_cancel_lane(&self, task: TaskId) -> bool {
        let found = self.with_task_table_ref(|tt| {
            let record = tt.task(task).filter(|record| !record.is_local())?;
            Some((record.cx_inner.clone()?, record.sched_priority))
        });
        let Some((inner, mut priority)) = found else {
            return false;
        };
        {
            let guard = inner.read();
            if !guard.cancel_requested {
                return false;
            }
            if let Some(reason) = guard.cancel_reason.as_ref() {
                priority = reason.cleanup_budget().priority;
            }
        }
        // This worker may now poll another task for a long time. Entries that
        // are in the lane already have had a wake of their own.
        let first = !self.global.has_cancel_work();
        self.global.inject_cancel(task, priority);
        if first {
            self.coordinator.wake_one();
        }
        true
    }

    /// Takes the next task from the ready lane of this worker's local
    /// scheduler that keeps its step (see [`Self::gives_step_back`]).
    fn pop_heap_ready_task(&mut self) -> Option<TaskId> {
        loop {
            let rng_hint = self.rng.next_u64();
            let task = self.local.lock().pop_ready_only_with_hint(rng_hint)?;
            if !self.gives_step_back(task) {
                return Some(task);
            }
        }
    }

    fn try_phase3_ready_work(&mut self) -> Option<TaskId> {
        // ── PHASE 3: Fast ready paths (no PriorityScheduler lock) ────
        // Check local_ready first (highest priority: non-stealable local tasks),
        // then apply fairness logic between fast_queue (stolen work) and local work.
        let local_ready_task = self.local_ready.lock().pop_front();
        if let Some(task) = local_ready_task {
            self.record_ready_dispatch();
            self.fast_queue_dispatch_streak = 0; // Reset stolen work streak
            return Some(self.dispatch_with_adaptive_epoch(task));
        }

        // ── FAIRNESS LOGIC: Balance stolen work vs local work ───────
        // If we've dispatched too many consecutive stolen tasks, give local
        // work a chance to prevent starvation.
        let should_prioritize_local =
            self.fast_queue_dispatch_streak >= self.fast_queue_fairness_limit;

        if should_prioritize_local {
            // Check local work first to break stolen work streak
            if let Some(task) = self.pop_heap_ready_task() {
                self.record_ready_dispatch();
                self.fast_queue_dispatch_streak = 0; // Reset stolen work streak
                return Some(self.dispatch_with_adaptive_epoch(task));
            }
        }

        loop {
            // Check fast_queue (stolen work) if fairness allows it or local was empty
            if let Some(task) = self.fast_queue.pop() {
                if self.gives_step_back(task) {
                    continue;
                }
                if let Some(blocked_local_task) = self.peek_blocked_local_ready_for_inversion() {
                    let dispatched_priority = self.task_sched_priority(task);
                    self.record_ready_priority_inversion(
                        Some(blocked_local_task),
                        task,
                        dispatched_priority,
                    );
                }
                self.record_ready_dispatch();
                self.fast_queue_dispatch_streak += 1; // Track stolen work streak
                return Some(self.dispatch_with_adaptive_epoch(task));
            }

            let Some(pt) = self.take_global_ready_task() else {
                break;
            };
            if self.gives_step_back(pt.task) {
                continue;
            }
            if let Some(blocked_local_task) = self.peek_blocked_local_ready_for_inversion() {
                self.record_ready_priority_inversion(
                    Some(blocked_local_task),
                    pt.task,
                    Some(pt.priority),
                );
            }
            self.record_ready_dispatch();
            self.fast_queue_dispatch_streak = 0; // Reset stolen work streak
            return Some(self.dispatch_with_adaptive_epoch(pt.task));
        }

        // ── PHASE 3b: Local Ready Lane (fallback) ────────────────────
        // All fast paths returned nothing. Check local ready as final fallback.
        if !should_prioritize_local {
            if let Some(task) = self.pop_heap_ready_task() {
                self.record_ready_dispatch();
                self.fast_queue_dispatch_streak = 0; // Reset stolen work streak
                return Some(self.dispatch_with_adaptive_epoch(task));
            }
        }

        None
    }

    /// Record a cancel dispatch and update max streak metric.
    #[inline]
    fn record_cancel_dispatch(&mut self, base_limit: usize, effective_limit: usize) {
        self.preemption_metrics.cancel_dispatches += 1;
        if self.cancel_streak > self.preemption_metrics.max_cancel_streak {
            self.preemption_metrics.max_cancel_streak = self.cancel_streak;
        }
        if self.cancel_streak > base_limit {
            self.preemption_metrics.base_limit_exceedances += 1;
        }
        if self.cancel_streak > effective_limit {
            self.preemption_metrics.effective_limit_exceedances += 1;
        }
        // Reset timed streak when cancel work is dispatched
        self.timed_dispatch_streak = 0;
    }

    #[inline]
    fn record_timed_dispatch(&mut self) {
        if self.cancel_streak > self.preemption_metrics.max_timed_dispatch_stall {
            self.preemption_metrics.max_timed_dispatch_stall = self.cancel_streak;
        }
        self.cancel_streak = 0;
        self.ready_dispatch_streak = 0;
        self.preemption_metrics.timed_dispatches += 1;
        // Note: timed_dispatch_streak is incremented at call sites for fairness tracking
    }

    #[inline]
    fn record_ready_dispatch(&mut self) {
        if self.cancel_streak > self.preemption_metrics.max_ready_dispatch_stall {
            self.preemption_metrics.max_ready_dispatch_stall = self.cancel_streak;
        }
        self.cancel_streak = 0;
        self.ready_dispatch_streak = self.ready_dispatch_streak.saturating_add(1);
        // Reset timed streak when ready work is dispatched
        self.timed_dispatch_streak = 0;
        self.preemption_metrics.ready_dispatches += 1;
    }

    fn record_ready_priority_inversion(
        &mut self,
        blocked_task: Option<(TaskId, u8)>,
        executing_task: TaskId,
        executing_priority: Option<u8>,
    ) {
        let Some((blocked_task, blocked_priority)) = blocked_task else {
            return;
        };
        let Some(executing_priority) = executing_priority else {
            return;
        };
        if blocked_priority <= executing_priority {
            return;
        }
        self.preemption_metrics.ready_priority_inversions += 1;
        let gap = blocked_priority.saturating_sub(executing_priority);
        if gap > self.preemption_metrics.max_ready_priority_inversion_gap {
            self.preemption_metrics.max_ready_priority_inversion_gap = gap;
        }
        if !self.scheduler_verification {
            return;
        }
        let timestamp = Time::from_nanos(self.current_time_ns());
        {
            let mut invariant_monitor = self.invariant_monitor.lock();
            invariant_monitor.record_task_requeue(
                blocked_task,
                "local_ready_heap",
                blocked_priority,
                timestamp,
            );
            invariant_monitor.verify_priority_ordering(
                executing_task,
                executing_priority,
                blocked_task,
                blocked_priority,
                timestamp,
            );
        }
        self.fairness_monitor.lock().record_priority_inversion(
            blocked_task,
            blocked_priority,
            executing_task,
            executing_priority,
            timestamp.as_nanos(),
        );
    }

    #[inline]
    fn task_sched_priority(&self, task: TaskId) -> Option<u8> {
        self.with_task_table_ref(|tt| tt.task(task).map(|record| record.sched_priority))
    }

    #[inline]
    fn dispatch_with_adaptive_epoch(&mut self, task: TaskId) -> TaskId {
        self.ensure_adaptive_epoch_started();
        self.finish_dispatch(task)
    }

    #[inline]
    fn finish_dispatch(&mut self, task: TaskId) -> TaskId {
        // Every dispatch passes here: with verification off and no evidence
        // collector there is nothing to record and no reason to read the
        // clock (br-asupersync-issue65-criticisms-kpmoy5.1.6).
        if !self.scheduler_verification && self.scheduler_evidence.is_none() {
            return task;
        }
        let current_time = self.current_time_ns();
        if self.scheduler_verification {
            // Record task dispatch for fairness monitoring
            self.fairness_monitor
                .lock()
                .record_task_dispatch(task, current_time);

            // Record task dequeue for invariant verification
            self.invariant_monitor
                .lock()
                .record_task_dispatch(task, Time::from_nanos(current_time));
        }

        if let Some(collector) = &self.scheduler_evidence {
            let ready_backlog = self.ready_queue_depth_signal();
            let cancel_debt = self.cancel_debt_signal();
            collector
                .lock()
                .record_task_dispatch(task, current_time, ready_backlog, cancel_debt);
        }

        task
    }

    #[inline]
    fn ready_queue_depth_signal(&self) -> usize {
        let global_ready = self.global.ready_count();
        let prefetched_global_ready = self.global_ready_buffer.len();
        let fast_ready = self.fast_queue.len();
        let pinned_local_ready = self.local_ready.lock().len();
        let local_priority_ready = self.local.lock().approx_ready_len();

        global_ready
            .saturating_add(prefetched_global_ready)
            .saturating_add(fast_ready)
            .saturating_add(pinned_local_ready)
            .saturating_add(local_priority_ready)
    }

    #[inline]
    fn cancel_debt_signal(&self) -> usize {
        let global_cancel = self.global.cancel_count();
        let local_cancel = self.local.lock().approx_cancel_len();
        global_cancel.saturating_add(local_cancel)
    }

    /// Consult the governor for a scheduling suggestion, taking a fresh
    /// snapshot every `governor_interval` steps. When the governor is
    /// disabled, always returns `NoPreference`.
    #[allow(clippy::too_many_lines)]
    fn governor_suggest(&mut self) -> SchedulingSuggestion {
        let Some(governor) = &self.governor else {
            return SchedulingSuggestion::NoPreference;
        };

        self.steps_since_snapshot += 1;
        if self.steps_since_snapshot < self.governor_interval {
            #[cfg(feature = "full-runtime")]
            self.emit_scheduler_evidence_for_suggestion(self.cached_suggestion);
            return self.cached_suggestion;
        }
        self.steps_since_snapshot = 0;

        // Take a snapshot under the state lock.
        // br-asupersync-1ckzhy: minimize allocation and iteration time under lock.
        // br-asupersync-y5n8au + br-asupersync-1ckzhy: extract minimal wait graph
        // data under lock, defer expensive BTree/Tarjan analysis until after drop.
        // E1.2 subsystem 3d (E1.1 row T14): with an external dispatch table,
        // both the Lyapunov counters and the wait graph read the table the
        // workers actually dispatch against — one A acquisition nested in
        // canonical B → A order, released before B.
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = state
            .timer_driver()
            .map_or(state.now, TimerDriverHandle::now);
        let (snapshot, wait_graph_snapshot) = if let Some(tt) = &self.task_table {
            let table = tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let snapshot = StateSnapshot::from_runtime_state_with_tasks_at(&state, &table, now);
            let wait_graph_snapshot = if self.spectral_monitor.is_some() {
                Some(wait_graph_snapshot_from_tasks(&table))
            } else {
                None
            };
            (snapshot, wait_graph_snapshot)
        } else {
            let snapshot = StateSnapshot::from_runtime_state_at(&state, now);
            let wait_graph_snapshot = if self.spectral_monitor.is_some() {
                Some(wait_graph_snapshot_from_state(&state))
            } else {
                None
            };
            (snapshot, wait_graph_snapshot)
        };
        drop(state);

        // br-asupersync-1ckzhy: expensive BTree construction, sorting, and trapped-SCC
        // detection (Tarjan's algorithm) happens here AFTER the state lock is dropped.
        let (wait_graph_nodes, wait_graph_edges, trapped_wait_cycle) = wait_graph_snapshot
            .as_ref()
            .map_or((0, Vec::new(), false), |snapshot| {
                wait_graph_signals_from_snapshot(snapshot)
            });

        // Enrich with ready-only queue depth. The governor/decision contract
        // should react to runnable backlog, not to cancel/timed entries that
        // are already represented elsewhere in the snapshot.
        let queue_depth = self.ready_queue_depth_signal();
        #[allow(clippy::cast_possible_truncation)]
        let snapshot = snapshot.with_ready_queue_depth(queue_depth as u32);

        let lyapunov_suggestion = governor.suggest(&snapshot);

        // Feed the drain progress certificate ONLY when the Lyapunov
        // governor indicates a drain phase (DrainObligations or DrainRegions).
        // During normal operation, steady-state potential fluctuation would
        // trigger false stall detection after stall_threshold consecutive
        // non-decreasing observations. By gating on the drain suggestion,
        // the certificate tracks convergence only when convergence is the
        // goal. When the governor leaves drain mode (NoPreference), the
        // certificate is reset for the next drain cycle.
        let drain_verdict = self.drain_certificate.as_mut().and_then(|cert| {
            let is_drain_phase = matches!(
                lyapunov_suggestion,
                SchedulingSuggestion::DrainObligations | SchedulingSuggestion::DrainRegions
            );
            if is_drain_phase {
                cert.observe(governor.compute_record(&snapshot).total);
                // Prevent unbounded memory growth during long drain phases by compacting
                // the observation history (keeping the last 64 observations for debugging)
                // while preserving the O(1) running statistics.
                if cert.len() > 128 {
                    cert.compact(64);
                }
                Some(cert.verdict())
            } else {
                // Not in a drain phase — reset the certificate so stale
                // observations from a prior drain cycle don't carry over.
                if !cert.is_empty() {
                    cert.reset();
                }
                None
            }
        });

        let mut spectral_report = None;
        if let Some(monitor) = self.spectral_monitor.as_mut() {
            if trapped_wait_cycle || wait_graph_nodes > 1 {
                spectral_report = Some(monitor.analyze_with_trapped_cycle(
                    wait_graph_nodes,
                    &wait_graph_edges,
                    trapped_wait_cycle,
                ));
            }
        }

        // Apply decision contract modulation if available (bd-1e2if.6).
        #[cfg(feature = "full-runtime")]
        let mut suggestion = if let (Some(contract), Some(posterior)) =
            (&self.decision_contract, &mut self.decision_posterior)
        {
            // Update posterior from snapshot observations.
            let likelihoods =
                super::decision_contract::SchedulerDecisionContract::snapshot_likelihoods(
                    &snapshot,
                );
            posterior.bayesian_update(&likelihoods);

            let probs = posterior.probs();
            #[allow(clippy::cast_precision_loss)]
            let uniform = 1.0 / probs.len().max(1) as f64;
            let max_prob = probs
                .iter()
                .copied()
                .fold(0.0_f64, f64::max)
                .clamp(0.0, 1.0);
            let concentration = if probs.len() > 1 {
                ((max_prob - uniform) / (1.0 - uniform)).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let entropy = normalized_entropy(probs);

            // Split-conformal one-step hit score from spectral monitor, when available.
            let conformal_hit = spectral_report
                .as_ref()
                .and_then(|report| {
                    report.bifurcation.as_ref().and_then(|bw| {
                        bw.conformal_lower_bound_next
                            .map(|lb| u8::from(report.decomposition.fiedler_value >= lb))
                    })
                })
                .map_or(1.0, f64::from);
            let uncertainty_penalty = 0.35f64.mul_add(1.0 - concentration, 0.15 * entropy);
            let conformal_penalty = 0.5 * (1.0 - conformal_hit);
            let calibration_score = (1.0 - uncertainty_penalty - conformal_penalty).clamp(0.0, 1.0);

            // Proxy posterior uncertainty width from concentration + entropy.
            let ci_width = 0.5f64
                .mul_add(1.0 - concentration, 0.25 * entropy)
                .clamp(0.0, 1.0);
            let adaptive_e = self.preemption_metrics.adaptive_e_value.max(1.0);
            let spectral_e = spectral_report
                .as_ref()
                .and_then(|report| {
                    report
                        .bifurcation
                        .as_ref()
                        .map(|bw| bw.deterioration_e_value.max(1.0))
                })
                .unwrap_or(1.0);
            let e_process = adaptive_e.max(spectral_e);

            // Evaluate the contract.
            let seq = self.decision_sequence;
            self.decision_sequence = self.decision_sequence.saturating_add(1);
            let now_ms = self
                .timer_driver
                .as_ref()
                .map_or(seq, |td| td.now().as_millis());
            let random_bits = ((self.id as u128) << 64) | u128::from(seq);
            let ctx = franken_decision::EvalContext {
                calibration_score,
                e_process,
                ci_width,
                decision_id: franken_kernel::DecisionId::from_parts(now_ms, random_bits),
                trace_id: franken_kernel::TraceId::from_parts(
                    now_ms,
                    random_bits ^ 0xA5A5_A5A5_A5A5_A5A5_A5A5,
                ),
                ts_unix_ms: now_ms,
            };
            // br-asupersync-g1pzep: evaluate now returns Result. The
            // contract here is the in-tree RaptorQDecisionContract and
            // should never produce ActionIndexOutOfRange in practice;
            // on error we fall back to the Lyapunov governor's
            // suggestion (the same path used when the franken-decision
            // contract is disabled at runtime).
            let outcome = match franken_decision::evaluate(contract, posterior, &ctx) {
                Ok(o) => o,
                Err(_) => return lyapunov_suggestion,
            };

            // Emit decision audit entry as evidence.
            if let Some(ref sink) = self.evidence_sink {
                let evidence = outcome.audit_entry.to_evidence_ledger();
                sink.emit(&evidence);
            }

            // Map contract action to scheduling suggestion.
            match outcome.action_index {
                super::decision_contract::action::AGGRESSIVE => SchedulingSuggestion::NoPreference,
                super::decision_contract::action::CONSERVATIVE => {
                    SchedulingSuggestion::MeetDeadlines
                }
                // BALANCED: use the Lyapunov governor's suggestion.
                _ => lyapunov_suggestion,
            }
        } else {
            lyapunov_suggestion
        };
        #[cfg(not(feature = "full-runtime"))]
        let mut suggestion = lyapunov_suggestion;

        // Spectral topology override: this makes structural health influence the
        // live scheduling path when governor mode is enabled. Mere wait-graph
        // fragmentation is not a trapped wait cycle; the SCC path below owns
        // actual deadlock forcing.
        if let Some(report) = spectral_report.as_ref() {
            let override_suggestion = match report.classification {
                crate::observability::spectral_health::HealthClassification::Deadlocked => {
                    Some(SchedulingSuggestion::DrainObligations)
                }
                crate::observability::spectral_health::HealthClassification::Critical {
                    approaching_disconnect: true,
                    ..
                } => Some(SchedulingSuggestion::DrainObligations),
                _ => report.bifurcation.as_ref().and_then(|bw| {
                    (bw.trend
                        == crate::observability::spectral_health::SpectralTrend::Deteriorating
                        && (bw.confidence >= 0.6 || bw.deterioration_e_value >= 2.0))
                        .then_some(SchedulingSuggestion::DrainRegions)
                }),
            };
            if let Some(ovr) = override_suggestion {
                suggestion = ovr;
            }
        }
        if trapped_wait_cycle {
            suggestion = SchedulingSuggestion::DrainObligations;
        }

        // Drain-certificate override: the certificate is only fed during
        // Lyapunov drain phases (see above), so `drain_verdict` is `Some`
        // only when the governor wants to drain.
        //
        // IMPORTANT: never override a trapped-wait-cycle forced drain. The
        // certificate's quiescence verdict (Lyapunov potential near 0) does
        // NOT mean a structural deadlock is resolved — blocked tasks may
        // have zero potential while remaining permanently stuck.
        if !trapped_wait_cycle {
            if let Some(ref verdict) = drain_verdict {
                match verdict.drain_phase {
                    DrainPhase::Stalled if verdict.stall_detected => {
                        // Drain is in progress but potential has not decreased
                        // for stall_threshold consecutive governor snapshots.
                        // Ensure we are draining obligations specifically (the
                        // most aggressive drain mode).
                        suggestion = SchedulingSuggestion::DrainObligations;
                    }
                    DrainPhase::Quiescent => {
                        // Drain has converged to quiescence — relax back to
                        // normal scheduling. The certificate is reset in the
                        // non-drain branch above on the next governor call.
                        suggestion = SchedulingSuggestion::NoPreference;
                    }
                    _ => {}
                }
            }
        }

        // Emit one evidence record per governor invocation per
        // /reality-check-for-project (br-asupersync-c4r700). Every governor
        // call IS a decision — including "keep the same suggestion" — so
        // gating emission on `suggestion != self.cached_suggestion` masked
        // a fraction of decisions and made evidence collection
        // non-deterministic. The outer `if let Some(ref sink)` keeps the
        // prod-default (sink unconfigured) at zero cost, and `cached_suggestion`
        // is still consulted for the cache-hit fast-return at the top of
        // `governor_suggest` — only the change-detection guard is removed.
        #[cfg(feature = "full-runtime")]
        self.emit_scheduler_evidence_for_suggestion(suggestion);

        self.cached_suggestion = suggestion;
        suggestion
    }

    /// Returns the scheduler's current notion of time.
    ///
    /// When no timer driver is installed, use the runtime state's cached clock
    /// so timed-lane dispatch stays consistent with the Lyapunov snapshot.
    fn current_scheduler_time(&self) -> Time {
        if let Some(timer_driver) = self.timer_driver.as_ref() {
            return TimerDriverHandle::now(timer_driver);
        }

        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .now
    }

    /// Key of this runtime's per-thread local-task store (GH#58): allocated
    /// once per runtime by the scheduler, process-unique and never reused
    /// (asupersync-1fyc8f), so a store a thread still holds for a dropped
    /// runtime can never alias a later runtime's store.
    pub(crate) fn local_store_key(&self) -> usize {
        self.local_store_key
    }

    /// Records a woken local task whose future is not stored on this thread
    /// (GH#58). Every wake of a live local task is kept (one entry per task);
    /// the owning thread re-schedules it in
    /// [`Self::rescue_stranded_local_tasks`]. Once the set grows past
    /// [`STRANDED_LOCAL_TASK_PRUNE_THRESHOLD`] entries, ids whose record has
    /// retired are dropped here rather than only at the next
    /// `run_loop_until` entry, which on the multi-thread flavor happens once
    /// per worker lifetime (asupersync-xpae8x).
    fn note_stranded_local_task(&mut self, task: TaskId) {
        self.stranded_local_tasks.insert(task);
        if self.stranded_local_tasks.len() > STRANDED_LOCAL_TASK_PRUNE_THRESHOLD {
            self.prune_retired_stranded_local_tasks();
        }
    }

    /// Drops stranded entries whose task record no longer exists.
    fn prune_retired_stranded_local_tasks(&mut self) {
        let stranded = std::mem::take(&mut self.stranded_local_tasks);
        let live = self.with_task_table_ref(|tt| {
            stranded
                .into_iter()
                .filter(|task| tt.task(*task).is_some())
                .collect::<std::collections::BTreeSet<TaskId>>()
        });
        self.stranded_local_tasks = live;
    }

    /// Re-schedules stranded local tasks whose future lives on this thread;
    /// keeps the ones owned by another thread, drops the ones whose record
    /// has already retired. Requires this worker's thread-locals to be
    /// installed (called at the top of [`Self::run_loop_until`]).
    fn rescue_stranded_local_tasks(&mut self) {
        if self.stranded_local_tasks.is_empty() {
            return;
        }
        let stranded = std::mem::take(&mut self.stranded_local_tasks);
        for task in stranded {
            match crate::runtime::local::remove_local_task(task) {
                Some(stored) => {
                    crate::runtime::local::store_local_task(task, stored);
                    if !schedule_local_task(task) {
                        self.local_ready.lock().push_back(task);
                    }
                }
                None => {
                    if self.with_task_table_ref(|tt| tt.task(task).is_some()) {
                        self.stranded_local_tasks.insert(task);
                    }
                }
            }
        }
    }

    /// Bounds reactor starvation across dispatch loops and current-thread root pumps.
    #[inline]
    fn poll_busy_io_if_due(&mut self) {
        self.busy_turns_since_io += 1;
        if self.busy_turns_since_io == BUSY_IO_POLL_INTERVAL {
            self.poll_busy_io();
        }
    }

    // Keep the infrequent lock/reactor path out of each scheduling turn.
    // Returns whether the reactor had events.
    #[cold]
    #[inline(never)]
    fn poll_busy_io(&mut self) -> bool {
        self.busy_turns_since_io = 0;
        if let Some(io) = &self.io_driver {
            // With no registered I/O there is nothing to wake. Recheck on
            // the next bounded turn if a concurrent task registers a source.
            // In particular, yield-only work must not issue empty syscalls.
            if io.is_empty() {
                return false;
            }
            // Never wait for I/O or its polling leader while runnable work
            // remains. Driver locks are released before readiness wakes tasks.
            let polled = io.try_turn_with(Some(Duration::ZERO), |_, _| {});
            if !matches!(polled, Ok(None)) {
                // A peer can enter follower parking during this brief turn,
                // even when it returns no events. Pass the released reactor
                // on before the next task poll; no idle-loop flag exists on
                // the single-step root-pump path (GH #83).
                self.coordinator.release_reactor();
            }
            return matches!(polled, Ok(Some(events)) if events > 0);
        }
        false
    }

    /// Runs a single scheduling step.
    ///
    /// Returns `true` if a task was executed or one prepared cleanup reservation
    /// finished its post-lock storage retirement.
    pub fn run_once(&mut self) -> bool {
        if self.shutdown.load(Ordering::Relaxed) {
            self.publish_preemption_fairness_certificate();
            return false;
        }

        // A self-waking root calls this even when no child task is runnable.
        // Keep the budget on the worker so repeated single turns cannot reset it.
        self.poll_busy_io_if_due();
        self.scheduler_ticks.resolve(&self.state);
        if let Some(retirement) = self.take_prepared_cleanup_retirement() {
            // next_task normally services timers. This maintenance-only turn
            // must keep that guarantee without removing any ready task.
            if let Some(timer) = &self.timer_driver {
                let _ = timer.process_timers();
            }
            drop(retirement);
            return true;
        }
        let task = self.next_task().or_else(|| {
            // Lifecycle commands can close a region after its last body task
            // has already retired. A self-waking current-thread root only
            // drives this single-step path, so it cannot rely on the idle
            // dispatch loop to admit that region's finalizers (GH #89).
            if self.schedule_ready_finalizers() {
                self.next_task()
            } else {
                None
            }
        });
        if let Some(task) = task {
            self.execute(task);
            self.publish_preemption_fairness_certificate_if_due();
            return true;
        }

        self.publish_preemption_fairness_certificate_before_idle();
        false
    }

    /// Sets a wake notification callback invoked when tasks wake this worker.
    pub fn set_wake_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        self.coordinator.set_wake_notifier(notifier);
    }

    /// Polls readiness once without waiting: before an embedding host's bounded
    /// turn, and before a browser pump goes idle. Returns whether there was any.
    /// Timer expiry is processed by every `run_pump_step`.
    pub(crate) fn prepare_host_turn(&mut self) -> bool {
        self.poll_busy_io()
    }

    /// Runs a single scheduling pump step with thread-local worker context installed.
    ///
    /// Sets up worker-local scheduler state, local ready queue, fast queue,
    /// worker id, spawn lane owner, and local store key before executing `run_once`.
    ///
    /// Returns `true` when task execution, admission, or lifecycle maintenance
    /// made progress. At most one prepared cleanup payload retires in a step.
    pub fn run_pump_step(&mut self) -> bool {
        let _guard = ScopedLocalScheduler::new(Arc::clone(&self.local));
        let _queue_guard = LocalQueue::set_current(self.fast_queue.clone());
        let _local_ready_guard = ScopedLocalReady::new(Arc::clone(&self.local_ready));
        let _worker_guard = ScopedWorkerId::new(self.id);
        let _local_spawn_owner_guard = self.spawn_mailbox.as_ref().map(|mailbox| {
            crate::runtime::spawn_mailbox::ScopedLocalSpawnLaneOwner::new(Arc::clone(mailbox))
        });
        let _store_key_guard =
            crate::runtime::local::ScopedLocalStoreKey::new(self.local_store_key());
        self.rescue_stranded_local_tasks();
        if self.run_once() {
            return true;
        }
        if self.schedule_ready_finalizers() {
            return self.run_once();
        }
        let drained = self.drain_spawn_admissions()
            + self.drain_local_spawn_admissions()
            + self.drain_region_commands()
            + self.drain_heap_retirements()
            + self.drain_local_task_retirements();
        drained > 0
    }

    /// Tries to get cancel work from global or local queues.
    pub(crate) fn try_cancel_work(&mut self) -> Option<TaskId> {
        // Global cancel has priority (cross-thread cancellations)
        if let Some(pt) = self.global.pop_cancel() {
            return Some(pt.task);
        }

        // Local cancel
        let mut local = self.local.lock();
        let rng_hint = self.rng.next_u64();
        local.pop_cancel_only_with_hint(rng_hint)
    }

    /// Tries to get timed work from global or local queues.
    ///
    /// Uses EDF (Earliest Deadline First) ordering. Only returns tasks
    /// whose deadline has passed.
    #[allow(dead_code)] // Scheduler dispatch integration path
    pub(crate) fn try_timed_work(&mut self) -> Option<TaskId> {
        let now = self.current_scheduler_time();

        // Global timed - EDF ordering, only pop if deadline is due
        if let Some(tt) = self.global.pop_timed_if_due(now) {
            return Some(tt.task);
        }

        // Local timed (already EDF ordered)
        let mut local = self.local.lock();
        let rng_hint = self.rng.next_u64();
        local.pop_timed_only_with_hint(rng_hint, now)
    }

    /// Test-only accessor: returns the approximate number of ready tasks
    /// visible to this worker across its local queue, fast queue, and the
    /// shared global queue. Intended for invariant checks in metamorphic
    /// tests; not suitable for runtime decisions because the global count is
    /// shared across workers and can race with other workers' pops.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn ready_count(&self) -> usize {
        let local_ready = self.local_ready.try_lock().map_or(0, |q| q.len());
        let fast = self.fast_queue.len();
        let prefetched_global = self.global_ready_buffer.len();
        let global = self.global.ready_count();
        local_ready + fast + prefetched_global + global
    }

    /// Enqueues a synthetic non-stealable local task for integration tests.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-internals"))]
    pub fn enqueue_pinned_local_for_test(&self, task: TaskId) {
        self.local_ready.lock().push_back(task);
    }

    /// Reports whether a synthetic local task remains queued for integration tests.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-internals"))]
    pub fn contains_pinned_local_for_test(&self, task: TaskId) -> bool {
        self.local_ready.lock().snapshot().contains(&task)
    }

    /// Bench-only accessor for the worker's fast ready queue.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn bench_fast_ready_queue(&self) -> LocalQueue {
        self.fast_queue.clone()
    }

    /// Bench-only accessor for the worker's local priority scheduler mutex.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn bench_local_priority_scheduler(&self) -> Arc<Mutex<PriorityScheduler>> {
        Arc::clone(&self.local)
    }

    /// Bench-only entrypoint for the isolated Phase 3 ready-decision path.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn bench_try_phase3_ready_work(&mut self) -> Option<TaskId> {
        self.try_phase3_ready_work()
    }

    /// Bench-only entrypoint for the isolated steal path.
    #[cfg(any(test, feature = "test-internals"))]
    pub fn bench_try_steal(&mut self) -> Option<TaskId> {
        self.try_steal()
    }

    /// Tries to get ready work from fast queue, global, or local queues.
    #[allow(dead_code)] // Scheduler dispatch integration path
    pub(crate) fn try_ready_work(&mut self) -> Option<TaskId> {
        // Highest priority: drain non-stealable local (!Send) tasks first.
        // These tasks are pinned to this worker and cannot run elsewhere.
        if let Some(task) = self.local_ready.lock().pop_front() {
            return Some(task);
        }

        // Fast path: O(1) pop from local VecDeque (LIFO, cache-friendly).
        if let Some(task) = self.fast_queue.pop() {
            return Some(task);
        }

        // Global ready
        if let Some(pt) = self.take_global_ready_task() {
            return Some(pt.task);
        }

        // Local ready (PriorityScheduler, O(log n) pop)
        let mut local = self.local.lock();
        let rng_hint = self.rng.next_u64();
        local.pop_ready_only_with_hint(rng_hint)
    }

    /// Tries to steal work from other workers.
    ///
    /// Fast path: O(1) steal from other workers' `LocalQueue` VecDeques.
    /// Slow path: O(k log n) steal from PriorityScheduler heaps.
    /// Only steals from ready lanes to preserve cancel/timed priority semantics.
    ///
    /// # Invariant
    ///
    /// Local (`!Send`) tasks are never returned from this method. They are
    /// enqueued exclusively in the non-stealable `local_ready` queue and
    /// never enter stealable structures (fast_queue or PriorityScheduler
    /// ready lane). The `debug_assert!` guards below verify this at runtime
    /// in debug builds.
    pub(crate) fn try_steal(&mut self) -> Option<TaskId> {
        // Fast path: steal from other workers' LocalQueues (O(1) per task).
        if !self.fast_stealers.is_empty() {
            let preferred_len = self
                .preferred_fast_stealer_count
                .min(self.fast_stealers.len());
            if preferred_len > 0 {
                let start = self.rng.next_usize(preferred_len);
                for i in 0..preferred_len {
                    let idx = (start + i) % preferred_len;
                    if let Some(task) = self.fast_stealers[idx].steal() {
                        // Safety invariant: local tasks must never be in stealable queues.
                        debug_assert!(
                            !self.with_task_table_ref(|tt| {
                                tt.task(task)
                                    .is_some_and(crate::record::task::TaskRecord::is_local)
                            }),
                            "BUG: stole a local (!Send) task {task:?} from another worker's fast_queue"
                        );

                        if self.fast_stealer_locality[idx].is_same_cohort() {
                            self.steal_locality_counters.preferred_fast_steals += 1;
                        } else {
                            self.steal_locality_counters.remote_fast_steals += 1;
                        }
                        if self.scheduler_verification {
                            self.invariant_monitor.lock().record_task_dispatch(
                                task,
                                Time::from_nanos(self.current_time_ns()),
                            );
                        }

                        return Some(task);
                    }
                }
            }

            let remote_len = self.fast_stealers.len().saturating_sub(preferred_len);
            if remote_len > 0 {
                let start = self.rng.next_usize(remote_len);
                for i in 0..remote_len {
                    let idx = preferred_len + (start + i) % remote_len;
                    if let Some(task) = self.fast_stealers[idx].steal() {
                        debug_assert!(
                            !self.with_task_table_ref(|tt| {
                                tt.task(task)
                                    .is_some_and(crate::record::task::TaskRecord::is_local)
                            }),
                            "BUG: stole a local (!Send) task {task:?} from another worker's fast_queue"
                        );

                        if self.fast_stealer_locality[idx].is_same_cohort() {
                            self.steal_locality_counters.preferred_fast_steals += 1;
                        } else {
                            self.steal_locality_counters.remote_fast_steals += 1;
                        }
                        if self.scheduler_verification {
                            self.invariant_monitor.lock().record_task_dispatch(
                                task,
                                Time::from_nanos(self.current_time_ns()),
                            );
                        }

                        return Some(task);
                    }
                }
            }
        }

        // Slow path: steal from PriorityScheduler heaps (O(k log n)).
        if self.stealers.is_empty() {
            return None;
        }

        let preferred_len = self.preferred_heap_stealer_count.min(self.stealers.len());

        for &(segment_start, segment_len) in &[
            (0usize, preferred_len),
            (
                preferred_len,
                self.stealers.len().saturating_sub(preferred_len),
            ),
        ] {
            if segment_len == 0 {
                continue;
            }

            let start = self.rng.next_usize(segment_len);
            for i in 0..segment_len {
                let idx = segment_start + (start + i) % segment_len;
                let stealer = &self.stealers[idx];

                // Try to lock without blocking (skip if contended)
                if let Some(mut victim) = stealer.try_lock() {
                    let stolen_count = victim
                        .steal_ready_batch_into(self.steal_batch_size, &mut self.steal_buffer);
                    // Queue mutation is complete. Release the victim before
                    // debug TaskTable inspection or any own-worker queue/
                    // evidence bookkeeping; delegated cancel publication uses
                    // the canonical TaskTable -> Cx -> local-queue order.
                    drop(victim);
                    if stolen_count > 0 {
                        #[cfg(debug_assertions)]
                        {
                            for &(task, _) in &self.steal_buffer[..stolen_count] {
                                let is_local = self.with_task_table_ref(|tt| {
                                    tt.task(task)
                                        .is_some_and(crate::record::task::TaskRecord::is_local)
                                });
                                debug_assert!(
                                    !is_local,
                                    "BUG: stole a local (!Send) task {task:?} from PriorityScheduler"
                                );
                            }
                        }

                        let (first_task, _) = self.steal_buffer[0];
                        if self.heap_stealer_locality[idx].is_same_cohort() {
                            self.steal_locality_counters.preferred_heap_steals += 1;
                        } else {
                            self.steal_locality_counters.remote_heap_steals += 1;
                        }

                        let verification = self.scheduler_verification;
                        if verification {
                            self.invariant_monitor.lock().record_task_dispatch(
                                first_task,
                                Time::from_nanos(self.current_time_ns()),
                            );
                        }

                        let steal_back_into_local_ready =
                            stolen_count > 1 && self.local.lock().peek_ready_priority().is_some();

                        if stolen_count > 1 {
                            if steal_back_into_local_ready {
                                let mut local = self.local.lock();
                                for &(task, priority) in &self.steal_buffer[1..stolen_count] {
                                    local.schedule(task, priority);
                                    if verification {
                                        self.invariant_monitor.lock().record_task_requeue(
                                            task,
                                            "local_ready_stolen",
                                            priority,
                                            Time::from_nanos(self.current_time_ns()),
                                        );
                                    }
                                }
                            } else {
                                for &(task, priority) in
                                    self.steal_buffer[1..stolen_count].iter().rev()
                                {
                                    self.fast_queue.push(task);
                                    if verification {
                                        self.invariant_monitor.lock().record_task_requeue(
                                            task,
                                            "fast_queue_stolen",
                                            priority,
                                            Time::from_nanos(self.current_time_ns()),
                                        );
                                    }
                                }
                            }
                        }

                        return Some(first_task);
                    }
                }
            }
        }

        None
    }

    #[doc(hidden)]
    #[cfg(feature = "test-internals")]
    pub fn steal_once_for_test(&mut self) -> Option<TaskId> {
        self.try_steal()
    }

    /// Schedules a task locally in the appropriate lane.
    ///
    /// Uses `wake_state.notify()` for centralized deduplication.
    /// If the task is already scheduled, this is a no-op.
    /// If the task record doesn't exist (e.g., in tests), allows scheduling.
    pub fn schedule_local(&self, task: TaskId, priority: u8) {
        let should_schedule = self.with_task_table_ref(|tt| {
            tt.task(task).is_none_or(|record| {
                // Local (!Send) tasks must never enter stealable structures.
                if record.is_local() {
                    error!(
                        ?task,
                        "schedule_local: refusing to enqueue local task into PriorityScheduler"
                    );
                    return false;
                }
                record.wake_state.notify()
            })
        });
        if should_schedule {
            let mut local = self.local.lock();
            local.schedule(task, priority);
            // Ready lane = 2.
            self.note_local_enqueue(task, priority, 2, "local_ready_heap", false);
            self.parker.unpark();
        }
    }

    /// Promotes a local task to the cancel lane, matching global cancel semantics.
    ///
    /// Uses `move_to_cancel_lane` so that a task already in the ready or timed
    /// lane is relocated to the cancel lane.  This mirrors the global path where
    /// `inject_cancel` always injects (allowing duplicates for priority promotion).
    ///
    /// `wake_state.notify()` is still called for coordination with `finish_poll`,
    /// but the promotion itself is unconditional: a cancel must not be silently
    /// dropped just because the task was already scheduled in a lower-priority lane.
    pub fn schedule_local_cancel(&self, task: TaskId, priority: u8) {
        self.with_task_table_ref(|tt| {
            if let Some(record) = tt.task(task) {
                record.wake_state.notify();
            }
        });
        move_local_ready_task_to_cancel_lane(&self.local, &self.local_ready, task, priority);
        // Cancel lane = 0.
        self.note_local_enqueue(task, priority, 0, "local_cancel_queue", true);
        self.parker.unpark();
    }

    /// Schedules a timed task locally.
    ///
    /// Uses `wake_state.notify()` for centralized deduplication.
    /// If the task is already scheduled, this is a no-op.
    /// If the task record doesn't exist (e.g., in tests), allows scheduling.
    pub fn schedule_local_timed(&self, task: TaskId, deadline: Time) {
        let should_schedule = self.with_task_table_ref(|tt| {
            tt.task(task).is_none_or(|record| {
                if record.is_local() {
                    error!(
                        ?task,
                        "schedule_local_timed: refusing to enqueue local task into timed lane"
                    );
                    return false;
                }
                record.wake_state.notify()
            })
        });
        if should_schedule {
            let mut local = self.local.lock();
            local.schedule_timed(task, deadline);
            // Timed lane = 1; timed tasks have no explicit priority, use 0.
            self.note_local_enqueue(task, 0, 1, "local_timed_queue", false);
            self.parker.unpark();
        }
    }

    /// Looks up waiter routing metadata from the active task-record source.
    ///
    /// In task-table-backed mode, waiter records may exist only in the sharded
    /// task table rather than `RuntimeState::tasks`, so completion-side wake
    /// routing must consult the shard directly.
    fn waiter_wake_metadata(
        &self,
        state: &RuntimeState,
        waiter: TaskId,
    ) -> Option<WaiterWakeMetadata> {
        if let Some(tt) = &self.task_table {
            let guard = tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let record = guard.task(waiter)?;
            Some(WaiterWakeMetadata {
                priority: record.sched_priority,
                is_local: record.is_local(),
                pinned_worker: record.pinned_worker(),
                wake_state: Arc::clone(&record.wake_state),
                notified: record.wake_state.notify(),
            })
        } else {
            let record = state.task(waiter)?;
            Some(WaiterWakeMetadata {
                priority: record.sched_priority,
                is_local: record.is_local(),
                pinned_worker: record.pinned_worker(),
                wake_state: Arc::clone(&record.wake_state),
                notified: record.wake_state.notify(),
            })
        }
    }

    /// Wakes a list of dependent tasks (waiters) while holding the RuntimeState lock.
    ///
    /// This handles local/global routing and centralized deduplication via `wake_state`.
    fn wake_dependents_locked(
        &self,
        state: &RuntimeState,
        waiters: impl IntoIterator<Item = TaskId>,
        now: Time,
    ) {
        let mut global_tasks = smallvec::SmallVec::<[(TaskId, u8); 16]>::new();
        for waiter in waiters {
            let Some(metadata) = self.waiter_wake_metadata(state, waiter) else {
                continue;
            };
            if metadata.notified {
                if metadata.is_local {
                    if let Some(worker_id) = metadata.pinned_worker {
                        if let Some(queue) = self.all_local_ready.get(worker_id) {
                            queue.lock().push_back(waiter);
                            self.record_scheduler_evidence_enqueue_at(waiter, now.as_nanos());
                            self.coordinator.wake_worker(worker_id);
                        } else {
                            // SAFETY: Invalid worker id for a local waiter means
                            // we can't route to the correct queue. Skipping the
                            // wake avoids misrouting the task; clear the dedup
                            // bit so a later valid wake can retry.
                            metadata.wake_state.clear();
                            error!(
                                ?waiter,
                                worker_id,
                                "execute: pinned local waiter has invalid worker id, wake skipped and wake_state cleared"
                            );
                        }
                    } else {
                        // Local task without a pinned worker yet.
                        // Schedule on the current worker's local queue.
                        self.local_ready.lock().push_back(waiter);
                        self.record_scheduler_evidence_enqueue_at(waiter, now.as_nanos());
                        self.parker.unpark();
                    }
                } else {
                    // Global waiters are ready tasks.
                    global_tasks.push((waiter, metadata.priority));
                }
            }
        }
        let global_wakes = global_tasks.len();
        if global_wakes > 0 {
            // Increment the counter BEFORE pushing tasks to prevent concurrent stealers
            // from falsely seeing an empty queue and failing to decrement the counter.
            let mut reservation = self.global.reserve_ready_count(global_wakes);
            for (task, priority) in global_tasks {
                self.global.inject_ready_uncounted(task, priority);
                self.record_scheduler_evidence_enqueue_at(task, now.as_nanos());
                reservation.publish_one();
            }
            self.coordinator.wake_many(global_wakes);
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn execute(&mut self, task_id: TaskId) {
        // Guard to handle unwinds that escape the explicit poll isolation below
        // before the runtime clears the current task context.
        struct TaskExecutionGuard<'a> {
            worker: &'a ThreeLaneWorker,
            task_id: TaskId,
            completed: bool,
            stored: Option<AnyStoredTask>,
            obligation_observers: crate::runtime::state::LifecycleObserverBatch,
        }

        impl Drop for TaskExecutionGuard<'_> {
            #[allow(clippy::significant_drop_tightening)] // false positive: guard still borrowed by wake_dependents_locked
            fn drop(&mut self) {
                if !self.completed && std::thread::panicking() {
                    let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if let Some(stored) = self.stored.take() {
                            let _ = super::worker::retire_terminal_task(stored);
                        }
                        // E1.2 subsystem 3b: route through the single ordered
                        // completion backing (E1.1 row T16). Observer
                        // suppression and the ack-free panic transition live
                        // inside the seam.
                        let artifacts = self.worker.complete_task_after_unwind_ordered(
                            self.task_id,
                            &mut self.obligation_observers,
                        );
                        self.completed = true;
                        artifacts.dispatch_post_lock(self.worker);
                    }));
                    if let Err(payload) = cleanup {
                        // This guard already runs during an unwind. Contain a
                        // second panic from tracing, metrics, or a foreign
                        // destructor instead of aborting the worker process.
                        std::mem::forget(payload);
                    }
                }
            }
        }

        Self::emit_cancel_diagnostic(|| {
            trace!(task_id = ?task_id, worker_id = self.id, "executing task");
        });

        let mut budget_charge_event = None;
        let (stored, wake_state, priority, task_cx, cx_inner, cached_waker, cached_cancel_waker) = {
            // Fast path: single lock for global tasks (flush any locally
            // buffered recycled records + remove stored future + read record).
            let mut recycled_batch = if !self.hot_scratch.recycled_records.get_mut().is_empty() {
                std::mem::take(self.hot_scratch.recycled_records.get_mut())
            } else {
                Vec::new()
            };
            let merged = self.with_task_table(|tt| {
                for rec in recycled_batch.drain(..) {
                    tt.recycle_detached_record(rec);
                }
                let global_stored = tt.remove_stored_future(task_id)?;
                tt.update_task(task_id, |record| {
                    record.start_running();
                    record.wake_state.begin_poll();
                    if let Some(charge) = consume_budget_poll(record)
                        && self.lifecycle_observer.get().is_some()
                    {
                        budget_charge_event = Some((record.owner, charge));
                    }
                    let priority = record.sched_priority;
                    let wake_state = Arc::clone(&record.wake_state);
                    // Preserve full Cx so scheduler sets CURRENT_CX during poll.
                    let task_cx = record.cx.clone();
                    let cached_waker = record.cached_waker.take();
                    let cached_cancel_waker = record.cached_cancel_waker.take();
                    // Skip cx_inner Arc clone when both wakers are cached with correct
                    // priority. Saves one atomic inc+dec per poll on the hot path.
                    // finish_poll() re-loads from the task table if needed (rare).
                    let both_cached = cached_waker.is_some()
                        && cached_cancel_waker
                            .as_ref()
                            .is_some_and(|(_, p)| *p == priority);
                    let cx_inner = if both_cached {
                        None
                    } else {
                        record.cx_inner.clone()
                    };
                    (
                        AnyStoredTask::Global(global_stored),
                        wake_state,
                        priority,
                        task_cx,
                        cx_inner,
                        cached_waker,
                        cached_cancel_waker,
                    )
                })
            });
            if recycled_batch.capacity() > 0 {
                *self.hot_scratch.recycled_records.get_mut() = recycled_batch;
            }

            if let Some(result) = merged {
                result
            } else {
                // Slow path: local task (stored in TLS, not in global TaskTable).
                let local = crate::runtime::local::remove_local_task(task_id);
                let Some(local) = local else {
                    // GH#58: a local task whose future lives on another
                    // thread (a current-thread worker driven from a different
                    // thread admitted it) keeps its wake for that thread. A
                    // `Send` task whose future is merely out of the table for
                    // the moment (being polled on another worker while the
                    // cancel lane injected a duplicate wake) and a retired
                    // record are not stranded local tasks and are not
                    // remembered (asupersync-xpae8x).
                    let stranded_local = self.with_task_table_ref(|tt| {
                        tt.task(task_id).is_some_and(|record| record.is_local())
                    });
                    if stranded_local {
                        self.note_stranded_local_task(task_id);
                    }
                    self.keep_owed_step();
                    return;
                };
                let record_info = self.with_task_table(|tt| {
                    tt.update_task(task_id, |record| {
                        record.start_running();
                        record.wake_state.begin_poll();
                        if let Some(charge) = consume_budget_poll(record)
                            && self.lifecycle_observer.get().is_some()
                        {
                            budget_charge_event = Some((record.owner, charge));
                        }
                        let priority = record.sched_priority;
                        let wake_state = Arc::clone(&record.wake_state);
                        // Preserve full Cx so scheduler sets CURRENT_CX during poll.
                        let task_cx = record.cx.clone();
                        let cached_waker = record.cached_waker.take();
                        let cached_cancel_waker = record.cached_cancel_waker.take();
                        let both_cached = cached_waker.is_some()
                            && cached_cancel_waker
                                .as_ref()
                                .is_some_and(|(_, p)| *p == priority);
                        let cx_inner = if both_cached {
                            None
                        } else {
                            record.cx_inner.clone()
                        };
                        (
                            wake_state,
                            priority,
                            task_cx,
                            cx_inner,
                            cached_waker,
                            cached_cancel_waker,
                        )
                    })
                });
                let Some((
                    wake_state,
                    priority,
                    task_cx,
                    cx_inner,
                    cached_waker,
                    cached_cancel_waker,
                )) = record_info
                else {
                    return;
                };
                (
                    AnyStoredTask::Local(local),
                    wake_state,
                    priority,
                    task_cx,
                    cx_inner,
                    cached_waker,
                    cached_cancel_waker,
                )
            }
        };

        if let Some((owner, charge)) = budget_charge_event {
            self.record_lifecycle_budget_charge(task_id, owner, charge);
        }

        let is_local = stored.is_local();
        #[cfg(feature = "full-runtime")]
        let capture_region = self.schedule_capture.get().and_then(|_| {
            task_cx.as_ref().map(crate::cx::Cx::region_id).or_else(|| {
                self.with_task_table_ref(|table| table.task(task_id).map(|record| record.owner))
            })
        });

        // Reuse cached waker (wakers are now dynamic, so priority check is not needed for correctness,
        // but we still store it in the record). For non-local tasks without
        // schedule capture, recycle `Arc<ThreeLaneWaker>` from this worker's
        // local pool via `Arc::get_mut` (zero allocs, zero locks, zero ABA).
        #[cfg(feature = "full-runtime")]
        let eager_cancel_capture = self.schedule_capture.get().is_some();
        #[cfg(not(feature = "full-runtime"))]
        let eager_cancel_capture = false;

        let (waker, mut pooled_waker_arc) = if let Some((w, _)) = cached_waker {
            (w, None)
        } else {
            let inner = cx_inner.as_ref().expect("cx_inner missing");
            let cancellation = inner.read().cancellation_state();
            let weak_inner = Arc::downgrade(inner);
            if is_local {
                let waker = Waker::from(Arc::new(ThreeLaneLocalWaker {
                    task_id,
                    priority,
                    wake_state: Arc::clone(&wake_state),
                    local: Arc::clone(&self.local),
                    local_ready: Arc::clone(&self.local_ready),
                    parker: self.parker.clone(),
                    cancellation,
                    cx_inner: weak_inner,
                    scheduler_evidence: self.scheduler_evidence.clone(),
                    coordinator: Arc::clone(&self.coordinator),
                }));
                #[cfg(feature = "full-runtime")]
                let waker = self.capture_waker(waker, task_id, capture_region);
                (waker, None)
            } else if !eager_cancel_capture {
                let arc = if let Some(mut recycled) = self.hot_scratch.waker_pool.pop() {
                    if let Some(slot) = Arc::get_mut(&mut recycled) {
                        slot.task_id = task_id;
                        slot.wake_state = Arc::clone(&wake_state);
                        slot.priority = priority;
                        slot.cancellation = cancellation;
                        slot.cx_inner = weak_inner;
                        recycled
                    } else {
                        Arc::new(ThreeLaneWaker {
                            task_id,
                            wake_state: Arc::clone(&wake_state),
                            global: Arc::clone(&self.global),
                            coordinator: Arc::clone(&self.coordinator),
                            priority,
                            cancellation,
                            cx_inner: weak_inner,
                            scheduler_evidence: self.scheduler_evidence.clone(),
                        })
                    }
                } else {
                    Arc::new(ThreeLaneWaker {
                        task_id,
                        wake_state: Arc::clone(&wake_state),
                        global: Arc::clone(&self.global),
                        coordinator: Arc::clone(&self.coordinator),
                        priority,
                        cancellation,
                        cx_inner: weak_inner,
                        scheduler_evidence: self.scheduler_evidence.clone(),
                    })
                };
                let waker = Waker::from(Arc::clone(&arc));
                (waker, Some(arc))
            } else {
                let waker = Waker::from(Arc::new(ThreeLaneWaker {
                    task_id,
                    wake_state: Arc::clone(&wake_state),
                    global: Arc::clone(&self.global),
                    coordinator: Arc::clone(&self.coordinator),
                    priority,
                    cancellation,
                    cx_inner: weak_inner,
                    scheduler_evidence: self.scheduler_evidence.clone(),
                }));
                #[cfg(feature = "full-runtime")]
                let waker = self.capture_waker(waker, task_id, capture_region);
                (waker, None)
            }
        };
        // Defer allocating and registering the cancel-lane waker until the task
        // actually returns `Poll::Pending` (unless already cached or schedule
        // capture needs `native_cancel_capture` wired eagerly before poll).
        // Single-poll tasks therefore avoid two Arc allocations and an RwLock
        // write on `CxInner`.
        let cancel_requested_before_poll = task_cx
            .as_ref()
            .is_some_and(crate::cx::Cx::is_cancel_requested);

        let mut cancel_waker_for_cache = if cached_cancel_waker
            .as_ref()
            .is_some_and(|(_, p)| *p == priority)
        {
            cached_cancel_waker.map(|(w, _)| (w, priority))
        } else if eager_cancel_capture || cancel_requested_before_poll {
            cx_inner.as_ref().map(|inner| {
                let w = if is_local {
                    Waker::from(Arc::new(ThreeLaneLocalCancelWaker {
                        task_id,
                        default_priority: priority,
                        wake_state: Arc::clone(&wake_state),
                        local: Arc::clone(&self.local),
                        local_ready: Arc::clone(&self.local_ready),
                        parker: self.parker.clone(),
                        cx_inner: Arc::downgrade(inner),
                        scheduler_evidence: self.scheduler_evidence.clone(),
                        coordinator: Arc::clone(&self.coordinator),
                    }))
                } else {
                    Waker::from(Arc::new(CancelLaneWaker {
                        task_id,
                        default_priority: priority,
                        wake_state: Arc::clone(&wake_state),
                        global: Arc::clone(&self.global),
                        coordinator: Arc::clone(&self.coordinator),
                        cx_inner: Arc::downgrade(inner),
                        scheduler_evidence: self.scheduler_evidence.clone(),
                    }))
                };
                #[cfg(feature = "full-runtime")]
                let w = self.capture_waker(w, task_id, capture_region);
                let mut incoming_waker = Some(Arc::new(
                    crate::types::task_context::CancelWaker::new(w.clone()),
                ));
                let retired_waker = {
                    let mut guard = inner.write();
                    #[cfg(feature = "full-runtime")]
                    if !guard.cancel_waker_registry_closed
                        && guard.native_cancel_capture.is_none()
                        && let Some(capture) = self.schedule_capture.get()
                    {
                        guard.native_cancel_capture = Some(capture.trace_handle());
                    }
                    if guard.cancel_waker_registry_closed {
                        None
                    } else if !guard
                        .cancel_waker
                        .as_ref()
                        .is_some_and(|existing| existing.will_wake(&w))
                    {
                        std::mem::replace(&mut guard.cancel_waker, incoming_waker.take())
                    } else {
                        None
                    }
                };
                drop(retired_waker);
                drop(incoming_waker);
                (w, priority)
            })
        } else {
            None
        };
        // Keep a lightweight atomic cancel-flag handle before moving `task_cx`
        // into the thread-local guard so `Poll::Pending` self-wakes can test
        // cancellation lock-free without re-locking `TaskTable` or `CxInner`.
        let fast_cancel_check = task_cx.as_ref().map(|cx| Arc::clone(&cx.cancellation));
        // Install the task context BEFORE creating TaskExecutionGuard so
        // that during panic unwind, TaskExecutionGuard::drop runs first
        // (while Cx is still installed), then _cx_guard is dropped.  This
        // matches the ordering in worker.rs and ensures any cleanup code
        // in the guard's drop can access Cx::current().
        let _cx_guard = crate::cx::Cx::set_current(task_cx);
        let mut guard = TaskExecutionGuard {
            worker: self,
            task_id,
            completed: false,
            stored: Some(stored),
            obligation_observers: crate::runtime::state::LifecycleObserverBatch::default(),
        };
        // Tasks this one wakes, while it is polled and while its completion
        // is published, go to this worker's LIFO slot. Declared after `guard`
        // so it is cleared first: wakes from an unwind's cleanup take the
        // ordinary path (br-asupersync-issue65-criticisms-kpmoy5.1.11).
        let _executing = self
            .lifo_enabled
            .then(|| ExecutingTask::enter(&self.coordinator, self.id, task_id));

        // Poll time for `MetricsProvider::scheduler_tick`, only when the
        // provider wants it (br-asupersync-x9mmxl).
        let tick_start = self.scheduler_ticks.timing().then(|| self.capture_now());
        // The worker dispatch quantum is one `Future::poll`. Do not loop on a
        // self-woken task here: returning to `next_task()` is what lets cancel,
        // timed, and ready lanes re-evaluate their fairness gates.
        let poll_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut cx = Context::from_waker(&waker);
            #[cfg(feature = "full-runtime")]
            if let (Some(capture), Some(region)) = (self.schedule_capture.get(), capture_region) {
                let now = self.capture_now();
                capture.record(Some(self.id), |seq| {
                    TraceEvent::schedule(seq, now, task_id, region)
                });
                capture.record(Some(self.id), |seq| {
                    TraceEvent::poll(seq, now, task_id, region)
                });
            }
            guard
                .stored
                .as_mut()
                .expect("executing task storage")
                .poll(&mut cx)
        }));
        let poll_nanos = tick_start.map(|start| self.capture_now().duration_since(start));

        let mut credit_adaptive_epoch = true;
        let mut panicked = false;
        let mut completed_detached_record: Option<crate::record::task::TaskRecord> = None;
        let mut waker_to_recycle: Option<Arc<ThreeLaneWaker>> = None;
        match poll_result {
            Ok(Poll::Ready(outcome)) => {
                if matches!(outcome, crate::types::Outcome::Panicked(_)) {
                    credit_adaptive_epoch = false;
                    panicked = true;
                }
                // Map Outcome<(), ()> to Outcome<(), Error> for record.complete()
                let mut task_outcome = outcome
                    .map_err(|()| crate::error::Error::new(crate::error::ErrorKind::Internal));
                if let Some(panic) = super::worker::retire_terminal_task(
                    guard.stored.take().expect("completed task storage"),
                ) {
                    credit_adaptive_epoch = false;
                    panicked = true;
                    if !matches!(task_outcome, crate::types::Outcome::Panicked(_)) {
                        task_outcome = crate::types::Outcome::Panicked(panic);
                    }
                }
                // E1.2 subsystem 3b: route through the single ordered
                // completion backing (E1.1 rows T17/T18).
                let artifacts = self.complete_polled_task_ordered(
                    task_id,
                    PolledCompletion::Ready(task_outcome),
                    &mut guard.obligation_observers,
                );
                guard.completed = true;
                wake_state.clear();
                // Release local waker references BEFORE cleaning/recycling the
                // detached record so both `ThreeLaneWaker` and `TaskRecord.wake_state`
                // can reuse in place via `Arc::get_mut`.
                drop(waker);
                drop(cancel_waker_for_cache);
                waker_to_recycle = pooled_waker_arc.take();
                if let Some(arc) = waker_to_recycle.as_mut()
                    && let Some(slot) = Arc::get_mut(arc)
                {
                    slot.wake_state = Arc::clone(&self.hot_scratch.idle_wake_state);
                    slot.cancellation = Arc::clone(&self.hot_scratch.idle_cancellation);
                    slot.cx_inner = Weak::new();
                }
                drop(wake_state);
                completed_detached_record = artifacts.dispatch_post_lock_returning_record(self);
            }
            Ok(Poll::Pending) => {
                // Keep the `Waker` alive in `record.cached_waker`; drop our
                // extra pool handle so the future's cached waker remains clean.
                drop(pooled_waker_arc);
                // Install deferred cancel-lane waker now that the task actually
                // parked, before `finish_poll()`, and observe any concurrent
                // cancellation that arrived during this poll atomically under
                // `CxInner`'s write lock.
                if cancel_waker_for_cache.is_none() {
                    if let Some(inner) = cx_inner.as_ref() {
                        let w = if is_local {
                            Waker::from(Arc::new(ThreeLaneLocalCancelWaker {
                                task_id,
                                default_priority: priority,
                                wake_state: Arc::clone(&wake_state),
                                local: Arc::clone(&self.local),
                                local_ready: Arc::clone(&self.local_ready),
                                parker: self.parker.clone(),
                                cx_inner: Arc::downgrade(inner),
                                scheduler_evidence: self.scheduler_evidence.clone(),
                                coordinator: Arc::clone(&self.coordinator),
                            }))
                        } else {
                            Waker::from(Arc::new(CancelLaneWaker {
                                task_id,
                                default_priority: priority,
                                wake_state: Arc::clone(&wake_state),
                                global: Arc::clone(&self.global),
                                coordinator: Arc::clone(&self.coordinator),
                                cx_inner: Arc::downgrade(inner),
                                scheduler_evidence: self.scheduler_evidence.clone(),
                            }))
                        };
                        #[cfg(feature = "full-runtime")]
                        let w = self.capture_waker(w, task_id, capture_region);
                        let mut incoming_waker = Some(Arc::new(
                            crate::types::task_context::CancelWaker::new(w.clone()),
                        ));
                        let (retired_waker, arrived_during_poll) = {
                            let mut inner_guard = inner.write();
                            let retired = if inner_guard.cancel_waker_registry_closed {
                                None
                            } else if !inner_guard
                                .cancel_waker
                                .as_ref()
                                .is_some_and(|existing| existing.will_wake(&w))
                            {
                                std::mem::replace(
                                    &mut inner_guard.cancel_waker,
                                    incoming_waker.take(),
                                )
                            } else {
                                None
                            };
                            let arrived = !cancel_requested_before_poll
                                && inner_guard.cancel_requested
                                && inner_guard.mask_depth == 0;
                            (retired, arrived)
                        };
                        drop(retired_waker);
                        drop(incoming_waker);
                        crate::tracing_compat::trace!(
                            worker = self.id,
                            task = ?task_id,
                            cancel_before_poll = cancel_requested_before_poll,
                            cancel_arrived_during_poll = arrived_during_poll,
                            "deferred cancel waker registered after Pending"
                        );
                        if arrived_during_poll {
                            let _ = wake_state.notify();
                        }
                        cancel_waker_for_cache = Some((w, priority));
                    }
                }
                #[cfg(feature = "full-runtime")]
                if let (Some(capture), Some(region)) = (self.schedule_capture.get(), capture_region)
                {
                    let now = self.capture_now();
                    capture.record(Some(self.id), |seq| {
                        TraceEvent::yield_task(seq, now, task_id, region)
                    });
                }
                // Store task back: use task table for hot-path when sharded.
                // Move waker into cache (not clone) since it is not needed after this point.
                // Store task, cache wakers, and reconcile the checkpoint ack in
                // one bookkeeping-aware task-table update.
                let worker = guard.worker;
                let observed_at = (eager_cancel_capture
                    || worker.lifecycle_observer.get().is_some())
                .then(|| worker.capture_now());
                let cancel_effects = match guard.stored.take().expect("pending task storage") {
                    AnyStoredTask::Global(t) => worker.with_task_table(move |tt| {
                        tt.store_spawned_task(task_id, t);
                        tt.update_task(task_id, |record| {
                            // Inspector poll counts (asupersync-bi2462.116).
                            record.increment_polls();
                            record.cached_waker = Some((waker, priority));
                            record.cached_cancel_waker = cancel_waker_for_cache;
                            worker.consume_and_record_cancel_ack(task_id, record, observed_at)
                        })
                        .unwrap_or_else(|| {
                            crate::types::task_context::CancellationEffects::ready(None)
                        })
                    }),
                    AnyStoredTask::Local(t) => {
                        crate::runtime::local::store_local_task(task_id, t);
                        // For local tasks, we also want to cache wakers in the global record
                        // (since record is global).
                        worker.with_task_table(move |tt| {
                            tt.update_task(task_id, |record| {
                                record.increment_polls();
                                record.cached_waker = Some((waker, priority));
                                record.cached_cancel_waker = cancel_waker_for_cache;
                                worker.consume_and_record_cancel_ack(task_id, record, observed_at)
                            })
                            .unwrap_or_else(|| {
                                crate::types::task_context::CancellationEffects::ready(None)
                            })
                        })
                    }
                };
                let (cancel_ack, mut cancel_wakes) = cancel_effects.into_parts();
                if cfg!(any(test, debug_assertions))
                    && let Some(receipt) = cancel_ack.as_ref()
                {
                    let state = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if self.task_table.is_some() {
                        if let Some(validation_result) = state
                            .external_checkpoint_cancel_materialization_violation(
                                task_id, receipt, false,
                            )
                        {
                            cancel_wakes.push_cancel_protocol_violation(
                                "external-shard checkpoint cancellation materialization",
                                validation_result,
                            );
                        }
                    } else if let Some(validation_result) =
                        state.checkpoint_cancel_materialization_violation(task_id, receipt)
                    {
                        cancel_wakes.push_cancel_protocol_violation(
                            "checkpoint cancellation materialization",
                            validation_result,
                        );
                    }
                }
                let needs_cancel_poll = cancel_ack
                    .as_ref()
                    .is_some_and(|receipt| receipt.needs_reschedule());
                let acknowledged_priority =
                    cancel_ack.as_ref().map(|receipt| receipt.cleanup_priority);

                if wake_state.finish_poll() || needs_cancel_poll {
                    let mut cancel_priority = acknowledged_priority.unwrap_or(priority);
                    let mut schedule_cancel = acknowledged_priority.is_some();
                    // Check the lock-free atomic cancellation flag before ever
                    // touching `TaskTable` or `CxInner`'s RwLock on a self-wake.
                    let may_be_cancelling = !schedule_cancel
                        && fast_cancel_check
                            .as_ref()
                            .is_none_or(|flag| flag.load(Ordering::Acquire));
                    if may_be_cancelling {
                        let cx_inner_for_finish = if cx_inner.is_some() {
                            cx_inner
                        } else {
                            self.with_task_table(|tt| {
                                tt.task(task_id).and_then(|r| r.cx_inner.clone())
                            })
                        };
                        if let Some(inner) = cx_inner_for_finish.as_ref() {
                            let guard = inner.read();
                            if guard.cancel_requested {
                                schedule_cancel = true;
                                if let Some(reason) = guard.cancel_reason.as_ref() {
                                    cancel_priority = reason.cleanup_budget().priority;
                                }
                            }
                        }
                    }

                    if is_local {
                        if schedule_cancel {
                            // Cancel still goes to PriorityScheduler for ordering.
                            // Cancel lane is not stolen by steal_ready_batch_into.
                            move_local_ready_task_to_cancel_lane(
                                &self.local,
                                &self.local_ready,
                                task_id,
                                cancel_priority,
                            );
                            self.record_scheduler_evidence_enqueue(task_id);
                        } else {
                            // Push to non-stealable local_ready queue.
                            // Local (!Send) tasks must never enter stealable structures.
                            self.local_ready.lock().push_back(task_id);
                            self.record_scheduler_evidence_enqueue(task_id);
                        }
                        self.parker.unpark();
                    } else {
                        // Schedule to global injector
                        if schedule_cancel {
                            self.global.inject_cancel(task_id, cancel_priority);
                            self.record_scheduler_evidence_enqueue(task_id);
                            self.coordinator.wake_one();
                        } else {
                            // A task that woke itself during its poll needs no
                            // other worker: this one returns to `next_task`
                            // and checks the global ready lane before it can
                            // park. Waking a parker here (and possibly the
                            // reactor) only moved the task to another thread
                            // (br-asupersync-issue65-criticisms-kpmoy5.1.11).
                            self.global.inject_ready(task_id, priority);
                            self.record_scheduler_evidence_enqueue(task_id);
                        }
                    }
                }

                guard.completed = true;
                cancel_wakes.dispatch();
            }
            Err(payload) => {
                // Adaptive cancel-streak learning tracks scheduler pressure and
                // cleanup behavior, not arbitrary user-task crashes. A panic can
                // drop live-task potential abruptly and fabricate a "good"
                // reward signal, biasing the policy toward a wider cancel
                // streak for the wrong reason.
                credit_adaptive_epoch = false;
                panicked = true;
                let panic_message = crate::cx::scope::payload_to_string(&payload);
                // The caught payload is arbitrary user-owned data. Retiring it
                // can panic again or reenter runtime locks, so preserve only
                // the closed message and leak the opaque payload fail-closed.
                std::mem::forget(payload);
                let panic_payload = crate::types::outcome::PanicPayload::new(panic_message);
                let panic_outcome = crate::types::Outcome::Panicked(panic_payload);
                // Retire retained fields before the completion audit. Preserve
                // the original poll panic over any secondary destructor panic.
                let _ = super::worker::retire_terminal_task(
                    guard.stored.take().expect("panicked task storage"),
                );
                // E1.2 subsystem 3b: route through the single ordered
                // completion backing (E1.1 rows T20/T21).
                let artifacts = self.complete_polled_task_ordered(
                    task_id,
                    PolledCompletion::Panicked(panic_outcome),
                    &mut guard.obligation_observers,
                );
                guard.completed = true;
                wake_state.clear();
                artifacts.dispatch_post_lock(self);
            }
        }
        drop(guard);
        drop(_executing);
        if let Some(mut arc) = waker_to_recycle
            && Arc::get_mut(&mut arc).is_some()
            && self.hot_scratch.waker_pool.len() < WorkerHotScratch::WAKER_POOL_CAP
        {
            self.hot_scratch.waker_pool.push(arc);
        }
        if let Some(record) = completed_detached_record {
            self.buffer_cleaned_task_record(record);
        }
        // The poll is reported once the execution guard has been released.
        if let Some(nanos) = poll_nanos {
            self.scheduler_ticks.record(nanos);
        }
        if panicked {
            self.scheduler_ticks.record_panic("task_execution");
        }
        if credit_adaptive_epoch {
            self.adaptive_on_dispatch();
        } else {
            self.abort_adaptive_epoch();
        }
    }

    /// Applies a polled task's terminal transition to its authoritative record.
    ///
    /// Single record-completion arm shared by every ordered completion path
    /// (ready, polled panic, unwind guard) so external-table and unified
    /// completions cannot drift (E1.2 subsystem 3b).
    fn apply_polled_completion(
        record: &mut crate::record::task::TaskRecord,
        completion: PolledCompletion,
        cancel_ack: bool,
        now: Time,
    ) {
        match completion {
            PolledCompletion::Ready(outcome) => {
                Self::complete_polled_record(record, outcome, cancel_ack, now);
            }
            PolledCompletion::Panicked(outcome) => {
                if !record.state.is_terminal() {
                    record.complete_at(outcome, Some(now));
                }
            }
            PolledCompletion::AbandonedLocal { panic, barrier } => {
                if !record.state.is_terminal() {
                    let outcome = panic.map_or_else(
                        || crate::types::Outcome::Cancelled(crate::types::CancelReason::shutdown()),
                        crate::types::Outcome::Panicked,
                    );
                    record.complete_at(outcome, Some(now));
                }
                // The typed sender died with the future. Publish the actual
                // terminal classification, including a stronger prior reason,
                // before the usual post-lock barrier opening can wake joins.
                if let Some(barrier) = barrier {
                    Self::publish_closed_record_error(record, &barrier);
                }
            }
        }
    }

    fn publish_closed_record_error(
        record: &crate::record::task::TaskRecord,
        barrier: &crate::runtime::task_handle::RetirementBarrier,
    ) {
        match &record.state {
            crate::record::task::TaskState::Completed(crate::types::Outcome::Cancelled(reason)) => {
                barrier.publish_closed_error(crate::runtime::task_handle::JoinError::Cancelled(
                    reason.clone(),
                ));
            }
            crate::record::task::TaskState::Completed(crate::types::Outcome::Panicked(panic)) => {
                barrier.publish_closed_error(crate::runtime::task_handle::JoinError::Panicked(
                    panic.clone(),
                ));
            }
            _ => {}
        }
    }

    /// Drains region-ready async finalizers into the dispatch task table.
    ///
    /// Canonical B → A: the caller already holds the unified state lock (B);
    /// the external table (A) is locked only when finalizer work exists, so
    /// the common no-finalizer completion never takes A, and scope exit
    /// releases A before B. Scheduled finalizer tasks mint into the table
    /// worker dispatch consults (E1.2; the single B/A finalizer-drain seam).
    fn drain_ready_finalizers_locked(
        &self,
        state: &mut RuntimeState,
    ) -> smallvec::SmallVec<[(TaskId, u8, crate::runtime::state::TaskSpawnEffects); 2]> {
        if !state.has_finalizing_regions() {
            return smallvec::SmallVec::new();
        }
        let mut finalizer_tasks = self.task_table.as_ref().map_or(
            crate::runtime::state::AdmissionTaskTarget::Embedded,
            |tt| {
                crate::runtime::state::AdmissionTaskTarget::External(
                    tt.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            },
        );
        // Region reads stay Embedded until the S4c-2c flip hands this seam a
        // shard-B guard (br-asupersync-m9wsza); B resolves before A above by
        // construction because the Embedded arm takes no lock.
        state.drain_ready_async_finalizers_in(
            &crate::runtime::state::AdmissionRegionTarget::Embedded,
            &mut finalizer_tasks,
        )
    }

    /// Ordered completion backing for a polled task (E1.2 subsystem 3b; the
    /// `ShardGuard::for_task_completed`-equivalent seam for E1.1 rows
    /// T17/T18/T20/T21).
    ///
    /// This is the ONLY place the polled ready/panic completion order is
    /// expressed; sharded construction (3c) converts this one seam instead of
    /// per-site blocks. The canonical sequence:
    ///
    /// 1. External table only (A): consume the checkpoint-cancel ack, apply
    ///    the terminal transition, detach the record — then release A before
    ///    taking the unified state, so validator/region/observer work never
    ///    nests inside the shard lock.
    /// 2. Unified state (B/C tables + validator/instrumentation today):
    ///    external ack materialization validation, cross-cutting completion
    ///    (`task_completed` / `task_completed_from_external_record`),
    ///    finalizer discovery via [`Self::drain_ready_finalizers_locked`]
    ///    (B → A when minting), dependent wakes, publication reservation.
    /// 3. Post-lock: the returned artifacts dispatch observers/wakes via
    ///    [`PolledCompletionArtifacts::dispatch_post_lock`].
    fn complete_polled_task_ordered(
        &self,
        task_id: TaskId,
        completion: PolledCompletion,
        obligation_observers: &mut crate::runtime::state::LifecycleObserverBatch,
    ) -> PolledCompletionArtifacts {
        self.prepare_completion_time(obligation_observers);
        let completion_time = obligation_observers.completion_time();
        let abandoned_cancel = matches!(
            &completion,
            PolledCompletion::AbandonedLocal { panic: None, .. }
        );
        // Sample an injected clock before any task/state lock is acquired: it is
        // foreign code. Nobody asks for the time unless somebody observes.
        let observed = self.lifecycle_observer.get().is_some();
        #[cfg(feature = "full-runtime")]
        let observed = observed || self.schedule_capture.get().is_some();
        let observed_at = observed.then(|| self.capture_now());
        if self.task_table.is_some() {
            /// Owns the record detached from shard A until its completion
            /// commits. The configured Panic leak policy unwinds out of the
            /// completion audit, and an unwind that dropped the record left the
            /// task in its region for good: the unwind guard finds no record to
            /// complete (br-asupersync-73t5r3). Dropped during an unwind before
            /// the commit, this guard resumes the completion once the state lock
            /// is released, as the `block_on` caller retirement does. The
            /// record keeps the outcome its poll produced.
            struct DetachedCompletion<'a> {
                worker: &'a ThreeLaneWorker,
                record: Option<crate::record::task::TaskRecord>,
                cancel_wakes: crate::types::task_context::CancelWakeEffects,
                protocol_retired: bool,
                committed: bool,
                // The outer execution guard retains everything already
                // detached by the first attempt, including a late parent
                // leak after this record's owner membership has retired.
                obligation_observers: &'a mut crate::runtime::state::LifecycleObserverBatch,
            }

            impl Drop for DetachedCompletion<'_> {
                fn drop(&mut self) {
                    if self.committed || !std::thread::panicking() {
                        return;
                    }
                    let record = self.record.take();
                    let protocol_retired = &mut self.protocol_retired;
                    let obligation_observers = &mut *self.obligation_observers;
                    let committed = &mut self.committed;
                    let worker = self.worker;
                    let resumed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let Some(mut record) = record else {
                            return;
                        };
                        let mut state = obligation_observers.completion_time_guard(
                            worker
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                        );
                        let retirement_cx_inner = record.cx_inner.clone();
                        let (waiters, cancel_waker_retirements) = state
                            .task_completed_from_external_record_resuming_with_observers(
                                &mut record,
                                protocol_retired,
                                obligation_observers,
                            )
                            .into_waiters_and_retirements_without_observers();
                        let finalizers = worker.drain_ready_finalizers_locked(&mut state);
                        worker.wake_dependents_locked(
                            &state,
                            waiters,
                            obligation_observers.completion_time(),
                        );
                        let finalizer_publication = worker.publish_ready_finalizers(finalizers);
                        drop(state);
                        *committed = true;
                        UnwindCompletionArtifacts {
                            obligation_observers: std::mem::take(obligation_observers),
                            cancel_waker_retirements,
                            detached_record: Some(record),
                            retirement_cx_inner,
                            finalizer_publication,
                        }
                        .dispatch_post_lock(worker);
                    }));
                    if let Err(payload) = resumed {
                        std::mem::forget(payload);
                    }
                    let cancel_wakes = std::mem::take(&mut self.cancel_wakes);
                    if let Err(payload) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            cancel_wakes.dispatch();
                        }))
                    {
                        std::mem::forget(payload);
                    }
                }
            }

            // The holder must still be in its dispatch table when Reserve
            // posts are admitted. Release B before the existing detach phase
            // takes A; the drainer acquires A/C in the ordinary minting order
            // itself.
            self.drain_completion_obligation_posts(task_id, obligation_observers);
            // The sharded table owns the authoritative record. Reconcile the
            // checkpoint receipt and terminal outcome there, then detach the
            // record before taking RuntimeState. This avoids both the
            // wrong-table completion bug and shard/state lock nesting around
            // validator, region, and observer work.
            let (cancel_ack, cancel_wakes, detached_record) = self.with_task_table(|tt| {
                // Destruction is a real shutdown request, not a checkpoint
                // acknowledgement. External completion validates the request
                // from the record's cancel_epoch after this shard unlocks.
                let mut cancel_wakes = if abandoned_cancel {
                    tt.update_task(task_id, |record| {
                        record.request_cancel(crate::types::CancelReason::shutdown())
                    })
                    .map_or_else(Default::default, |effects| effects.into_parts().1)
                } else {
                    crate::types::task_context::CancelWakeEffects::default()
                };
                let effects = Self::consume_cancel_ack_from_table(tt, task_id);
                let (cancel_ack, checkpoint_wakes) = effects.into_parts();
                cancel_wakes.merge(checkpoint_wakes);
                let ack_materialized = cancel_ack.is_some();
                let _ = tt.update_task(task_id, |record| {
                    Self::apply_polled_completion(
                        record,
                        completion,
                        ack_materialized,
                        completion_time,
                    );
                });
                let detached_record = tt.remove_task(task_id);
                (cancel_ack, cancel_wakes, detached_record)
            });
            // Declared before the state guard, so an unwind releases the lock
            // before this guard resumes the completion.
            let mut detached = DetachedCompletion {
                worker: self,
                record: detached_record,
                cancel_wakes,
                protocol_retired: false,
                committed: false,
                obligation_observers,
            };

            if let (Some(receipt), Some(now)) = (cancel_ack.as_ref(), observed_at) {
                self.record_lifecycle_cancel_ack(task_id, receipt, now);
                #[cfg(feature = "full-runtime")]
                self.capture_cancel_ack(task_id, receipt, now);
            }

            let mut state = detached.obligation_observers.completion_time_guard(
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            if let Some(receipt) = cancel_ack.as_ref()
                && let Some(validation_result) = state
                    .external_checkpoint_cancel_materialization_violation(task_id, receipt, true)
            {
                detached.cancel_wakes.push_cancel_protocol_violation(
                    "external-shard checkpoint cancellation materialization",
                    validation_result,
                );
            }
            let completion_effects = match detached.record.as_mut() {
                Some(record) => state.task_completed_from_external_record_resuming_with_observers(
                    record,
                    &mut detached.protocol_retired,
                    detached.obligation_observers,
                ),
                None => state.task_completed_with_obligation_observers(
                    task_id,
                    detached.obligation_observers,
                ),
            };
            detached.committed = true;
            let (waiters, completion_observer) = completion_effects.into_parts();
            let finalizers = self.drain_ready_finalizers_locked(&mut state);
            self.wake_dependents_locked(
                &state,
                waiters,
                detached.obligation_observers.completion_time(),
            );
            let finalizer_publication = self.publish_ready_finalizers(finalizers);
            drop(state);
            let detached_record = detached.record.take();
            let cancel_wakes = std::mem::take(&mut detached.cancel_wakes);
            let retirement_cx_inner = detached_record
                .as_ref()
                .and_then(|record| record.cx_inner.clone());
            PolledCompletionArtifacts {
                obligation_observers: std::mem::take(detached.obligation_observers),
                completion_observer,
                cancel_wakes,
                detached_record,
                retirement_cx_inner,
                finalizer_publication,
            }
        } else {
            // After the clock-capture guard is released, one mutation guard
            // covers the obligation backlog, ack consumption, terminal
            // transition, cross-cutting completion, finalizer discovery and
            // dependent wakes. Reserve posts precede record retirement, as
            // on the sharded path (br-asupersync-e6igie M2).
            let mut state = obligation_observers.completion_time_guard(
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            state.revoke_obligation_admission_before_completion(task_id, None);
            let _ =
                state.drain_obligation_posts_before_completion_deferred(None, obligation_observers);
            // Materialize RequestCancel through the ordinary runtime path so
            // the tracked protocol never sees Running -> DrainComplete. The
            // future is already gone, so retain the effects for post-lock
            // dispatch without publishing another runnable task or fake ack.
            let mut cancel_wakes = if abandoned_cancel {
                state
                    .cancel_task(task_id, &crate::types::CancelReason::shutdown())
                    .into_parts()
                    .1
            } else {
                crate::types::task_context::CancelWakeEffects::default()
            };
            let (cancel_ack, checkpoint_wakes) =
                Self::consume_cancel_ack_locked(&mut state, task_id).into_parts();
            cancel_wakes.merge(checkpoint_wakes);
            // The state has told the lifecycle observer. Told again here, it
            // would count one cancellation twice.
            #[cfg(feature = "full-runtime")]
            if let (Some(receipt), Some(now)) = (cancel_ack.as_ref(), observed_at) {
                self.capture_cancel_ack(task_id, receipt, now);
            }
            let ack_materialized = cancel_ack.is_some();
            let _ = state.update_task(task_id, |record| {
                Self::apply_polled_completion(
                    record,
                    completion,
                    ack_materialized,
                    completion_time,
                );
            });
            // Capture the CxInner (a cheap Arc clone, never an E-tier read
            // under the A-tier state lock) before task_completed recycles the
            // record, so the retirement barrier can be opened post-lock on this
            // non-detaching layout (br-asupersync-yhueis).
            let retirement_cx_inner = state
                .task(task_id)
                .and_then(|record| record.cx_inner.clone());
            let (waiters, completion_observer) = state
                .task_completed_with_obligation_observers(task_id, obligation_observers)
                .into_parts();
            let finalizers = self.drain_ready_finalizers_locked(&mut state);
            self.wake_dependents_locked(&state, waiters, obligation_observers.completion_time());
            let finalizer_publication = self.publish_ready_finalizers(finalizers);
            drop(state);
            PolledCompletionArtifacts {
                obligation_observers: std::mem::take(obligation_observers),
                completion_observer,
                cancel_wakes,
                detached_record: None,
                retirement_cx_inner,
                finalizer_publication,
            }
        }
    }

    /// Ordered completion backing for the unwind-cleanup guard (E1.1 row T16).
    ///
    /// Shares the record-transition and finalizer-drain arms with
    /// [`Self::complete_polled_task_ordered`] but differs by protocol, not by
    /// accident: no checkpoint-cancel ack is consumed (the panic supersedes
    /// cancellation reconciliation) and observers are structurally suppressed
    /// (`into_waiters_and_retirements_without_observers`) because this path
    /// runs during a worker unwind.
    fn complete_task_after_unwind_ordered(
        &self,
        task_id: TaskId,
        obligation_observers: &mut crate::runtime::state::LifecycleObserverBatch,
    ) -> UnwindCompletionArtifacts {
        self.complete_task_after_unwind_ordered_with_closed_error(
            task_id,
            obligation_observers,
            None,
        )
    }

    /// Local-owner cleanup also retains failure attribution if the initial
    /// ordered completion unwound before applying its terminal transition.
    fn complete_task_after_unwind_ordered_with_closed_error(
        &self,
        task_id: TaskId,
        obligation_observers: &mut crate::runtime::state::LifecycleObserverBatch,
        closed_barrier: Option<&crate::runtime::task_handle::RetirementBarrier>,
    ) -> UnwindCompletionArtifacts {
        self.drain_completion_obligation_posts(task_id, obligation_observers);
        let completion_time = obligation_observers.completion_time();
        let panic_outcome = crate::types::Outcome::Panicked(
            crate::types::outcome::PanicPayload::new("task panicked during scheduler bookkeeping"),
        );
        // Mark and detach through the same authoritative table used to begin
        // this poll. Never ask embedded RuntimeState to complete a record
        // owned by the external shard.
        let mut detached_record = if self.task_table.is_some() {
            self.with_task_table(|tt| {
                let _ = tt.update_task(task_id, |record| {
                    Self::apply_polled_completion(
                        record,
                        PolledCompletion::Panicked(panic_outcome),
                        false,
                        completion_time,
                    );
                    if let Some(barrier) = closed_barrier {
                        Self::publish_closed_record_error(record, barrier);
                    }
                });
                tt.remove_task(task_id)
            })
        } else {
            self.with_task_table(|tt| {
                let _ = tt.update_task(task_id, |record| {
                    Self::apply_polled_completion(
                        record,
                        PolledCompletion::Panicked(panic_outcome),
                        false,
                        completion_time,
                    );
                    if let Some(barrier) = closed_barrier {
                        Self::publish_closed_record_error(record, barrier);
                    }
                });
            });
            None
        };

        let mut state = obligation_observers.completion_time_guard(
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // Capture the CxInner before completion recycles the record, so the
        // retirement barrier can be opened post-lock across both table layouts
        // (br-asupersync-yhueis): from the detached record on the sharded
        // layout, else from the still-live record on the unified layout — a
        // cheap Arc clone, never an E-tier read under the A-tier state lock.
        let retirement_cx_inner = detached_record
            .as_ref()
            .and_then(|record| record.cx_inner.clone())
            .or_else(|| {
                state
                    .task(task_id)
                    .and_then(|record| record.cx_inner.clone())
            });
        let completion = match detached_record.as_mut() {
            Some(record) => state.task_completed_from_external_record_resuming_with_observers(
                record,
                &mut false,
                obligation_observers,
            ),
            None => state.task_completed_with_obligation_observers(task_id, obligation_observers),
        };
        let (waiters, cancel_waker_retirements) =
            completion.into_waiters_and_retirements_without_observers();
        let finalizers = self.drain_ready_finalizers_locked(&mut state);
        self.wake_dependents_locked(&state, waiters, obligation_observers.completion_time());
        let finalizer_publication = self.publish_ready_finalizers(finalizers);
        drop(state);
        UnwindCompletionArtifacts {
            obligation_observers: std::mem::take(obligation_observers),
            cancel_waker_retirements,
            detached_record,
            retirement_cx_inner,
            finalizer_publication,
        }
    }

    /// Whether obligation posts are waiting in this runtime's mailbox.
    #[inline]
    fn obligation_posts_queued(&self) -> bool {
        self.obligation_mailbox
            .as_ref()
            .is_some_and(|mailbox| !mailbox.is_empty())
    }

    fn prepare_completion_time(
        &self,
        observers: &mut crate::runtime::state::LifecycleObserverBatch,
    ) {
        observers.prepare_completion_time(|| {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .completion_time_source()
        });
    }

    fn drain_completion_obligation_posts(
        &self,
        task_id: TaskId,
        obligation_observers: &mut crate::runtime::state::LifecycleObserverBatch,
    ) {
        self.prepare_completion_time(obligation_observers);
        let mut state = obligation_observers.completion_time_guard(
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        state.revoke_obligation_admission_before_completion(task_id, self.task_table.as_ref());
        let _ = state.drain_obligation_posts_before_completion_deferred(
            self.task_table.as_ref(),
            obligation_observers,
        );
    }

    fn publish_ready_finalizers(
        &self,
        finalizers: smallvec::SmallVec<[(TaskId, u8, crate::runtime::state::TaskSpawnEffects); 2]>,
    ) -> (
        smallvec::SmallVec<[TaskId; 2]>,
        smallvec::SmallVec<[crate::runtime::state::TaskSpawnEffects; 2]>,
    ) {
        let finalizer_wakes = finalizers.len();
        if finalizer_wakes == 0 {
            return (smallvec::SmallVec::new(), smallvec::SmallVec::new());
        }
        let mut tasks = smallvec::SmallVec::new();
        let mut spawn_effects = smallvec::SmallVec::new();
        let mut reservation = self.global.reserve_ready_count(finalizer_wakes);
        for (finalizer_task, priority, effects) in finalizers {
            self.global.inject_ready_uncounted(finalizer_task, priority);
            reservation.publish_one();
            tasks.push(finalizer_task);
            spawn_effects.push(effects);
        }
        (tasks, spawn_effects)
    }

    fn finish_ready_finalizer_publication(
        &self,
        (tasks, spawn_effects): (
            smallvec::SmallVec<[TaskId; 2]>,
            smallvec::SmallVec<[crate::runtime::state::TaskSpawnEffects; 2]>,
        ),
    ) {
        for &task in &tasks {
            Self::emit_cancel_diagnostic(|| self.record_scheduler_evidence_enqueue(task));
        }
        Self::emit_cancel_diagnostic(|| self.coordinator.wake_many(tasks.len()));
        for effects in spawn_effects {
            effects.dispatch();
        }
    }

    /// Opens a completed task's retirement barrier so any consumer that
    /// received its terminal result early can now surface completion: the
    /// record has committed terminal and is about to be retired. Runs from the
    /// post-lock completion dispatch, where `open_and_wake` may invoke a foreign
    /// consumer waker (br-asupersync-yhueis). A `None` barrier (open handles,
    /// admission denial, unwired paths) is a no-op.
    /// Opens the retirement barrier held in a completed task's `CxInner`, if
    /// any, waking a consumer parked on gated terminal-result visibility. The
    /// `CxInner` handle is captured under the runtime lock as a cheap `Arc`
    /// clone (never an E-tier read under A); this reads it only AFTER that lock
    /// is dropped, honoring the E-after-A(dropped) order, and `open_and_wake`
    /// may run a foreign consumer waker (br-asupersync-yhueis).
    fn open_retirement_barrier(cx_inner: Option<&Arc<RwLock<CxInner>>>) {
        let Some(inner) = cx_inner else {
            return;
        };
        let barrier = inner.read().retirement_barrier.clone();
        if let Some(barrier) = barrier {
            barrier.open_and_wake();
        }
    }

    pub(crate) fn retire_detached_task_record(record: Option<crate::record::task::TaskRecord>) {
        let Some(record) = record else {
            return;
        };
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(record);
        })) {
            // A detached record may own foreign RawWaker payloads or user-owned
            // context values. It is already absent from every runtime table;
            // contain a hostile destructor at this lock-free retirement boundary.
            std::mem::forget(payload);
        }
    }

    fn clean_detached_task_record(
        record: Option<crate::record::task::TaskRecord>,
    ) -> Option<crate::record::task::TaskRecord> {
        let mut record = record?;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            record.cx = None;
            record.cx_inner = None;
            record.waiters.clear();
            record.cached_waker = None;
            record.cached_cancel_waker = None;
            record
        })) {
            Ok(cleaned) => Some(cleaned),
            Err(payload) => {
                std::mem::forget(payload);
                None
            }
        }
    }

    fn buffer_cleaned_task_record(&mut self, record: crate::record::task::TaskRecord) {
        if self.task_table.is_none() {
            return;
        }
        let records = self.hot_scratch.recycled_records.get_mut();
        records.push(record);
        if records.len() >= WorkerHotScratch::RECYCLED_RECORDS_CAP {
            let mut batch = std::mem::take(records);
            self.with_task_table(|tt| {
                for rec in batch.drain(..) {
                    tt.recycle_detached_record(rec);
                }
            });
            *self.hot_scratch.recycled_records.get_mut() = batch;
        }
    }

    fn retire_and_recycle_detached_task_record(
        &self,
        record: Option<crate::record::task::TaskRecord>,
    ) {
        let Some(mut record) = record else {
            return;
        };
        // Strip and drop user-owned fields (Cx, CxInner, foreign RawWakers)
        // outside all locks inside an unwind boundary so hostile destructors
        // remain contained, then return the clean TaskRecord (and its uniquely
        // owned Arc<TaskWakeState>) to the sharded TaskTable recycle pool.
        let cleaned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            record.cx = None;
            record.cx_inner = None;
            record.waiters.clear();
            record.cached_waker = None;
            record.cached_cancel_waker = None;
            record
        }));
        match cleaned {
            Ok(record) => {
                if self.task_table.is_some() {
                    self.with_task_table(|tt| tt.recycle_detached_record(record));
                }
            }
            Err(payload) => {
                std::mem::forget(payload);
            }
        }
    }

    fn schedule_ready_finalizers(&self) -> bool {
        let tasks = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // E1.2 subsystem 3b: the B → A finalizer drain flows through the
            // single seam shared with every ordered completion path (E1.1
            // row T22).
            self.drain_ready_finalizers_locked(&mut state)
        };
        if tasks.is_empty() {
            return false;
        }
        let publication = self.publish_ready_finalizers(tasks);
        self.finish_ready_finalizer_publication(publication);
        true
    }

    /// Consumes a cancel acknowledgement using the task table shard when available.
    ///
    /// This is the hot-path variant used in Poll::Pending where only task record
    /// access is needed.
    #[allow(dead_code)] // Used in scheduler dispatch + tests
    fn consume_cancel_ack(
        &self,
        task_id: TaskId,
    ) -> crate::types::task_context::CancellationEffects<
        Option<crate::record::task::CheckpointCancelAck>,
    > {
        let effects = self.with_task_table(|tt| Self::consume_cancel_ack_from_table(tt, task_id));
        let (receipt, mut wakes) = effects.into_parts();
        if let Some(receipt) = receipt.as_ref() {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.task_table.is_some() {
                let task_still_live = self.with_task_table_ref(|tt| tt.task(task_id).is_some());
                if let Some(validation_result) = state
                    .external_checkpoint_cancel_materialization_violation(
                        task_id,
                        receipt,
                        !task_still_live,
                    )
                {
                    wakes.push_cancel_protocol_violation(
                        "external-shard checkpoint cancellation materialization",
                        validation_result,
                    );
                }
            } else if let Some(validation_result) =
                state.checkpoint_cancel_materialization_violation(task_id, receipt)
            {
                wakes.push_cancel_protocol_violation(
                    "checkpoint cancellation materialization",
                    validation_result,
                );
            }
        }
        crate::types::task_context::CancellationEffects::new(receipt, wakes)
    }

    fn consume_cancel_ack_locked(
        state: &mut RuntimeState,
        task_id: TaskId,
    ) -> crate::types::task_context::CancellationEffects<
        Option<crate::record::task::CheckpointCancelAck>,
    > {
        state.consume_task_checkpoint_cancel_ack(task_id)
    }

    fn consume_cancel_ack_from_table(
        tt: &mut TaskTable,
        task_id: TaskId,
    ) -> crate::types::task_context::CancellationEffects<
        Option<crate::record::task::CheckpointCancelAck>,
    > {
        tt.update_task(
            task_id,
            crate::record::task::TaskRecord::consume_checkpoint_cancel_ack,
        )
        .unwrap_or_else(|| crate::types::task_context::CancellationEffects::ready(None))
    }

    pub(crate) fn complete_polled_record(
        record: &mut crate::record::task::TaskRecord,
        task_outcome: crate::types::Outcome<(), crate::error::Error>,
        cancel_ack: bool,
        now: Time,
    ) {
        if record.state.is_terminal() {
            return;
        }
        let mut completed_via_cancel = false;
        if matches!(task_outcome, crate::types::Outcome::Ok(())) {
            let should_cancel = matches!(
                record.state,
                crate::record::task::TaskState::Cancelling { .. }
                    | crate::record::task::TaskState::Finalizing { .. }
            ) || (cancel_ack
                && matches!(
                    record.state,
                    crate::record::task::TaskState::CancelRequested { .. }
                ));
            if should_cancel {
                if matches!(
                    record.state,
                    crate::record::task::TaskState::CancelRequested { .. }
                ) {
                    let _ = record.acknowledge_cancel();
                }
                if matches!(
                    record.state,
                    crate::record::task::TaskState::Cancelling { .. }
                ) {
                    record.cleanup_done();
                }
                if matches!(
                    record.state,
                    crate::record::task::TaskState::Finalizing { .. }
                ) {
                    record.finalize_done_at(Some(now));
                }
                completed_via_cancel = matches!(
                    record.state,
                    crate::record::task::TaskState::Completed(crate::types::Outcome::Cancelled(_))
                );
            }
        }
        if !completed_via_cancel {
            record.complete_at(task_outcome, Some(now));
        }
    }
}

#[cfg(feature = "full-runtime")]
struct CaptureWake {
    inner: Waker,
    capture: Arc<ScheduleCaptureRecorder>,
    task: TaskId,
    region: RegionId,
}

#[cfg(feature = "full-runtime")]
impl CaptureWake {
    fn record(&self) {
        // A Waker can be invoked from any thread, including a different
        // runtime's worker. Do not attribute its TLS worker id to this runtime.
        let now = crate::time::wall_now();
        self.capture.record(None, |seq| {
            TraceEvent::wake(seq, now, self.task, self.region)
        });
    }
}

#[cfg(feature = "full-runtime")]
impl Wake for CaptureWake {
    fn wake(self: Arc<Self>) {
        self.record();
        self.inner.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.record();
        self.inner.wake_by_ref();
    }
}

struct ThreeLaneWaker {
    task_id: TaskId,
    wake_state: Arc<crate::record::task::TaskWakeState>,
    global: Arc<GlobalInjector>,
    coordinator: Arc<WorkerCoordinator>,
    /// Cached priority to avoid `Weak::upgrade` + `RwLock::read` on every wake.
    /// Safe because `budget.priority` is immutable after task creation.
    priority: u8,
    cancellation: Arc<CxCancellationState>,
    cx_inner: Weak<RwLock<CxInner>>,
    scheduler_evidence: Option<Arc<Mutex<SchedulerEvidenceCollector>>>,
}

impl ThreeLaneWaker {
    fn record_enqueue(&self) {
        if let Some(collector) = &self.scheduler_evidence {
            collector
                .lock()
                .record_task_enqueue(self.task_id, crate::time::wall_now().as_nanos());
        }
    }

    #[inline]
    fn schedule(&self) {
        if self.wake_state.notify() {
            // Check for cancellation to route to correct lane (cancel > ready).
            // This ensures "Losers are drained" with high priority even during I/O wakeups.
            let mut priority = self.priority;
            // The stable envelope pairs this query with every cancellation
            // publisher's Release store, so an observed request also carries
            // its published reason.
            let is_cancelling = self.cancellation.load(Ordering::Acquire);

            if is_cancelling {
                if let Some(inner) = self.cx_inner.upgrade() {
                    let guard = inner.read();
                    if let Some(reason) = &guard.cancel_reason {
                        priority = reason.cleanup_budget().priority;
                    }
                }
            }

            if is_cancelling {
                self.global.inject_cancel(self.task_id, priority);
            } else {
                match claim_lifo_wake(&self.coordinator, self.task_id, priority) {
                    LifoWake::NotLocal => self.global.inject_ready(self.task_id, priority),
                    // The task this worker is executing woke it: the worker
                    // runs it next, with no global push and no unpark
                    // (br-asupersync-issue65-criticisms-kpmoy5.1.11), unless
                    // that poll keeps it waiting and an idle worker watching
                    // the slots runs it first (GH #84).
                    LifoWake::Placed => {
                        self.record_enqueue();
                        return;
                    }
                    // The slot keeps the newest wake; the task it displaced
                    // takes the ordinary path and wakes a worker below.
                    LifoWake::Displaced(older, older_priority) => {
                        self.global.inject_ready(older, older_priority);
                    }
                }
            }
            self.record_enqueue();
            match claim_turn_wake(&self.coordinator) {
                TurnWake::RunHere => {}
                TurnWake::WakeHelper => self.coordinator.wake_one_parker(),
                TurnWake::Elsewhere => self.coordinator.wake_one(),
            }
        }
    }
}

impl Wake for ThreeLaneWaker {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.schedule();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

struct ThreeLaneLocalWaker {
    task_id: TaskId,
    /// Cached priority so cancelled local tasks fall back to their base
    /// priority instead of 0 when `cancel_reason` is not yet set.
    priority: u8,
    wake_state: Arc<crate::record::task::TaskWakeState>,
    local: Arc<Mutex<PriorityScheduler>>,
    local_ready: Arc<LocalReadyQueue>,
    parker: Parker,
    cancellation: Arc<CxCancellationState>,
    cx_inner: Weak<RwLock<CxInner>>,
    scheduler_evidence: Option<Arc<Mutex<SchedulerEvidenceCollector>>>,
    coordinator: Arc<WorkerCoordinator>,
}

impl ThreeLaneLocalWaker {
    #[inline]
    fn schedule(&self) {
        if self.wake_state.notify() {
            // The stable envelope pairs this query with every cancellation
            // publisher's Release store before local wake routing.
            let is_cancelling = self.cancellation.load(Ordering::Acquire);

            if is_cancelling {
                let mut priority = self.priority;
                if let Some(inner) = self.cx_inner.upgrade() {
                    let guard = inner.read();
                    if let Some(reason) = &guard.cancel_reason {
                        priority = reason.cleanup_budget().priority;
                    }
                }
                // Promote to the local cancel lane, matching `inject_cancel`
                // and `schedule_local_cancel`: a cancelled local task must not
                // remain in the non-stealable ready queue.
                move_local_ready_task_to_cancel_lane(
                    &self.local,
                    &self.local_ready,
                    self.task_id,
                    priority,
                );
            } else {
                // Push to non-stealable local_ready queue.
                self.local_ready.lock().push_back(self.task_id);
            }
            if let Some(collector) = &self.scheduler_evidence {
                collector
                    .lock()
                    .record_task_enqueue(self.task_id, crate::time::wall_now().as_nanos());
            }
            self.parker.unpark();
            // The owning worker may be the idle reactor leader, blocked in the
            // I/O driver where its parker cannot reach it; it would see this
            // task only at the next reactor timeout (up to the next timer).
            // A wake raised on the thread running that worker's loop needs no
            // reactor wake (br-asupersync-kopidb H1).
            if !thread_drives_local_ready(&self.local_ready) {
                self.coordinator.wake_io_driver();
            }
            self.coordinator.notify_wake();
        }
    }
}

impl Wake for ThreeLaneLocalWaker {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.schedule();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

struct CancelLaneWaker {
    task_id: TaskId,
    default_priority: u8,
    wake_state: Arc<crate::record::task::TaskWakeState>,
    global: Arc<GlobalInjector>,
    coordinator: Arc<WorkerCoordinator>,
    cx_inner: Weak<RwLock<CxInner>>,
    scheduler_evidence: Option<Arc<Mutex<SchedulerEvidenceCollector>>>,
}

impl CancelLaneWaker {
    #[inline]
    fn schedule(&self) {
        let Some(inner) = self.cx_inner.upgrade() else {
            return;
        };
        let (cancel_requested, priority) = {
            let guard = inner.read();
            let priority = guard
                .cancel_reason
                .as_ref()
                .map_or(self.default_priority, |reason| {
                    reason.cleanup_budget().priority
                });
            (guard.cancel_requested, priority)
        };

        if !cancel_requested {
            return;
        }

        // Always notify (attempt state transition)
        self.wake_state.notify();

        // Always inject to ensure priority promotion, even if already scheduled.
        // See `inject_cancel` for details.
        self.global.inject_cancel(self.task_id, priority);
        if let Some(collector) = &self.scheduler_evidence {
            collector
                .lock()
                .record_task_enqueue(self.task_id, crate::time::wall_now().as_nanos());
        }
        self.coordinator.wake_one();
    }
}

impl Wake for CancelLaneWaker {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.schedule();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

struct ThreeLaneLocalCancelWaker {
    task_id: TaskId,
    default_priority: u8,
    wake_state: Arc<crate::record::task::TaskWakeState>,
    local: Arc<Mutex<PriorityScheduler>>,
    local_ready: Arc<LocalReadyQueue>,
    parker: Parker,
    cx_inner: Weak<RwLock<CxInner>>,
    scheduler_evidence: Option<Arc<Mutex<SchedulerEvidenceCollector>>>,
    coordinator: Arc<WorkerCoordinator>,
}

impl ThreeLaneLocalCancelWaker {
    #[inline]
    fn schedule(&self) {
        let Some(inner) = self.cx_inner.upgrade() else {
            return;
        };
        let (cancel_requested, priority) = {
            let guard = inner.read();
            let priority = guard
                .cancel_reason
                .as_ref()
                .map_or(self.default_priority, |reason| {
                    reason.cleanup_budget().priority
                });
            (guard.cancel_requested, priority)
        };

        if !cancel_requested {
            return;
        }

        // Always notify
        self.wake_state.notify();

        // Promote to local cancel lane, matching global inject_cancel semantics.
        // move_to_cancel_lane relocates from ready/timed if already scheduled.
        {
            move_local_ready_task_to_cancel_lane(
                &self.local,
                &self.local_ready,
                self.task_id,
                priority,
            );
        }
        if let Some(collector) = &self.scheduler_evidence {
            collector
                .lock()
                .record_task_enqueue(self.task_id, crate::time::wall_now().as_nanos());
        }
        self.parker.unpark();
        // As in ThreeLaneLocalWaker::schedule: reach an owner blocked in the
        // reactor unless this thread runs its loop (br-asupersync-kopidb H1).
        if !thread_drives_local_ready(&self.local_ready) {
            self.coordinator.wake_io_driver();
        }
        self.coordinator.notify_wake();
    }
}

impl Wake for ThreeLaneLocalCancelWaker {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.schedule();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        self.schedule();
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "reactor_handoff_tests.rs"]
mod reactor_handoff_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod host_wake_tests {
    use super::*;
    use crate::runtime::spawn_mailbox::{
        LocalSpawnRequest, ScopedLocalSpawnLaneOwner, SpawnMailbox,
        cancel_local_spawns_for_mailbox, enqueue_local_spawn_for_mailbox,
        local_spawn_lane_is_owned_by_mailbox,
    };
    use crate::time::VirtualClock;
    use crate::types::task_context::CancellationEffects;
    use crate::types::{Budget, CancelReason, Outcome};

    #[test]
    fn host_sleep_hint_keeps_control_only_work_awake() {
        let state = Arc::new(ContendedMutex::new("host_wake_test", RuntimeState::new()));
        let mut scheduler = ThreeLaneScheduler::new(1, &state);
        let mailbox = Arc::new(SpawnMailbox::new());
        scheduler.attach_spawn_mailbox(Arc::clone(&mailbox));
        let mut worker = scheduler.take_workers().pop().unwrap();

        let mut guard = state.lock().unwrap();
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        guard.defer_cancel_dispatch(CancellationEffects::ready(Vec::new()));
        drop(guard);
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        assert!(!worker.run_pump_step());
        assert_eq!(scheduler.host_next_wake_after(false), None);

        mailbox.enqueue_handle_cancel(
            TaskId::new_for_test(1, 0),
            CancelReason::user("host cancellation"),
        );
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        assert!(!worker.run_pump_step());
        assert_eq!(scheduler.host_next_wake_after(false), None);
    }

    #[test]
    fn host_sleep_hint_includes_retained_owner_local_admissions() {
        let mut state = RuntimeState::new();
        let root = state.create_root_region(Budget::INFINITE);
        let state = Arc::new(ContendedMutex::new("host_wake_test", state));
        let mut scheduler = ThreeLaneScheduler::new(1, &state);
        let mailbox = Arc::new(SpawnMailbox::new());
        let foreign = Arc::new(SpawnMailbox::new());
        scheduler.attach_spawn_mailbox(Arc::clone(&mailbox));
        let _foreign_owner = ScopedLocalSpawnLaneOwner::new(Arc::clone(&foreign));
        let make_request = |owner: &Arc<SpawnMailbox>| LocalSpawnRequest {
            task_id: owner.allocate_task_id(),
            region: root,
            budget: Budget::INFINITE,
            factory: Box::new(|_| Box::pin(async { Outcome::Ok(()) })),
            on_unadmitted_cancel: None,
            on_admission_error: None,
            pending_reservation: None,
            admitted_slot: None,
        };

        enqueue_local_spawn_for_mailbox(make_request(&foreign), &foreign);
        assert_eq!(scheduler.host_next_wake_after(false), None);
        enqueue_local_spawn_for_mailbox(make_request(&mailbox), &mailbox);
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        assert!(local_spawn_lane_is_owned_by_mailbox(&foreign));
        // A hint observes the request without consuming or rejecting it.
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        cancel_local_spawns_for_mailbox(&mailbox);
        assert_eq!(scheduler.host_next_wake_after(false), None);
        cancel_local_spawns_for_mailbox(&foreign);
    }

    #[test]
    fn host_sleep_hint_observes_lifo_work_outside_the_ready_queues() {
        let state = Arc::new(ContendedMutex::new("host_wake_test", RuntimeState::new()));
        let scheduler = ThreeLaneScheduler::new(1, &state);
        assert_eq!(scheduler.host_next_wake_after(false), None);
        scheduler.coordinator.lifo_slots[0].task.store(
            lifo_word(TaskId::new_for_test(1, 0)).unwrap(),
            Ordering::Release,
        );
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        scheduler.coordinator.lifo_slots[0]
            .task
            .store(0, Ordering::Release);
        assert_eq!(scheduler.host_next_wake_after(false), None);
    }

    #[test]
    fn host_sleep_hint_uses_earliest_timer_or_edf_and_caps_pending_io() {
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let mut state = RuntimeState::new();
        state.set_timer_driver(timer.clone());
        let state = Arc::new(ContendedMutex::new("host_wake_test", state));
        let scheduler = ThreeLaneScheduler::new(1, &state);
        assert_eq!(scheduler.host_next_wake_after(false), None);
        assert_eq!(
            scheduler.host_next_wake_after(true),
            Some(IDLE_IO_POLL_MAX_TIMEOUT)
        );

        scheduler.inject_timed(TaskId::new_for_test(1, 0), Time::from_secs(3));
        assert_eq!(
            scheduler.host_next_wake_after(false),
            Some(Duration::from_secs(3))
        );
        scheduler.local_schedulers[0]
            .lock()
            .schedule_timed(TaskId::new_for_test(2, 0), Time::from_secs(2));
        assert_eq!(
            scheduler.host_next_wake_after(false),
            Some(Duration::from_secs(2))
        );
        let _timer = timer.register(Time::from_secs(1), Waker::noop().clone());
        assert_eq!(
            scheduler.host_next_wake_after(false),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            scheduler.host_next_wake_after(true),
            Some(IDLE_IO_POLL_MAX_TIMEOUT.min(Duration::from_secs(1)))
        );
        clock.advance(1_000_000_000);
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
    }

    #[test]
    fn host_sleep_hint_caps_in_flight_cancellation_until_effects_finish() {
        let clock = Arc::new(VirtualClock::new());
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let mut state = RuntimeState::new();
        state.set_timer_driver(timer.clone());
        let state = Arc::new(ContendedMutex::new("host_cancel_hint_test", state));
        let scheduler = ThreeLaneScheduler::new(1, &state);

        state
            .lock()
            .unwrap()
            .defer_cancel_dispatch(CancellationEffects::ready(Vec::new()));
        assert_eq!(scheduler.host_next_wake_after(false), Some(Duration::ZERO));
        let effects = state.lock().unwrap().take_deferred_cancel_dispatches();
        assert!(!effects.is_empty());
        assert_eq!(
            scheduler.host_next_wake_after(false),
            Some(HOST_CLEANUP_RECHECK_MAX_TIMEOUT)
        );
        let _timer = timer.register(Time::from_secs(1), Waker::noop().clone());
        assert_eq!(
            scheduler.host_next_wake_after(false),
            Some(HOST_CLEANUP_RECHECK_MAX_TIMEOUT)
        );

        std::thread::spawn(move || {
            for effect in effects {
                let (_, wakes) = effect.into_parts();
                wakes.dispatch();
            }
        })
        .join()
        .unwrap();
        assert!(!state.lock().unwrap().has_outstanding_cancel_dispatches());
        assert_eq!(
            scheduler.host_next_wake_after(false),
            Some(Duration::from_secs(1))
        );
    }
}

#[cfg(test)]
#[path = "three_lane_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "three_lane_metamorphic.rs"]
mod three_lane_metamorphic;

#[cfg(test)]
#[path = "three_lane_idle_reactor_turn_tests_inline_tests.rs"]
mod idle_reactor_turn_tests;

#[cfg(test)]
#[path = "three_lane_lifo_slot_tests_inline_tests.rs"]
mod lifo_slot_tests;

/// The reason [`RegionCommand::Close`](crate::runtime::spawn_mailbox::RegionCommand)
/// cancels a closing region's remaining tasks with: the close time, never
/// earlier than `CancelReason::user`'s own constant 1 s stamp.
/// `CancelReason::strengthen` keeps the earlier of two same-kind reasons. With
/// the constant alone, this internal reason outranked any real cancellation it
/// raced with once the runtime clock passed 1 s; with the close time alone, it
/// would outrank every constant-stamped reason while the clock (a virtual one,
/// say) is still under 1 s (br-asupersync-pz66t0).
fn owned_region_close_reason(now: Option<Time>) -> crate::types::CancelReason {
    let reason = crate::types::CancelReason::user("owned child region body finished");
    match now {
        Some(now) if now > reason.timestamp => reason.with_timestamp(now),
        _ => reason,
    }
}

#[cfg(test)]
#[path = "three_lane_local_wake_reactor_tests_inline_tests.rs"]
mod local_wake_reactor_tests;

#[cfg(test)]
#[path = "three_lane_obligation_post_wake_tests_inline_tests.rs"]
mod obligation_post_wake_tests;

#[cfg(test)]
#[path = "three_lane_global_ready_batch_tests_inline_tests.rs"]
mod global_ready_batch_tests;

#[cfg(test)]
#[path = "three_lane_mailbox_observer_tests.rs"]
mod mailbox_observer_tests;

#[cfg(test)]
#[path = "three_lane_close_wake_tests.rs"]
mod close_wake_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "three_lane_heap_retirement_tests.rs"]
mod heap_retirement_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "three_lane_completion_retention_tests.rs"]
mod completion_retention_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "three_lane_queued_close_tests.rs"]
mod queued_close_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "three_lane_finalizer_fairness_tests.rs"]
mod finalizer_fairness_tests;
