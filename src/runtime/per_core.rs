//! Experimental: not used by the runtime. An idle worker still wakes every 2 ms
//! (`asupersync-bi2462.290`).
//!
//! Opt-in thread-per-core executor with explicit core placement, thread-local
//! runnable queues and bounded handoffs between cores (FrankenOS UCR-03).
//!
//! # Architecture
//!
//! Each worker thread owns:
//! - Its own thread-local task arena, ready lane and cancel lane. Local spawns
//!   (`PerCoreCx::spawn_local`) and same-worker wakes touch **zero** mutexes.
//! - Its own bounded remote-wake handoff ring (fixed capacity
//!   `remote_handoff_capacity`) with atomic per-task wake coalescing and
//!   explicit saturation accounting.
//! - Its own bounded remote-spawn inbox (fixed capacity
//!   `remote_spawn_capacity`) for external and cross-core spawns.
//! - Explicit OS CPU affinity placement on Linux (`sched_setaffinity` +
//!   `sched_getaffinity` verification) and explicit `Unsupported` reporting on
//!   other targets, governed by [`AffinityPolicy::Strict`] or
//!   [`AffinityPolicy::BestEffort`].
//!
//! Workers share no queue and no lock, unless
//! `PerCoreBuilder::capture_schedules` records their events.
//!
//! # Order of dispatch
//!
//! The cancel lane goes first, but at most 16 cancel dispatches in a row go
//! ahead of a waiting ready task. The next one takes the ready task, whatever
//! arrives in the cancel lane.
//!
//! A cancelled task is polled once for the request and then only when it is
//! woken, like any other task. Cleanup that waits for I/O therefore leaves the
//! core to its neighbours.
//!
//! # Panics and shutdown
//!
//! A panic in a task's factory, poll or destructor ends that task as
//! [`Outcome::Panicked`] and leaves its worker running.
//!
//! Shutdown returns at its bound. A worker whose running task never yields is
//! named in [`WorkerShutdownReport::missed_shutdown_bound`] and its thread is
//! detached. Joins on its unfinished tasks return [`Outcome::Err`].

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle, Thread, ThreadId};
use std::time::{Duration, Instant};

#[cfg(feature = "full-runtime")]
use crate::trace::capture::ScheduleCaptureRecorder;
#[cfg(feature = "full-runtime")]
use crate::trace::{TraceBufferHandle, TraceData, TraceEvent, TraceEventKind};
#[cfg(feature = "full-runtime")]
use crate::types::RegionId;
use crate::types::{CancelReason, Outcome, PanicPayload, Severity, TaskId};
use crate::util::ArenaIndex;

/// Logical OS CPU core identifier for explicit worker placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoreId(pub usize);

impl CoreId {
    /// Returns the numeric core index.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.0
    }
}

impl fmt::Display for CoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "core-{}", self.0)
    }
}

/// How the executor handles a failed or unsupported CPU affinity request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AffinityPolicy {
    /// Record affinity rejection/unsupport in [`WorkerPlacementReport`] and
    /// continue running the worker without failing startup.
    #[default]
    BestEffort,
    /// Fail executor construction closed if any worker cannot be pinned to its
    /// requested core (after cleanly shutting down any already-started workers).
    Strict,
}

/// Explicit per-worker core placement plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorePlacement {
    cores: Vec<CoreId>,
}

impl CorePlacement {
    /// Create a placement plan mapping worker `i` to `cores[i]`.
    #[must_use]
    pub fn explicit(cores: impl IntoIterator<Item = CoreId>) -> Self {
        Self {
            cores: cores.into_iter().collect(),
        }
    }

    /// Create a placement plan for `worker_count` workers mapped to cores
    /// `0..worker_count` (or the caller's currently allowed CPUs on Linux).
    #[must_use]
    pub fn sequential(worker_count: usize) -> Self {
        let allowed = available_affinity_cores();
        if allowed.len() >= worker_count && worker_count > 0 {
            Self {
                cores: allowed.into_iter().take(worker_count).collect(),
            }
        } else {
            Self {
                cores: (0..worker_count).map(CoreId).collect(),
            }
        }
    }

    /// Configured target core IDs in worker index order.
    #[must_use]
    pub fn cores(&self) -> &[CoreId] {
        &self.cores
    }

    /// Number of workers implied by this placement.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.cores.len()
    }
}

/// Outcome of attempting to pin a worker thread to its requested CPU core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AffinityOutcome {
    /// OS thread affinity was applied and verified to match `core_id`.
    Pinned {
        /// The OS core ID that this worker is pinned to.
        core_id: CoreId,
        /// Number of CPUs set in the verified OS affinity mask (1 for strict single-core pin).
        verified_cpu_count: usize,
    },
    /// OS affinity call was rejected by the kernel (e.g. `EINVAL` for offline/out-of-range core).
    Rejected {
        /// Requested core ID.
        core_id: CoreId,
        /// Raw OS errno returned by the affinity syscall.
        os_error: i32,
    },
    /// Platform does not support thread-level OS CPU affinity pinning in this build.
    Unsupported {
        /// Requested core ID.
        core_id: CoreId,
    },
}

impl AffinityOutcome {
    /// Returns `true` when the worker is verified pinned to its requested core.
    #[must_use]
    pub const fn is_pinned(&self) -> bool {
        matches!(self, Self::Pinned { .. })
    }
}

/// Observed placement and identity of one per-core worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPlacementReport {
    /// Zero-based worker index.
    pub worker_id: usize,
    /// Requested logical CPU core.
    pub requested_core: CoreId,
    /// Observed OS affinity placement outcome.
    pub affinity: AffinityOutcome,
    /// OS thread identity running this worker's event loop.
    pub thread_id: ThreadId,
}

/// Configuration for [`PerCoreExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PerCoreConfig {
    /// Explicit core placement (one worker thread per entry).
    pub placement: CorePlacement,
    /// Failure handling policy when OS pinning fails or is unsupported.
    pub affinity_policy: AffinityPolicy,
    /// Bounded capacity of each worker's remote-wake handoff ring.
    pub remote_handoff_capacity: usize,
    /// Bounded capacity of each worker's remote-spawn inbox.
    pub remote_spawn_capacity: usize,
    /// Thread name prefix (`<prefix>-w<id>-c<core>`).
    pub thread_name_prefix: String,
    /// Optional per-worker thread stack size.
    pub thread_stack_size: Option<usize>,
    /// Keep up to this many of the newest task events. See
    /// [`PerCoreBuilder::capture_schedules`].
    #[cfg(feature = "full-runtime")]
    pub capture_schedules: Option<usize>,
}

impl PerCoreConfig {
    /// Default bounded remote-wake handoff ring capacity per worker.
    pub const DEFAULT_REMOTE_HANDOFF_CAPACITY: usize = 256;
    /// Default bounded remote-spawn inbox capacity per worker.
    pub const DEFAULT_REMOTE_SPAWN_CAPACITY: usize = 256;

    /// Construct a configuration for explicit core IDs.
    #[must_use]
    pub fn new(placement: CorePlacement) -> Self {
        Self {
            placement,
            affinity_policy: AffinityPolicy::BestEffort,
            remote_handoff_capacity: Self::DEFAULT_REMOTE_HANDOFF_CAPACITY,
            remote_spawn_capacity: Self::DEFAULT_REMOTE_SPAWN_CAPACITY,
            thread_name_prefix: "asupersync-core".to_owned(),
            thread_stack_size: None,
            #[cfg(feature = "full-runtime")]
            capture_schedules: None,
        }
    }
}

/// Errors returned when constructing a [`PerCoreExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerCoreBuildError {
    /// Placement contained zero workers.
    EmptyPlacement,
    /// Remote wake handoff capacity was zero.
    ZeroRemoteHandoffCapacity,
    /// Remote spawn inbox capacity was zero.
    ZeroRemoteSpawnCapacity,
    /// Failed to spawn an OS worker thread.
    ThreadSpawnFailed {
        /// Worker index that failed to spawn.
        worker_id: usize,
        /// Underlying error description.
        detail: String,
    },
    /// Strict affinity pinning failed on a worker.
    AffinityFailed {
        /// Worker index.
        worker_id: usize,
        /// Requested core ID.
        core_id: CoreId,
        /// Raw OS errno.
        os_error: i32,
    },
    /// Strict affinity pinning was requested on a platform without OS pinning support.
    AffinityUnsupported {
        /// Worker index.
        worker_id: usize,
        /// Requested core ID.
        core_id: CoreId,
    },
}

impl fmt::Display for PerCoreBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPlacement => {
                f.write_str("per-core placement must contain at least one core")
            }
            Self::ZeroRemoteHandoffCapacity => {
                f.write_str("per-core remote_handoff_capacity must be >= 1")
            }
            Self::ZeroRemoteSpawnCapacity => {
                f.write_str("per-core remote_spawn_capacity must be >= 1")
            }
            Self::ThreadSpawnFailed { worker_id, detail } => {
                write!(f, "failed to spawn per-core worker {worker_id}: {detail}")
            }
            Self::AffinityFailed {
                worker_id,
                core_id,
                os_error,
            } => write!(
                f,
                "strict affinity failed for worker {worker_id} on {core_id} (errno={os_error})"
            ),
            Self::AffinityUnsupported { worker_id, core_id } => write!(
                f,
                "strict affinity unsupported on this platform for worker {worker_id} ({core_id})"
            ),
        }
    }
}

impl Error for PerCoreBuildError {}

/// Errors returned when submitting a spawn to a per-core worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerCoreSpawnError {
    /// Target worker index does not exist.
    InvalidWorker {
        /// Requested worker index.
        worker_id: usize,
        /// Total workers configured.
        worker_count: usize,
    },
    /// Executor or target worker is shutting down or already stopped.
    Shutdown,
    /// Target worker's bounded remote-spawn inbox is at capacity.
    RemoteQueueFull {
        /// Target worker index.
        worker_id: usize,
        /// Configured inbox capacity.
        capacity: usize,
    },
}

impl fmt::Display for PerCoreSpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorker {
                worker_id,
                worker_count,
            } => write!(
                f,
                "invalid per-core worker {worker_id} (executor has {worker_count} workers)"
            ),
            Self::Shutdown => f.write_str("per-core executor is shutting down"),
            Self::RemoteQueueFull {
                worker_id,
                capacity,
            } => write!(
                f,
                "per-core worker {worker_id} bounded remote-spawn inbox is full (capacity={capacity})"
            ),
        }
    }
}

impl Error for PerCoreSpawnError {}

/// Observable routing classification for a single wake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerCoreWakeOutcome {
    /// Woke on the owning worker's thread-local queue with zero mutex acquisitions.
    LocalFastPath,
    /// Nothing was queued: a wake of this task is already pending, the task has
    /// ended, or an earlier cancel request already woke it.
    Coalesced,
    /// Enqueued into the target worker's bounded remote-wake handoff ring.
    RemoteEnqueued,
    /// Target worker's bounded remote-wake handoff ring was full; recorded overflow
    /// and flagged the task atomically for guaranteed pickup on the next drain.
    RemoteFull,
    /// Target worker has already shut down.
    WorkerShutdown,
}

/// Separate hot-path lock trace for task spawn operations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SpawnLockTrace {
    /// Spawns admitted directly into the owning worker's thread-local arena/queue (0 locks).
    pub local_lock_free_spawns: u64,
    /// Spawns admitted via a target worker's bounded per-worker remote-spawn inbox.
    pub remote_handoff_spawns: u64,
    /// Spawns rejected because a worker's bounded remote-spawn inbox was full.
    pub remote_spawn_full_rejections: u64,
    /// Lock acquisitions by spawns on each worker's bounded remote-spawn inbox.
    /// The worker's own drains are not counted.
    pub per_worker_spawn_inbox_locks: Vec<u64>,
}

/// Separate hot-path lock trace for task wake and cancellation-wake operations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct WakeLockTrace {
    /// Wakes routed directly into the owning worker's thread-local queue (0 locks).
    pub local_lock_free_wakes: u64,
    /// Duplicate wakes coalesced atomically without locking any queue.
    pub coalesced_wakes: u64,
    /// Cross-core wakes delivered through a target worker's bounded remote-wake handoff.
    pub remote_handoff_wakes: u64,
    /// Cross-core cancellation wakes delivered through a target worker's cancel handoff.
    pub remote_cancel_handoffs: u64,
    /// Remote wakes that encountered a full bounded handoff ring and triggered atomic fallback.
    pub remote_handoff_full_events: u64,
    /// Lock acquisitions by wakes on each worker's bounded remote-wake handoff.
    /// The worker's own drains are not counted.
    pub per_worker_wake_handoff_locks: Vec<u64>,
}

/// Combined separate spawn and wake lock traces for [`PerCoreExecutor`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PerCoreLockTraces {
    /// Lock trace isolated to spawn paths.
    pub spawn: SpawnLockTrace,
    /// Lock trace isolated to wake paths.
    pub wake: WakeLockTrace,
}

/// Terminal disposition of [`PerCoreExecutor::shutdown`] /
/// [`PerCoreExecutor::shutdown_with_cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerCoreShutdownOutcome {
    /// Every worker drained all admitted tasks cleanly before the timeout.
    Quiescent,
    /// Shutdown requested cancellation on remaining active tasks and drained cleanly.
    CancelledDrain,
    /// One or more workers did not reach quiescence before the shutdown deadline.
    /// [`WorkerShutdownReport::missed_shutdown_bound`] names them.
    TimedOut,
}

/// Per-worker summary emitted on executor shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerShutdownReport {
    /// Worker placement and OS thread identity.
    pub placement: WorkerPlacementReport,
    /// The worker was still running at the shutdown deadline. Its thread is
    /// detached, and the numbers below are those of that moment.
    pub missed_shutdown_bound: bool,
    /// Total tasks admitted on this worker (local + remote).
    pub tasks_admitted: u64,
    /// Tasks that completed with [`Outcome::Ok`] or [`Outcome::Err`].
    pub tasks_completed: u64,
    /// Tasks that terminated with [`Outcome::Cancelled`].
    pub tasks_cancelled: u64,
    /// Tasks that terminated with [`Outcome::Panicked`].
    pub tasks_panicked: u64,
    /// Polls of tasks taken from the ready lane.
    pub ready_dispatches: u64,
    /// Polls of tasks taken from the cancel lane.
    pub cancel_dispatches: u64,
    /// Most cancel dispatches in a row that went ahead of a waiting ready task.
    pub longest_ready_wait: u64,
    /// Uncommitted/unaborted obligations still outstanding on this worker at shutdown.
    pub outstanding_obligations: usize,
    /// Obligations leaked (dropped without `commit` or `abort`) on this worker.
    pub leaked_obligations: u64,
    /// Same-core lock-free wakes processed by this worker.
    pub local_wakes: u64,
    /// Cross-core wakes received through this worker's bounded remote handoff.
    pub remote_wakes_received: u64,
    /// Bounded remote-wake handoff saturation events observed for this worker.
    pub remote_wake_full_events: u64,
}

/// Structured shutdown and cancellation report returned by [`PerCoreExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PerCoreShutdownReport {
    /// High-level shutdown outcome.
    pub outcome: PerCoreShutdownOutcome,
    /// Per-worker reports in worker index order.
    pub workers: Vec<WorkerShutdownReport>,
    /// Total outstanding obligations across all workers (must be `0` at clean quiescence).
    pub total_outstanding_obligations: usize,
    /// Total leaked obligations across all workers (must be `0` under structured cleanup).
    pub total_leaked_obligations: u64,
    /// Separate spawn and wake hot-path lock traces captured across the executor's lifetime.
    pub lock_traces: PerCoreLockTraces,
}

/// Query the set of OS CPU cores allowed for the current process on Linux,
/// or return an empty vector on platforms without `sched_getaffinity`.
#[must_use]
pub fn available_affinity_cores() -> Vec<CoreId> {
    os_affinity::available_cores()
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod os_affinity {
    use super::{AffinityOutcome, CoreId};

    pub(super) fn available_cores() -> Vec<CoreId> {
        // SAFETY: `cpu_set_t` is a POD bitmask and `sched_getaffinity(0, ...)`
        // writes the calling thread's allowed CPU mask into it.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            let rc = libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set);
            if rc != 0 {
                return Vec::new();
            }
            let max_cpus = std::mem::size_of::<libc::cpu_set_t>() * 8;
            let mut cores = Vec::new();
            for cpu in 0..max_cpus {
                if libc::CPU_ISSET(cpu, &set) {
                    cores.push(CoreId(cpu));
                }
            }
            cores
        }
    }

    pub(super) fn pin_current_thread(core_id: CoreId) -> AffinityOutcome {
        let max_cpus = std::mem::size_of::<libc::cpu_set_t>() * 8;
        if core_id.0 >= max_cpus {
            return AffinityOutcome::Rejected {
                core_id,
                os_error: libc::EINVAL,
            };
        }
        // SAFETY: `cpu_set_t` is POD, `core_id.0 < max_cpus`, and
        // `sched_setaffinity(0, ...)` / `sched_getaffinity(0, ...)` operate on
        // the calling thread only.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(core_id.0, &mut set);
            let rc = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
            if rc != 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL);
                return AffinityOutcome::Rejected {
                    core_id,
                    os_error: err,
                };
            }

            let mut verify: libc::cpu_set_t = std::mem::zeroed();
            let vrc =
                libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut verify);
            if vrc != 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                return AffinityOutcome::Rejected {
                    core_id,
                    os_error: err,
                };
            }
            let mut count = 0usize;
            for cpu in 0..max_cpus {
                if libc::CPU_ISSET(cpu, &verify) {
                    count += 1;
                }
            }
            if libc::CPU_ISSET(core_id.0, &verify) && count == 1 {
                AffinityOutcome::Pinned {
                    core_id,
                    verified_cpu_count: count,
                }
            } else {
                AffinityOutcome::Rejected {
                    core_id,
                    os_error: libc::EINVAL,
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod os_affinity {
    use super::{AffinityOutcome, CoreId};

    pub(super) fn available_cores() -> Vec<CoreId> {
        Vec::new()
    }

    pub(super) fn pin_current_thread(core_id: CoreId) -> AffinityOutcome {
        AffinityOutcome::Unsupported { core_id }
    }
}

// ---------------------------------------------------------------------------
// Internal per-worker queues, task control blocks, and thread-local fast path
// ---------------------------------------------------------------------------

/// Builds the task on its worker. `None`: the factory panicked, and the handle
/// already has that outcome.
type RemoteSpawnFactory =
    Box<dyn FnOnce(PerCoreCx) -> Option<Box<dyn PerCoreTask>> + Send + 'static>;

/// Cancel dispatches that may go ahead of a waiting ready task. The main
/// scheduler's `cancel_lane_max_streak` has the same default.
const CANCEL_STREAK_LIMIT: u64 = 16;

/// How long a dropped executor waits for its workers.
const DROP_TIMEOUT: Duration = Duration::from_secs(2);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs user code. A panic comes back as its message. The payload is leaked,
/// because dropping it can panic again.
fn contain<R>(run: impl FnOnce() -> R) -> Result<R, PanicPayload> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).map_err(|payload| {
        let message = crate::cx::scope::payload_to_string(&payload);
        std::mem::forget(payload);
        PanicPayload::new(message)
    })
}

/// Drops a value of the user, whose destructor may panic.
fn discard<T>(value: T) {
    let _ = contain(move || drop(value));
}

/// Per-task shared control block. No other worker's tasks touch it.
struct PerCoreTaskControl {
    task_id: TaskId,
    /// A wake waits for the task's next poll. Always changed with a swap, so
    /// that a coalesced wake still publishes its writes to that poll.
    wake_pending: AtomicBool,
    /// A wake found the bounded ring full; the worker looks for this flag.
    overflow_woken: AtomicBool,
    /// The lane with the task's one valid entry. Only its worker uses this.
    lane: AtomicU8,
    /// A checkpoint has reported the cancellation since the last poll ended.
    acknowledged: AtomicBool,
    /// Running, cancelling or terminal. Written under the lock of
    /// `cancel_reason`, so a cancel request comes before or after the end.
    lifecycle: AtomicU8,
    cancel_reason: Mutex<Option<CancelReason>>,
}

const TASK_RUNNING: u8 = 0;
const TASK_CANCELLING: u8 = 1;
const TASK_TERMINAL: u8 = 2;

const LANE_NONE: u8 = 0;
const LANE_READY: u8 = 1;
const LANE_CANCEL: u8 = 2;

impl PerCoreTaskControl {
    fn new(task_id: TaskId) -> Self {
        Self {
            task_id,
            // Admission makes the task runnable.
            wake_pending: AtomicBool::new(true),
            overflow_woken: AtomicBool::new(false),
            lane: AtomicU8::new(LANE_NONE),
            acknowledged: AtomicBool::new(false),
            lifecycle: AtomicU8::new(TASK_RUNNING),
            cancel_reason: Mutex::new(None),
        }
    }

    /// Accepts the first cancel request of a live task. The caller then wakes it.
    fn request_cancel(&self, owner: &WorkerShared, reason: CancelReason) -> bool {
        let mut slot = lock(&self.cancel_reason);
        if self.lifecycle.load(Ordering::Acquire) != TASK_RUNNING {
            return false;
        }
        owner.observe(self.task_id, TaskEvent::CancelRequest(&reason));
        *slot = Some(reason);
        self.lifecycle.store(TASK_CANCELLING, Ordering::Release);
        true
    }

    fn cancel_reason(&self) -> Option<CancelReason> {
        if self.lifecycle.load(Ordering::Acquire) == TASK_RUNNING {
            return None;
        }
        lock(&self.cancel_reason).clone()
    }

    fn is_cancel_requested(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) == TASK_CANCELLING
    }

    /// Ends the task. Returns the reason if a cancel request was accepted.
    fn finish(&self) -> Option<CancelReason> {
        let reason = lock(&self.cancel_reason);
        self.lifecycle.store(TASK_TERMINAL, Ordering::Release);
        reason.clone()
    }
}

/// What [`PerCoreConfig::capture_schedules`] records about a task.
enum TaskEvent<'a> {
    Spawn,
    Wake,
    /// Taken from a lane and about to be polled.
    Dispatch,
    /// The poll returned `Pending`.
    Yield,
    CancelRequest(&'a CancelReason),
    CancelAck(&'a CancelReason),
    Complete(Severity),
}

/// The region in captured events. The executor has no regions of its own.
#[cfg(feature = "full-runtime")]
const CAPTURE_REGION: RegionId = RegionId::from_arena(ArenaIndex::new(0, 0));

struct RemoteSpawnEntry {
    control: Arc<PerCoreTaskControl>,
    factory: RemoteSpawnFactory,
}

/// Joins that wait for tasks of one worker.
#[derive(Default)]
struct JoinWaiters {
    /// The worker has stopped or missed its shutdown bound: a task without an
    /// outcome may never get one.
    given_up: bool,
    wakers: BTreeMap<TaskId, Waker>,
}

/// Per-worker shared mailbox (owned by one worker; never shared globally across
/// unrelated workers).
struct WorkerShared {
    worker_id: usize,
    worker_count: usize,
    requested_core: CoreId,
    remote_handoff_capacity: usize,
    remote_spawn_capacity: usize,
    /// Per-worker monotonic sequence for lock-free `TaskId` allocation.
    next_task_seq: AtomicU64,
    /// Bounded remote-wake handoff ring for THIS worker only.
    remote_wakes: Mutex<VecDeque<TaskId>>,
    /// Bounded remote-spawn inbox for THIS worker only.
    remote_spawns: Mutex<VecDeque<RemoteSpawnEntry>>,
    /// Atomic indicator that at least one remote wake overflowed the bounded ring.
    has_overflow_wakes: AtomicBool,
    /// How far shutdown has come. It only ever increases.
    shutdown_mode: AtomicU8,
    /// Condvar/mutex pair used ONLY to park/unpark an idle worker.
    park_state: Mutex<bool>,
    park_cv: Condvar,
    joins: Mutex<JoinWaiters>,
    #[cfg(feature = "full-runtime")]
    capture: Option<Arc<ScheduleCaptureRecorder>>,

    // Per-worker lock & execution counters (atomic — zero lock overhead).
    tasks_admitted: AtomicU64,
    tasks_completed: AtomicU64,
    tasks_cancelled: AtomicU64,
    tasks_panicked: AtomicU64,
    outstanding_obligations: AtomicUsize,
    leaked_obligations: AtomicU64,
    ready_dispatches: AtomicU64,
    cancel_dispatches: AtomicU64,
    longest_ready_wait: AtomicU64,
    local_lock_free_spawns: AtomicU64,
    remote_handoff_spawns: AtomicU64,
    remote_spawn_full_rejections: AtomicU64,
    spawn_inbox_locks: AtomicU64,
    local_lock_free_wakes: AtomicU64,
    coalesced_wakes: AtomicU64,
    remote_handoff_wakes: AtomicU64,
    remote_cancel_handoffs: AtomicU64,
    remote_wake_full_events: AtomicU64,
    wake_handoff_locks: AtomicU64,
}

const SHUTDOWN_NONE: u8 = 0;
const SHUTDOWN_DRAIN: u8 = 1;
const SHUTDOWN_CANCEL: u8 = 2;
const SHUTDOWN_STOPPED: u8 = 3;

impl WorkerShared {
    fn new(worker_id: usize, requested_core: CoreId, config: &PerCoreConfig) -> Self {
        Self {
            worker_id,
            worker_count: config.placement.worker_count(),
            requested_core,
            remote_handoff_capacity: config.remote_handoff_capacity,
            remote_spawn_capacity: config.remote_spawn_capacity,
            next_task_seq: AtomicU64::new(1),
            remote_wakes: Mutex::new(VecDeque::with_capacity(config.remote_handoff_capacity)),
            remote_spawns: Mutex::new(VecDeque::with_capacity(config.remote_spawn_capacity)),
            has_overflow_wakes: AtomicBool::new(false),
            shutdown_mode: AtomicU8::new(SHUTDOWN_NONE),
            park_state: Mutex::new(false),
            park_cv: Condvar::new(),
            joins: Mutex::default(),
            #[cfg(feature = "full-runtime")]
            capture: None,
            tasks_admitted: AtomicU64::new(0),
            tasks_completed: AtomicU64::new(0),
            tasks_cancelled: AtomicU64::new(0),
            tasks_panicked: AtomicU64::new(0),
            outstanding_obligations: AtomicUsize::new(0),
            leaked_obligations: AtomicU64::new(0),
            ready_dispatches: AtomicU64::new(0),
            cancel_dispatches: AtomicU64::new(0),
            longest_ready_wait: AtomicU64::new(0),
            local_lock_free_spawns: AtomicU64::new(0),
            remote_handoff_spawns: AtomicU64::new(0),
            remote_spawn_full_rejections: AtomicU64::new(0),
            spawn_inbox_locks: AtomicU64::new(0),
            local_lock_free_wakes: AtomicU64::new(0),
            coalesced_wakes: AtomicU64::new(0),
            remote_handoff_wakes: AtomicU64::new(0),
            remote_cancel_handoffs: AtomicU64::new(0),
            remote_wake_full_events: AtomicU64::new(0),
            wake_handoff_locks: AtomicU64::new(0),
        }
    }

    /// The generation names the worker and counts the wraps of its index, so
    /// an id stays unique across workers and after 2^32 spawns on one worker.
    fn allocate_task_id(&self) -> TaskId {
        let seq = self.next_task_seq.fetch_add(1, Ordering::Relaxed);
        let index = (seq & u64::from(u32::MAX)) as u32;
        let wraps = (seq >> 32) as u32;
        let generation = wraps
            .wrapping_mul(self.worker_count as u32)
            .wrapping_add(self.worker_id as u32)
            .wrapping_add(1);
        TaskId(ArenaIndex::new(index, generation))
    }

    fn unpark(&self) {
        *lock(&self.park_state) = true;
        self.park_cv.notify_one();
    }

    fn park_until_notified(&self, max_wait: Duration) {
        let mut notified = lock(&self.park_state);
        if *notified {
            *notified = false;
            return;
        }
        let (mut guard, _) = self
            .park_cv
            .wait_timeout(notified, max_wait)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = false;
    }

    /// Makes a task runnable. `cancelled` marks the one wake that follows an
    /// accepted cancel request: it is queued even if another wake waits, so
    /// that the worker moves the task to its cancel lane.
    fn wake(&self, control: &PerCoreTaskControl, cancelled: bool) -> PerCoreWakeOutcome {
        self.observe(control.task_id, TaskEvent::Wake);
        if control.lifecycle.load(Ordering::Acquire) == TASK_TERMINAL {
            return self.nothing_to_wake();
        }
        if control.wake_pending.swap(true, Ordering::AcqRel) && !cancelled {
            self.coalesced_wakes.fetch_add(1, Ordering::Relaxed);
            return PerCoreWakeOutcome::Coalesced;
        }
        if self.enqueue_on_this_thread(control) {
            self.local_lock_free_wakes.fetch_add(1, Ordering::Relaxed);
            return PerCoreWakeOutcome::LocalFastPath;
        }
        if self.shutdown_mode.load(Ordering::Acquire) == SHUTDOWN_STOPPED {
            return PerCoreWakeOutcome::WorkerShutdown;
        }

        self.wake_handoff_locks.fetch_add(1, Ordering::Relaxed);
        let outcome = {
            let mut ring = lock(&self.remote_wakes);
            if ring.len() >= self.remote_handoff_capacity {
                control.overflow_woken.store(true, Ordering::Release);
                self.has_overflow_wakes.store(true, Ordering::Release);
                self.remote_wake_full_events.fetch_add(1, Ordering::Relaxed);
                PerCoreWakeOutcome::RemoteFull
            } else {
                ring.push_back(control.task_id);
                let handoffs = if cancelled {
                    &self.remote_cancel_handoffs
                } else {
                    &self.remote_handoff_wakes
                };
                handoffs.fetch_add(1, Ordering::Relaxed);
                PerCoreWakeOutcome::RemoteEnqueued
            }
        };
        self.unpark();
        outcome
    }

    /// The task has ended, or an earlier cancel request already woke it.
    fn nothing_to_wake(&self) -> PerCoreWakeOutcome {
        if self.shutdown_mode.load(Ordering::Acquire) == SHUTDOWN_STOPPED {
            PerCoreWakeOutcome::WorkerShutdown
        } else {
            PerCoreWakeOutcome::Coalesced
        }
    }

    /// Queues the task without a lock if this thread is its worker. The worker
    /// is compared by address: another executor has a worker with the same index.
    fn enqueue_on_this_thread(&self, control: &PerCoreTaskControl) -> bool {
        CURRENT_LOCAL_QUEUES
            .try_with(|tls| match tls.borrow_mut().as_mut() {
                Some(queues) if std::ptr::eq(Arc::as_ptr(&queues.shared), self) => {
                    queues.enqueue(control);
                    true
                }
                _ => false,
            })
            .unwrap_or(false)
    }

    fn enqueue_remote_spawn(&self, entry: RemoteSpawnEntry) -> Result<(), PerCoreSpawnError> {
        if self.shutdown_mode.load(Ordering::Acquire) != SHUTDOWN_NONE {
            return Err(PerCoreSpawnError::Shutdown);
        }
        self.spawn_inbox_locks.fetch_add(1, Ordering::Relaxed);
        {
            let mut inbox = lock(&self.remote_spawns);
            if self.shutdown_mode.load(Ordering::Acquire) != SHUTDOWN_NONE {
                return Err(PerCoreSpawnError::Shutdown);
            }
            if inbox.len() >= self.remote_spawn_capacity {
                self.remote_spawn_full_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PerCoreSpawnError::RemoteQueueFull {
                    worker_id: self.worker_id,
                    capacity: self.remote_spawn_capacity,
                });
            }
            self.observe(entry.control.task_id, TaskEvent::Spawn);
            inbox.push_back(entry);
        }
        self.remote_handoff_spawns.fetch_add(1, Ordering::Relaxed);
        self.unpark();
        Ok(())
    }

    /// Keeps `waker` for [`Self::give_up_joins`]. `false` if that has run.
    fn wait_for_join(&self, task: TaskId, waker: &Waker) -> bool {
        // A waker is user code when it is cloned, woken or dropped. None of
        // that happens under the lock.
        let waker = waker.clone();
        let replaced = {
            let mut joins = lock(&self.joins);
            if joins.given_up {
                return false;
            }
            joins.wakers.insert(task, waker)
        };
        drop(replaced);
        true
    }

    fn forget_join(&self, task: TaskId) {
        let waker = lock(&self.joins).wakers.remove(&task);
        drop(waker);
    }

    /// Ends every join on this worker whose task has no outcome.
    fn give_up_joins(&self) {
        let wakers = {
            let mut joins = lock(&self.joins);
            joins.given_up = true;
            std::mem::take(&mut joins.wakers)
        };
        for waker in wakers.into_values() {
            let _ = contain(move || waker.wake());
        }
    }

    /// Records the acknowledgement if a checkpoint gave one during this poll.
    fn observe_acknowledgement(&self, control: &PerCoreTaskControl) {
        if control.acknowledged.swap(false, Ordering::AcqRel)
            && let Some(reason) = control.cancel_reason()
        {
            self.observe(control.task_id, TaskEvent::CancelAck(&reason));
        }
    }

    #[cfg(not(feature = "full-runtime"))]
    #[allow(clippy::unused_self)]
    fn observe(&self, _task: TaskId, _event: TaskEvent<'_>) {}

    #[cfg(feature = "full-runtime")]
    fn observe(&self, task: TaskId, event: TaskEvent<'_>) {
        let Some(capture) = &self.capture else {
            return;
        };
        let region = CAPTURE_REGION;
        let now = crate::time::wall_now();
        let trace = capture.trace_handle();
        let worker = Some(self.worker_id);
        match event {
            TaskEvent::Spawn => {
                trace.record_event(|seq| TraceEvent::spawn(seq, now, task, region));
            }
            // Any thread can wake a task, also one that is no worker.
            TaskEvent::Wake => {
                capture.record(None, |seq| TraceEvent::wake(seq, now, task, region));
            }
            TaskEvent::Dispatch => {
                capture.record(worker, |seq| TraceEvent::schedule(seq, now, task, region));
                capture.record(worker, |seq| TraceEvent::poll(seq, now, task, region));
            }
            TaskEvent::Yield => {
                capture.record(worker, |seq| TraceEvent::yield_task(seq, now, task, region));
            }
            TaskEvent::CancelRequest(reason) => {
                trace.record_event(|seq| {
                    TraceEvent::cancel_request(seq, now, task, region, reason.clone())
                });
            }
            TaskEvent::CancelAck(reason) => {
                capture.record(worker, |seq| {
                    TraceEvent::new(
                        seq,
                        now,
                        TraceEventKind::CancelAck,
                        TraceData::Cancel {
                            task,
                            region,
                            reason: reason.clone(),
                        },
                    )
                });
            }
            TaskEvent::Complete(severity) => {
                trace.record_completion_event_with_cancellation(severity, None, |seq| {
                    TraceEvent::complete(seq, now, task, region)
                });
            }
        }
    }
}

/// Shared registry of per-worker endpoints (immutable after startup — ZERO locks!).
struct ExecutorDirectory {
    workers: Vec<Arc<WorkerShared>>,
    /// Immutable after startup; read lock-free.
    worker_count: usize,
}

impl ExecutorDirectory {
    fn worker(&self, worker_id: usize) -> Option<&Arc<WorkerShared>> {
        self.workers.get(worker_id)
    }

    fn lock_traces(&self) -> PerCoreLockTraces {
        let mut spawn = SpawnLockTrace::default();
        let mut wake = WakeLockTrace::default();
        for w in &self.workers {
            spawn.local_lock_free_spawns += w.local_lock_free_spawns.load(Ordering::Relaxed);
            spawn.remote_handoff_spawns += w.remote_handoff_spawns.load(Ordering::Relaxed);
            spawn.remote_spawn_full_rejections +=
                w.remote_spawn_full_rejections.load(Ordering::Relaxed);
            spawn
                .per_worker_spawn_inbox_locks
                .push(w.spawn_inbox_locks.load(Ordering::Relaxed));

            wake.local_lock_free_wakes += w.local_lock_free_wakes.load(Ordering::Relaxed);
            wake.coalesced_wakes += w.coalesced_wakes.load(Ordering::Relaxed);
            wake.remote_handoff_wakes += w.remote_handoff_wakes.load(Ordering::Relaxed);
            wake.remote_cancel_handoffs += w.remote_cancel_handoffs.load(Ordering::Relaxed);
            wake.remote_handoff_full_events += w.remote_wake_full_events.load(Ordering::Relaxed);
            wake.per_worker_wake_handoff_locks
                .push(w.wake_handoff_locks.load(Ordering::Relaxed));
        }
        PerCoreLockTraces { spawn, wake }
    }
}

/// Thread-local runnable queues and task staging owned exclusively by the
/// current per-core worker thread (ZERO locks!).
struct LocalWorkerQueues {
    shared: Arc<WorkerShared>,
    ready: VecDeque<TaskId>,
    cancel: VecDeque<TaskId>,
    local_spawns: Vec<(Arc<PerCoreTaskControl>, Box<dyn PerCoreTask>)>,
}

impl LocalWorkerQueues {
    /// Gives the task one valid entry, in the lane that its state asks for.
    fn enqueue(&mut self, control: &PerCoreTaskControl) {
        let lane = control.lane.load(Ordering::Relaxed);
        if control.is_cancel_requested() {
            // An entry in the ready lane stays behind; the dispatcher skips it.
            if lane != LANE_CANCEL {
                control.lane.store(LANE_CANCEL, Ordering::Relaxed);
                self.cancel.push_back(control.task_id);
            }
        } else if lane == LANE_NONE {
            control.lane.store(LANE_READY, Ordering::Relaxed);
            self.ready.push_back(control.task_id);
        }
    }
}

thread_local! {
    static CURRENT_LOCAL_QUEUES: RefCell<Option<LocalWorkerQueues>> = const { RefCell::new(None) };
}

/// Runs on a worker thread. `use_queues` must not run user code: a factory, a
/// future or a waker may itself need the queues.
fn with_queues<R>(use_queues: impl FnOnce(&mut LocalWorkerQueues) -> R) -> R {
    CURRENT_LOCAL_QUEUES.with(|tls| {
        use_queues(
            tls.borrow_mut()
                .as_mut()
                .expect("a worker thread has its queues"),
        )
    })
}

/// Waker bound directly to one task's control block and its owning worker.
///
/// Same-core wakes route through thread-local [`CURRENT_LOCAL_QUEUES`] with
/// zero mutex acquisitions; cross-core wakes route through that owning worker's
/// bounded remote-wake handoff ring.
struct PerCoreWaker {
    control: Arc<PerCoreTaskControl>,
    owner: Arc<WorkerShared>,
}

impl Wake for PerCoreWaker {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self.owner.wake(&self.control, false);
    }
}

/// Explicitly tracked obligation bound to a per-core worker.
///
/// Must be resolved via [`Self::commit`] or [`Self::abort`] before drop;
/// dropping an unresolved obligation records a leak in [`PerCoreShutdownReport`].
pub struct PerCoreObligation {
    owner: Arc<WorkerShared>,
    label: &'static str,
    resolved: bool,
}

impl PerCoreObligation {
    /// Label assigned when reserving this obligation.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        self.label
    }

    /// Commit this obligation cleanly.
    pub fn commit(mut self) {
        self.resolved = true;
        self.owner
            .outstanding_obligations
            .fetch_sub(1, Ordering::AcqRel);
    }

    /// Abort/compensate this obligation cleanly (e.g. during cancellation).
    pub fn abort(mut self) {
        self.resolved = true;
        self.owner
            .outstanding_obligations
            .fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for PerCoreObligation {
    fn drop(&mut self) {
        if !self.resolved {
            self.resolved = true;
            self.owner
                .outstanding_obligations
                .fetch_sub(1, Ordering::AcqRel);
            self.owner.leaked_obligations.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Shared completion slot connecting a spawned task to its [`PerCoreTaskHandle`].
struct TaskOutcomeSlot<T> {
    state: Mutex<TaskOutcomeState<T>>,
}

struct TaskOutcomeState<T> {
    outcome: Option<Outcome<T, ()>>,
    waiter: Option<Waker>,
}

impl<T> TaskOutcomeSlot<T> {
    fn new() -> Self {
        Self {
            state: Mutex::new(TaskOutcomeState {
                outcome: None,
                waiter: None,
            }),
        }
    }

    fn complete(&self, outcome: Outcome<T, ()>) {
        let waiter = {
            let mut state = lock(&self.state);
            state.outcome = Some(outcome);
            state.waiter.take()
        };
        if let Some(waiter) = waiter {
            let _ = contain(move || waiter.wake());
        }
    }

    /// Takes the outcome, or leaves `waker` for [`Self::complete`].
    fn take_or_wait(&self, waker: &Waker) -> Option<Outcome<T, ()>> {
        let waker = waker.clone();
        let replaced = {
            let mut state = lock(&self.state);
            if let Some(outcome) = state.outcome.take() {
                return Some(outcome);
            }
            state.waiter.replace(waker)
        };
        drop(replaced);
        None
    }
}

/// Handle to a task spawned onto a [`PerCoreExecutor`] worker.
pub struct PerCoreTaskHandle<T> {
    task_id: TaskId,
    worker_id: usize,
    control: Arc<PerCoreTaskControl>,
    owner: Arc<WorkerShared>,
    slot: Arc<TaskOutcomeSlot<T>>,
}

impl<T> PerCoreTaskHandle<T> {
    /// Stable [`TaskId`] allocated for this task.
    #[must_use]
    pub const fn task_id(&self) -> TaskId {
        self.task_id
    }

    /// Worker index owning this task.
    #[must_use]
    pub const fn worker_id(&self) -> usize {
        self.worker_id
    }

    /// Request structured cancellation of this task and wake its owning worker
    /// via the cancel lane.
    ///
    /// The first request counts: it wakes the task once and its reason stays.
    /// A task with an accepted request ends as [`Outcome::Cancelled`], or as
    /// [`Outcome::Panicked`] if it panics.
    pub fn cancel(&self, reason: CancelReason) -> PerCoreWakeOutcome {
        if self.control.request_cancel(&self.owner, reason) {
            self.owner.wake(&self.control, true)
        } else {
            self.owner.nothing_to_wake()
        }
    }

    /// Block the calling non-worker thread until the task completes and return
    /// its structured [`Outcome`].
    ///
    /// Returns [`Outcome::Err`] under the same condition as [`Self::join`].
    pub fn join_blocking(self) -> Outcome<T, ()> {
        let waker = Waker::from(Arc::new(UnparkThread(thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut join = self.join();
        loop {
            if let Poll::Ready(outcome) = Pin::new(&mut join).poll(&mut cx) {
                return outcome;
            }
            thread::park();
        }
    }

    /// Poll/await task completion asynchronously from any per-core task.
    ///
    /// The result is [`Outcome::Err`] if the worker missed the bound of a
    /// shutdown before the task ended. The task may still run then, on the
    /// worker's detached thread.
    pub fn join(self) -> PerCoreJoinFuture<T> {
        PerCoreJoinFuture {
            task_id: self.task_id,
            owner: self.owner,
            slot: self.slot,
            waiting: false,
        }
    }
}

struct UnparkThread(Thread);

impl Wake for UnparkThread {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Future returned by [`PerCoreTaskHandle::join`].
pub struct PerCoreJoinFuture<T> {
    task_id: TaskId,
    owner: Arc<WorkerShared>,
    slot: Arc<TaskOutcomeSlot<T>>,
    /// The worker holds a waker of this join.
    waiting: bool,
}

impl<T> Future for PerCoreJoinFuture<T> {
    type Output = Outcome<T, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(outcome) = this.slot.take_or_wait(cx.waker()) {
            return Poll::Ready(outcome);
        }
        if this.owner.wait_for_join(this.task_id, cx.waker()) {
            this.waiting = true;
            return Poll::Pending;
        }
        // The worker was given up. An outcome that came before that counts.
        let outcome = this.slot.take_or_wait(cx.waker());
        Poll::Ready(outcome.unwrap_or(Outcome::Err(())))
    }
}

impl<T> Drop for PerCoreJoinFuture<T> {
    fn drop(&mut self) {
        if self.waiting {
            self.owner.forget_join(self.task_id);
        }
    }
}

/// Execution context supplied to every task running on a [`PerCoreExecutor`] worker.
#[derive(Clone)]
pub struct PerCoreCx {
    control: Arc<PerCoreTaskControl>,
    owner: Arc<WorkerShared>,
    directory: Arc<ExecutorDirectory>,
}

impl PerCoreCx {
    /// Stable [`TaskId`] of the running task.
    #[must_use]
    pub fn task_id(&self) -> TaskId {
        self.control.task_id
    }

    /// Index of the pinned worker thread running this task.
    #[must_use]
    pub fn worker_id(&self) -> usize {
        self.owner.worker_id
    }

    /// Logical CPU core requested for this worker.
    #[must_use]
    pub fn requested_core(&self) -> CoreId {
        self.owner.requested_core
    }

    /// Total workers configured in this per-core executor.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.directory.worker_count
    }

    /// Returns `true` if cancellation has been requested for this task.
    #[must_use]
    pub fn is_cancel_requested(&self) -> bool {
        self.control.is_cancel_requested()
    }

    /// Returns the cancellation reason if cancellation was requested.
    #[must_use]
    pub fn cancel_reason(&self) -> Option<CancelReason> {
        self.control.cancel_reason()
    }

    /// Structured cancellation checkpoint; returns `Err(reason)` if cancelled.
    pub fn checkpoint(&self) -> Result<(), CancelReason> {
        if let Some(reason) = self.control.cancel_reason() {
            self.control.acknowledged.store(true, Ordering::Release);
            Err(reason)
        } else {
            Ok(())
        }
    }

    /// Reserve a tracked linear obligation bound to this worker.
    #[must_use]
    pub fn reserve_obligation(&self, label: &'static str) -> PerCoreObligation {
        self.owner
            .outstanding_obligations
            .fetch_add(1, Ordering::AcqRel);
        PerCoreObligation {
            owner: Arc::clone(&self.owner),
            label,
            resolved: false,
        }
    }

    /// Spawn a child task directly onto the CURRENT worker's thread-local queue
    /// with **zero** mutex acquisitions.
    ///
    /// `f` runs in this call: if it panics, the calling task panics.
    pub fn spawn_local<F, Fut, T>(&self, f: F) -> Result<PerCoreTaskHandle<T>, PerCoreSpawnError>
    where
        F: FnOnce(Self) -> Fut,
        Fut: Future<Output = T> + 'static,
        T: Send + 'static,
    {
        if self.owner.shutdown_mode.load(Ordering::Acquire) != SHUTDOWN_NONE {
            return Err(PerCoreSpawnError::Shutdown);
        }
        let on_this_worker = CURRENT_LOCAL_QUEUES.with(|tls| {
            tls.borrow()
                .as_ref()
                .is_some_and(|queues| Arc::ptr_eq(&queues.shared, &self.owner))
        });
        if !on_this_worker {
            return Err(PerCoreSpawnError::InvalidWorker {
                worker_id: self.owner.worker_id,
                worker_count: self.directory.worker_count,
            });
        }
        let (handle, end) = new_task(&self.owner);
        let future = f(Self {
            control: Arc::clone(&end.control),
            owner: Arc::clone(&self.owner),
            directory: Arc::clone(&self.directory),
        });
        let task = TaskFuture::boxed(future, end);
        self.owner.observe(handle.task_id, TaskEvent::Spawn);
        with_queues(|queues| {
            queues
                .local_spawns
                .push((Arc::clone(&handle.control), task));
        });
        self.owner
            .local_lock_free_spawns
            .fetch_add(1, Ordering::Relaxed);
        Ok(handle)
    }

    /// Spawn a task onto another worker via that worker's bounded remote-spawn
    /// inbox.
    pub fn spawn_on<F, Fut, T>(
        &self,
        target_worker: usize,
        f: F,
    ) -> Result<PerCoreTaskHandle<T>, PerCoreSpawnError>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + 'static,
        T: Send + 'static,
    {
        spawn_remote_on_directory(&self.directory, target_worker, f)
    }

    /// Obtain a lightweight cloneable [`PerCoreHandle`] to this executor.
    #[must_use]
    pub fn executor_handle(&self) -> PerCoreHandle {
        PerCoreHandle {
            directory: Arc::clone(&self.directory),
        }
    }
}

/// Cloneable handle for submitting spawns and inspecting lock traces on a
/// [`PerCoreExecutor`].
#[derive(Clone)]
pub struct PerCoreHandle {
    directory: Arc<ExecutorDirectory>,
}

impl PerCoreHandle {
    /// Number of per-core workers managed by the executor.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.directory.worker_count
    }

    /// Spawn a task onto `worker_id` through that worker's bounded remote-spawn
    /// inbox. If `f` panics on the worker, the task ends as
    /// [`Outcome::Panicked`].
    pub fn spawn_on<F, Fut, T>(
        &self,
        worker_id: usize,
        f: F,
    ) -> Result<PerCoreTaskHandle<T>, PerCoreSpawnError>
    where
        F: FnOnce(PerCoreCx) -> Fut + Send + 'static,
        Fut: Future<Output = T> + 'static,
        T: Send + 'static,
    {
        spawn_remote_on_directory(&self.directory, worker_id, f)
    }

    /// Snapshot separate hot-path spawn and wake lock traces.
    #[must_use]
    pub fn lock_traces(&self) -> PerCoreLockTraces {
        self.directory.lock_traces()
    }

    /// Task events recorded so far. `None` unless
    /// [`PerCoreBuilder::capture_schedules`] was set.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn schedule_capture_snapshot(&self) -> Option<crate::trace::ScheduleCaptureSnapshot> {
        let capture = self.directory.workers.first()?.capture.as_ref()?;
        Some(capture.snapshot())
    }

    /// Current total outstanding obligations across all workers.
    #[must_use]
    pub fn outstanding_obligations(&self) -> usize {
        self.directory
            .workers
            .iter()
            .map(|w| w.outstanding_obligations.load(Ordering::Acquire))
            .sum()
    }
}

/// The two ends of a new task: its handle, and where it publishes its outcome.
fn new_task<T>(owner: &Arc<WorkerShared>) -> (PerCoreTaskHandle<T>, TaskEnd<T>) {
    let task_id = owner.allocate_task_id();
    let control = Arc::new(PerCoreTaskControl::new(task_id));
    let slot = Arc::new(TaskOutcomeSlot::new());
    let end = TaskEnd {
        control: Arc::clone(&control),
        owner: Arc::clone(owner),
        slot: Arc::clone(&slot),
    };
    let handle = PerCoreTaskHandle {
        task_id,
        worker_id: owner.worker_id,
        control,
        owner: Arc::clone(owner),
        slot,
    };
    (handle, end)
}

fn spawn_remote_on_directory<F, Fut, T>(
    directory: &Arc<ExecutorDirectory>,
    target_worker: usize,
    f: F,
) -> Result<PerCoreTaskHandle<T>, PerCoreSpawnError>
where
    F: FnOnce(PerCoreCx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + 'static,
    T: Send + 'static,
{
    let Some(owner) = directory.worker(target_worker) else {
        return Err(PerCoreSpawnError::InvalidWorker {
            worker_id: target_worker,
            worker_count: directory.worker_count,
        });
    };
    let (handle, end) = new_task(owner);
    let factory: RemoteSpawnFactory = Box::new(move |cx| match contain(move || f(cx)) {
        Ok(future) => Some(TaskFuture::boxed(future, end)),
        Err(panic) => {
            end.publish(Outcome::Panicked(panic));
            None
        }
    });
    owner.enqueue_remote_spawn(RemoteSpawnEntry {
        control: Arc::clone(&handle.control),
        factory,
    })?;
    Ok(handle)
}

/// Where a task publishes its outcome, whichever way it ends.
struct TaskEnd<T> {
    control: Arc<PerCoreTaskControl>,
    owner: Arc<WorkerShared>,
    slot: Arc<TaskOutcomeSlot<T>>,
}

impl<T> TaskEnd<T> {
    /// An accepted cancel request goes before a value, a panic before both.
    fn publish(&self, mut outcome: Outcome<T, ()>) {
        if let Some(reason) = self.control.finish()
            && !matches!(outcome, Outcome::Panicked(_))
        {
            discard(std::mem::replace(&mut outcome, Outcome::Cancelled(reason)));
        }
        let counter = match &outcome {
            Outcome::Ok(_) | Outcome::Err(()) => &self.owner.tasks_completed,
            Outcome::Cancelled(_) => &self.owner.tasks_cancelled,
            Outcome::Panicked(_) => &self.owner.tasks_panicked,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.owner.observe_acknowledgement(&self.control);
        self.owner.observe(
            self.control.task_id,
            TaskEvent::Complete(outcome.severity()),
        );
        self.slot.complete(outcome);
    }
}

/// One spawned future, without its output type.
trait PerCoreTask {
    /// Polls once. `Ready`: the outcome is published and the future is gone.
    /// Never unwinds.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}

struct TaskFuture<Fut: Future> {
    future: Option<Pin<Box<Fut>>>,
    started: bool,
    end: TaskEnd<Fut::Output>,
}

impl<Fut: Future + 'static> TaskFuture<Fut> {
    fn boxed(future: Fut, end: TaskEnd<Fut::Output>) -> Box<dyn PerCoreTask> {
        Box::new(Self {
            future: Some(Box::pin(future)),
            started: false,
            end,
        })
    }
}

impl<Fut: Future> PerCoreTask for TaskFuture<Fut> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(future) = self.future.as_mut() else {
            return Poll::Ready(());
        };
        // A task that was cancelled before its first poll never runs.
        let cancelled_before = if self.started {
            None
        } else {
            self.end.control.cancel_reason()
        };
        self.started = true;
        let mut outcome = match cancelled_before {
            Some(reason) => Outcome::Cancelled(reason),
            None => match contain(|| future.as_mut().poll(cx)) {
                Ok(Poll::Pending) => return Poll::Pending,
                Ok(Poll::Ready(value)) => Outcome::Ok(value),
                Err(panic) => Outcome::Panicked(panic),
            },
        };
        // The future goes first: what it held is released before the join ends.
        let future = self.future.take();
        if let Err(panic) = contain(move || drop(future))
            && !matches!(outcome, Outcome::Panicked(_))
        {
            discard(std::mem::replace(&mut outcome, Outcome::Panicked(panic)));
        }
        self.end.publish(outcome);
        Poll::Ready(())
    }
}

// ---------------------------------------------------------------------------
// Thread-local task arena and worker loop
// ---------------------------------------------------------------------------

struct LocalTaskSlot {
    control: Arc<PerCoreTaskControl>,
    waker: Waker,
    task: Box<dyn PerCoreTask>,
}

/// Drops entries at the front whose task has moved to the other lane or has
/// ended. Returns whether a valid one is left.
fn skip_stale(
    queue: &mut VecDeque<TaskId>,
    lane: u8,
    tasks: &BTreeMap<TaskId, LocalTaskSlot>,
) -> bool {
    while let Some(task_id) = queue.front() {
        let valid = tasks
            .get(task_id)
            .is_some_and(|slot| slot.control.lane.load(Ordering::Relaxed) == lane);
        if valid {
            return true;
        }
        queue.pop_front();
    }
    false
}

struct WorkerRuntime {
    shared: Arc<WorkerShared>,
    directory: Arc<ExecutorDirectory>,
    tasks: BTreeMap<TaskId, LocalTaskSlot>,
    /// Cancel dispatches since the last ready dispatch, while a ready task
    /// waited.
    cancel_streak: u64,
    /// Shutdown cancels every task, also one that is admitted from now on.
    cancel_all: bool,
}

impl WorkerRuntime {
    fn new(shared: Arc<WorkerShared>, directory: Arc<ExecutorDirectory>) -> Self {
        Self {
            shared,
            directory,
            tasks: BTreeMap::new(),
            cancel_streak: 0,
            cancel_all: false,
        }
    }

    fn admit(&mut self, control: Arc<PerCoreTaskControl>, task: Box<dyn PerCoreTask>) {
        self.shared.tasks_admitted.fetch_add(1, Ordering::Relaxed);
        if self.cancel_all {
            control.request_cancel(&self.shared, CancelReason::shutdown());
        }
        with_queues(|queues| queues.enqueue(&control));
        let waker = Waker::from(Arc::new(PerCoreWaker {
            control: Arc::clone(&control),
            owner: Arc::clone(&self.shared),
        }));
        self.tasks.insert(
            control.task_id,
            LocalTaskSlot {
                control,
                waker,
                task,
            },
        );
    }

    /// Queues a task that another thread woke, unless a poll that began after
    /// that wake has already served it.
    fn enqueue_woken(control: &PerCoreTaskControl) {
        if control.wake_pending.load(Ordering::Acquire) {
            with_queues(|queues| queues.enqueue(control));
        }
    }

    fn drain_remote_inboxes(&mut self) {
        // 1. Drain bounded remote-spawn inbox (single short per-worker lock).
        let spawns: Vec<_> = lock(&self.shared.remote_spawns).drain(..).collect();
        for entry in spawns {
            let cx = PerCoreCx {
                control: Arc::clone(&entry.control),
                owner: Arc::clone(&self.shared),
                directory: Arc::clone(&self.directory),
            };
            match (entry.factory)(cx) {
                Some(task) => self.admit(entry.control, task),
                None => {
                    self.shared.tasks_admitted.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // 2. Drain bounded remote-wake handoff ring. A task that is not here
        // yet was cancelled before its admission, which looks at that itself.
        let wakes: Vec<_> = lock(&self.shared.remote_wakes).drain(..).collect();
        for task_id in wakes {
            if let Some(slot) = self.tasks.get(&task_id) {
                Self::enqueue_woken(&slot.control);
            }
        }

        // 3. Overflow recovery scan (only when bounded ring saturated).
        if self.shared.has_overflow_wakes.swap(false, Ordering::AcqRel) {
            for slot in self.tasks.values() {
                if slot.control.overflow_woken.swap(false, Ordering::AcqRel) {
                    Self::enqueue_woken(&slot.control);
                }
            }
        }
    }

    fn drain_local_spawns(&mut self) {
        let spawns = with_queues(|queues| std::mem::take(&mut queues.local_spawns));
        for (control, task) in spawns {
            self.admit(control, task);
        }
    }

    fn cancel_all_tasks(&mut self) {
        self.cancel_all = true;
        for slot in self.tasks.values() {
            if slot
                .control
                .request_cancel(&self.shared, CancelReason::shutdown())
            {
                slot.control.wake_pending.swap(true, Ordering::AcqRel);
                with_queues(|queues| queues.enqueue(&slot.control));
            }
        }
    }

    /// Takes the next runnable task: from the cancel lane, but a waiting ready
    /// task goes first after [`CANCEL_STREAK_LIMIT`] cancel dispatches.
    fn next_task(&mut self) -> Option<LocalTaskSlot> {
        let task_id = with_queues(|queues| {
            let ready_waits = skip_stale(&mut queues.ready, LANE_READY, &self.tasks);
            let cancel_waits = skip_stale(&mut queues.cancel, LANE_CANCEL, &self.tasks);
            if ready_waits && (!cancel_waits || self.cancel_streak >= CANCEL_STREAK_LIMIT) {
                self.shared
                    .longest_ready_wait
                    .fetch_max(self.cancel_streak, Ordering::Relaxed);
                self.shared.ready_dispatches.fetch_add(1, Ordering::Relaxed);
                self.cancel_streak = 0;
                return queues.ready.pop_front();
            }
            let task_id = queues.cancel.pop_front()?;
            self.shared
                .cancel_dispatches
                .fetch_add(1, Ordering::Relaxed);
            self.cancel_streak = if ready_waits {
                self.cancel_streak + 1
            } else {
                0
            };
            Some(task_id)
        })?;
        let slot = self.tasks.remove(&task_id)?;
        slot.control.lane.store(LANE_NONE, Ordering::Relaxed);
        // Before the poll: a wake from here on asks for another one.
        slot.control.wake_pending.swap(false, Ordering::AcqRel);
        Some(slot)
    }

    /// Polls the next runnable task once. `false`: there is none.
    fn run_next(&mut self) -> bool {
        let Some(mut slot) = self.next_task() else {
            return false;
        };
        let task_id = slot.control.task_id;
        self.shared.observe(task_id, TaskEvent::Dispatch);
        let mut cx = Context::from_waker(&slot.waker);
        if slot.task.poll(&mut cx).is_ready() {
            // Without a handle, the outcome and its value end here.
            discard(slot);
        } else {
            self.shared.observe(task_id, TaskEvent::Yield);
            self.shared.observe_acknowledgement(&slot.control);
            self.tasks.insert(task_id, slot);
        }
        true
    }

    /// Makes this thread the worker until the guard is dropped.
    fn enter(&self) -> StopGuard {
        CURRENT_LOCAL_QUEUES.with(|tls| {
            *tls.borrow_mut() = Some(LocalWorkerQueues {
                shared: Arc::clone(&self.shared),
                ready: VecDeque::new(),
                cancel: VecDeque::new(),
                local_spawns: Vec::new(),
            });
        });
        StopGuard(Arc::clone(&self.shared))
    }

    fn run_loop(mut self) {
        let _stopped = self.enter();
        loop {
            self.drain_remote_inboxes();
            self.drain_local_spawns();

            let mode = self.shared.shutdown_mode.load(Ordering::Acquire);
            if mode == SHUTDOWN_CANCEL && !self.cancel_all {
                self.cancel_all_tasks();
            }

            if self.run_next() {
                continue;
            }

            // No local runnable work right now.
            if mode != SHUTDOWN_NONE && self.tasks.is_empty() {
                // One final check: a spawn may have been accepted just before
                // the shutdown request.
                self.drain_remote_inboxes();
                self.drain_local_spawns();
                if self.tasks.is_empty() {
                    break;
                }
                continue;
            }

            self.shared.park_until_notified(Duration::from_millis(2));
        }
    }
}

/// Marks the worker as stopped on every way out of its loop.
struct StopGuard(Arc<WorkerShared>);

impl Drop for StopGuard {
    fn drop(&mut self) {
        let queues = CURRENT_LOCAL_QUEUES.with(|tls| tls.borrow_mut().take());
        self.0
            .shutdown_mode
            .store(SHUTDOWN_STOPPED, Ordering::Release);
        self.0.give_up_joins();
        drop(queues);
    }
}

/// Asks the workers to stop and waits for them until `timeout` has passed.
/// Returns for each worker whether it missed that bound. Its thread then runs
/// on by itself and joins on its unfinished tasks end.
fn stop_workers(
    directory: &ExecutorDirectory,
    threads: &mut [Option<JoinHandle<()>>],
    mode: u8,
    timeout: Duration,
) -> Vec<bool> {
    for worker in &directory.workers {
        worker.shutdown_mode.fetch_max(mode, Ordering::AcqRel);
        worker.unpark();
    }
    let deadline = Instant::now().checked_add(timeout);
    let mut missed = Vec::with_capacity(threads.len());
    for (worker, thread) in directory.workers.iter().zip(threads) {
        let Some(thread) = thread.take() else {
            missed.push(false);
            continue;
        };
        while !thread.is_finished() {
            let step = Duration::from_millis(1);
            let step = deadline.map_or(step, |deadline| {
                step.min(deadline.saturating_duration_since(Instant::now()))
            });
            if step.is_zero() {
                break;
            }
            thread::sleep(step);
        }
        let late = !thread.is_finished();
        if late {
            worker.give_up_joins();
        }
        // Joins a finished thread. A late one may be exiting by now, so its
        // handle is kept for a later join instead of dropped (GitHub #80).
        crate::runtime::spawn_blocking::reap_spawned_thread(thread);
        missed.push(late);
    }
    missed
}

/// Builder for [`PerCoreExecutor`].
///
/// **Experimental:** not used by the runtime. See the [module](crate::runtime::per_core).
#[derive(Debug, Clone)]
pub struct PerCoreBuilder {
    config: PerCoreConfig,
}

impl PerCoreBuilder {
    /// Create a builder targeting explicit OS core IDs.
    #[must_use]
    pub fn new(placement: CorePlacement) -> Self {
        Self {
            config: PerCoreConfig::new(placement),
        }
    }

    /// Create a builder for `worker_count` workers mapped sequentially to
    /// available cores.
    #[must_use]
    pub fn workers(worker_count: usize) -> Self {
        Self::new(CorePlacement::sequential(worker_count))
    }

    /// Set the OS CPU affinity policy ([`AffinityPolicy::BestEffort`] or [`AffinityPolicy::Strict`]).
    #[must_use]
    pub fn affinity_policy(mut self, policy: AffinityPolicy) -> Self {
        self.config.affinity_policy = policy;
        self
    }

    /// Set the bounded per-worker remote-wake handoff capacity.
    #[must_use]
    pub fn remote_handoff_capacity(mut self, capacity: usize) -> Self {
        self.config.remote_handoff_capacity = capacity;
        self
    }

    /// Set the bounded per-worker remote-spawn inbox capacity.
    #[must_use]
    pub fn remote_spawn_capacity(mut self, capacity: usize) -> Self {
        self.config.remote_spawn_capacity = capacity;
        self
    }

    /// Set the thread name prefix for pinned worker threads.
    #[must_use]
    pub fn thread_name_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.config.thread_name_prefix = prefix.into();
        self
    }

    /// Set an explicit worker stack size.
    #[must_use]
    pub fn thread_stack_size(mut self, bytes: usize) -> Self {
        self.config.thread_stack_size = Some(bytes);
        self
    }

    /// Record the spawn, wake, dispatch, yield, cancellation and completion of
    /// every task and keep the `capacity` newest events. Read them with
    /// [`PerCoreHandle::schedule_capture_snapshot`].
    ///
    /// Off by default. The events are those of
    /// [`RuntimeBuilder::capture_schedules`](crate::runtime::RuntimeBuilder::capture_schedules),
    /// without the one for the admission of a task from the spawn mailbox. They
    /// all name one region, because this executor has none. Workers share the
    /// lock of the event buffer while this is on.
    #[cfg(feature = "full-runtime")]
    #[must_use]
    pub fn capture_schedules(mut self, capacity: usize) -> Self {
        self.config.capture_schedules = Some(capacity);
        self
    }

    /// Build and start the pinned per-core worker threads.
    pub fn build(self) -> Result<PerCoreExecutor, PerCoreBuildError> {
        PerCoreExecutor::from_config(self.config)
    }
}

/// Opt-in thread-per-core executor with explicit core placement, thread-local
/// runnable queues and bounded handoffs between cores.
///
/// **Experimental:** not used by the runtime. See the [module](crate::runtime::per_core).
pub struct PerCoreExecutor {
    directory: Arc<ExecutorDirectory>,
    placements: Vec<WorkerPlacementReport>,
    threads: Vec<Option<JoinHandle<()>>>,
}

impl PerCoreExecutor {
    /// Create a [`PerCoreBuilder`] with explicit core placement.
    #[must_use]
    pub fn builder(placement: CorePlacement) -> PerCoreBuilder {
        PerCoreBuilder::new(placement)
    }

    /// Construct and start the executor from a [`PerCoreConfig`].
    pub fn from_config(config: PerCoreConfig) -> Result<Self, PerCoreBuildError> {
        if config.placement.cores().is_empty() {
            return Err(PerCoreBuildError::EmptyPlacement);
        }
        if config.remote_handoff_capacity == 0 {
            return Err(PerCoreBuildError::ZeroRemoteHandoffCapacity);
        }
        if config.remote_spawn_capacity == 0 {
            return Err(PerCoreBuildError::ZeroRemoteSpawnCapacity);
        }

        let worker_count = config.placement.worker_count();
        #[cfg(feature = "full-runtime")]
        let capture = config.capture_schedules.map(|capacity| {
            let trace = TraceBufferHandle::new(capacity.max(1));
            Arc::new(ScheduleCaptureRecorder::new(trace, worker_count))
        });
        let workers: Vec<Arc<WorkerShared>> = config
            .placement
            .cores()
            .iter()
            .enumerate()
            .map(|(worker_id, &core_id)| {
                let shared = WorkerShared::new(worker_id, core_id, &config);
                #[cfg(feature = "full-runtime")]
                let shared = WorkerShared {
                    capture: capture.clone(),
                    ..shared
                };
                Arc::new(shared)
            })
            .collect();
        let directory = Arc::new(ExecutorDirectory {
            workers,
            worker_count,
        });

        let mut placements = Vec::with_capacity(worker_count);
        let mut threads: Vec<Option<JoinHandle<()>>> = Vec::with_capacity(worker_count);

        for (worker_id, &core_id) in config.placement.cores().iter().enumerate() {
            let shared = Arc::clone(&directory.workers[worker_id]);
            let dir = Arc::clone(&directory);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<WorkerPlacementReport>(1);
            let mut tb = thread::Builder::new().name(format!(
                "{}-w{worker_id}-c{}",
                config.thread_name_prefix, core_id.0
            ));
            if let Some(stack) = config.thread_stack_size {
                tb = tb.stack_size(stack);
            }
            let handle = match tb.spawn(move || {
                let affinity = os_affinity::pin_current_thread(core_id);
                let report = WorkerPlacementReport {
                    worker_id,
                    requested_core: core_id,
                    affinity,
                    thread_id: thread::current().id(),
                };
                let _ = ready_tx.send(report);
                WorkerRuntime::new(shared, dir).run_loop();
            }) {
                Ok(h) => h,
                Err(err) => {
                    stop_workers(&directory, &mut threads, SHUTDOWN_CANCEL, DROP_TIMEOUT);
                    return Err(PerCoreBuildError::ThreadSpawnFailed {
                        worker_id,
                        detail: err.to_string(),
                    });
                }
            };
            threads.push(Some(handle));

            let report = match ready_rx.recv() {
                Ok(report) => report,
                Err(_) => {
                    stop_workers(&directory, &mut threads, SHUTDOWN_CANCEL, DROP_TIMEOUT);
                    return Err(PerCoreBuildError::ThreadSpawnFailed {
                        worker_id,
                        detail: "worker thread terminated before reporting placement".to_owned(),
                    });
                }
            };

            if config.affinity_policy == AffinityPolicy::Strict {
                match report.affinity {
                    AffinityOutcome::Pinned { .. } => {}
                    AffinityOutcome::Rejected { core_id, os_error } => {
                        stop_workers(&directory, &mut threads, SHUTDOWN_CANCEL, DROP_TIMEOUT);
                        return Err(PerCoreBuildError::AffinityFailed {
                            worker_id,
                            core_id,
                            os_error,
                        });
                    }
                    AffinityOutcome::Unsupported { core_id } => {
                        stop_workers(&directory, &mut threads, SHUTDOWN_CANCEL, DROP_TIMEOUT);
                        return Err(PerCoreBuildError::AffinityUnsupported { worker_id, core_id });
                    }
                }
            }
            placements.push(report);
        }

        Ok(Self {
            directory,
            placements,
            threads,
        })
    }

    /// Number of configured per-core workers.
    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.directory.worker_count
    }

    /// Observed placement and affinity outcome for every worker.
    #[must_use]
    pub fn placement_reports(&self) -> &[WorkerPlacementReport] {
        &self.placements
    }

    /// Obtain a cloneable handle to submit work and inspect lock traces.
    #[must_use]
    pub fn handle(&self) -> PerCoreHandle {
        PerCoreHandle {
            directory: Arc::clone(&self.directory),
        }
    }

    /// Spawn a task onto `worker_id` through that worker's bounded remote-spawn
    /// inbox. If `f` panics on the worker, the task ends as
    /// [`Outcome::Panicked`].
    pub fn spawn_on<F, Fut, T>(
        &self,
        worker_id: usize,
        f: F,
    ) -> Result<PerCoreTaskHandle<T>, PerCoreSpawnError>
    where
        F: FnOnce(PerCoreCx) -> Fut + Send + 'static,
        Fut: Future<Output = T> + 'static,
        T: Send + 'static,
    {
        spawn_remote_on_directory(&self.directory, worker_id, f)
    }

    /// Snapshot separate hot-path spawn and wake lock traces.
    #[must_use]
    pub fn lock_traces(&self) -> PerCoreLockTraces {
        self.directory.lock_traces()
    }

    /// Drain all admitted work and stop all workers. Returns at the latest when
    /// `timeout` has passed, with [`PerCoreShutdownOutcome::TimedOut`] if a
    /// worker was still running then.
    pub fn shutdown(mut self, timeout: Duration) -> PerCoreShutdownReport {
        self.shutdown_internal(SHUTDOWN_DRAIN, timeout)
    }

    /// Request cancellation on all remaining tasks, drain them and stop all
    /// workers, within the same bound as [`Self::shutdown`].
    pub fn shutdown_with_cancel(mut self, timeout: Duration) -> PerCoreShutdownReport {
        self.shutdown_internal(SHUTDOWN_CANCEL, timeout)
    }

    fn shutdown_internal(&mut self, mode: u8, timeout: Duration) -> PerCoreShutdownReport {
        let missed = stop_workers(&self.directory, &mut self.threads, mode, timeout);
        let workers: Vec<WorkerShutdownReport> = self
            .directory
            .workers
            .iter()
            .zip(self.placements.iter())
            .zip(&missed)
            .map(|((w, placement), &late)| WorkerShutdownReport {
                placement: placement.clone(),
                missed_shutdown_bound: late,
                tasks_admitted: w.tasks_admitted.load(Ordering::Relaxed),
                tasks_completed: w.tasks_completed.load(Ordering::Relaxed),
                tasks_cancelled: w.tasks_cancelled.load(Ordering::Relaxed),
                tasks_panicked: w.tasks_panicked.load(Ordering::Relaxed),
                ready_dispatches: w.ready_dispatches.load(Ordering::Relaxed),
                cancel_dispatches: w.cancel_dispatches.load(Ordering::Relaxed),
                longest_ready_wait: w.longest_ready_wait.load(Ordering::Relaxed),
                outstanding_obligations: w.outstanding_obligations.load(Ordering::Acquire),
                leaked_obligations: w.leaked_obligations.load(Ordering::Acquire),
                local_wakes: w.local_lock_free_wakes.load(Ordering::Relaxed),
                remote_wakes_received: w.remote_handoff_wakes.load(Ordering::Relaxed),
                remote_wake_full_events: w.remote_wake_full_events.load(Ordering::Relaxed),
            })
            .collect();
        let total_outstanding_obligations = workers.iter().map(|w| w.outstanding_obligations).sum();
        let total_leaked_obligations = workers.iter().map(|w| w.leaked_obligations).sum();
        let outcome = if missed.contains(&true) {
            PerCoreShutdownOutcome::TimedOut
        } else if mode == SHUTDOWN_CANCEL {
            PerCoreShutdownOutcome::CancelledDrain
        } else {
            PerCoreShutdownOutcome::Quiescent
        };

        PerCoreShutdownReport {
            outcome,
            workers,
            total_outstanding_obligations,
            total_leaked_obligations,
            lock_traces: self.directory.lock_traces(),
        }
    }
}

impl Drop for PerCoreExecutor {
    /// Cancels what is left and waits for at most two seconds. After a shutdown
    /// only a worker that missed its bound is left: it is not waited for, but
    /// cancels its tasks when the running one yields.
    fn drop(&mut self) {
        stop_workers(
            &self.directory,
            &mut self.threads,
            SHUTDOWN_CANCEL,
            DROP_TIMEOUT,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Worker 0 of `worker_count` without a thread: the test polls for it.
    fn worker(worker_count: usize) -> WorkerRuntime {
        let config = PerCoreConfig::new(CorePlacement::sequential(worker_count));
        let workers = (0..worker_count)
            .map(|id| Arc::new(WorkerShared::new(id, CoreId(id), &config)))
            .collect();
        let directory = Arc::new(ExecutorDirectory {
            workers,
            worker_count,
        });
        WorkerRuntime::new(Arc::clone(&directory.workers[0]), directory)
    }

    /// Admits a task that counts its polls and never ends by itself.
    fn admit_parked(worker: &mut WorkerRuntime) -> (PerCoreTaskHandle<()>, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        let task_polls = Arc::clone(&polls);
        let (handle, end) = new_task(&worker.shared);
        let future = std::future::poll_fn(move |_| {
            task_polls.fetch_add(1, Ordering::Relaxed);
            Poll::Pending
        });
        worker.admit(Arc::clone(&handle.control), TaskFuture::boxed(future, end));
        (handle, polls)
    }

    #[test]
    fn task_ids_stay_unique_when_the_index_wraps() {
        const WRAP: u64 = 1 << 32;
        let worker = worker(2);
        let mut ids = std::collections::BTreeSet::new();
        for shared in &worker.directory.workers {
            for start in [1, WRAP - 2, 2 * WRAP - 1] {
                shared.next_task_seq.store(start, Ordering::Relaxed);
                for _ in 0..4 {
                    assert!(ids.insert(shared.allocate_task_id()));
                }
            }
        }
        assert_eq!(ids.len(), 24);
    }

    /// Detaching a thread that is exiting can crash in glibc (GitHub #80).
    #[test]
    fn a_worker_that_misses_its_bound_is_kept_and_joined_later() {
        use crate::runtime::spawn_blocking::{parked_thread, reap_threads};

        let executor = PerCoreBuilder::workers(1).build().unwrap();
        let worker = executor.placement_reports()[0].thread_id;
        let (running, runs) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let _task = executor
            .spawn_on(0, move |_| async move {
                running.send(()).unwrap();
                let _ = released.recv();
            })
            .unwrap();
        runs.recv().unwrap();
        let report = executor.shutdown(Duration::from_millis(10));
        assert_eq!(report.outcome, PerCoreShutdownOutcome::TimedOut);
        assert_eq!(parked_thread(worker), Some(false), "its handle is gone");

        drop(release);
        let patience = Instant::now() + Duration::from_secs(10);
        while parked_thread(worker) == Some(false) {
            assert!(Instant::now() < patience, "the worker does not end");
            thread::sleep(Duration::from_millis(1));
        }
        reap_threads([]);
        assert_eq!(parked_thread(worker), None);
    }

    #[test]
    fn a_task_admitted_after_the_cancel_broadcast_is_cancelled() {
        let mut worker = worker(1);
        let _guard = worker.enter();
        worker.cancel_all_tasks();
        let (handle, polls) = admit_parked(&mut worker);
        assert!(worker.run_next());
        assert!(worker.tasks.is_empty());
        assert_eq!(polls.load(Ordering::Relaxed), 0);
        assert!(matches!(handle.join_blocking(), Outcome::Cancelled(_)));
    }

    #[test]
    fn a_cancel_request_moves_a_ready_task_and_is_dispatched_once() {
        let mut worker = worker(1);
        let _guard = worker.enter();
        let (handle, polls) = admit_parked(&mut worker);
        assert!(worker.run_next());
        assert!(!worker.run_next(), "polled without a wake");

        assert_eq!(
            worker.shared.wake(&handle.control, false),
            PerCoreWakeOutcome::LocalFastPath
        );
        assert_eq!(
            worker.shared.wake(&handle.control, false),
            PerCoreWakeOutcome::Coalesced
        );
        assert_eq!(
            handle.cancel(CancelReason::user("stop")),
            PerCoreWakeOutcome::LocalFastPath
        );
        assert!(worker.run_next());
        assert!(!worker.run_next(), "the entry in the ready lane is stale");
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        assert_eq!(worker.shared.ready_dispatches.load(Ordering::Relaxed), 1);
        assert_eq!(worker.shared.cancel_dispatches.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_handed_over_wake_that_a_poll_has_served_is_skipped() {
        let mut worker = worker(1);
        let _guard = worker.enter();
        let (handle, polls) = admit_parked(&mut worker);
        assert!(worker.run_next());

        let (owner, control) = (Arc::clone(&worker.shared), Arc::clone(&handle.control));
        let remote = thread::spawn(move || owner.wake(&control, false));
        assert_eq!(remote.join().unwrap(), PerCoreWakeOutcome::RemoteEnqueued);
        // This poll begins after the wake, so it has served it.
        let _ = handle.cancel(CancelReason::user("stop"));
        assert!(worker.run_next());
        worker.drain_remote_inboxes();
        assert!(!worker.run_next(), "the wake was served twice");
        assert_eq!(polls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_wake_that_overflows_the_ring_is_found_by_the_scan() {
        let mut worker = worker(1);
        let _guard = worker.enter();
        let tasks: Vec<_> = (0..=PerCoreConfig::DEFAULT_REMOTE_HANDOFF_CAPACITY)
            .map(|_| admit_parked(&mut worker))
            .collect();
        while worker.run_next() {}

        let owner = Arc::clone(&worker.shared);
        let controls: Vec<_> = tasks
            .iter()
            .map(|(handle, _)| Arc::clone(&handle.control))
            .collect();
        let last = thread::spawn(move || {
            // Every one is woken; the answer of the last one counts.
            controls
                .iter()
                .fold(None, |_, control| Some(owner.wake(control, false)))
        });
        assert_eq!(last.join().unwrap(), Some(PerCoreWakeOutcome::RemoteFull));
        worker.drain_remote_inboxes();
        while worker.run_next() {}
        for (_, polls) in &tasks {
            assert_eq!(polls.load(Ordering::Relaxed), 2);
        }
    }
}
