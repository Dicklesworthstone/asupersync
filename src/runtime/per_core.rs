//! Experimental: not used by the runtime. Open defects: `asupersync-bi2462.178`.
//!
//! Opt-in thread-per-core executor with explicit core placement, thread-local
//! runnable queues, bounded remote-wake handoffs, and zero global `RuntimeState`
//! mutex acquisitions on spawn and wake hot paths (FrankenOS UCR-03).
//!
//! # Architecture
//!
//! Each worker thread owns:
//! - Its own thread-local task arena (`LocalTaskArena`), local ready queue, and
//!   local cancel lane (polled strictly ahead of ready work, matching
//!   `ThreeLaneScheduler`). Local spawns (`PerCoreCx::spawn_local`) and
//!   same-worker wakes touch **zero** mutexes.
//! - Its own bounded remote-wake handoff ring (`RemoteWakeHandoff`, fixed
//!   capacity `remote_handoff_capacity`) with atomic per-task wake coalescing
//!   and explicit saturation accounting.
//! - Its own bounded remote-spawn inbox (`RemoteSpawnInbox`, fixed capacity
//!   `remote_spawn_capacity`) so external and cross-core spawns never serialize
//!   on a single shared `RuntimeState` mutex.
//! - Explicit OS CPU affinity placement on Linux (`sched_setaffinity` +
//!   `sched_getaffinity` verification) and explicit `Unsupported` reporting on
//!   other targets, governed by [`AffinityPolicy::Strict`] or
//!   [`AffinityPolicy::BestEffort`].

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use crate::types::{CancelReason, Outcome, TaskId};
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
    /// Task already had a pending wake; coalesced atomically without touching any queue.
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
pub struct SpawnLockTrace {
    /// Acquisitions of any single global `RuntimeState` mutex on spawn (always `0`).
    pub global_runtime_mutex_acquisitions: u64,
    /// Spawns admitted directly into the owning worker's thread-local arena/queue (0 locks).
    pub local_lock_free_spawns: u64,
    /// Spawns admitted via a target worker's bounded per-worker remote-spawn inbox.
    pub remote_handoff_spawns: u64,
    /// Spawns rejected because a worker's bounded remote-spawn inbox was full.
    pub remote_spawn_full_rejections: u64,
    /// Per-worker bounded remote-spawn inbox lock acquisitions (one counter per worker).
    pub per_worker_spawn_inbox_locks: Vec<u64>,
}

/// Separate hot-path lock trace for task wake and cancellation-wake operations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WakeLockTrace {
    /// Acquisitions of any single global `RuntimeState` mutex on wake (always `0`).
    pub global_runtime_mutex_acquisitions: u64,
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
    /// Per-worker bounded remote-wake handoff lock acquisitions (one counter per worker).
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
    TimedOut,
}

/// Per-worker summary emitted on executor shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerShutdownReport {
    /// Worker placement and OS thread identity.
    pub placement: WorkerPlacementReport,
    /// Total tasks admitted on this worker (local + remote).
    pub tasks_admitted: u64,
    /// Tasks that completed with [`Outcome::Ok`] or [`Outcome::Err`].
    pub tasks_completed: u64,
    /// Tasks that terminated with [`Outcome::Cancelled`].
    pub tasks_cancelled: u64,
    /// Tasks that terminated with [`Outcome::Panicked`].
    pub tasks_panicked: u64,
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

type BoxedPerCoreFuture = Pin<Box<dyn Future<Output = ()> + 'static>>;
type RemoteSpawnFactory = Box<dyn FnOnce(PerCoreCx) -> BoxedPerCoreFuture + Send + 'static>;

/// Per-task shared control block (lightweight atomics only; no global state).
struct PerCoreTaskControl {
    task_id: TaskId,
    owner_worker: usize,
    /// Coalescing bit: true while this task is already scheduled or queued.
    wake_queued: AtomicBool,
    /// Overflow safety bit: set when a remote wake finds the bounded ring full,
    /// guaranteeing zero lost wakes without unbounded allocation.
    overflow_woken: AtomicBool,
    /// Cancellation state: 0 = running, 1 = cancel requested, 2 = terminal.
    lifecycle: AtomicU8,
    cancel_reason: Mutex<Option<CancelReason>>,
}

const TASK_RUNNING: u8 = 0;
const TASK_CANCELLING: u8 = 1;
const TASK_TERMINAL: u8 = 2;

impl PerCoreTaskControl {
    fn new(task_id: TaskId, owner_worker: usize) -> Self {
        Self {
            task_id,
            owner_worker,
            wake_queued: AtomicBool::new(true),
            overflow_woken: AtomicBool::new(false),
            lifecycle: AtomicU8::new(TASK_RUNNING),
            cancel_reason: Mutex::new(None),
        }
    }

    fn request_cancel(&self, reason: CancelReason) -> bool {
        let mut guard = self
            .cancel_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.lifecycle.load(Ordering::Acquire) == TASK_TERMINAL {
            return false;
        }
        if guard.is_none() {
            *guard = Some(reason);
        }
        self.lifecycle
            .compare_exchange(
                TASK_RUNNING,
                TASK_CANCELLING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn cancel_reason(&self) -> Option<CancelReason> {
        if self.lifecycle.load(Ordering::Acquire) == TASK_RUNNING {
            return None;
        }
        self.cancel_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn is_cancel_requested(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) == TASK_CANCELLING
    }

    fn mark_terminal(&self) {
        self.lifecycle.store(TASK_TERMINAL, Ordering::Release);
        self.wake_queued.store(false, Ordering::Release);
        self.overflow_woken.store(false, Ordering::Release);
    }
}

struct RemoteWakeEntry {
    task_id: TaskId,
    is_cancel: bool,
}

struct RemoteSpawnEntry {
    task_id: TaskId,
    control: Arc<PerCoreTaskControl>,
    factory: RemoteSpawnFactory,
}

/// Per-worker shared mailbox (owned by one worker; never shared globally across
/// unrelated workers).
struct WorkerShared {
    worker_id: usize,
    requested_core: CoreId,
    remote_handoff_capacity: usize,
    remote_spawn_capacity: usize,
    /// Per-worker monotonic sequence for lock-free TaskId allocation.
    next_task_seq: AtomicU32,
    /// Bounded remote-wake handoff ring for THIS worker only.
    remote_wakes: Mutex<VecDeque<RemoteWakeEntry>>,
    /// Bounded remote-spawn inbox for THIS worker only.
    remote_spawns: Mutex<VecDeque<RemoteSpawnEntry>>,
    /// Atomic indicator that at least one remote wake overflowed the bounded ring.
    has_overflow_wakes: AtomicBool,
    /// Worker shutdown requested flag (0 = active, 1 = drain, 2 = cancel+drain, 3 = stopped).
    shutdown_mode: AtomicU8,
    /// Condvar/mutex pair used ONLY to park/unpark an idle worker.
    park_state: Mutex<bool>,
    park_cv: Condvar,

    // Per-worker lock & execution counters (atomic — zero lock overhead).
    tasks_admitted: AtomicU64,
    tasks_completed: AtomicU64,
    tasks_cancelled: AtomicU64,
    tasks_panicked: AtomicU64,
    outstanding_obligations: AtomicUsize,
    leaked_obligations: AtomicU64,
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
    /// Active task count owned by this worker (admitted - terminal).
    active_tasks: AtomicUsize,
}

const SHUTDOWN_NONE: u8 = 0;
const SHUTDOWN_DRAIN: u8 = 1;
const SHUTDOWN_CANCEL: u8 = 2;
const SHUTDOWN_STOPPED: u8 = 3;

impl WorkerShared {
    fn new(
        worker_id: usize,
        requested_core: CoreId,
        remote_handoff_capacity: usize,
        remote_spawn_capacity: usize,
    ) -> Self {
        Self {
            worker_id,
            requested_core,
            remote_handoff_capacity,
            remote_spawn_capacity,
            next_task_seq: AtomicU32::new(1),
            remote_wakes: Mutex::new(VecDeque::with_capacity(remote_handoff_capacity)),
            remote_spawns: Mutex::new(VecDeque::with_capacity(remote_spawn_capacity)),
            has_overflow_wakes: AtomicBool::new(false),
            shutdown_mode: AtomicU8::new(SHUTDOWN_NONE),
            park_state: Mutex::new(false),
            park_cv: Condvar::new(),
            tasks_admitted: AtomicU64::new(0),
            tasks_completed: AtomicU64::new(0),
            tasks_cancelled: AtomicU64::new(0),
            tasks_panicked: AtomicU64::new(0),
            outstanding_obligations: AtomicUsize::new(0),
            leaked_obligations: AtomicU64::new(0),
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
            active_tasks: AtomicUsize::new(0),
        }
    }

    fn allocate_task_id(&self) -> TaskId {
        let seq = self.next_task_seq.fetch_add(1, Ordering::Relaxed);
        // Encode (worker_id + 1) in generation and per-worker seq in index for
        // collision-free, lock-free TaskId allocation across workers.
        let generation = u32::try_from(self.worker_id.saturating_add(1)).unwrap_or(u32::MAX);
        TaskId(ArenaIndex::new(seq, generation))
    }

    fn unpark(&self) {
        let mut notified = self
            .park_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *notified = true;
        self.park_cv.notify_one();
    }

    fn park_until_notified(&self, max_wait: Duration) {
        let mut notified = self
            .park_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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

    fn enqueue_remote_wake(
        &self,
        control: &PerCoreTaskControl,
        is_cancel: bool,
    ) -> PerCoreWakeOutcome {
        if self.shutdown_mode.load(Ordering::Acquire) == SHUTDOWN_STOPPED {
            return PerCoreWakeOutcome::WorkerShutdown;
        }
        if control.lifecycle.load(Ordering::Acquire) == TASK_TERMINAL {
            return PerCoreWakeOutcome::Coalesced;
        }
        if !is_cancel
            && control
                .wake_queued
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            self.coalesced_wakes.fetch_add(1, Ordering::Relaxed);
            return PerCoreWakeOutcome::Coalesced;
        }
        if is_cancel {
            control.wake_queued.store(true, Ordering::Release);
        }

        self.wake_handoff_locks.fetch_add(1, Ordering::Relaxed);
        let outcome = {
            let mut ring = self
                .remote_wakes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ring.len() >= self.remote_handoff_capacity {
                control.overflow_woken.store(true, Ordering::Release);
                self.has_overflow_wakes.store(true, Ordering::Release);
                self.remote_wake_full_events.fetch_add(1, Ordering::Relaxed);
                PerCoreWakeOutcome::RemoteFull
            } else {
                ring.push_back(RemoteWakeEntry {
                    task_id: control.task_id,
                    is_cancel,
                });
                if is_cancel {
                    self.remote_cancel_handoffs.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.remote_handoff_wakes.fetch_add(1, Ordering::Relaxed);
                }
                PerCoreWakeOutcome::RemoteEnqueued
            }
        };
        self.unpark();
        outcome
    }

    fn enqueue_remote_spawn(&self, entry: RemoteSpawnEntry) -> Result<TaskId, PerCoreSpawnError> {
        if self.shutdown_mode.load(Ordering::Acquire) != SHUTDOWN_NONE {
            return Err(PerCoreSpawnError::Shutdown);
        }
        let task_id = entry.task_id;
        self.spawn_inbox_locks.fetch_add(1, Ordering::Relaxed);
        {
            let mut inbox = self
                .remote_spawns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            inbox.push_back(entry);
        }
        self.remote_handoff_spawns.fetch_add(1, Ordering::Relaxed);
        self.unpark();
        Ok(task_id)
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
        let mut spawn = SpawnLockTrace {
            global_runtime_mutex_acquisitions: 0,
            local_lock_free_spawns: 0,
            remote_handoff_spawns: 0,
            remote_spawn_full_rejections: 0,
            per_worker_spawn_inbox_locks: Vec::with_capacity(self.worker_count),
        };
        let mut wake = WakeLockTrace {
            global_runtime_mutex_acquisitions: 0,
            local_lock_free_wakes: 0,
            coalesced_wakes: 0,
            remote_handoff_wakes: 0,
            remote_cancel_handoffs: 0,
            remote_handoff_full_events: 0,
            per_worker_wake_handoff_locks: Vec::with_capacity(self.worker_count),
        };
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
    worker_id: usize,
    ready: VecDeque<TaskId>,
    cancel: VecDeque<TaskId>,
    pending_local_spawns: Vec<(TaskId, Arc<PerCoreTaskControl>, BoxedPerCoreFuture)>,
}

thread_local! {
    static CURRENT_LOCAL_QUEUES: RefCell<Option<LocalWorkerQueues>> = const { RefCell::new(None) };
}

fn try_push_local_wake(
    owner_worker: usize,
    control: &PerCoreTaskControl,
    is_cancel: bool,
    worker_shared: &WorkerShared,
) -> Option<PerCoreWakeOutcome> {
    CURRENT_LOCAL_QUEUES.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let queues = borrow.as_mut()?;
        if queues.worker_id != owner_worker {
            return None;
        }
        if control.lifecycle.load(Ordering::Acquire) == TASK_TERMINAL {
            return Some(PerCoreWakeOutcome::Coalesced);
        }
        if !is_cancel
            && control
                .wake_queued
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            worker_shared
                .coalesced_wakes
                .fetch_add(1, Ordering::Relaxed);
            return Some(PerCoreWakeOutcome::Coalesced);
        }
        if is_cancel {
            control.wake_queued.store(true, Ordering::Release);
            queues.cancel.push_back(control.task_id);
        } else {
            queues.ready.push_back(control.task_id);
        }
        worker_shared
            .local_lock_free_wakes
            .fetch_add(1, Ordering::Relaxed);
        Some(PerCoreWakeOutcome::LocalFastPath)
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

impl PerCoreWaker {
    fn wake_with_outcome(&self) -> PerCoreWakeOutcome {
        let is_cancel = self.control.is_cancel_requested();
        if let Some(outcome) = try_push_local_wake(
            self.control.owner_worker,
            &self.control,
            is_cancel,
            &self.owner,
        ) {
            return outcome;
        }
        self.owner.enqueue_remote_wake(&self.control, is_cancel)
    }
}

impl Wake for PerCoreWaker {
    #[inline]
    fn wake(self: Arc<Self>) {
        let _ = self.wake_with_outcome();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self.wake_with_outcome();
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
    outcome: Mutex<Option<Outcome<T, ()>>>,
    waiter: Mutex<Option<Waker>>,
    done_cv: Condvar,
}

impl<T> TaskOutcomeSlot<T> {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            waiter: Mutex::new(None),
            done_cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: Outcome<T, ()>) {
        {
            let mut slot = self
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = Some(outcome);
            self.done_cv.notify_all();
        }
        if let Some(waker) = self
            .waiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            waker.wake();
        }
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
    pub fn cancel(&self, reason: CancelReason) -> PerCoreWakeOutcome {
        let _ = self.control.request_cancel(reason);
        if let Some(outcome) = try_push_local_wake(self.worker_id, &self.control, true, &self.owner)
        {
            return outcome;
        }
        self.owner.enqueue_remote_wake(&self.control, true)
    }

    /// Block the calling non-worker thread until the task completes and return
    /// its structured [`Outcome`].
    pub fn join_blocking(self) -> Outcome<T, ()> {
        let mut guard = self
            .slot
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(outcome) = guard.take() {
                return outcome;
            }
            guard = self
                .slot
                .done_cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Poll/await task completion asynchronously from any per-core task.
    pub fn join(self) -> PerCoreJoinFuture<T> {
        PerCoreJoinFuture { slot: self.slot }
    }
}

/// Future returned by [`PerCoreTaskHandle::join`].
pub struct PerCoreJoinFuture<T> {
    slot: Arc<TaskOutcomeSlot<T>>,
}

impl<T> Future for PerCoreJoinFuture<T> {
    type Output = Outcome<T, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        {
            let mut guard = self
                .slot
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(outcome) = guard.take() {
                return Poll::Ready(outcome);
            }
        }
        {
            let mut waiter = self
                .slot
                .waiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *waiter = Some(cx.waker().clone());
        }
        // Re-check after installing waker to prevent lost-wake race.
        let mut guard = self
            .slot
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(outcome) = guard.take() {
            Poll::Ready(outcome)
        } else {
            Poll::Pending
        }
    }
}

/// Execution context supplied to every task running on a [`PerCoreExecutor`] worker.
#[derive(Clone)]
pub struct PerCoreCx {
    task_id: TaskId,
    worker_id: usize,
    requested_core: CoreId,
    control: Arc<PerCoreTaskControl>,
    owner: Arc<WorkerShared>,
    directory: Arc<ExecutorDirectory>,
}

impl PerCoreCx {
    /// Stable [`TaskId`] of the running task.
    #[must_use]
    pub const fn task_id(&self) -> TaskId {
        self.task_id
    }

    /// Index of the pinned worker thread running this task.
    #[must_use]
    pub const fn worker_id(&self) -> usize {
        self.worker_id
    }

    /// Logical CPU core requested for this worker.
    #[must_use]
    pub const fn requested_core(&self) -> CoreId {
        self.requested_core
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
    pub fn spawn_local<F, Fut, T>(&self, f: F) -> Result<PerCoreTaskHandle<T>, PerCoreSpawnError>
    where
        F: FnOnce(Self) -> Fut,
        Fut: Future<Output = T> + 'static,
        T: Send + 'static,
    {
        if self.owner.shutdown_mode.load(Ordering::Acquire) != SHUTDOWN_NONE {
            return Err(PerCoreSpawnError::Shutdown);
        }
        let task_id = self.owner.allocate_task_id();
        let control = Arc::new(PerCoreTaskControl::new(task_id, self.worker_id));
        let slot = Arc::new(TaskOutcomeSlot::new());
        let child_cx = Self {
            task_id,
            worker_id: self.worker_id,
            requested_core: self.requested_core,
            control: Arc::clone(&control),
            owner: Arc::clone(&self.owner),
            directory: Arc::clone(&self.directory),
        };
        let fut = f(child_cx);
        let wrapped = wrap_task_future(
            fut,
            Arc::clone(&control),
            Arc::clone(&self.owner),
            Arc::clone(&slot),
        );

        let pushed_local = CURRENT_LOCAL_QUEUES.with(|tls| {
            let mut borrow = tls.borrow_mut();
            let Some(queues) = borrow.as_mut() else {
                return false;
            };
            if queues.worker_id != self.worker_id {
                return false;
            }
            queues
                .pending_local_spawns
                .push((task_id, Arc::clone(&control), wrapped));
            true
        });

        if !pushed_local {
            return Err(PerCoreSpawnError::InvalidWorker {
                worker_id: self.worker_id,
                worker_count: self.directory.worker_count,
            });
        }
        self.owner
            .local_lock_free_spawns
            .fetch_add(1, Ordering::Relaxed);
        Ok(PerCoreTaskHandle {
            task_id,
            worker_id: self.worker_id,
            control,
            owner: Arc::clone(&self.owner),
            slot,
        })
    }

    /// Spawn a task onto another worker via that worker's bounded remote-spawn
    /// inbox (zero global `RuntimeState` mutex).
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
    /// inbox (zero global `RuntimeState` mutex).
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
    let task_id = owner.allocate_task_id();
    let control = Arc::new(PerCoreTaskControl::new(task_id, target_worker));
    let slot = Arc::new(TaskOutcomeSlot::new());
    let slot_for_task = Arc::clone(&slot);
    let control_for_task = Arc::clone(&control);
    let owner_for_task = Arc::clone(owner);

    let factory: RemoteSpawnFactory = Box::new(move |cx: PerCoreCx| {
        let fut = f(cx);
        wrap_task_future(fut, control_for_task, owner_for_task, slot_for_task)
    });

    owner.enqueue_remote_spawn(RemoteSpawnEntry {
        task_id,
        control: Arc::clone(&control),
        factory,
    })?;

    Ok(PerCoreTaskHandle {
        task_id,
        worker_id: target_worker,
        control,
        owner: Arc::clone(owner),
        slot,
    })
}

fn wrap_task_future<Fut, T>(
    fut: Fut,
    control: Arc<PerCoreTaskControl>,
    owner: Arc<WorkerShared>,
    slot: Arc<TaskOutcomeSlot<T>>,
) -> BoxedPerCoreFuture
where
    Fut: Future<Output = T> + 'static,
    T: Send + 'static,
{
    Box::pin(async move {
        if let Some(reason) = control.cancel_reason() {
            control.mark_terminal();
            owner.tasks_cancelled.fetch_add(1, Ordering::Relaxed);
            slot.complete(Outcome::Cancelled(reason));
            return;
        }
        let polled = CatchUnwindFuture {
            inner: Box::pin(fut),
        }
        .await;
        match polled {
            Ok(value) => {
                if let Some(reason) = control.cancel_reason() {
                    control.mark_terminal();
                    owner.tasks_cancelled.fetch_add(1, Ordering::Relaxed);
                    slot.complete(Outcome::Cancelled(reason));
                } else {
                    control.mark_terminal();
                    owner.tasks_completed.fetch_add(1, Ordering::Relaxed);
                    slot.complete(Outcome::Ok(value));
                }
            }
            Err(payload) => {
                control.mark_terminal();
                owner.tasks_panicked.fetch_add(1, Ordering::Relaxed);
                let msg = panic_payload_message(payload);
                slot.complete(Outcome::Panicked(crate::types::PanicPayload::new(msg)));
            }
        }
    })
}

struct CatchUnwindFuture<T> {
    inner: Pin<Box<dyn Future<Output = T> + 'static>>,
}

impl<T> Future for CatchUnwindFuture<T> {
    type Output = Result<T, Box<dyn Any + Send>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.inner.as_mut().poll(cx)
        })) {
            Ok(Poll::Ready(val)) => Poll::Ready(Ok(val)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

fn panic_payload_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "per-core task panicked".to_owned()
    }
}

// ---------------------------------------------------------------------------
// Thread-local task arena and worker loop
// ---------------------------------------------------------------------------

struct LocalTaskSlot {
    control: Arc<PerCoreTaskControl>,
    waker: Waker,
    future: BoxedPerCoreFuture,
}

struct WorkerRuntime {
    worker_id: usize,
    shared: Arc<WorkerShared>,
    directory: Arc<ExecutorDirectory>,
    tasks: BTreeMap<TaskId, LocalTaskSlot>,
}

impl WorkerRuntime {
    fn new(worker_id: usize, shared: Arc<WorkerShared>, directory: Arc<ExecutorDirectory>) -> Self {
        Self {
            worker_id,
            shared,
            directory,
            tasks: BTreeMap::new(),
        }
    }

    fn admit_task(
        &mut self,
        task_id: TaskId,
        control: Arc<PerCoreTaskControl>,
        future: BoxedPerCoreFuture,
        local_ready: &mut VecDeque<TaskId>,
        local_cancel: &mut VecDeque<TaskId>,
    ) {
        let waker = Waker::from(Arc::new(PerCoreWaker {
            control: Arc::clone(&control),
            owner: Arc::clone(&self.shared),
        }));
        let is_cancel = control.is_cancel_requested();
        self.tasks.insert(
            task_id,
            LocalTaskSlot {
                control,
                waker,
                future,
            },
        );
        self.shared.tasks_admitted.fetch_add(1, Ordering::Relaxed);
        self.shared.active_tasks.fetch_add(1, Ordering::AcqRel);
        if is_cancel {
            local_cancel.push_back(task_id);
        } else {
            local_ready.push_back(task_id);
        }
    }

    fn drain_remote_inboxes(&mut self) {
        // 1. Drain bounded remote-spawn inbox (single short per-worker lock).
        let remote_spawns = {
            let mut inbox = self
                .shared
                .remote_spawns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inbox.is_empty() {
                Vec::new()
            } else {
                inbox.drain(..).collect::<Vec<_>>()
            }
        };
        if !remote_spawns.is_empty() {
            CURRENT_LOCAL_QUEUES.with(|tls| {
                let mut borrow = tls.borrow_mut();
                let queues = borrow.as_mut().expect("worker TLS installed");
                for entry in remote_spawns {
                    let cx = PerCoreCx {
                        task_id: entry.task_id,
                        worker_id: self.worker_id,
                        requested_core: self.shared.requested_core,
                        control: Arc::clone(&entry.control),
                        owner: Arc::clone(&self.shared),
                        directory: Arc::clone(&self.directory),
                    };
                    let future = (entry.factory)(cx);
                    self.admit_task(
                        entry.task_id,
                        entry.control,
                        future,
                        &mut queues.ready,
                        &mut queues.cancel,
                    );
                }
            });
        }

        // 2. Drain bounded remote-wake handoff ring.
        let remote_wakes = {
            let mut ring = self
                .shared
                .remote_wakes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ring.is_empty() {
                Vec::new()
            } else {
                ring.drain(..).collect::<Vec<_>>()
            }
        };
        if !remote_wakes.is_empty() {
            CURRENT_LOCAL_QUEUES.with(|tls| {
                let mut borrow = tls.borrow_mut();
                let queues = borrow.as_mut().expect("worker TLS installed");
                for wake in remote_wakes {
                    if wake.is_cancel {
                        queues.cancel.push_back(wake.task_id);
                    } else {
                        queues.ready.push_back(wake.task_id);
                    }
                }
            });
        }

        // 3. Overflow recovery scan (only when bounded ring saturated).
        if self.shared.has_overflow_wakes.swap(false, Ordering::AcqRel) {
            CURRENT_LOCAL_QUEUES.with(|tls| {
                let mut borrow = tls.borrow_mut();
                let queues = borrow.as_mut().expect("worker TLS installed");
                for (&task_id, slot) in &self.tasks {
                    if slot.control.overflow_woken.swap(false, Ordering::AcqRel) {
                        if slot.control.is_cancel_requested() {
                            queues.cancel.push_back(task_id);
                        } else {
                            queues.ready.push_back(task_id);
                        }
                    }
                }
            });
        }
    }

    fn drain_local_spawns(&mut self) {
        let pending = CURRENT_LOCAL_QUEUES.with(|tls| {
            let mut borrow = tls.borrow_mut();
            let queues = borrow.as_mut().expect("worker TLS installed");
            std::mem::take(&mut queues.pending_local_spawns)
        });
        if pending.is_empty() {
            return;
        }
        CURRENT_LOCAL_QUEUES.with(|tls| {
            let mut borrow = tls.borrow_mut();
            let queues = borrow.as_mut().expect("worker TLS installed");
            for (task_id, control, future) in pending {
                self.admit_task(
                    task_id,
                    control,
                    future,
                    &mut queues.ready,
                    &mut queues.cancel,
                );
            }
        });
    }

    fn cancel_all_remaining_tasks(&mut self) {
        CURRENT_LOCAL_QUEUES.with(|tls| {
            let mut borrow = tls.borrow_mut();
            let queues = borrow.as_mut().expect("worker TLS installed");
            for (&task_id, slot) in &self.tasks {
                let _ = slot.control.request_cancel(CancelReason::shutdown());
                slot.control.wake_queued.store(true, Ordering::Release);
                queues.cancel.push_back(task_id);
            }
        });
    }

    fn pop_next_runnable(&self) -> Option<TaskId> {
        CURRENT_LOCAL_QUEUES.with(|tls| {
            let mut borrow = tls.borrow_mut();
            let queues = borrow.as_mut().expect("worker TLS installed");
            // Cancel lane strictly precedes ready lane.
            queues
                .cancel
                .pop_front()
                .or_else(|| queues.ready.pop_front())
        })
    }

    fn run_loop(mut self) {
        CURRENT_LOCAL_QUEUES.with(|tls| {
            *tls.borrow_mut() = Some(LocalWorkerQueues {
                worker_id: self.worker_id,
                ready: VecDeque::new(),
                cancel: VecDeque::new(),
                pending_local_spawns: Vec::new(),
            });
        });

        let mut cancel_broadcast_done = false;
        loop {
            self.drain_remote_inboxes();
            self.drain_local_spawns();

            let shutdown_mode = self.shared.shutdown_mode.load(Ordering::Acquire);
            if shutdown_mode == SHUTDOWN_CANCEL && !cancel_broadcast_done {
                cancel_broadcast_done = true;
                self.cancel_all_remaining_tasks();
            }

            if let Some(task_id) = self.pop_next_runnable() {
                if let Some(mut slot) = self.tasks.remove(&task_id) {
                    slot.control.wake_queued.store(false, Ordering::Release);
                    let mut cx = Context::from_waker(&slot.waker);
                    let poll = slot.future.as_mut().poll(&mut cx);
                    match poll {
                        Poll::Ready(()) => {
                            self.shared.active_tasks.fetch_sub(1, Ordering::AcqRel);
                        }
                        Poll::Pending => {
                            let cancelled_while_polling = slot.control.is_cancel_requested();
                            self.tasks.insert(task_id, slot);
                            if cancelled_while_polling {
                                CURRENT_LOCAL_QUEUES.with(|tls| {
                                    let mut borrow = tls.borrow_mut();
                                    if let Some(queues) = borrow.as_mut() {
                                        queues.cancel.push_back(task_id);
                                    }
                                });
                            }
                        }
                    }
                    self.drain_local_spawns();
                }
                continue;
            }

            // No local runnable work right now.
            let mode = self.shared.shutdown_mode.load(Ordering::Acquire);
            if mode != SHUTDOWN_NONE && self.tasks.is_empty() {
                // One final check on remote inboxes before exiting.
                self.drain_remote_inboxes();
                self.drain_local_spawns();
                if self.tasks.is_empty() {
                    break;
                }
                continue;
            }

            self.shared.park_until_notified(Duration::from_millis(2));
        }

        // Clean up TLS before thread exits.
        CURRENT_LOCAL_QUEUES.with(|tls| {
            *tls.borrow_mut() = None;
        });
        self.shared
            .shutdown_mode
            .store(SHUTDOWN_STOPPED, Ordering::Release);
    }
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

    /// Build and start the pinned per-core worker threads.
    pub fn build(self) -> Result<PerCoreExecutor, PerCoreBuildError> {
        PerCoreExecutor::from_config(self.config)
    }
}

/// Opt-in thread-per-core executor with explicit core placement, thread-local
/// runnable queues, bounded remote-wake handoffs, and zero global
/// `RuntimeState` mutex acquisitions on spawn and wake paths.
///
/// **Experimental:** not used by the runtime. See the [module](crate::runtime::per_core).
pub struct PerCoreExecutor {
    directory: Arc<ExecutorDirectory>,
    placements: Vec<WorkerPlacementReport>,
    threads: Vec<Option<JoinHandle<()>>>,
    shutdown_completed: bool,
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
        let workers: Vec<Arc<WorkerShared>> = config
            .placement
            .cores()
            .iter()
            .enumerate()
            .map(|(worker_id, &core_id)| {
                Arc::new(WorkerShared::new(
                    worker_id,
                    core_id,
                    config.remote_handoff_capacity,
                    config.remote_spawn_capacity,
                ))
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
                WorkerRuntime::new(worker_id, shared, dir).run_loop();
            }) {
                Ok(h) => h,
                Err(err) => {
                    shutdown_partial_workers(&directory, &mut threads);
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
                    shutdown_partial_workers(&directory, &mut threads);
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
                        shutdown_partial_workers(&directory, &mut threads);
                        return Err(PerCoreBuildError::AffinityFailed {
                            worker_id,
                            core_id,
                            os_error,
                        });
                    }
                    AffinityOutcome::Unsupported { core_id } => {
                        shutdown_partial_workers(&directory, &mut threads);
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
            shutdown_completed: false,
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
    /// inbox (zero global `RuntimeState` mutex).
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

    /// Gracefully drain all admitted work up to `timeout` and stop all workers.
    pub fn shutdown(mut self, timeout: Duration) -> PerCoreShutdownReport {
        self.shutdown_internal(SHUTDOWN_DRAIN, timeout)
    }

    /// Request cancellation on all remaining tasks, drain up to `timeout`, and
    /// stop all workers.
    pub fn shutdown_with_cancel(mut self, timeout: Duration) -> PerCoreShutdownReport {
        self.shutdown_internal(SHUTDOWN_CANCEL, timeout)
    }

    fn shutdown_internal(&mut self, mode: u8, timeout: Duration) -> PerCoreShutdownReport {
        for w in &self.directory.workers {
            w.shutdown_mode.store(mode, Ordering::Release);
            w.unpark();
        }
        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        while Instant::now() < deadline {
            let all_stopped = self
                .directory
                .workers
                .iter()
                .all(|w| w.shutdown_mode.load(Ordering::Acquire) == SHUTDOWN_STOPPED);
            if all_stopped {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }

        for (idx, handle_slot) in self.threads.iter_mut().enumerate() {
            if self.directory.workers[idx]
                .shutdown_mode
                .load(Ordering::Acquire)
                != SHUTDOWN_STOPPED
            {
                timed_out = true;
                // Escalate to cancel if drain timed out so worker threads can join.
                self.directory.workers[idx]
                    .shutdown_mode
                    .store(SHUTDOWN_CANCEL, Ordering::Release);
                self.directory.workers[idx].unpark();
            }
            if let Some(handle) = handle_slot.take() {
                let _ = handle.join();
            }
        }
        self.shutdown_completed = true;

        let workers: Vec<WorkerShutdownReport> = self
            .directory
            .workers
            .iter()
            .zip(self.placements.iter())
            .map(|(w, placement)| WorkerShutdownReport {
                placement: placement.clone(),
                tasks_admitted: w.tasks_admitted.load(Ordering::Relaxed),
                tasks_completed: w.tasks_completed.load(Ordering::Relaxed),
                tasks_cancelled: w.tasks_cancelled.load(Ordering::Relaxed),
                tasks_panicked: w.tasks_panicked.load(Ordering::Relaxed),
                outstanding_obligations: w.outstanding_obligations.load(Ordering::Acquire),
                leaked_obligations: w.leaked_obligations.load(Ordering::Acquire),
                local_wakes: w.local_lock_free_wakes.load(Ordering::Relaxed),
                remote_wakes_received: w.remote_handoff_wakes.load(Ordering::Relaxed),
                remote_wake_full_events: w.remote_wake_full_events.load(Ordering::Relaxed),
            })
            .collect();
        let total_outstanding_obligations = workers.iter().map(|w| w.outstanding_obligations).sum();
        let total_leaked_obligations = workers.iter().map(|w| w.leaked_obligations).sum();
        let outcome = if timed_out {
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
    fn drop(&mut self) {
        if !self.shutdown_completed {
            let _ = self.shutdown_internal(SHUTDOWN_CANCEL, Duration::from_secs(2));
        }
    }
}

fn shutdown_partial_workers(directory: &ExecutorDirectory, threads: &mut [Option<JoinHandle<()>>]) {
    for w in &directory.workers {
        w.shutdown_mode.store(SHUTDOWN_CANCEL, Ordering::Release);
        w.unpark();
    }
    for slot in threads.iter_mut() {
        if let Some(h) = slot.take() {
            let _ = h.join();
        }
    }
}
