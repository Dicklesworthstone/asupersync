//! Global runtime state.
//!
//! The runtime state Σ contains all live entities:
//! - Regions (ownership tree)
//! - Tasks (units of execution)
//! - Obligations (resources to be resolved)
//! - Current time

use super::region_table::RegionCreateError;
use crate::cancel::protocol_state_machines::{
    CancelProtocolValidator, ObligationContext, ObligationEvent, RegionContext, RegionEvent,
    TaskContext, TaskEvent, TransitionResult, ValidationLevel as CancelValidationLevel,
};
use crate::cx::cx::ObservabilityState;
use crate::cx::scope::{CatchUnwind, payload_to_string};
use crate::epoch::EpochId;
use crate::error::{Error, ErrorKind};
use crate::observability::metrics::{MetricsProvider, NoOpMetrics, OutcomeKind};
#[cfg(feature = "full-runtime")]
use crate::observability::swarm_pressure_governor::{
    SwarmPressureGovernor, SwarmPressureGovernorConfig,
};
use crate::observability::{LogCollector, ObservabilityConfig};
use crate::record::{
    AdmissionError, ObligationAbortReason, ObligationKind, ObligationRecord, ObligationResolution,
    ObligationState, RegionLimits, RegionRecord, SourceLocation, TaskRecord,
    finalizer::{FINALIZER_TIME_BUDGET_NANOS, Finalizer, finalizer_budget},
    region::RegionState,
    task::{CheckpointCancelAck, HandleCancelRoute, TaskState},
};
use crate::runtime::config::{
    LeakEscalation, ObligationLeakResponse, RuntimeCapacityHints, TraceStorageProfile,
};
use crate::runtime::io_driver::{IoDriver, IoDriverHandle};
use crate::runtime::reactor::{IoReactorCapabilitySnapshot, Reactor};
use crate::runtime::resource_monitor::{
    DegradationLevel, DegradationStatsSnapshot, MonitorConfig, RegionPriority, ResourceMonitor,
};
use crate::runtime::stored_task::{LocalStoredTask, StoredTask};
use crate::runtime::task_handle::JoinError;
use crate::runtime::{
    BlockingPoolHandle, ObligationAbortInfo, ObligationCommitInfo, ObligationLeakInfo,
    ObligationTable, RegionTable, TaskTable,
};
use crate::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use crate::time::TimerDriverHandle;
use crate::trace::buffer::TerminalCancellationState;
use crate::trace::distributed::{LogicalClockMode, LogicalTime};
use crate::trace::event::{TraceData, TraceEventKind};
use crate::trace::{TraceBufferHandle, TraceEvent};
use crate::tracing_compat::{debug, debug_span, trace};
use crate::types::policy::PolicyAction;
use crate::types::task_context::{
    CancelReportStamp, CancelWakeEffects, CancelWaker, CancellationEffects, CxInner, MAX_MASK_DEPTH,
};
use crate::types::{
    Budget, CancelAttributionConfig, CancelKind, CancelReason, CapabilityBudget,
    CapabilityBudgetRequirements, ObligationId, Outcome, RegionId, Severity, TaskId, Time,
    id::{next_bootstrap_region_id, next_bootstrap_task_id},
};
use crate::util::det_hash::DetHashMap;
use crate::util::{Arena, ArenaIndex, DetEntropy, EntropySource, OsEntropy};
#[cfg(feature = "full-serialization")]
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::backtrace::Backtrace;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

static NEXT_RUNTIME_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
const READ_BIASED_REGION_SNAPSHOT_WRITE_HEAVY_THRESHOLD: usize = 32;

type BoxedAsyncFinalizer = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

fn nanos_saturating_u64(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

fn stamp_logical_time(event: TraceEvent, logical_time: Option<LogicalTime>) -> TraceEvent {
    match logical_time {
        Some(logical_time) => event.with_logical_time(logical_time),
        None => event,
    }
}

/// Runs a legacy state-threaded task future and publishes its classified
/// `TaskHandle` result through the shared non-cancellable terminal boundary.
///
/// The state-threaded API retains its established cancellation-dominant result
/// semantics. The Cx-independent publisher fixes lost panic attribution and
/// bookkeeping without broadening this low-level public API's cancellation
/// contract to match `Cx::spawn`.
async fn run_state_task_to_terminal<F, T>(
    future: F,
    completion_cx: crate::cx::Cx,
    result_tx: crate::runtime::task_handle::TaskResultSender<T>,
) -> Outcome<(), ()>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let result_result = CatchUnwind {
        inner: crate::runtime::task_handle::observe_spawn_completion(
            future,
            completion_cx,
            crate::runtime::task_handle::SpawnCompletionPolicy::CancellationDominant,
        ),
    }
    .await;

    match result_result {
        Ok(observed) => {
            let result = observed.classify();
            crate::runtime::task_handle::publish_terminal_result(result_tx, result);
            Outcome::Ok(())
        }
        Err(payload) => {
            let message = payload_to_string(&payload);
            std::mem::forget(payload);
            let panic_payload = crate::types::outcome::PanicPayload::new(message);
            crate::runtime::task_handle::publish_terminal_result(
                result_tx,
                Err(JoinError::Panicked(panic_payload.clone())),
            );
            Outcome::Panicked(panic_payload)
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
/// Observability counters for the cached draining-region snapshot path.
pub struct ReadBiasedRegionSnapshotStats {
    /// Reads served directly from the cached draining-region count.
    pub cache_hits: u64,
    /// Reads that fell back to the authoritative `RegionTable` scan.
    pub fallback_scans: u64,
    /// Explicit cache invalidations.
    pub invalidations: u64,
    /// Fallback scans triggered after a write-heavy burst.
    pub write_heavy_fallbacks: u64,
    /// Runtime-side cached-count adjustments applied on region transitions.
    pub writer_adjustments: u64,
    /// Total nanoseconds spent applying writer-side cached-count adjustments.
    pub writer_adjustment_ns: u64,
    /// Total nanoseconds spent on authoritative fallback scans.
    pub fallback_scan_ns: u64,
    /// Most recently published cached draining-region count.
    pub cached_draining_regions: usize,
    /// Number of counted-region transitions observed since the last read.
    pub writes_since_last_read: usize,
}

#[derive(Debug)]
struct ReadBiasedDrainingRegionSnapshot {
    enabled: AtomicBool,
    valid: AtomicBool,
    cached_count: AtomicUsize,
    writes_since_last_read: AtomicUsize,
    cache_hits: AtomicU64,
    fallback_scans: AtomicU64,
    #[allow(dead_code)]
    invalidations: AtomicU64,
    write_heavy_fallbacks: AtomicU64,
    writer_adjustments: AtomicU64,
    writer_adjustment_ns: AtomicU64,
    fallback_scan_ns: AtomicU64,
}

impl Default for ReadBiasedDrainingRegionSnapshot {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true), // Enable cache by default for performance
            valid: AtomicBool::new(false),  // Invalid initially until first scan
            cached_count: AtomicUsize::new(0),
            writes_since_last_read: AtomicUsize::new(0),
            cache_hits: AtomicU64::new(0),
            fallback_scans: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            write_heavy_fallbacks: AtomicU64::new(0),
            writer_adjustments: AtomicU64::new(0),
            writer_adjustment_ns: AtomicU64::new(0),
            fallback_scan_ns: AtomicU64::new(0),
        }
    }
}

impl ReadBiasedDrainingRegionSnapshot {
    fn configure(&self, enabled: bool, initial_count: usize) {
        self.enabled.store(enabled, Ordering::Release);
        self.valid.store(enabled, Ordering::Release);
        self.cached_count.store(initial_count, Ordering::Release);
        self.writes_since_last_read.store(0, Ordering::Release);
    }

    fn invalidate(&self) {
        if self.enabled.load(Ordering::Acquire) {
            self.valid.store(false, Ordering::Release);
            self.invalidations.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn note_transition(&self, old_state: RegionState, new_state: RegionState) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }

        let started = Instant::now();
        let old_counted = matches!(old_state, RegionState::Draining | RegionState::Finalizing);
        let new_counted = matches!(new_state, RegionState::Draining | RegionState::Finalizing);

        match (old_counted, new_counted) {
            (false, true) => {
                self.cached_count.fetch_add(1, Ordering::AcqRel);
                self.writes_since_last_read.fetch_add(1, Ordering::Release);
                self.writer_adjustments.fetch_add(1, Ordering::Release);
                self.valid.store(true, Ordering::Release);
            }
            (true, false) => {
                let _ =
                    self.cached_count
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                            Some(count.saturating_sub(1))
                        });
                self.writes_since_last_read.fetch_add(1, Ordering::Release);
                self.writer_adjustments.fetch_add(1, Ordering::Release);
                self.valid.store(true, Ordering::Release);
            }
            _ => {}
        }

        self.writer_adjustment_ns
            .fetch_add(nanos_saturating_u64(started.elapsed()), Ordering::Relaxed);
    }

    fn read_or_scan(&self, regions: &RegionTable) -> usize {
        if !self.enabled.load(Ordering::Acquire) {
            return regions.draining_region_count();
        }

        // Fixed TOCTOU race condition by holding cache validity check atomic
        // with the cache read through double-checking under consistent state
        let mut final_writes;
        loop {
            let writes = self.writes_since_last_read.load(Ordering::Acquire);
            final_writes = writes; // Store for use in fallback path metrics

            // Check write threshold first (optimization)
            if writes < READ_BIASED_REGION_SNAPSHOT_WRITE_HEAVY_THRESHOLD {
                // Atomically reset write counter to 0, but only if it hasn't changed
                match self.writes_since_last_read.compare_exchange_weak(
                    writes,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        // Counter reset successful, now atomically check validity and read cache
                        // Use Acquire ordering to synchronize with invalidation stores
                        let cached_value = self.cached_count.load(Ordering::Acquire);

                        // Double-check validity after cache read to detect races
                        if self.valid.load(Ordering::Acquire) {
                            // Cache was valid during read, return the value
                            self.cache_hits.fetch_add(1, Ordering::Relaxed);
                            return cached_value;
                        }
                        // Cache was invalidated between reset and read, fall through to rebuild
                        break;
                    }
                    Err(_) => {}
                }
            } else {
                // Cache invalid or too many writes, break out to scan
                break;
            }
        }

        let started = Instant::now();
        let scanned = regions.draining_region_count();
        if final_writes >= READ_BIASED_REGION_SNAPSHOT_WRITE_HEAVY_THRESHOLD {
            self.write_heavy_fallbacks.fetch_add(1, Ordering::Relaxed);
        }
        self.fallback_scans.fetch_add(1, Ordering::Relaxed);
        self.fallback_scan_ns
            .fetch_add(nanos_saturating_u64(started.elapsed()), Ordering::Relaxed);
        self.cached_count.store(scanned, Ordering::Release);
        self.valid.store(true, Ordering::Release);
        self.writes_since_last_read.store(0, Ordering::Release);
        scanned
    }

    #[allow(dead_code)]
    fn stats(&self) -> ReadBiasedRegionSnapshotStats {
        ReadBiasedRegionSnapshotStats {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            fallback_scans: self.fallback_scans.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
            write_heavy_fallbacks: self.write_heavy_fallbacks.load(Ordering::Relaxed),
            writer_adjustments: self.writer_adjustments.load(Ordering::Relaxed),
            writer_adjustment_ns: self.writer_adjustment_ns.load(Ordering::Relaxed),
            fallback_scan_ns: self.fallback_scan_ns.load(Ordering::Relaxed),
            cached_draining_regions: self.cached_count.load(Ordering::Relaxed),
            writes_since_last_read: self.writes_since_last_read.load(Ordering::Relaxed),
        }
    }

    #[allow(dead_code)]
    fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
}

fn log_cancel_protocol_violation(operation: &'static str, validation_result: &TransitionResult) {
    let _ = operation;
    let _ = validation_result;
    crate::tracing_compat::error!(
        operation,
        validation_result = ?validation_result,
        "cancel protocol violation"
    );
}

/// Auditable lifecycle events emitted by async finalizers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum FinalizerHistoryEvent {
    /// A finalizer was registered for a region.
    Registered {
        /// Stable finalizer identifier inside the runtime state.
        id: u64,
        /// Region that owns the finalizer.
        region: RegionId,
        /// Logical runtime time when the finalizer was registered.
        time: Time,
    },
    /// A registered finalizer was run.
    Ran {
        /// Stable finalizer identifier inside the runtime state.
        id: u64,
        /// Logical runtime time when the finalizer ran.
        time: Time,
    },
    /// A region closed after its finalizers completed.
    RegionClosed {
        /// Region that reached the closed state.
        region: RegionId,
        /// Logical runtime time when the region closed.
        time: Time,
    },
}

/// One-shot accounting token for a finalizer handed to an external driver.
///
/// The driver must execute or otherwise retire the associated [`Finalizer`],
/// then pass this receipt to
/// [`RuntimeState::complete_manual_finalizer`] or
/// [`RuntimeState::abandon_manual_finalizer`]. Dropping an unsettled receipt is
/// fail-closed: the owning region remains in `Finalizing`, and no lower
/// finalizer can be handed out.
#[derive(Debug)]
#[must_use = "an externally driven finalizer must be completed or abandoned"]
pub struct ManualFinalizerReceipt {
    runtime_instance_id: u64,
    region_id: RegionId,
    finalizer_id: u64,
    settled: bool,
}

impl ManualFinalizerReceipt {
    /// Returns the region that owns the externally driven finalizer.
    #[must_use]
    pub const fn region_id(&self) -> RegionId {
        self.region_id
    }

    /// Returns the runtime-local identifier of the externally driven finalizer.
    #[must_use]
    pub const fn finalizer_id(&self) -> u64 {
        self.finalizer_id
    }

    /// Returns whether this receipt has already been completed or abandoned.
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        self.settled
    }
}

/// Failure returned while settling a [`ManualFinalizerReceipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualFinalizerReceiptError {
    /// The receipt was already completed or abandoned.
    AlreadySettled,
    /// The receipt belongs to a different [`RuntimeState`] instance.
    WrongRuntime,
    /// The receipt no longer names the region's active manual finalizer.
    NotActive,
}

impl fmt::Display for ManualFinalizerReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadySettled => f.write_str("manual finalizer receipt is already settled"),
            Self::WrongRuntime => {
                f.write_str("manual finalizer receipt belongs to a different runtime")
            }
            Self::NotActive => {
                f.write_str("manual finalizer receipt is not the active receipt for its region")
            }
        }
    }
}

impl std::error::Error for ManualFinalizerReceiptError {}

/// Auditable events proving that losing race participants are drained.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum LoserDrainHistoryEvent {
    /// A race began and registered the participant tasks that must drain.
    RaceStarted {
        /// Stable race identifier inside the runtime state.
        race_id: u64,
        /// Region that owns the race.
        region: RegionId,
        /// Participant tasks in the race.
        participants: Vec<TaskId>,
        /// Logical runtime time when the race began.
        time: Time,
    },
    /// A race participant completed.
    TaskCompleted {
        /// Participant task that completed.
        task: TaskId,
        /// Logical runtime time when the task completed.
        time: Time,
    },
    /// A race completed after every required participant drained.
    RaceCompleted {
        /// Stable race identifier inside the runtime state.
        race_id: u64,
        /// Winning participant, or the cancelling owner when no branch won.
        ///
        /// A cancelling owner is outside the participant list, so the drain
        /// oracle requires every participant to complete. The historical
        /// field name preserves the public and serialized event format.
        winner: TaskId,
        /// Logical runtime time when the race completed.
        time: Time,
    },
}

#[derive(Debug)]
pub(crate) struct LoserDrainHistoryRecorder {
    next_race_id: AtomicU64,
    events: crate::sync::pl::Mutex<LoserDrainHistoryLog>,
    /// Completed races kept after they finish; `usize::MAX` keeps every race.
    completed_race_limit: AtomicUsize,
}

impl Default for LoserDrainHistoryRecorder {
    fn default() -> Self {
        Self {
            next_race_id: AtomicU64::new(0),
            events: crate::sync::pl::Mutex::default(),
            completed_race_limit: AtomicUsize::new(usize::MAX),
        }
    }
}

#[derive(Debug, Default)]
struct LoserDrainHistoryLog {
    events: Vec<LoserDrainHistoryEvent>,
    /// Completed race ids, oldest first, while a retention limit applies.
    completed: VecDeque<u64>,
}

impl LoserDrainHistoryLog {
    /// Forgets every event of the oldest completed races beyond `keep`.
    fn forget_oldest_completed(&mut self, keep: usize) {
        let excess = self.completed.len().saturating_sub(keep);
        let races: HashSet<u64> = self.completed.drain(..excess).collect();
        let mut participants = HashSet::new();
        for event in &self.events {
            if let LoserDrainHistoryEvent::RaceStarted {
                race_id,
                participants: tasks,
                ..
            } = event
            {
                if races.contains(race_id) {
                    participants.extend(tasks.iter().copied());
                }
            }
        }
        self.events.retain(|event| match event {
            LoserDrainHistoryEvent::RaceStarted { race_id, .. }
            | LoserDrainHistoryEvent::RaceCompleted { race_id, .. } => !races.contains(race_id),
            LoserDrainHistoryEvent::TaskCompleted { task, .. } => !participants.contains(task),
        });
    }
}

pub(crate) type LoserDrainHistoryHandle = Arc<LoserDrainHistoryRecorder>;

impl LoserDrainHistoryRecorder {
    #[must_use]
    pub(crate) fn new_handle() -> LoserDrainHistoryHandle {
        Arc::new(Self::default())
    }

    /// Keeps every in-flight race but only the most recent `limit` completed
    /// ones (pruned in batches, so up to twice that many between prunes).
    pub(crate) fn retain_completed_races(&self, limit: usize) {
        self.completed_race_limit.store(limit, Ordering::Relaxed);
    }

    pub(crate) fn record_race_start(
        &self,
        region: RegionId,
        participants: Vec<TaskId>,
        time: Time,
    ) -> u64 {
        let race_id = self.next_race_id.fetch_add(1, Ordering::Relaxed);
        self.events
            .lock()
            .events
            .push(LoserDrainHistoryEvent::RaceStarted {
                race_id,
                region,
                participants,
                time,
            });
        race_id
    }

    pub(crate) fn record_task_complete(&self, task: TaskId, time: Time) {
        self.events
            .lock()
            .events
            .push(LoserDrainHistoryEvent::TaskCompleted { task, time });
    }

    pub(crate) fn record_race_complete(&self, race_id: u64, winner: TaskId, time: Time) {
        let limit = self.completed_race_limit.load(Ordering::Relaxed);
        let mut log = self.events.lock();
        log.events.push(LoserDrainHistoryEvent::RaceCompleted {
            race_id,
            winner,
            time,
        });
        if limit == usize::MAX {
            return;
        }
        log.completed.push_back(race_id);
        if log.completed.len() > limit.saturating_mul(2) {
            log.forget_oldest_completed(limit);
        }
    }

    /// Records owner cancellation after every race participant has drained.
    ///
    /// The owner must be outside the participant list. Using that decision
    /// identity in the existing completion event preserves the public event
    /// format while ensuring the oracle exempts no participant from draining.
    pub(crate) fn record_race_cancelled(&self, race_id: u64, owner: TaskId, time: Time) {
        self.record_race_complete(race_id, owner, time);
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> Vec<LoserDrainHistoryEvent> {
        self.events.lock().events.clone()
    }
}

/// One managed-supervisor event for the lab's supervision oracle
/// (br-asupersync-52hxjz).
///
/// Only a runtime whose spawn gateway carries a [`SupervisionHistoryRecorder`]
/// records them (the lab). The controller publishes each restart batch as one
/// contiguous run, so log order is causal order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SupervisionHistoryEvent {
    /// A supervisor run began; its children are its compiled indices.
    #[cfg(feature = "full-runtime")]
    Supervisor {
        supervisor: u64,
        restart_policy: crate::supervision::RestartPolicy,
        max_restarts: u32,
        escalation: crate::supervision::EscalationPolicy,
        children: usize,
    },
    /// A child failed and its restart batch was allowed.
    ChildFailed { supervisor: u64, child: usize },
    /// A child was restarted. `attempt` counts restarts in the current window.
    Restarted {
        supervisor: u64,
        child: usize,
        attempt: u32,
    },
    /// The restart window was exhausted and the supervisor escalated.
    Escalated { supervisor: u64 },
}

#[derive(Debug, Default)]
pub(crate) struct SupervisionHistoryRecorder {
    next_supervisor: AtomicU64,
    events: crate::sync::pl::Mutex<Vec<SupervisionHistoryEvent>>,
}

pub(crate) type SupervisionHistoryHandle = Arc<SupervisionHistoryRecorder>;

impl SupervisionHistoryRecorder {
    #[must_use]
    pub(crate) fn new_handle() -> SupervisionHistoryHandle {
        Arc::new(Self::default())
    }

    /// A fresh key for one controller run.
    pub(crate) fn next_supervisor(&self) -> u64 {
        self.next_supervisor.fetch_add(1, Ordering::Relaxed)
    }

    /// Appends `batch` as one contiguous run.
    pub(crate) fn publish(&self, batch: Vec<SupervisionHistoryEvent>) {
        if !batch.is_empty() {
            self.events.lock().extend(batch);
        }
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> Vec<SupervisionHistoryEvent> {
        self.events.lock().clone()
    }
}

/// One GenServer reply event for the lab's reply-linearity oracle
/// (br-asupersync-52hxjz).
///
/// Only a runtime whose spawn gateway carries a [`ReplyHistoryRecorder`]
/// records them (the lab). `call` identifies one `Reply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyHistoryEvent {
    /// A call reached `handle_call` with its `Reply` on `server`.
    Created {
        call: u64,
        server: TaskId,
        time: Time,
    },
    /// The reply was sent (or its caller had already gone).
    Sent { call: u64 },
    /// The reply was aborted: explicitly, or by the server's cancellation or
    /// panic unwind.
    Aborted { call: u64 },
    /// The `Reply` was dropped unresolved while its task was healthy: the
    /// linearity drop-bomb fires. Recorded wherever it was dropped, which
    /// may be a helper task the reply was handed to.
    Dropped { call: u64 },
}

#[derive(Debug, Default)]
pub(crate) struct ReplyHistoryRecorder {
    next_call: AtomicU64,
    events: crate::sync::pl::Mutex<Vec<ReplyHistoryEvent>>,
}

pub(crate) type ReplyHistoryHandle = Arc<ReplyHistoryRecorder>;

impl ReplyHistoryRecorder {
    #[must_use]
    pub(crate) fn new_handle() -> ReplyHistoryHandle {
        Arc::new(Self::default())
    }

    /// A fresh key for one `Reply`.
    pub(crate) fn next_call(&self) -> u64 {
        self.next_call.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn record(&self, event: ReplyHistoryEvent) {
        self.events.lock().push(event);
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> Vec<ReplyHistoryEvent> {
        self.events.lock().clone()
    }
}

/// Owned direct-observer effects produced by task completion.
///
/// The task cleanup and waiter extraction are complete before this value is
/// returned. Callers must publish callback-free waiter/finalizer queue work,
/// release any runtime-state lock, and commit any execution guard before
/// dispatching the observer token. A legacy foreign-waker callback may run
/// afterward as a separate, uncontained boundary. This abstraction defers only
/// the `MetricsProvider::task_completed` callback and the completion
/// debug/unknown trace emitted directly by [`RuntimeState::task_completed`],
/// plus lifecycle observations produced by its obligation/region cleanup tail.
/// It also carries detached cancellation-Waker targets across the outer lock.
/// Direct state-threaded operations, configured leak panics, foreign wakers,
/// and unrelated destructors retain their separate callback boundaries.
#[must_use = "task completion effects must wake waiters and dispatch observers"]
pub struct TaskCompletionEffects {
    waiters: SmallVec<[TaskId; 4]>,
    observer: TaskCompletionObserver,
    retired_cancel_wakers: TaskCompletionRetirements,
}

impl TaskCompletionEffects {
    fn unknown(task_id: TaskId, panic_count: &Arc<AtomicU64>) -> Self {
        Self {
            waiters: SmallVec::new(),
            observer: TaskCompletionObserver::unknown(task_id, panic_count),
            retired_cancel_wakers: TaskCompletionRetirements::empty(),
        }
    }

    /// Splits waiter work from the opaque one-shot observer token.
    ///
    /// Callback-free waiter/finalizer queue work must be published, any
    /// runtime-state lock released, and any execution guard committed before
    /// [`TaskCompletionObserver::dispatch`] is called. A legacy foreign-waker
    /// callback may follow dispatch as a separate, uncontained boundary.
    #[must_use]
    pub fn into_parts(self) -> (SmallVec<[TaskId; 4]>, TaskCompletionObserver) {
        let Self {
            waiters,
            mut observer,
            retired_cancel_wakers,
        } = self;
        observer.retired_cancel_wakers = retired_cancel_wakers;
        (waiters, observer)
    }

    /// Extracts waiter ids while deliberately suppressing observer delivery.
    ///
    /// This is reserved for failed-start paths and lab bookkeeping that cannot
    /// release a caller-owned outer lock. Suppression emits no direct
    /// completion metric or completion debug/unknown trace and does not
    /// increment the observer-panic counter because dispatch was never
    /// attempted. Lifecycle observations are still delivered inline, each
    /// panic-contained, as they were before observers were deferred. The rest
    /// of the observer payload, including any final metrics-provider handle and
    /// monitor/link effects, and detached cancellation-Waker targets are
    /// deliberately leaked on this exceptional path because the caller may
    /// still own an outer runtime-state lock. Ordinary delivery uses
    /// [`Self::into_parts`]; unwind paths, which release the lock before they
    /// retire, use [`Self::into_waiters_and_retirements_without_observers`].
    pub(crate) fn into_waiters_without_observers(self) -> SmallVec<[TaskId; 4]> {
        let Self {
            waiters,
            observer,
            retired_cancel_wakers,
        } = self;
        // Suppression may still run beneath a caller-owned runtime-state lock:
        // lifecycle observations are delivered inline, panic-contained, as before
        // deferral; the rest of the payload and the detached wake targets leak.
        deliver_suppressed_lifecycle(observer);
        drop(retired_cancel_wakers);
        waiters
    }

    /// Splits callback-free waiters from cancellation-Waker retirement for an
    /// unwind path that still owns an outer runtime-state lock. The lifecycle
    /// observations, the monitor/link effects and the final metrics-provider
    /// handle ride the retirements: [`TaskCompletionRetirements::retire`]
    /// delivers them after that lock is released. The task-completion metric
    /// and trace stay suppressed.
    pub(crate) fn into_waiters_and_retirements_without_observers(
        self,
    ) -> (SmallVec<[TaskId; 4]>, TaskCompletionRetirements) {
        let Self {
            waiters,
            observer,
            mut retired_cancel_wakers,
        } = self;
        retired_cancel_wakers.carry_suppressed(observer);
        (waiters, retired_cancel_wakers)
    }
}

/// Cancellation-Waker payloads detached during task completion, plus the
/// effects of a completion whose observer an unwind path suppressed.
///
/// Call [`Self::retire`] only after releasing every outer runtime-state lock.
#[must_use = "cancellation Wakers must be retired after releasing runtime-state locks"]
pub(crate) struct TaskCompletionRetirements {
    targets: Option<SmallVec<[Arc<CancelWaker>; 4]>>,
    /// Boxed: only unwind completions carry it (br-asupersync-909482).
    suppressed: Option<Box<SuppressedCompletionEffects>>,
}

/// What a suppressed completion still owes once the lock is released: its
/// region/obligation lifecycle observations, the DOWN notifications, exit
/// signals and linked cancellations of its monitors and links, and the final
/// metrics-provider handle, which may run a destructor.
struct SuppressedCompletionEffects {
    metrics: Option<Arc<dyn MetricsProvider>>,
    lifecycle: Vec<LifecycleObserverEffect>,
    watch_effects: Option<crate::monitor::WatchEffects>,
    deadline_completion: Option<Box<super::deadline_monitor::DeadlineCompletionObservation>>,
}

impl TaskCompletionRetirements {
    fn empty() -> Self {
        Self {
            targets: Some(SmallVec::new()),
            suppressed: None,
        }
    }

    fn new(targets: SmallVec<[Arc<CancelWaker>; 4]>) -> Self {
        Self {
            targets: Some(targets),
            suppressed: None,
        }
    }

    /// Takes what a suppressed observer still owes. Runs under the caller's
    /// runtime-state lock, so it only moves handles: no callback, Waker or
    /// provider destructor runs here.
    fn carry_suppressed(&mut self, mut observer: TaskCompletionObserver) {
        let metrics = match observer.payload.take() {
            Some(TaskCompletionObserverPayload::Completed { metrics, .. }) => Some(metrics),
            Some(TaskCompletionObserverPayload::UnknownTask { .. }) | None => None,
        };
        let lifecycle = std::mem::take(&mut observer.lifecycle);
        let watch_effects = observer.watch_effects.take();
        let deadline_completion = observer.deadline_completion.take();
        drop(observer);
        if metrics.is_some() || watch_effects.is_some() || deadline_completion.is_some() {
            debug_assert!(self.suppressed.is_none());
            self.suppressed = Some(Box::new(SuppressedCompletionEffects {
                metrics,
                lifecycle,
                watch_effects,
                deadline_completion,
            }));
        }
    }

    pub(crate) fn retire(mut self) {
        if let Some(suppressed) = self.suppressed.take() {
            let SuppressedCompletionEffects {
                metrics,
                lifecycle,
                watch_effects,
                deadline_completion,
            } = *suppressed;
            if let Some(completion) = deadline_completion {
                completion.publish();
            }
            // Each observation and the provider's retirement get their own
            // unwind boundary, as in TaskCompletionObserver::dispatch. The
            // observer-panic counter is not charged: dispatch was suppressed.
            if let Some(metrics) = metrics {
                for effect in lifecycle {
                    contain_metrics_hook(|| effect.dispatch(&*metrics));
                }
                contain_metrics_hook(|| drop(metrics));
            }
            if let Some(effects) = watch_effects {
                effects.dispatch();
            }
        }
        let mut targets = self.targets.take().unwrap_or_default();
        while let Some(target) = targets.pop() {
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(target);
            })) {
                // This boundary is commonly reached during task-panic cleanup.
                // Do not let a hostile RawWaker destructor trigger a double
                // panic; leak only its already-failed panic payload.
                std::mem::forget(payload);
            }
        }
    }
}

impl Drop for TaskCompletionRetirements {
    fn drop(&mut self) {
        // Undelivered suppressed effects hold a provider handle and watch
        // slots whose Wakers may run arbitrary destructors: leak them too.
        if let Some(suppressed) = self.suppressed.take() {
            std::mem::forget(suppressed);
        }
        let Some(targets) = self.targets.take() else {
            return;
        };
        // Abandonment can occur while an outer runtime-state lock is live or
        // during panic unwind. Leaking these already-detached handles is the
        // fail-closed alternative to arbitrary RawWaker destruction there.
        for target in targets {
            std::mem::forget(target);
        }
    }
}

/// Opaque one-shot token for the direct task-completion observer callbacks.
///
/// Dispatch consumes the token, so a given completion observation cannot be
/// attempted more than once through this API. Abandoning the token may happen
/// beneath a caller-owned outer runtime-state lock, so its [`Drop`]
/// implementation deliberately leaks an undispatched payload rather than
/// running an arbitrary metrics-provider destructor there.
#[must_use = "task completion observers must be dispatched after waiter publication"]
pub struct TaskCompletionObserver {
    payload: Option<TaskCompletionObserverPayload>,
    panic_count: Option<Arc<AtomicU64>>,
    retired_cancel_wakers: TaskCompletionRetirements,
    epoch_telemetry: Option<super::epoch_tracker::EpochTelemetryDispatch>,
    /// Monitor and link effects of this task's exit
    /// (br-asupersync-issue65-criticisms-kpmoy5.6.1).
    watch_effects: Option<crate::monitor::WatchEffects>,
    /// Runtime-owned data only: no provider, Waker, closure or user destructor
    /// is stored in this completion-local buffer.
    lifecycle: Vec<LifecycleObserverEffect>,
    /// Boxed only when native monitoring is enabled; no sample allocation or
    /// task-context read is added to disabled-monitor completion paths.
    deadline_completion: Option<Box<super::deadline_monitor::DeadlineCompletionObservation>>,
}

enum TaskCompletionObserverPayload {
    Completed {
        metrics: Arc<dyn MetricsProvider>,
        task_id: TaskId,
        region_id: RegionId,
        outcome_kind: OutcomeKind,
        outcome_label: &'static str,
        duration: Duration,
        waiter_count: usize,
        /// The task ended cancelled by its deadline.
        deadline_exceeded: bool,
    },
    UnknownTask {
        task_id: TaskId,
    },
}

impl TaskCompletionObserver {
    fn completed(
        metrics: Arc<dyn MetricsProvider>,
        task_id: TaskId,
        region_id: RegionId,
        outcome_kind: OutcomeKind,
        outcome_label: &'static str,
        duration: Duration,
        waiter_count: usize,
        deadline_exceeded: bool,
        panic_count: &Arc<AtomicU64>,
    ) -> Self {
        Self {
            payload: Some(TaskCompletionObserverPayload::Completed {
                metrics,
                task_id,
                region_id,
                outcome_kind,
                outcome_label,
                duration,
                waiter_count,
                deadline_exceeded,
            }),
            panic_count: Some(Arc::clone(panic_count)),
            retired_cancel_wakers: TaskCompletionRetirements::empty(),
            epoch_telemetry: None,
            watch_effects: None,
            lifecycle: Vec::new(),
            deadline_completion: None,
        }
    }

    fn unknown(task_id: TaskId, panic_count: &Arc<AtomicU64>) -> Self {
        Self {
            payload: Some(TaskCompletionObserverPayload::UnknownTask { task_id }),
            panic_count: Some(Arc::clone(panic_count)),
            retired_cancel_wakers: TaskCompletionRetirements::empty(),
            epoch_telemetry: None,
            watch_effects: None,
            lifecycle: Vec::new(),
            deadline_completion: None,
        }
    }

    fn attach_epoch_telemetry(&mut self, telemetry: super::epoch_tracker::EpochTelemetryDispatch) {
        if !telemetry.is_empty() {
            debug_assert!(self.epoch_telemetry.is_none());
            self.epoch_telemetry = Some(telemetry);
        }
    }

    fn attach_watch_effects(&mut self, effects: Option<crate::monitor::WatchEffects>) {
        if effects.is_some() {
            debug_assert!(self.watch_effects.is_none());
            self.watch_effects = effects;
        }
    }

    /// Runs observer delivery and final metrics-provider retirement behind
    /// separate unwind boundaries. If the metrics callback panics, tracing is
    /// intentionally skipped rather than retrying either callback and risking
    /// duplicate completion reports. Separating retirement prevents a hostile
    /// provider destructor from double-panicking during callback unwind. Any
    /// caught panic increments this runtime's callback-free atomic failure
    /// counter once for this dispatch without invoking another observer.
    pub fn dispatch(mut self) {
        if let Some(completion) = self.deadline_completion.take() {
            completion.publish();
        }
        // Completion has already retired the task, resolved its obligations,
        // advanced its regions, and published waiter work. Each independent
        // observation gets its own unwind boundary so an obligation hook
        // cannot suppress a later region-close or task-completion hook.
        let mut lifecycle_panicked = false;
        if let Some(TaskCompletionObserverPayload::Completed { metrics, .. }) =
            self.payload.as_ref()
        {
            for effect in self.lifecycle.drain(..) {
                if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    effect.dispatch(&**metrics);
                })) {
                    std::mem::forget(payload);
                    lifecycle_panicked = true;
                }
            }
        }
        // Monitors and links follow lifecycle observations: the caller released
        // the runtime-state lock, and DOWN delivery, exit signals and linked
        // cancellation requests contain their own waker panics.
        if let Some(effects) = self.watch_effects.take() {
            effects.dispatch();
        }
        let Some(panic_count) = self.panic_count.take() else {
            return;
        };
        let Some(payload) = self.payload.take() else {
            return;
        };
        let retired_cancel_wakers = std::mem::replace(
            &mut self.retired_cancel_wakers,
            TaskCompletionRetirements::empty(),
        );
        // The caller has released runtime-state locks before observer dispatch.
        // Retire arbitrary RawWaker payloads at this callback boundary.
        retired_cancel_wakers.retire();
        if let Some(epoch_telemetry) = self.epoch_telemetry.take() {
            epoch_telemetry.dispatch();
        }
        let observer_panicked = match payload {
            TaskCompletionObserverPayload::Completed {
                metrics,
                task_id,
                region_id,
                outcome_kind,
                outcome_label,
                duration,
                waiter_count,
                deadline_exceeded,
            } => {
                let callback_result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        metrics.task_completed(task_id, outcome_kind, duration);
                        if deadline_exceeded {
                            metrics.deadline_exceeded(region_id);
                        }
                        #[cfg(not(feature = "tracing-integration"))]
                        let _ = (region_id, outcome_label, waiter_count);
                        debug!(
                            task_id = ?task_id,
                            region_id = ?region_id,
                            outcome_kind = outcome_label,
                            waiter_count,
                            "task cleanup from runtime state"
                        );
                    }));
                let callback_panicked = if let Err(payload) = callback_result {
                    // A panic payload is arbitrary user-owned data. Its
                    // destructor can panic too, so leak exactly this payload.
                    std::mem::forget(payload);
                    true
                } else {
                    false
                };
                let retirement_panicked = if let Err(payload) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(metrics)))
                {
                    // Provider destruction is an independent hostile
                    // boundary after callback unwind has been contained.
                    std::mem::forget(payload);
                    true
                } else {
                    false
                };
                callback_panicked || retirement_panicked
            }
            TaskCompletionObserverPayload::UnknownTask { task_id } => {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(not(feature = "tracing-integration"))]
                    let _ = task_id;
                    trace!(
                        task_id = ?task_id,
                        "task_completed called for unknown task"
                    );
                }));
                if let Err(payload) = result {
                    std::mem::forget(payload);
                    true
                } else {
                    false
                }
            }
        };
        if observer_panicked || lifecycle_panicked {
            panic_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for TaskCompletionObserver {
    fn drop(&mut self) {
        // Undelivered watch effects hold slot Arcs whose stored Wakers may run
        // arbitrary destructors; an abandoned token may sit under the
        // runtime-state lock, so leak them like the payload.
        if let Some(effects) = self.watch_effects.take() {
            std::mem::forget(effects);
        }
        let Some(payload) = self.payload.take() else {
            return;
        };
        // Suppression and unwind guards may abandon this token while an outer
        // runtime-state lock is still live. A completed payload can own the
        // final Arc to an arbitrary metrics provider, whose destructor may
        // re-enter that same lock or panic. Leak only the undispatched payload;
        // normal `dispatch` takes it first and retires it outside the lock.
        std::mem::forget(payload);
    }
}

/// Origin of a task-spawn observation.
///
/// This is deliberately narrower than a public spawn taxonomy. It only
/// selects the diagnostic fields and whether admission also emits the
/// mailbox/local `TaskAdmitted` trace event.
#[derive(Clone, Copy)]
pub(crate) enum TaskSpawnSource {
    Direct,
    Scope,
    Mailbox,
    Local,
}

impl TaskSpawnSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Scope => "scope",
            Self::Mailbox => "mailbox",
            Self::Local => "local",
        }
    }

    const fn emits_admitted_trace(self) -> bool {
        matches!(self, Self::Mailbox | Self::Local)
    }
}

/// Owned one-shot task-spawn observer effects.
///
/// Creation and admission paths record the callback-free `Spawn` witness
/// when the canonical task and its holder authority have been admitted.
/// This witnesses task existence, not runnable publication. They build this
/// observer token while runtime state is locked, but must not dispatch it
/// until the stored task and its executable lane are visible. Dispatch
/// contains metrics/tracing panics and retires the arbitrary metrics provider
/// behind a separate unwind boundary. Legacy state-threaded paths may place
/// the token at the front of the stored future so first poll becomes the
/// out-of-lock observer-delivery boundary.
#[must_use = "task spawn effects must be dispatched after executable publication"]
pub struct TaskSpawnEffects {
    payload: Option<TaskSpawnEffectsPayload>,
    panic_count: Option<Arc<AtomicU64>>,
    epoch_telemetry: Option<super::epoch_tracker::EpochTelemetryDispatch>,
}

struct TaskSpawnEffectsPayload {
    metrics: Arc<dyn MetricsProvider>,
    trace: TraceBufferHandle,
    task_id: TaskId,
    region_id: RegionId,
    spawned_at: Time,
    logical_time: Option<LogicalTime>,
    budget: Budget,
    source: TaskSpawnSource,
    /// Admission-allocated seq for optional deferred `TaskAdmitted` output.
    /// The callback-free `Spawn` event is already recorded at construction.
    admitted_seq: Option<u64>,
}

impl TaskSpawnEffects {
    fn unregistered() -> Self {
        Self {
            payload: None,
            panic_count: None,
            epoch_telemetry: None,
        }
    }

    fn new(
        metrics: Arc<dyn MetricsProvider>,
        trace: TraceBufferHandle,
        task_id: TaskId,
        region_id: RegionId,
        spawned_at: Time,
        logical_time: Option<LogicalTime>,
        budget: Budget,
        source: TaskSpawnSource,
        panic_count: &Arc<AtomicU64>,
    ) -> Self {
        // br-asupersync-xh4efw: seqs allocated HERE — construction happens
        // at admission under the state lock, before inject_ready makes the
        // task runnable — so the Spawn/TaskAdmitted seqs are strictly
        // smaller than any seq the task's own execution can allocate.
        let spawn_seq = trace.next_seq();
        let admitted_seq = source.emits_admitted_trace().then(|| trace.next_seq());
        // A Created task already has real holder authority: another task can
        // transfer an obligation to it before its first poll or before the
        // publication owner dispatches arbitrary observers. Publish its
        // canonical identity now so every such trace prefix is complete.
        // This concrete buffer operation has no user/metrics callbacks.
        let spawn = TraceEvent::spawn(spawn_seq, spawned_at, task_id, region_id);
        trace.push_event(match logical_time.clone() {
            Some(logical_time) => spawn.with_logical_time(logical_time),
            None => spawn,
        });
        Self {
            payload: Some(TaskSpawnEffectsPayload {
                metrics,
                trace,
                task_id,
                region_id,
                spawned_at,
                logical_time,
                budget,
                source,
                admitted_seq,
            }),
            panic_count: Some(Arc::clone(panic_count)),
            epoch_telemetry: None,
        }
    }

    fn attach_epoch_telemetry(&mut self, telemetry: super::epoch_tracker::EpochTelemetryDispatch) {
        if !telemetry.is_empty() {
            debug_assert!(self.epoch_telemetry.is_none());
            self.epoch_telemetry = Some(telemetry);
        }
    }

    /// Delivers spawn observers once, outside runtime locks.
    ///
    /// The `Spawn` witness was recorded at admission. The metric runs before
    /// the optional mailbox/local `TaskAdmitted` event and the publication
    /// diagnostic, preserving their historical callback order.
    /// A panic skips the remaining callbacks rather than retrying and risking
    /// duplicate spawn observations.
    pub fn dispatch(mut self) {
        let Some(panic_count) = self.panic_count.take() else {
            return;
        };
        let Some(payload) = self.payload.take() else {
            return;
        };
        let TaskSpawnEffectsPayload {
            metrics,
            trace,
            task_id,
            region_id,
            spawned_at,
            logical_time,
            budget,
            source,
            admitted_seq,
        } = payload;

        if let Some(epoch_telemetry) = self.epoch_telemetry.take() {
            epoch_telemetry.dispatch();
        }

        let callback_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(admitted_seq) = admitted_seq {
                // This observer event retains its admission-allocated seq;
                // snapshot() sorts it with any later execution events.
                let event = TraceEvent::task_admitted(admitted_seq, spawned_at, task_id, region_id);
                let event = match logical_time {
                    Some(logical_time) => event.with_logical_time(logical_time),
                    None => event,
                };
                trace.push_event(event);
            }
            metrics.task_spawned(region_id, task_id);
            // The admitted budget's deadline is the one the task's deadline
            // timer arms; report the time it has left (br-asupersync-x9mmxl).
            if let Some(deadline) = budget.deadline {
                let remaining = Duration::from_nanos(deadline.duration_since(spawned_at));
                metrics.deadline_set(region_id, remaining);
            }

            let _span = debug_span!(
                "task_spawn",
                task_id = ?task_id,
                region_id = ?region_id,
                initial_state = "Created",
                budget_deadline = ?budget.deadline,
                budget_poll_quota = budget.poll_quota,
                budget_cost_quota = ?budget.cost_quota,
                budget_priority = budget.priority,
                budget_source = source.as_str(),
            )
            .entered();
            debug!(
                task_id = ?task_id,
                region_id = ?region_id,
                initial_state = "Created",
                poll_quota = budget.poll_quota,
                budget_source = source.as_str(),
                "task published for execution"
            );
            let _ = (budget, source.as_str());
        }));
        let callback_panicked = if let Err(payload) = callback_result {
            // Panic payload destruction is an arbitrary user boundary too.
            std::mem::forget(payload);
            true
        } else {
            false
        };
        let retirement_panicked = if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(metrics)))
        {
            std::mem::forget(payload);
            true
        } else {
            false
        };
        if callback_panicked || retirement_panicked {
            panic_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for TaskSpawnEffects {
    fn drop(&mut self) {
        let Some(payload) = self.payload.take() else {
            return;
        };
        // Abandonment can occur beneath a caller-owned runtime-state lock or
        // during unwind. The payload may own the final Arc to an arbitrary
        // metrics provider, so leak only this undispatched observer payload.
        std::mem::forget(payload);
    }
}

/// Outcome of `RuntimeState::admit_spawn_request`.
///
/// Not `Debug`: the denied arm carries the request parts, whose erased
/// future and completion slots are opaque.
pub enum SpawnAdmission {
    /// The request was admitted; after releasing the state lock, the caller
    /// must publish the task's callback-free runnable lane through
    /// `cancel_publication`, then dispatch the returned Wakers.
    Admitted {
        /// Canonical arena task id (replaces the provisional mailbox id).
        task_id: TaskId,
        /// Scheduling priority from the request budget.
        priority: u8,
        /// One-shot abort handoff. Its publication closure selects and
        /// publishes the ready or cancel lane under the admission gate; the
        /// returned Wakers run only after scheduler locks are released.
        cancel_publication: crate::runtime::spawn_mailbox::AdmissionPublication,
        /// One-shot spawn observer delivery, dispatched only after the task's
        /// runnable lane has been physically published.
        spawn_effects: TaskSpawnEffects,
    },
    /// The request was denied; the caller must resolve it after releasing
    /// the state lock (`resolve_cancelled` for `RegionClosed`/`RegionNotFound`,
    /// `resolve_failed` otherwise).
    Denied {
        /// The unresolved request parts (slots + credit intact).
        parts: crate::runtime::spawn_mailbox::SpawnRequestParts,
        /// Why admission refused.
        error: SpawnError,
    },
}

/// Task-table target for mailbox spawn admission
/// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2).
///
/// The scheduler can run its hot path against an external sharded
/// [`TaskTable`] (Shard A). Admission must then mint the task record, wire
/// its `Cx`, and store its future in that external table — the one worker
/// poll paths consult — while region liveness/quota (Shard B), validator,
/// epoch, and observability bookkeeping stay on [`RuntimeState`].
///
/// `External` carries the already-locked table guard so a whole admission
/// batch runs under one acquisition. Callers hold the unified state lock
/// first and then lock the table, matching the canonical B → A shard
/// order; no path may lock the external table and then the unified state.
pub(crate) enum AdmissionTaskTarget<'g> {
    /// Mint into the embedded `RuntimeState::tasks` table (unified shape).
    Embedded,
    /// Mint into an external scheduler-owned task table (sharded shape).
    External(crate::sync::ContendedMutexGuard<'g, TaskTable>),
}

impl AdmissionTaskTarget<'_> {
    /// Resolves the target to a mutable table, borrowing the embedded
    /// table only in the `Embedded` arm so callers can keep using `self`
    /// around each table operation.
    #[inline]
    pub(crate) fn resolve<'s>(&'s mut self, embedded: &'s mut TaskTable) -> &'s mut TaskTable {
        match self {
            Self::Embedded => embedded,
            Self::External(guard) => &mut *guard,
        }
    }

    /// Read-only variant of [`Self::resolve`].
    #[inline]
    fn resolve_ref<'s>(&'s self, embedded: &'s TaskTable) -> &'s TaskTable {
        match self {
            Self::Embedded => embedded,
            Self::External(guard) => guard,
        }
    }
}

/// Region-table target for spawn admission
/// (E2 subsystem 2, br-asupersync-m9wsza) — the shard-B twin of
/// [`AdmissionTaskTarget`].
///
/// Admission touches the region table only through shared references
/// (liveness, `add_task`/`add_cleanup_task` quota admission via the
/// record's interior mutability, and the `pending_spawn_handle` read), so
/// this target resolves read-only. Callers hold the unified state lock
/// (B) and, when external, the already-locked shard-B guard — canonical
/// order is preserved because the guard is acquired before any external
/// shard-A guard.
///
/// REACHABILITY (E2 S4c-2c-iv, fork option C — deliberate): every caller
/// still passes `Embedded`. Region records stay embedded on both shapes
/// this round because the reference-returning region accessors
/// (`region`/`region_mut`/`regions_iter` and their ~55 production call
/// sites in app/cx/scope) cannot resolve a shard mutex; the `External`
/// arm stays dormant pending the closure-accessor fork decision recorded
/// on br-asupersync-m9wsza.
pub(crate) enum AdmissionRegionTarget<'g> {
    /// Read the embedded `RuntimeState::regions` table (unified shape).
    Embedded,
    /// Read an external ShardedState shard-B table (sharded shape).
    #[allow(dead_code)]
    External(crate::sync::ContendedMutexGuard<'g, RegionTable>),
}

impl AdmissionRegionTarget<'_> {
    /// Resolves the target to the region table, borrowing the embedded
    /// table only in the `Embedded` arm so callers can keep using `self`
    /// around each table operation.
    #[inline]
    fn resolve_ref<'s>(&'s self, embedded: &'s RegionTable) -> &'s RegionTable {
        match self {
            Self::Embedded => embedded,
            Self::External(guard) => guard,
        }
    }

    /// Mutable variant of [`Self::resolve_ref`], for the arena-removal op
    /// on region close in the advance walk (E2 S4b, br-asupersync-m9wsza).
    #[inline]
    fn resolve_mut<'s>(&'s mut self, embedded: &'s mut RegionTable) -> &'s mut RegionTable {
        match self {
            Self::Embedded => embedded,
            Self::External(guard) => guard,
        }
    }
}

/// Pre-settle reads for [`RuntimeState::commit_obligation`] /
/// [`RuntimeState::abort_obligation`], captured by
/// [`RuntimeState::settle_obligation_reads`] against explicit tables so
/// sharded-shape callers can take them under held shard guards and dispatch
/// the deferred settle effects after release (br-asupersync-m9wsza / E2 S3a).
struct ObligationSettleReads {
    /// Cancel-protocol validator context from the pre-settle record; present
    /// whenever the record existed at entry, matching the historical
    /// validate-if-present behavior.
    validator_context: Option<ObligationContext>,
    /// The holder task's logical tick, read from the task table that actually
    /// owns the record. The embedded wrappers pass `RuntimeState::tasks`;
    /// external-table callers pass the shard-A table, fixing the sharded-shape
    /// divergence where obligation trace events silently lost logical time.
    holder_logical_time: Option<LogicalTime>,
}

/// One deferred-effect payload from an obligation lifecycle operation
/// (E2 S4c, br-asupersync-m9wsza): a validator, instrumentation, or
/// debt-monitor dispatch that must never run while a shard guard is held.
/// The unified wrappers dispatch each payload inline at its historical
/// position; the guard-held completion arm buffers them for post-release
/// dispatch — the twin of [`RegionLifecycleEffect`].
pub(crate) enum ObligationLifecycleEffect {
    /// Actual ownership projection; no synthetic reserve/terminal event.
    Handoff {
        obligation: ObligationId,
        from_holder: TaskId,
        from_region: RegionId,
        to_holder: TaskId,
        to_region: RegionId,
        message: String,
        now: Time,
    },
    /// Validator registration + Reserve transition, span/log, trace event,
    /// metrics, and both epoch advances for a freshly minted obligation.
    Reserve {
        obligation: ObligationId,
        kind: ObligationKind,
        holder: TaskId,
        region: RegionId,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
    },
    /// Cancel-protocol validator transition + verdict logging for a settle
    /// attempt whose record existed at entry.
    SettleValidation {
        obligation: ObligationId,
        event: ObligationEvent,
        context: ObligationContext,
        op_label: &'static str,
    },
    /// Span/log, trace event, metrics, and epoch advance for a committed
    /// obligation.
    Commit {
        info: ObligationCommitInfo,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
    },
    /// Span/log, trace event, metrics, debt-monitor entry, and epoch
    /// advance for an aborted obligation.
    Abort {
        info: ObligationAbortInfo,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
    },
    /// Trace event, metrics, and response-gated error log for a leaked
    /// obligation.
    Leak {
        info: ObligationLeakInfo,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
    },
}

/// One deferred-effect payload from any lifecycle operation on the
/// completion/cancel/settle paths (E2 S4c-2c-iii, br-asupersync-m9wsza).
///
/// The union exists because a single guard-held completion interleaves
/// obligation-settle effects (per orphan abort) with region-advance
/// effects (from each abort's advance walk) — and the settle sequencing
/// also removes the obligation's validator machine between its settle
/// dispatch and the walk. One buffer preserves that cross-kind push
/// order exactly; typed per-kind buffers would replay reordered
/// (corpus-visible trace divergence).
pub(crate) enum LifecycleEffect {
    /// An obligation lifecycle payload (reserve/settle/leak).
    Obligation(ObligationLifecycleEffect),
    /// A region lifecycle payload (mint/advance).
    Region(RegionLifecycleEffect),
    /// Post-settle removal of the obligation's cancel-protocol state
    /// machine (br-asupersync-cancelvalidator-leak-mdvuf9). The Inline
    /// wrappers call the validator directly at this slot; the buffered
    /// drain replays the removal at the same relative position.
    ValidatorRemoveObligation(ObligationId),
    /// Observer-only data emitted inside a guarded lifecycle walk.
    Observer(LifecycleObserverEffect),
}

/// Owned lifecycle observations. These values contain only runtime data;
/// buffering or abandoning one cannot call a metrics provider or subscriber.
pub(crate) enum LifecycleObserverEffect {
    ObligationCreated(RegionId),
    ObligationDischarged(RegionId),
    ObligationLeaked(RegionId),
    RegionCreated(RegionId, Option<RegionId>),
    RegionClosed(RegionId, Duration),
    DrainCompleted(RegionId, Duration),
    Reserve {
        obligation: ObligationId,
        kind: ObligationKind,
        holder: TaskId,
        region: RegionId,
    },
    Commit(ObligationCommitInfo),
    Abort(ObligationAbortInfo),
    Leak(ObligationLeakInfo),
    ProtocolViolation(&'static str, TransitionResult),
    LeakAlarm(crate::obligation::eprocess::MonitorSnapshot),
    LeakBatch {
        task_id: Option<TaskId>,
        region_id: RegionId,
        completion: &'static str,
        leak_count: usize,
        cumulative_leaks: u64,
        details: String,
        response: ObligationLeakResponse,
    },
    LeakPanicDowngraded(Option<TaskId>),
    FinalizerDebtCompleted {
        monitor: Arc<crate::observability::CancellationDebtMonitor>,
        work_type: crate::observability::WorkType,
    },
}

/// Clock handles captured without invoking the user time source.
///
/// Native completion samples this value only after releasing runtime locks.
#[derive(Debug)]
pub(crate) struct CompletionTimeSource {
    fallback: Time,
    timer: Option<TimerDriverHandle>,
}

/// Owns a runtime-state guard and a closed completion timestamp.
///
/// Restoring the previous timestamp precedes unlocking, including on unwind.
/// Owning the original guard preserves callers' existing `drop(state)`
/// boundaries; wrapping a borrowed guard would leave that mutex locked.
#[derive(Debug)]
#[must_use = "retain the completion timestamp until runtime bookkeeping finishes"]
pub(crate) struct CompletionTimeGuard<G>
where
    G: std::ops::DerefMut<Target = RuntimeState>,
{
    state: G,
    previous: Option<Time>,
}

impl<G> std::ops::Deref for CompletionTimeGuard<G>
where
    G: std::ops::DerefMut<Target = RuntimeState>,
{
    type Target = RuntimeState;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl<G> std::ops::DerefMut for CompletionTimeGuard<G>
where
    G: std::ops::DerefMut<Target = RuntimeState>,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.state
    }
}

impl<G> Drop for CompletionTimeGuard<G>
where
    G: std::ops::DerefMut<Target = RuntimeState>,
{
    fn drop(&mut self) {
        self.state.completion_time = self.previous;
    }
}

/// One-shot effects collected while a native caller owns runtime locks.
///
/// Kernel accounting and mailbox receipts are applied immediately. The owning
/// execution/retirement guard retains this batch until it has published work,
/// committed completion, and released every state/table guard. Each metrics
/// provider is retained with the observations captured under that provider.
/// Functional region-close notifications have separate storage: a configured
/// leak-policy panic may flush advisory observations inline, but must leave
/// these foreign Wakers on the execution guard until the lock is released.
#[derive(Default)]
#[must_use = "dispatch lifecycle effects after releasing runtime locks"]
pub(crate) struct LifecycleObserverBatch {
    payloads: Vec<LifecycleObserverPayload>,
    region_close_wakes: Vec<crate::record::region::RegionCloseWakes>,
    completion: NativeCompletionProgress,
}

struct LifecycleObserverPayload {
    metrics: Arc<dyn MetricsProvider>,
    effects: Vec<LifecycleObserverEffect>,
}

/// Functional completion work that must survive a configured leak panic.
///
/// A native execution/retirement guard owns this inline carrier. Taking a
/// task's waiters, cancellation targets, or monitor/link slots is irreversible;
/// stage them here before a later audit or parent-region walk can unwind.
/// Ordinary completion metrics remain on their existing one-shot observer.
#[derive(Default)]
struct NativeCompletionProgress {
    /// Prepared outside runtime locks and retained across completion recovery.
    /// Installing the fallback before sampling also records a failed attempt.
    time: Option<Time>,
    task: Option<(TaskId, RegionId)>,
    /// Opened when the task commits as retired, woken by the dispatch.
    retirement_barrier: Option<Arc<super::task_handle::RetirementBarrier>>,
    waiters: SmallVec<[TaskId; 4]>,
    cancel_targets: SmallVec<[Arc<CancelWaker>; 4]>,
    watch_effects: SmallVec<[crate::monitor::WatchEffects; 1]>,
    retired: bool,
    deadline_completion: Option<Box<super::deadline_monitor::DeadlineCompletionObservation>>,
}

impl NativeCompletionProgress {
    fn stage_task(&mut self, task: &mut TaskRecord) {
        let identity = (task.id, task.owner);
        if let Some(previous) = self.task {
            assert_eq!(previous, identity, "native completion carrier changed task");
        } else {
            self.task = Some(identity);
        }
        self.waiters.append(&mut task.waiters);
    }

    /// Keeps the barrier read while completion took the task's cancel wakers.
    /// A retry that no longer finds the record keeps the first one.
    fn stage_retirement_barrier(
        &mut self,
        barrier: Option<Arc<super::task_handle::RetirementBarrier>>,
    ) {
        if self.retirement_barrier.is_none() {
            self.retirement_barrier = barrier;
        }
    }

    fn stage_cancel_targets(&mut self, retirements: &mut TaskCompletionRetirements) {
        if let Some(mut targets) = retirements.targets.take() {
            self.cancel_targets.append(&mut targets);
        }
    }

    fn stage_watch_effects(&mut self, effects: Option<crate::monitor::WatchEffects>) {
        if let Some(effects) = effects {
            self.watch_effects.push(effects);
        }
    }

    fn mark_retired(&mut self, task_id: TaskId, owner: RegionId) {
        assert_eq!(self.task, Some((task_id, owner)));
        // Obligations, task storage, and owner membership have retired. A
        // cascading parent close may still trigger the configured leak
        // panic. Leak settlement and finish_obligation_leak_batch advance
        // those regions before that policy panic escapes, so its retry must
        // only publish retained progress, not repeat the completion core.
        // Arbitrary heap/subscriber panics are outside this recovery boundary.
        self.retired = true;
        // The owner region may close next, and its close is visible to other
        // workers before this one dispatches anything. A closed region has no
        // running child, so its last task must be joinable by then.
        if let Some(barrier) = &self.retirement_barrier {
            // A logical clock never goes back, so a missing sample is harmless.
            barrier.open_committed(self.time.unwrap_or(Time::ZERO));
        }
    }

    fn is_retired(&self, task_id: TaskId) -> bool {
        self.retired && self.task.is_some_and(|(task, _)| task == task_id)
    }

    fn restore_waiters(&mut self, task_id: TaskId, effects: &mut TaskCompletionEffects) {
        if !self.is_retired(task_id) {
            return;
        }
        let mut waiters = std::mem::take(&mut self.waiters);
        waiters.append(&mut effects.waiters);
        effects.waiters = waiters;
    }

    fn open_retirement_barrier(&mut self) {
        if !self.retired {
            return;
        }
        if let Some(barrier) = self.retirement_barrier.take() {
            // The ordinary native artifact may already have woken it. The
            // captured handle also covers a retry that finds no task record.
            contain_metrics_hook(|| barrier.open_and_wake());
            contain_metrics_hook(|| drop(barrier));
        }
    }

    fn dispatch(mut self) {
        if !self.retired {
            return;
        }
        if let Some(completion) = self.deadline_completion.take() {
            completion.publish();
        }
        for effects in std::mem::take(&mut self.watch_effects) {
            // Include final slot/gateway destruction in the boundary, beyond
            // WatchEffects' individual notification callbacks.
            contain_metrics_hook(|| effects.dispatch());
        }
        TaskCompletionRetirements::new(std::mem::take(&mut self.cancel_targets)).retire();
    }
}

impl Drop for NativeCompletionProgress {
    fn drop(&mut self) {
        // A failed cleanup can abandon the guard while runtime locks are
        // still owned. Do not invoke foreign destructors or falsely open a
        // retirement barrier for an uncommitted task.
        if let Some(barrier) = self.retirement_barrier.take() {
            std::mem::forget(barrier);
        }
        for target in self.cancel_targets.drain(..) {
            std::mem::forget(target);
        }
        for effects in self.watch_effects.drain(..) {
            std::mem::forget(effects);
        }
    }
}

impl LifecycleObserverBatch {
    /// Samples once before native completion takes any runtime or table lock.
    ///
    /// The capture closure only clones the driver and copies logical time.
    /// Publish the fallback before invoking the clock: if it panics, the
    /// execution guard resumes with that closed value instead of retrying a
    /// hostile callback. A first preparation during unwind uses the fallback
    /// directly, so clock failure cannot interrupt already-running cleanup.
    pub(crate) fn prepare_completion_time(
        &mut self,
        capture: impl FnOnce() -> CompletionTimeSource,
    ) {
        if self.completion.time.is_some() {
            return;
        }
        let source = capture();
        self.completion.time = Some(source.fallback);
        if !std::thread::panicking() {
            let now = source
                .timer
                .as_ref()
                .map_or(source.fallback, TimerDriverHandle::now);
            self.completion.time = Some(now);
        }
    }

    /// The already prepared time, including a fallback retained after panic.
    pub(crate) fn completion_time(&self) -> Time {
        self.completion
            .time
            .expect("prepare completion time before taking runtime locks")
    }

    /// Binds the prepared timestamp to the entire locked completion tail.
    ///
    /// Obligation projection, leak audits, region advancement, epoch receipts,
    /// and finalizer admission must use this guard. It owns and releases the
    /// supplied mutex guard, and never borrows this batch across bookkeeping.
    pub(crate) fn completion_time_guard<G>(&self, mut state: G) -> CompletionTimeGuard<G>
    where
        G: std::ops::DerefMut<Target = RuntimeState>,
    {
        let previous = state.completion_time.replace(self.completion_time());
        CompletionTimeGuard { state, previous }
    }

    fn for_metrics(
        &mut self,
        metrics: &Arc<dyn MetricsProvider>,
    ) -> &mut Vec<LifecycleObserverEffect> {
        if self
            .payloads
            .last()
            .is_none_or(|payload| !Arc::ptr_eq(&payload.metrics, metrics))
        {
            self.payloads.push(LifecycleObserverPayload {
                metrics: Arc::clone(metrics),
                effects: Vec::new(),
            });
        }
        &mut self.payloads.last_mut().expect("observer payload").effects
    }

    /// No runtime or task-table guard may be held here. One failed callback
    /// cannot suppress later observations or unwind through worker bookkeeping.
    pub(crate) fn dispatch(mut self) {
        let mut completion = std::mem::take(&mut self.completion);
        // A close callback may immediately join the task that closed its
        // region. Open its committed barrier before delivering those wakes.
        completion.open_retirement_barrier();
        // Functional wake delivery precedes advisory observers and survives
        // their panics. Each close token isolates every wake and retirement.
        for wakes in std::mem::take(&mut self.region_close_wakes) {
            wakes.dispatch();
        }
        completion.dispatch();
        for LifecycleObserverPayload { metrics, effects } in std::mem::take(&mut self.payloads) {
            for effect in effects {
                contain_metrics_hook(|| effect.dispatch(&*metrics));
            }
            // A provider destructor is a separate hostile callback boundary.
            contain_metrics_hook(|| drop(metrics));
        }
    }
}

impl Drop for LifecycleObserverBatch {
    fn drop(&mut self) {
        // An abandoned batch may still be beneath an outer runtime lock or
        // unwinding through incomplete kernel cleanup. Never run a provider
        // destructor there. Normal delivery takes every payload before Drop.
        // RegionCloseWakes similarly leaks only its opaque undispatched
        // handles on abandonment; execution guards normally deliver them.
        for payload in self.payloads.drain(..) {
            std::mem::forget(payload);
        }
    }
}

impl LifecycleObserverEffect {
    fn dispatch(self, metrics: &dyn MetricsProvider) {
        // Tracing's no-feature macros erase their fields.
        #[cfg(not(feature = "tracing-integration"))]
        let _ = &self;
        match self {
            Self::ObligationCreated(region) => metrics.obligation_created(region),
            Self::ObligationDischarged(region) => metrics.obligation_discharged(region),
            Self::ObligationLeaked(region) => metrics.obligation_leaked(region),
            Self::RegionCreated(region, parent) => metrics.region_created(region, parent),
            Self::RegionClosed(region, lifetime) => metrics.region_closed(region, lifetime),
            Self::DrainCompleted(region, drain) => metrics.drain_completed(region, drain),
            Self::Reserve {
                obligation,
                kind,
                holder,
                region,
            } => {
                let _guard = crate::tracing_compat::debug_span!(
                    "obligation_reserve",
                    obligation_id = ?obligation,
                    kind = ?kind,
                    holder_task = ?holder,
                    region_id = ?region
                )
                .entered();
                crate::tracing_compat::debug!(
                    obligation_id = ?obligation, kind = ?kind,
                    holder_task = ?holder, region_id = ?region,
                    "obligation reserved"
                );
                let _ = (obligation, kind, holder, region);
            }
            Self::Commit(info) => {
                let span = crate::tracing_compat::debug_span!(
                    "obligation_commit", obligation_id = ?info.id,
                    kind = ?info.kind, holder_task = ?info.holder,
                    region_id = ?info.region, duration_ns = info.duration
                );
                let _guard = span.enter();
                crate::tracing_compat::debug!(
                    obligation_id = ?info.id, kind = ?info.kind,
                    holder_task = ?info.holder, region_id = ?info.region,
                    duration_ns = info.duration, "obligation committed"
                );
                let _ = info;
            }
            Self::Abort(info) => {
                let span = crate::tracing_compat::debug_span!(
                    "obligation_abort", obligation_id = ?info.id,
                    kind = ?info.kind, holder_task = ?info.holder,
                    region_id = ?info.region, duration_ns = info.duration,
                    abort_reason = %info.reason
                );
                let _guard = span.enter();
                crate::tracing_compat::debug!(
                    obligation_id = ?info.id, kind = ?info.kind,
                    holder_task = ?info.holder, region_id = ?info.region,
                    duration_ns = info.duration, abort_reason = %info.reason,
                    "obligation aborted"
                );
                let _ = info;
            }
            Self::Leak(info) => {
                let span = crate::tracing_compat::error_span!(
                    "obligation_leak", obligation_id = ?info.id,
                    kind = ?info.kind, holder_task = ?info.holder,
                    region_id = ?info.region, duration_ns = info.duration,
                    acquired_at = %info.acquired_at
                );
                let _guard = span.enter();
                #[allow(clippy::single_match, unused_variables)]
                match info.acquire_backtrace.as_ref() {
                    Some(backtrace) => crate::tracing_compat::error!(
                        obligation_id = ?info.id, kind = ?info.kind,
                        holder_task = ?info.holder, region_id = ?info.region,
                        duration_ns = info.duration, acquired_at = %info.acquired_at,
                        acquire_backtrace = ?backtrace, "obligation leaked"
                    ),
                    None => crate::tracing_compat::error!(
                        obligation_id = ?info.id, kind = ?info.kind,
                        holder_task = ?info.holder, region_id = ?info.region,
                        duration_ns = info.duration, acquired_at = %info.acquired_at,
                        "obligation leaked"
                    ),
                }
            }
            Self::ProtocolViolation(operation, result) => {
                log_cancel_protocol_violation(operation, &result);
            }
            Self::LeakAlarm(snapshot) => {
                crate::tracing_compat::warn!(
                    e_value = snapshot.e_value,
                    threshold = snapshot.threshold,
                    observations = snapshot.observations,
                    "obligation leak monitor alarm: {snapshot}"
                );
                let _ = snapshot;
            }
            Self::LeakBatch {
                task_id,
                region_id,
                completion,
                leak_count,
                cumulative_leaks,
                details,
                response,
            } => {
                match response {
                    ObligationLeakResponse::Recover => crate::tracing_compat::warn!(
                        ?task_id, ?region_id, completion, leak_count,
                        cumulative_leaks, %details,
                        "obligation leaks recovered via auto-abort"
                    ),
                    ObligationLeakResponse::Panic => crate::tracing_compat::error!(
                        ?task_id, ?region_id, completion, leak_count,
                        cumulative_leaks, %details,
                        "obligation leaks detected (fail-fast)"
                    ),
                    ObligationLeakResponse::Log => crate::tracing_compat::error!(
                        ?task_id, ?region_id, completion, leak_count,
                        cumulative_leaks, %details, "obligation leaks detected"
                    ),
                    ObligationLeakResponse::Silent => {}
                }
                let _ = (
                    task_id,
                    region_id,
                    completion,
                    leak_count,
                    cumulative_leaks,
                    details,
                );
            }
            Self::LeakPanicDowngraded(task_id) => {
                crate::tracing_compat::error!(
                    ?task_id,
                    "obligation leaks detected during panic; downgrading Panic policy to Log to prevent double-panic abort"
                );
                let _ = task_id;
            }
            Self::FinalizerDebtCompleted { monitor, work_type } => {
                monitor.record_completed_work(work_type);
            }
        }
    }
}

/// Sink for [`LifecycleEffect`] payloads (E2 S4c, br-asupersync-m9wsza;
/// unified from the earlier per-kind sinks in S4c-2c-iii).
pub(crate) enum LifecycleEffectsSink<'b> {
    /// Dispatch each effect inline at its historical position (unified
    /// shape — behavior-identical to the pre-seam wrappers).
    Inline,
    /// Accumulate payloads for dispatch after shard-guard release
    /// (sharded shape; the wrapper-side resolution arms construct this —
    /// E2 S4c-2c-iv).
    Buffered(&'b mut Vec<LifecycleEffect>),
    /// Apply kernel accounting immediately but retain observations for the
    /// task-completion token's post-unlock dispatch.
    Completion(&'b mut Vec<LifecycleObserverEffect>),
    /// Native completion buffers shard effects while close Wakers move
    /// directly to a caller-owned guard that survives completion unwind.
    NativeBuffered {
        buffer: &'b mut Vec<LifecycleEffect>,
        close_wakes: &'b mut Vec<crate::record::region::RegionCloseWakes>,
    },
    /// Embedded native completion applies kernel effects immediately and
    /// keeps functional close Wakers apart from advisory observations.
    NativeCompletion {
        observers: &'b mut Vec<LifecycleObserverEffect>,
        close_wakes: &'b mut Vec<crate::record::region::RegionCloseWakes>,
    },
}

/// Obligation-table target for the completion C-phases
/// (E2 S3b, br-asupersync-m9wsza) — the shard-C twin of
/// [`AdmissionRegionTarget`].
///
/// The completion phases touch the obligation table only through shared
/// references here (`ids_for_holder`/`get` leak collection, the
/// leak-handler's pending dedup read, and `sorted_pending_ids_for_holder`
/// orphan enumeration); settle mutations route through the S3a core
/// ([`RuntimeState::settle_obligation_reads`] plus the table op) with
/// their effects deferred.
///
/// REACHABILITY (E2 S4c-2c-iv, fork option C): on `with_sharded_state`
/// builds, obligations mint into and settle against ShardedState's shard
/// C — the public lifecycle wrappers resolve the `External` arm from
/// `RuntimeState::shard_tables`, run the `_in` cores under the held C
/// guard with a buffered sink, and replay the deferred effects after
/// release. Directly constructed states (lab, tests) have no shard
/// bundle and stay `Embedded`. Panic-on-leak escalation currently
/// unwinds through the held guards on the sharded shape
/// (poison-tolerated; recorded on `handle_obligation_leaks`).
pub(crate) enum CompletionObligationTarget<'g> {
    /// Read the embedded `RuntimeState::obligations` table (unified shape).
    Embedded,
    /// Read an external ShardedState shard-C table (sharded shape).
    External(crate::sync::ContendedMutexGuard<'g, ObligationTable>),
}

impl CompletionObligationTarget<'_> {
    /// Resolves the target to the obligation table, borrowing the embedded
    /// table only in the `Embedded` arm so callers can keep using `self`
    /// around each table operation.
    #[inline]
    fn resolve_ref<'s>(&'s self, embedded: &'s ObligationTable) -> &'s ObligationTable {
        match self {
            Self::Embedded => embedded,
            Self::External(guard) => guard,
        }
    }

    /// Mutable variant of [`Self::resolve_ref`], for the region-finalized
    /// fence the advance walk stamps on region close (E2 S4b,
    /// br-asupersync-m9wsza).
    #[inline]
    fn resolve_mut<'s>(&'s mut self, embedded: &'s mut ObligationTable) -> &'s mut ObligationTable {
        match self {
            Self::Embedded => embedded,
            Self::External(guard) => guard,
        }
    }
}

/// One deferred-effect payload from a region lifecycle operation —
/// minting (E2 S4c-2b) or the advance walk (E2 S4b-3)
/// (br-asupersync-m9wsza): a validator or instrumentation dispatch that
/// must never run while a shard guard is held. The unified shape
/// dispatches each payload inline at its historical position; the
/// guard-held shape (S4c) buffers them for post-release dispatch.
pub(crate) enum RegionLifecycleEffect {
    /// Validator tracking, trace event, metrics, and epoch advance for a
    /// freshly minted root region.
    CreatedRoot { region_id: RegionId, now: Time },
    /// Pressure-priority registration, validator tracking, trace event,
    /// metrics, resource-envelope registration, and epoch advance for a
    /// freshly minted child region.
    CreatedChild {
        region_id: RegionId,
        parent: RegionId,
        now: Time,
        priority: RegionPriority,
        budget: Budget,
        capability_budget: CapabilityBudget,
        /// False for a race branch's region, which is not a governed
        /// workload (kpmoy5.2.2).
        register_envelope: bool,
    },
    /// Finalize-boundary validator transition (+ verdict logging and
    /// snapshot-cache invalidation on violation).
    FinalizeValidation {
        region_id: RegionId,
        finalization_event: RegionEvent,
        context: RegionContext,
    },
    /// Close-completion finalized-accounting check.
    CloseValidation { region_id: RegionId },
    /// `RegionCloseBegin` trace event for a sealed region that began its
    /// non-cancelling close because its work finished
    /// (br-asupersync-issue65-criticisms-kpmoy5.2.2).
    SealedCloseBegin {
        region_id: RegionId,
        parent: Option<RegionId>,
        now: Time,
    },
    /// Explicit formal region state transition (`Closing -> Draining` or
    /// `Closing | Draining -> Finalizing`) for the opt-in bounded lifecycle observer.
    StateChanged {
        region_id: RegionId,
        parent: Option<RegionId>,
        from: crate::record::region::RegionState,
        to: crate::record::region::RegionState,
        cause: crate::trace::RegionTransitionCause,
        now: Time,
    },
    /// `RegionCloseComplete` trace event + `region_closed` lifetime metric
    /// (+ `drain_completed` for a cancelled region) for a completed close;
    /// `created_at` and the cancel stamp were captured before the arena
    /// removal.
    RegionClosed {
        region_id: RegionId,
        parent: Option<RegionId>,
        created_at: Time,
        cancel_reported_at: Option<Arc<AtomicU64>>,
    },
    /// Retire validator state after the queued close checks and instrumentation.
    RemoveValidator { region_id: RegionId },
}

/// Outcome of `RuntimeState::admit_local_spawn_request_in`
/// (br-asupersync-i9y5wb / A2.2a).
///
/// Mirrors [`SpawnAdmission`] for the owner-pinned local lane; the
/// admitted arm carries the built [`LocalStoredTask`] because local tasks
/// are stored thread-locally by the calling worker, not centrally.
pub enum LocalSpawnAdmission {
    /// Admitted; after releasing the state lock, the calling worker must store
    /// the task in its thread-local slot and publish its callback-free ready or
    /// cancel lane through `cancel_publication`. Admission has already pinned
    /// the task record to the owner worker.
    Admitted {
        /// Canonical arena task id (replaces the provisional mailbox id).
        task_id: TaskId,
        /// Scheduling priority from the request budget.
        priority: u8,
        /// The local task, ready for thread-local storage.
        stored: LocalStoredTask,
        /// One-shot abort handoff. The caller must first store the local task,
        /// then publish its callback-free runnable lane through this token and
        /// dispatch the returned Wakers after releasing scheduler locks.
        cancel_publication: crate::runtime::spawn_mailbox::AdmissionPublication,
        /// One-shot spawn observer delivery, dispatched only after thread-local
        /// storage and the owner-local runnable lane are both visible.
        spawn_effects: TaskSpawnEffects,
    },
    /// Denied; the caller must resolve the request after releasing the
    /// state lock (`resolve_cancelled` for `RegionClosed`/`RegionNotFound`,
    /// `resolve_failed` otherwise).
    Denied {
        /// The unresolved request (slots + credit intact).
        request: crate::runtime::spawn_mailbox::LocalSpawnRequest,
        /// Why admission refused.
        error: SpawnError,
    },
}

/// Errors that can occur when spawning a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    /// The runtime backing a weak handle has already been dropped.
    RuntimeUnavailable,
    /// The target region does not exist.
    RegionNotFound(RegionId),
    /// The target region is closed or draining and cannot accept new tasks.
    RegionClosed(RegionId),
    /// Local spawn attempted without an active worker-local scheduler.
    LocalSchedulerUnavailable,
    /// Named service registration failed during spawn.
    NameRegistrationFailed {
        /// The attempted service name.
        name: String,
        /// Deterministic failure reason.
        reason: String,
    },
    /// The target region has reached its admission limit.
    RegionAtCapacity {
        /// The region that rejected the spawn.
        region: RegionId,
        /// The configured admission limit.
        limit: usize,
        /// The number of live tasks at the time of rejection.
        live: usize,
    },
    /// Authorization failed: caller lacks permission to create tasks in the target region.
    AuthorizationDenied {
        /// The region that denied access.
        region: RegionId,
        /// The capability context that was checked.
        cx_id: String,
    },
    /// The one-shot canonical-identity slot was already reserved by another
    /// spawn request.
    AdmissionSlotAlreadyReserved {
        /// Provisional mailbox identity of the rejected request.
        task_id: TaskId,
    },
}

/// Refusal from opt-in startup preparation of native root cleanup.
/// This is capacity admission, not a promise to recover from process OOM.
#[derive(Debug)]
pub enum PreparedCleanupError {
    /// Configure a nonzero bounded capacity before preparing cleanup.
    Disabled,
    /// The configured number of pending preparations is already owned.
    AtCapacity,
    /// Capacity cannot change while prepared records remain owned.
    ReservationsActive,
    /// Region is absent or already closing.
    RegionUnavailable,
    /// A fallible backing-storage reservation failed.
    StorageUnavailable,
    /// Existing task infrastructure could not be admitted during startup.
    TaskAdmission(SpawnError),
}

type PreparedCleanupInfrastructure = (
    TaskId,
    crate::runtime::TaskHandle<()>,
    crate::cx::Cx,
    crate::runtime::task_handle::TaskResultSender<()>,
    TaskSpawnEffects,
);

struct PreparedCleanupTask {
    infrastructure: PreparedCleanupInfrastructure,
    table: Option<Arc<crate::sync::ContendedMutex<TaskTable>>>,
}

struct PreparedCleanupRetirementPayload {
    _record: TaskRecord,
    _infrastructure: PreparedCleanupInfrastructure,
    _table: Option<Arc<crate::sync::ContendedMutex<TaskTable>>>,
}

pub(crate) struct PreparedCleanupRetirement {
    payload: Option<PreparedCleanupRetirementPayload>,
    outstanding: Arc<AtomicUsize>,
}

impl Drop for PreparedCleanupRetirement {
    fn drop(&mut self) {
        struct FinishRetirement<'a>(&'a AtomicUsize);
        impl Drop for FinishRetirement<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        if let Some(payload) = self.payload.take() {
            let _finished = FinishRetirement(&self.outstanding);
            if let Err(panic) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
            {
                std::mem::forget(panic);
            }
        }
    }
}

#[cfg(test)]
mod prepared_cleanup_manual_tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    #[derive(Debug)]
    struct DropProbeEntropy {
        runtime: std::sync::Weak<crate::sync::ContendedMutex<RuntimeState>>,
        drops: Arc<AtomicUsize>,
        would_deadlock: Arc<AtomicBool>,
        panic_on_drop: bool,
        child: bool,
    }

    impl crate::util::EntropySource for DropProbeEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) {
            dest.fill(0);
        }
        fn next_u64(&self) -> u64 {
            0
        }
        fn fork(&self, _task: TaskId) -> Arc<dyn crate::util::EntropySource> {
            Arc::new(Self {
                runtime: self.runtime.clone(),
                drops: Arc::clone(&self.drops),
                would_deadlock: Arc::clone(&self.would_deadlock),
                panic_on_drop: self.panic_on_drop,
                child: true,
            })
        }
        fn source_id(&self) -> &'static str {
            "prepared-cleanup-drop-probe"
        }
    }

    impl Drop for DropProbeEntropy {
        fn drop(&mut self) {
            if self.child {
                let runtime = self
                    .runtime
                    .upgrade()
                    .expect("runtime retained during receipt retirement");
                self.would_deadlock
                    .store(runtime.try_lock().is_err(), Ordering::Release);
                self.drops.fetch_add(1, Ordering::AcqRel);
                assert!(!self.panic_on_drop, "injected provider destructor panic");
            }
        }
    }

    #[test]
    fn unused_prepared_cleanup_teardown_does_not_publish_spawn() {
        struct CallbackDrop(Arc<AtomicUsize>);
        impl Drop for CallbackDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let trace = {
            let mut state = RuntimeState::new();
            let root = state.create_root_region(Budget::INFINITE);
            state.configure_prepared_cleanup(1).unwrap();
            let guard = CallbackDrop(Arc::clone(&drops));
            assert!(
                state
                    .prepare_async_cleanup_in(
                        root,
                        async move {
                            drop(guard);
                        },
                        &mut AdmissionTaskTarget::Embedded,
                        None
                    )
                    .is_ok()
            );
            assert_eq!(state.tasks.live_task_count(), 0);
            state.trace.clone()
        };
        assert_eq!(drops.load(Ordering::Acquire), 1);
        assert!(
            !trace
                .snapshot()
                .iter()
                .any(|event| event.kind == crate::trace::TraceEventKind::Spawn)
        );
    }

    #[test]
    fn manual_cleanup_releases_exact_generation_without_phantom_spawn_or_callback() {
        for external in [false, true] {
            for sync_handoff in [false, true] {
                for abandoned in [false, true] {
                    for panic_on_drop in [false, true] {
                        let runtime = Arc::new(crate::sync::ContendedMutex::new(
                            "prepared-state-test",
                            RuntimeState::new(),
                        ));
                        let mut state = runtime
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let drops = Arc::new(AtomicUsize::new(0));
                        let would_deadlock = Arc::new(AtomicBool::new(false));
                        state.entropy_source = Arc::new(DropProbeEntropy {
                            runtime: Arc::downgrade(&runtime),
                            drops: Arc::clone(&drops),
                            would_deadlock: Arc::clone(&would_deadlock),
                            panic_on_drop,
                            child: false,
                        });
                        let root = state.create_root_region(Budget::INFINITE);
                        let table = external.then(|| {
                            Arc::new(crate::sync::ContendedMutex::new(
                                "prepared-cleanup-test",
                                TaskTable::new(),
                            ))
                        });
                        state.configure_prepared_cleanup(1).unwrap();
                        let ran = Arc::new(AtomicUsize::new(0));
                        let completed = Arc::clone(&ran);
                        {
                            let mut target =
                                table
                                    .as_ref()
                                    .map_or(AdmissionTaskTarget::Embedded, |table| {
                                        AdmissionTaskTarget::External(
                                            table
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                                        )
                                    });
                            assert!(
                                state
                                    .prepare_async_cleanup_in(
                                        root,
                                        async move {
                                            completed.fetch_add(1, Ordering::AcqRel);
                                        },
                                        &mut target,
                                        table.clone()
                                    )
                                    .is_ok()
                            );
                        }
                        let reserved = state
                            .prepared_cleanup_tasks
                            .values()
                            .next()
                            .unwrap()
                            .infrastructure
                            .0;
                        let retired_cx = Arc::downgrade(
                            &state
                                .prepared_cleanup_tasks
                                .values()
                                .next()
                                .unwrap()
                                .infrastructure
                                .2
                                .inner,
                        );
                        assert!(
                            !state
                                .trace
                                .snapshot()
                                .iter()
                                .any(|event| event.kind == crate::trace::TraceEventKind::Spawn)
                        );
                        let region = state.regions.get(root.arena_index()).unwrap();
                        region.begin_close(None);
                        assert!(region.begin_finalize());
                        let (finalizer, mut receipt) = if sync_handoff {
                            state.run_sync_finalizers(root).unwrap()
                        } else {
                            state.pop_region_finalizer(root).unwrap()
                        };
                        assert!(state.prepared_cleanup_tasks.is_empty());
                        assert!(
                            matches!(
                                state.configure_prepared_cleanup(1),
                                Err(PreparedCleanupError::ReservationsActive)
                            ),
                            "retained resources consume capacity until actual retirement"
                        );
                        let replacement = {
                            let mut target =
                                table
                                    .as_ref()
                                    .map_or(AdmissionTaskTarget::Embedded, |table| {
                                        AdmissionTaskTarget::External(
                                            table
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner),
                                        )
                                    });
                            let tasks = target.resolve(&mut state.tasks);
                            assert_eq!(tasks.live_task_count(), 0);
                            let index = tasks.insert_task_with(|id| {
                                TaskRecord::new(TaskId::from_arena(id), root, Budget::INFINITE)
                            });
                            assert_eq!(
                                index.index(),
                                reserved.arena_index().index(),
                                "dormant slot became reusable"
                            );
                            assert_ne!(index.generation(), reserved.arena_index().generation());
                            tasks.remove(index).unwrap()
                        };
                        drop(state);
                        drop(replacement);
                        if abandoned {
                            drop(finalizer);
                        } else {
                            let Finalizer::Async(mut future) = finalizer else {
                                panic!("async callback");
                            };
                            assert!(matches!(
                                future
                                    .as_mut()
                                    .poll(&mut Context::from_waker(Waker::noop())),
                                Poll::Ready(())
                            ));
                            drop(future);
                        }
                        let mut state = runtime
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if abandoned {
                            state.abandon_manual_finalizer(&mut receipt).unwrap();
                        } else {
                            state.complete_manual_finalizer(&mut receipt).unwrap();
                        }
                        assert!(receipt.is_settled());
                        assert!(state.can_region_complete_close(root));
                        assert!(
                            retired_cx.upgrade().is_some(),
                            "settlement transfers retirement, never drops payloads under caller lock"
                        );
                        assert_eq!(ran.load(Ordering::Acquire), usize::from(!abandoned));
                        assert!(matches!(
                            state.complete_manual_finalizer(&mut receipt),
                            Err(ManualFinalizerReceiptError::AlreadySettled)
                        ));
                        assert_eq!(
                            drops.load(Ordering::Acquire),
                            0,
                            "handoff/settlement retain foreign resources"
                        );
                        drop(receipt); // Adversarial allowed caller: still holds the state mutex.
                        assert_eq!(
                            drops.load(Ordering::Acquire),
                            0,
                            "receipt Drop cannot retire foreign resources"
                        );
                        assert!(state.has_prepared_cleanup_retirements());
                        drop(state);
                        crate::runtime::builder::retire_prepared_cleanup_batch(&runtime);
                        assert_eq!(
                            drops.load(Ordering::Acquire),
                            1,
                            "external owner retired the actual forked entropy resource"
                        );
                        assert!(
                            !would_deadlock.load(Ordering::Acquire),
                            "native owner held no runtime lock during provider Drop"
                        );
                        assert!(
                            retired_cx.upgrade().is_none(),
                            "native out-of-lock retirement releases prepared Cx"
                        );
                        let mut state = runtime
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        assert!(
                            !state.has_prepared_cleanup_retirements(),
                            "unwind-safe retirement credit returned"
                        );
                        assert!(
                            state.prepared_cleanup_retirements.capacity() >= 1,
                            "sequential retirement must recycle reserved queue storage"
                        );
                        state
                            .configure_prepared_cleanup(1)
                            .expect("capacity reusable after actual retirement");
                        assert!(
                            !state
                                .trace
                                .snapshot()
                                .iter()
                                .any(|event| event.kind == crate::trace::TraceEventKind::Spawn)
                        );
                    }
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native_pump_retirement_tests {
        use super::*;
        use crate::runtime::current_thread::{CurrentThreadDriver, DriverPumpOutcome};
        use crate::runtime::scheduler::three_lane::ThreeLaneScheduler;
        use crate::sync::ContendedMutex;
        use crate::time::{TimerDriverHandle, VirtualClock};
        use std::time::Duration;

        struct Fixture {
            runtime: Arc<ContendedMutex<RuntimeState>>,
            scheduler: ThreeLaneScheduler,
            driver: CurrentThreadDriver,
            root: RegionId,
            clock: Arc<VirtualClock>,
            timer: TimerDriverHandle,
            drops: Arc<AtomicUsize>,
            would_deadlock: Arc<AtomicBool>,
            wakes: Arc<AtomicUsize>,
            notified_under_lock: Arc<AtomicBool>,
        }

        impl Fixture {
            fn new(count: usize, panic_on_drop: bool) -> Self {
                let runtime = Arc::new(ContendedMutex::new(
                    "prepared-pump-test",
                    RuntimeState::new(),
                ));
                let clock = Arc::new(VirtualClock::new());
                let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
                let drops = Arc::new(AtomicUsize::new(0));
                let would_deadlock = Arc::new(AtomicBool::new(false));
                let (root, child) = {
                    let mut state = runtime.lock().unwrap();
                    state.set_timer_driver(timer.clone());
                    let root = state.create_root_region(Budget::INFINITE);
                    let child = state.create_child_region(root, Budget::INFINITE).unwrap();
                    state.configure_prepared_cleanup(count).unwrap();
                    let original_entropy = std::mem::replace(
                        &mut state.entropy_source,
                        Arc::new(DropProbeEntropy {
                            runtime: Arc::downgrade(&runtime),
                            drops: Arc::clone(&drops),
                            would_deadlock: Arc::clone(&would_deadlock),
                            panic_on_drop,
                            child: false,
                        }),
                    );
                    for _ in 0..count {
                        assert!(
                            state
                                .prepare_async_cleanup_in(
                                    child,
                                    async {},
                                    &mut AdmissionTaskTarget::Embedded,
                                    None,
                                )
                                .is_ok()
                        );
                    }
                    state.entropy_source = original_entropy;
                    let region = state.region(child).unwrap();
                    region.begin_close(None);
                    assert!(region.begin_finalize());
                    (root, child)
                };

                let mut scheduler = ThreeLaneScheduler::new(1, &runtime);
                let wakes = Arc::new(AtomicUsize::new(0));
                let notified_under_lock = Arc::new(AtomicBool::new(false));
                let observed_wakes = Arc::clone(&wakes);
                let observed_lock = Arc::clone(&notified_under_lock);
                let weak_runtime = Arc::downgrade(&runtime);
                scheduler.set_host_wake_notifier(Arc::new(move || {
                    if let Some(runtime) = weak_runtime.upgrade()
                        && runtime.try_lock().is_err()
                    {
                        observed_lock.store(true, Ordering::Release);
                    }
                    observed_wakes.fetch_add(1, Ordering::AcqRel);
                }));

                for _ in 0..count {
                    let (finalizer, mut receipt) =
                        runtime.lock().unwrap().pop_region_finalizer(child).unwrap();
                    // Manual handoff, unlike ordinary native finalizer polling,
                    // places dormant infrastructure in the retirement queue.
                    drop(finalizer);
                    runtime
                        .lock()
                        .unwrap()
                        .abandon_manual_finalizer(&mut receipt)
                        .unwrap();
                }
                {
                    let state = runtime.lock().unwrap();
                    assert_eq!(state.prepared_cleanup_retirements.len(), count);
                    assert!(state.has_queued_prepared_cleanup_retirements());
                    assert!(state.has_prepared_cleanup_retirements());
                }
                let driver = CurrentThreadDriver::new(None, scheduler.local_store_key());
                driver.hold_worker(scheduler.take_workers().pop().unwrap());
                Self {
                    runtime,
                    scheduler,
                    driver,
                    root,
                    clock,
                    timer,
                    drops,
                    would_deadlock,
                    wakes,
                    notified_under_lock,
                }
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                self.driver.shutdown();
            }
        }

        struct TimerWake(Arc<AtomicUsize>);

        impl std::task::Wake for TimerWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        #[test]
        fn native_pump_retires_manual_storage_in_bounded_turns_with_ready_work() {
            for panic_on_drop in [false, true] {
                let fixture = Fixture::new(2, panic_on_drop);
                let polls = Arc::new(AtomicUsize::new(0));
                let task_polls = Arc::clone(&polls);
                let (task, handle) = fixture
                    .runtime
                    .lock()
                    .unwrap()
                    .create_task(
                        fixture.root,
                        Budget::INFINITE,
                        std::future::poll_fn(move |cx| {
                            let poll = task_polls.fetch_add(1, Ordering::AcqRel) + 1;
                            if poll == 3 {
                                Poll::Ready(31_u8)
                            } else {
                                cx.waker().wake_by_ref();
                                Poll::Pending
                            }
                        }),
                    )
                    .unwrap();
                fixture.scheduler.spawn(task, 0);

                let timer_wakes = Arc::new(AtomicUsize::new(0));
                let _timer = fixture.timer.register(
                    Time::from_nanos(1_000_000),
                    Waker::from(Arc::new(TimerWake(Arc::clone(&timer_wakes)))),
                );
                fixture.clock.advance(1_000_000);
                assert_eq!(
                    fixture.driver.try_pump(0),
                    DriverPumpOutcome::BudgetExhausted(0)
                );
                assert_eq!(fixture.drops.load(Ordering::Acquire), 0);
                assert_eq!(timer_wakes.load(Ordering::Acquire), 0);
                assert_eq!(polls.load(Ordering::Acquire), 0);

                assert_eq!(
                    fixture.driver.try_pump(1),
                    DriverPumpOutcome::BudgetExhausted(1)
                );
                assert_eq!(fixture.drops.load(Ordering::Acquire), 1);
                assert_eq!(timer_wakes.load(Ordering::Acquire), 1);
                assert_eq!(polls.load(Ordering::Acquire), 0);
                assert_eq!(
                    fixture.scheduler.host_next_wake_after(false),
                    Some(Duration::ZERO)
                );
                assert_eq!(
                    fixture
                        .runtime
                        .lock()
                        .unwrap()
                        .prepared_cleanup_retirements
                        .len(),
                    1
                );

                assert_eq!(
                    fixture.driver.try_pump(1),
                    DriverPumpOutcome::BudgetExhausted(1)
                );
                assert_eq!(fixture.drops.load(Ordering::Acquire), 2);
                assert_eq!(polls.load(Ordering::Acquire), 0);
                assert_eq!(
                    fixture.driver.try_pump(1),
                    DriverPumpOutcome::BudgetExhausted(1)
                );
                assert_eq!(polls.load(Ordering::Acquire), 1);
                let _ = fixture.driver.try_pump(4);
                assert!(handle.is_finished());
                assert_eq!(polls.load(Ordering::Acquire), 3);
                assert_eq!(fixture.scheduler.host_next_wake_after(false), None);
                assert!(!fixture.would_deadlock.load(Ordering::Acquire));
                assert!(!fixture.notified_under_lock.load(Ordering::Acquire));
                assert!(fixture.wakes.load(Ordering::Acquire) >= 2);

                let mut state = fixture.runtime.lock().unwrap();
                assert!(!state.has_prepared_cleanup_retirements());
                assert!(!state.has_queued_prepared_cleanup_retirements());
                assert!(state.prepared_cleanup_retirements.capacity() >= 2);
                state.configure_prepared_cleanup(2).unwrap();
            }
        }

        #[test]
        fn native_pump_observes_in_flight_retirement_without_busy_spinning() {
            let fixture = Fixture::new(1, false);
            let batch = fixture
                .runtime
                .lock()
                .unwrap()
                .take_prepared_cleanup_retirements();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let retire = std::thread::spawn(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(batch);
            });
            entered_rx.recv().unwrap();

            let before_hint = fixture.scheduler.host_next_wake_after(false);
            let before_drop_count = fixture.drops.load(Ordering::Acquire);
            let before_pump = fixture.driver.try_pump(1);
            let (queued, outstanding) = {
                let state = fixture.runtime.lock().unwrap();
                (
                    state.has_queued_prepared_cleanup_retirements(),
                    state.has_prepared_cleanup_retirements(),
                )
            };
            // Release the helper before checking observations so a failing
            // assertion cannot leave a live thread waiting for the test.
            release_tx.send(()).unwrap();
            retire.join().unwrap();

            assert_eq!(before_hint, Some(Duration::from_millis(250)));
            assert_eq!(before_drop_count, 0);
            assert_eq!(before_pump, DriverPumpOutcome::Idle);
            assert!(!queued);
            assert!(outstanding);
            assert_eq!(fixture.drops.load(Ordering::Acquire), 1);
            assert!(!fixture.would_deadlock.load(Ordering::Acquire));
            assert!(
                !fixture
                    .runtime
                    .lock()
                    .unwrap()
                    .has_prepared_cleanup_retirements()
            );
            assert_eq!(fixture.scheduler.host_next_wake_after(false), None);
        }
    }
}

impl fmt::Debug for PreparedCleanupRetirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedCleanupRetirement")
    }
}

impl SpawnError {
    /// Returns the stable machine-readable error code for this variant.
    ///
    /// Codes are allocated from the `ASUP-E00x` range (core runtime spawn
    /// errors) of the asupersync error-code registry and are stable across
    /// releases: agents and tooling may match on them. The same code is
    /// embedded as the leading `[ASUP-ENNN]` token of the [`Display`]
    /// rendering.
    ///
    /// [`Display`]: std::fmt::Display
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RuntimeUnavailable => "ASUP-E001",
            Self::RegionNotFound(_) => "ASUP-E002",
            Self::RegionClosed(_) => "ASUP-E003",
            Self::LocalSchedulerUnavailable => "ASUP-E004",
            Self::NameRegistrationFailed { .. } => "ASUP-E005",
            Self::RegionAtCapacity { .. } => "ASUP-E006",
            Self::AuthorizationDenied { .. } => "ASUP-E007",
            Self::AdmissionSlotAlreadyReserved { .. } => "ASUP-E008",
        }
    }
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RuntimeUnavailable => write!(
                f,
                "[ASUP-E001] runtime is no longer available — the runtime behind this \
                 handle was dropped or shut down; spawn before shutdown begins, or hold \
                 a strong runtime reference for the spawner's lifetime"
            ),
            Self::RegionNotFound(id) => write!(
                f,
                "[ASUP-E002] region not found: {id:?} — the region id is stale (its \
                 region already closed); spawn into a live ancestor or re-check the \
                 handle that produced this id"
            ),
            Self::RegionClosed(id) => write!(
                f,
                "[ASUP-E003] region closed: {id:?} — the target region is closing or \
                 closed and admits no new tasks; spawn into a live region, or treat \
                 this as the normal spawn-vs-shutdown race and stop spawning"
            ),
            Self::LocalSchedulerUnavailable => write!(
                f,
                "[ASUP-E004] local spawn requires an active worker scheduler — \
                 spawn_local only works from a worker thread; use spawn for Send \
                 tasks or move this call inside runtime worker context"
            ),
            Self::NameRegistrationFailed { name, reason } => write!(
                f,
                "[ASUP-E005] name registration failed: name={name} reason={reason} — \
                 the service name is already leased or invalid; pick a unique name or \
                 release/await the existing lease first"
            ),
            Self::RegionAtCapacity {
                region,
                limit,
                live,
            } => write!(
                f,
                "[ASUP-E006] region admission limit reached: region={region:?} \
                 limit={limit} live={live} — back-pressure point: await task \
                 completions before spawning more, or raise the region's admission \
                 limit if the capacity was misconfigured"
            ),
            Self::AuthorizationDenied { region, cx_id } => write!(
                f,
                "[ASUP-E007] authorization denied: caller lacks permission to create \
                 tasks in region {region:?} (cx={cx_id}) — the capability context was \
                 narrowed without spawn rights; pass a Cx with HasSpawn for this \
                 region, or spawn via the owning scope instead"
            ),
            Self::AdmissionSlotAlreadyReserved { task_id } => write!(
                f,
                "[ASUP-E008] admission identity slot already reserved: task={task_id:?} — \
                 each spawn request requires a fresh AdmittedTaskSlot; create the slot \
                 alongside its TaskHandle and never reuse it for another request"
            ),
        }
    }
}

impl std::error::Error for SpawnError {}

#[derive(Debug, Clone, Copy)]
enum TaskCompletionKind {
    Ok,
    Err,
    Cancelled,
    Panicked,
    Unknown,
}

impl TaskCompletionKind {
    fn from_state(state: &TaskState) -> Self {
        match state {
            TaskState::Completed(Outcome::Ok(())) => Self::Ok,
            TaskState::Completed(Outcome::Err(_)) => Self::Err,
            TaskState::Completed(Outcome::Cancelled(_)) => Self::Cancelled,
            TaskState::Completed(Outcome::Panicked(_)) => Self::Panicked,
            _ => Self::Unknown,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Err => "err",
            Self::Cancelled => "cancelled",
            Self::Panicked => "panicked",
            Self::Unknown => "unknown",
        }
    }
}

struct MaskedFinalizer {
    inner: BoxedAsyncFinalizer,
    cx_inner: Arc<crate::sync::pl::RwLock<CxInner>>,
    entered: bool,
}

impl MaskedFinalizer {
    fn new(inner: BoxedAsyncFinalizer, cx_inner: Arc<crate::sync::pl::RwLock<CxInner>>) -> Self {
        Self {
            inner,
            cx_inner,
            entered: false,
        }
    }

    fn enter_mask(&mut self) {
        if self.entered {
            return;
        }
        let mut guard = self.cx_inner.write();
        debug_assert!(
            guard.mask_depth < MAX_MASK_DEPTH,
            "mask depth exceeded MAX_MASK_DEPTH ({MAX_MASK_DEPTH}): this violates INV-MASK-BOUNDED \
             and prevents cancellation from ever being observed. \
             Reduce nesting of masked sections.",
        );
        if guard.mask_depth >= MAX_MASK_DEPTH {
            // br-asupersync-masked-finalizer-fail-open: in release
            // builds the prior code logged + returned with
            // entered=false, after which poll() called inner.poll(cx)
            // WITHOUT mask protection — finalizer could be cancelled
            // mid-cleanup, leaving resources orphaned and silently
            // violating the "MaskedFinalizer protects cleanup from
            // cancel" contract. Debug builds already panic via the
            // debug_assert above; match that posture in release. The
            // depth saturation indicates a programmer bug
            // (unboundedly nested masked sections); failing fast
            // surfaces it instead of silently dropping cleanup
            // (consistent with Plan v4 §I2 + br-asupersync-gi61n1
            // which made obligation-leak default Panic).
            let depth = guard.mask_depth;
            drop(guard);
            crate::tracing_compat::error!(
                depth = depth,
                max = MAX_MASK_DEPTH,
                "INV-MASK-BOUNDED violated: mask depth saturated, cannot mask finalizer; aborting"
            );
            panic!(
                "MaskedFinalizer: INV-MASK-BOUNDED violated — mask depth {depth} >= \
                 MAX_MASK_DEPTH {MAX_MASK_DEPTH}. Refusing to run finalizer unprotected; \
                 the runtime cannot guarantee cleanup integrity past this point. \
                 Reduce nesting of masked sections."
            );
        }
        guard.mask_depth += 1;
        drop(guard);
        self.entered = true;
        crate::cx::cancel_observation::record(
            &self.cx_inner,
            crate::cx::cancel_observation::CancelObservation::MaskEnter,
        );
    }

    fn exit_mask(&mut self) {
        if !self.entered {
            return;
        }
        let mut guard = self.cx_inner.write();
        guard.mask_depth = guard.mask_depth.saturating_sub(1);
        drop(guard);
        self.entered = false;
        crate::cx::cancel_observation::record(
            &self.cx_inner,
            crate::cx::cancel_observation::CancelObservation::MaskExit,
        );
    }
}

impl Future for MaskedFinalizer {
    type Output = ();

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
        self.enter_mask();
        let poll = self.inner.as_mut().poll(cx);
        if poll.is_ready() {
            self.exit_mask();
        }
        poll
    }
}

impl Drop for MaskedFinalizer {
    fn drop(&mut self) {
        self.exit_mask();
    }
}

impl Unpin for MaskedFinalizer {}

#[derive(Debug, Clone)]
struct LeakedObligationInfo {
    id: ObligationId,
    kind: ObligationKind,
    holder: TaskId,
    region: RegionId,
    acquired_at: SourceLocation,
    held_duration_ns: u64,
    description: Option<String>,
    /// Backtrace captured at obligation acquisition time, used for diagnostics
    /// in `mark_obligation_leaked` via `ObligationLeakInfo`.
    #[allow(dead_code)]
    // populated for diagnostic completeness; read via ObligationLeakInfo path
    acquire_backtrace: Option<Arc<Backtrace>>,
}

impl fmt::Display for LeakedObligationInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} {:?} holder={:?} region={:?} acquired_at={} held_ns={}",
            self.id, self.kind, self.holder, self.region, self.acquired_at, self.held_duration_ns
        )?;
        if let Some(desc) = &self.description {
            write!(f, " desc={desc}")?;
        }
        Ok(())
    }
}

/// A runtime-owned cancellation batch stays live through post-lock
/// publication. Its completion token follows the callbacks; merely taking
/// or abandoning the batch must never certify quiescence.
#[derive(Debug)]
#[must_use = "tracked cancellation must finish post-lock dispatch"]
pub(crate) struct TrackedCancellationEffects {
    effects: CancellationEffects<Vec<(TaskId, u8)>>,
    outstanding: Arc<AtomicUsize>,
}

impl TrackedCancellationEffects {
    pub(crate) fn into_parts(self) -> (Vec<(TaskId, u8)>, TrackedCancellationWakes) {
        let (tasks, wakes) = self.effects.into_parts();
        (
            tasks,
            TrackedCancellationWakes {
                wakes,
                outstanding: self.outstanding,
            },
        )
    }
}

/// Only successful completion of the existing panic-contained dispatch
/// boundary retires this token. Dropping or suppressing it keeps the count
/// outstanding, matching `CancelWakeEffects`' fail-closed abandonment semantics.
#[derive(Debug)]
#[must_use = "tracked cancellation callbacks must be dispatched outside locks"]
pub(crate) struct TrackedCancellationWakes {
    wakes: CancelWakeEffects,
    outstanding: Arc<AtomicUsize>,
}

impl TrackedCancellationWakes {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.wakes.is_empty()
    }

    pub(crate) fn stamp_drains(&self) {
        self.wakes.stamp_drains();
    }

    pub(crate) fn dispatch(mut self) {
        let batch_end = self.wakes.take_batch_end();
        // dispatch() returns only after all observer callbacks, wake calls,
        // and retained target destructors have run inside their unwind guards.
        // An unexpected unwind before that boundary must retain the count.
        self.wakes.dispatch();
        self.outstanding.fetch_sub(1, Ordering::Release);
        // Whoever sees one of these closes may ask for quiescence at once.
        batch_end.finish();
    }

    /// Call only after every runtime and table lock is released.
    pub(crate) fn suppress(mut self) {
        let batch_end = self.wakes.take_batch_end();
        self.wakes.suppress();
        batch_end.finish();
    }
}

#[derive(Debug, Clone)]
struct ObligationLeakError {
    task_id: Option<TaskId>,
    region_id: RegionId,
    completion: Option<TaskCompletionKind>,
    leaks: Vec<LeakedObligationInfo>,
}

impl fmt::Display for ObligationLeakError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let completion = self
            .completion
            .map_or("unknown", TaskCompletionKind::as_str);
        write!(
            f,
            "obligation leak: task={:?} region={:?} completion={} leaked={}",
            self.task_id,
            self.region_id,
            completion,
            self.leaks.len()
        )?;
        for leak in &self.leaks {
            write!(f, "\n  - {leak}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct CancelRegionNode {
    id: RegionId,
    parent: Option<RegionId>,
    depth: usize,
}

#[derive(Debug, Clone)]
struct RuntimeObservability {
    config: ObservabilityConfig,
    collector: LogCollector,
}

impl RuntimeObservability {
    fn new(config: ObservabilityConfig) -> Self {
        let collector = config.create_collector();
        Self { config, collector }
    }

    fn for_task(&self, region: RegionId, task: TaskId) -> ObservabilityState {
        ObservabilityState::new_with_config(
            region,
            task,
            &self.config,
            Some(self.collector.clone()),
        )
    }
}

/// Debt entries owned by this runtime's registered finalizers. Retiring a
/// finalizer removes only its own work, leaving independently queued monitor
/// entries intact. The drop path performs no clock or observer callbacks.
struct FinalizerDebt {
    monitor: Arc<crate::observability::CancellationDebtMonitor>,
    work_ids: HashMap<u64, u64>,
}

impl Drop for FinalizerDebt {
    fn drop(&mut self) {
        for work_id in self.work_ids.values() {
            let _ = self.monitor.remove_pending_work(*work_id);
        }
    }
}

/// The global runtime state.
///
/// This is the "Σ" from the formal semantics:
/// `Σ = ⟨R, T, O, τ_now⟩`
pub struct RuntimeState {
    /// Stable identity for this runtime state instance.
    instance_id: u64,
    /// All region records.
    pub regions: RegionTable,
    /// Task table for hot-path task state + stored futures.
    pub tasks: TaskTable,
    /// All obligation records.
    pub obligations: ObligationTable,
    /// Private association with preaccepted credits; quota lives in RegionRecord.
    admitted_obligations:
        DetHashMap<ObligationId, Arc<crate::runtime::obligation_mailbox::AdmittedObligation>>,
    /// Optional cross-table projection checks; the lab always enables these.
    obligation_conservation:
        Option<crate::runtime::obligation_conservation::ObligationConservationMonitor>,
    /// Current logical time.
    pub now: Time,
    /// Closed timestamp installed only while a native completion guard owns
    /// this state. Public state-threaded operations retain their clock policy.
    completion_time: Option<Time>,
    /// The root region.
    pub root_region: Option<RegionId>,
    /// Trace buffer for events.
    pub trace: TraceBufferHandle,
    /// Opt-in bounded formal lifecycle observer (disabled / `None` by default).
    lifecycle_observer: Option<crate::trace::LifecycleObserverHandle>,
    /// Metrics provider for runtime instrumentation.
    pub metrics: Arc<dyn MetricsProvider>,
    /// Callback-free count of panics caught while dispatching the direct
    /// task-completion metrics/trace observer token.
    task_completion_observer_panics: Arc<AtomicU64>,
    /// Callback-free count of panics caught while dispatching a one-shot task
    /// spawn metrics/trace observer token.
    task_spawn_observer_panics: Arc<AtomicU64>,
    /// I/O driver for reactor integration.
    ///
    /// When present, the runtime can wait on I/O events via the reactor.
    /// When `None`, the runtime operates in pure Lab mode without real I/O.
    io_driver: Option<IoDriverHandle>,
    /// Immutable reactor selection and advanced-capability receipt.
    ///
    /// This remains available when reactor construction fails and no
    /// [`IoDriverHandle`] exists.
    io_reactor_capability_snapshot: IoReactorCapabilitySnapshot,
    /// Timer driver for sleep/timeout operations.
    ///
    /// When present, timers use the driver's timing wheel for efficient
    /// multiplexed wakeups. When `None`, timers fall back to thread-based sleeps.
    timer_driver: Option<TimerDriverHandle>,
    /// Logical clock mode used for task contexts.
    logical_clock_mode: LogicalClockMode,
    /// Additive lab-only producer; ordinary runtime clock policy is unchanged.
    task_causality: bool,
    /// Cancel attribution configuration (cause-chain limits, memory caps).
    cancel_attribution: CancelAttributionConfig,
    /// Entropy source for capability-based randomness.
    entropy_source: Arc<dyn EntropySource>,
    /// Optional root key used to verify spawn capability macaroons.
    #[cfg(feature = "full-runtime")]
    spawn_authorization_key: Option<crate::security::key::AuthKey>,
    /// Revoked tokens that the check with this key refuses.
    #[cfg(feature = "full-runtime")]
    spawn_revocations: Option<crate::cx::macaroon::RevocationSet>,
    /// Optional observability configuration for runtime contexts.
    observability: Option<RuntimeObservability>,
    /// Blocking pool handle for offloading synchronous work.
    blocking_pool: Option<BlockingPoolHandle>,
    /// Producer-side spawn gateway, cloned into every Cx at build time
    /// (br-asupersync-hwjqyo / A2.2).
    spawn_gateway: Option<std::sync::Arc<crate::runtime::spawn_mailbox::SpawnGateway>>,
    /// Detached native heap payloads and their post-lock acknowledgements.
    heap_retirements: Arc<crate::runtime::spawn_mailbox::RegionHeapRetirementMailbox>,
    /// Producer-side obligation mailbox gateway, cloned into every Cx at
    /// build time next to the spawn gateway (br-asupersync-bi2462.13).
    obligation_gateway:
        Option<std::sync::Arc<crate::runtime::obligation_mailbox::ObligationGateway>>,
    /// Cancellation effects produced by mutation paths that cannot return a
    /// value, principally `RegionRunner::drop`. The state-lock owner must take
    /// these batches, publish their task ids, and dispatch their Wakers only
    /// after releasing the outer lock.
    pending_cancel_dispatches: Vec<TrackedCancellationEffects>,
    /// Root-drain and queued or in-flight deferred cancellation batches.
    /// Taking the queue clears the scheduler hint, but cancellation remains
    /// live until callbacks and retained targets finish outside state locks.
    outstanding_cancel_dispatches: Arc<AtomicUsize>,
    /// Lock-free scheduler hint that avoids taking the state lock when the
    /// deferred cancellation queue is empty.
    pending_cancel_dispatch_ready: Arc<AtomicBool>,
    /// Pending scheduler notification, shared with the state mutex's unlock hook.
    ///
    /// Producers set only an atomic flag beneath RuntimeState. The hook upgrades
    /// the coordinator and wakes Parkers, the reactor, and the host after unlock,
    /// so neither callbacks nor a final coordinator destructor run under state.
    pending_cancel_dispatch_wake: Arc<crate::runtime::scheduler::three_lane::DeferredCancelWake>,
    /// Live runtime monitors and links, fired when a watched task finishes
    /// (br-asupersync-issue65-criticisms-kpmoy5.6.1). Empty unless a task
    /// called `Cx::monitor`, `Cx::link` or `Cx::link_trapping`.
    task_watches: crate::monitor::TaskWatches,
    /// `(watcher, monitored, completion time)` per delivered DOWN, oldest
    /// first, for post-run oracle hydration (the lab's `down_order`).
    /// Bounded by [`RuntimeState::bound_oracle_histories`] on native
    /// runtimes; empty unless monitors fire.
    down_history: VecDeque<(TaskId, TaskId, Time)>,
    down_history_limit: Option<usize>,
    /// Shard-table handle bundle for `with_sharded_state` builds
    /// (E2 S4c-2c-iv, br-asupersync-m9wsza).
    ///
    /// `None` on the unified shape and for every directly constructed
    /// state (lab runtime, tests) — all table targets then resolve
    /// `Embedded` and behavior is byte-identical to the pre-flip runtime.
    /// The builder installs the bundle right after `ShardedState`
    /// construction, and the public lifecycle wrappers resolve their
    /// table targets from it internally (wrapper-side resolution): lock
    /// the needed shard handles in canonical order (A before C; the
    /// unified state lock is already held by the caller and precedes
    /// both), run the `_in` core with a `Buffered` sink, release the
    /// shard guards, then drain the deferred effects. Region records
    /// deliberately stay embedded this round (the S4c-2c-iv fork
    /// decision, option C): reference-returning region accessors cannot
    /// resolve a shard mutex, so shard B stays dormant pending the
    /// closure-accessor decision recorded on the bead.
    shard_tables: Option<Arc<crate::runtime::sharded_state::ShardedState>>,
    /// Response policy when obligation leaks are detected.
    obligation_leak_response: ObligationLeakResponse,
    /// Optional escalation policy for obligation leaks.
    leak_escalation: Option<LeakEscalation>,
    /// Cumulative count of obligation leaks (for escalation threshold).
    leak_count: u64,
    /// Opt-in anytime-valid leak monitor, fed one age per resolved
    /// obligation (br-asupersync-bi2462.150.2). `None` by default.
    obligation_leak_monitor:
        Option<crate::sync::pl::Mutex<crate::obligation::eprocess::LeakMonitor>>,
    /// Leaks that the `Recover` policy is aborting while a monitor is
    /// enabled: their abort effect must not feed the monitor an on-time age.
    leak_recovered_obligations: HashSet<ObligationId>,
    /// Optional cached draining-region count for governor/diagnostic snapshots.
    read_biased_draining_region_snapshot: ReadBiasedDrainingRegionSnapshot,
    /// Leak-handling recursion depth for diagnostics.
    ///
    /// Distinct leak batches may be processed reentrantly (for example when a
    /// child region closes and advances an ancestor into `Finalizing`), so we
    /// cannot use a coarse boolean guard here without suppressing legitimate
    /// nested leak handling. Track the depth for observability and pair it with
    /// `in_flight_leak_ids` to deduplicate only the exact obligations already
    /// being processed by an outer frame.
    handling_leaks: usize,
    /// Obligation ids currently being processed by `handle_obligation_leaks`.
    ///
    /// This prevents recursive `mark_obligation_leaked` /
    /// `abort_obligation` / `advance_region_state` paths from rediscovering the
    /// same leak batch and inflating `leak_count`, while still allowing
    /// different regions' leaks to be handled during the same unwind.
    in_flight_leak_ids: HashSet<ObligationId>,
    /// Regions currently in `Finalizing` state.
    ///
    /// Allows `drain_ready_async_finalizers` to skip a full region-arena scan
    /// on every poll.
    finalizing_regions: SmallVec<[RegionId; 4]>,
    /// Recently closed region ids that have been removed from the arena.
    ///
    /// External handles such as `AppHandle` may legitimately outlive the
    /// underlying region record because `advance_region_state` removes closed
    /// regions eagerly. Keep a bounded tombstone set so those handles can still
    /// distinguish "closed and cleaned up" from "never existed in this state".
    recently_closed_regions: HashSet<RegionId>,
    recently_closed_region_outcomes: HashMap<RegionId, crate::record::task::TaskOutcome>,
    recently_closed_region_order: VecDeque<RegionId>,
    /// Finalizer ids pending per region, mirroring the runtime's LIFO stack.
    pending_finalizer_ids: HashMap<RegionId, Vec<u64>>,
    prepared_cleanup_limit: usize,
    prepared_cleanup_tasks: HashMap<u64, PreparedCleanupTask>,
    prepared_cleanup_retirements: Vec<PreparedCleanupRetirement>,
    /// Queue-only readiness for scheduler maintenance. Detached payloads retain
    /// the separate outstanding credit until their destructors finish.
    prepared_cleanup_retirement_ready: Arc<AtomicBool>,
    outstanding_prepared_retirements: Arc<AtomicUsize>,
    /// Debt monitor receipts retained through queueing, execution, and manual
    /// handoff until the logical finalizer retires.
    finalizer_debt: FinalizerDebt,
    /// Async finalizer tasks mapped back to the logical finalizer they are running.
    async_finalizer_tasks: HashMap<TaskId, u64>,
    /// Logical cleanup results retained until the actual task completes. The
    /// scheduler's historical StoredTask error remains unit-typed.
    async_finalizer_outcomes:
        HashMap<TaskId, Arc<crate::sync::pl::Mutex<Option<crate::record::task::TaskOutcome>>>>,
    /// Regions currently blocked on an in-flight async finalizer barrier.
    ///
    /// While a region is present here, lower finalizers in its stack must not
    /// run yet. This preserves the per-region async barrier: at most one async
    /// finalizer task may be active for a region at a time, and lower LIFO
    /// finalizers must wait until it completes.
    active_async_finalizers: HashMap<RegionId, TaskId>,
    /// Regions whose top finalizer is currently owned by an external driver.
    ///
    /// The runtime-local finalizer id is the one-shot receipt identity. A
    /// region remains here until the driver explicitly completes or abandons
    /// the receipt; dropping the receipt therefore fails closed.
    active_manual_finalizers: HashMap<RegionId, u64>,
    /// Finalizer lifecycle history for post-run oracle hydration. Append-only
    /// unless `closed_region_history_limit` bounds it (native runtimes).
    finalizer_history: Vec<FinalizerHistoryEvent>,
    /// Closed regions, oldest first, whose finalizer history is still kept
    /// while `closed_region_history_limit` applies.
    finalizer_history_closed_regions: VecDeque<RegionId>,
    /// Closed regions kept in `finalizer_history`; `None` keeps every region.
    closed_region_history_limit: Option<usize>,
    /// Loser-drain evidence for post-run oracle hydration. Append-only unless
    /// bounded by [`RuntimeState::bound_oracle_histories`] (native runtimes).
    loser_drain_history: LoserDrainHistoryHandle,
    /// Managed-supervisor restart evidence for post-run oracle hydration
    /// (br-asupersync-52hxjz). Only the lab's spawn gateway hands it to
    /// supervisors, so it stays empty on native runtimes.
    supervision_history: SupervisionHistoryHandle,
    /// GenServer reply evidence for post-run oracle hydration
    /// (br-asupersync-52hxjz). Only the lab's spawn gateway hands it to
    /// replies, so it stays empty on native runtimes.
    reply_history: ReplyHistoryHandle,
    /// Monotonic id source for finalizer registrations.
    next_finalizer_id: u64,
    /// Per-module epoch cursors feeding the runtime epoch tracker.
    region_table_epoch: EpochId,
    task_table_epoch: EpochId,
    obligation_table_epoch: EpochId,
    /// Epoch consistency tracker for runtime state transitions.
    epoch_tracker: super::epoch_tracker::EpochConsistencyTracker,
    /// State machine transition verifier for runtime entities.
    state_verifier: Arc<super::state_verifier::StateTransitionVerifier>,
    /// Cancel protocol state machine validator for runtime cancellation compliance.
    cancel_protocol_validator: Arc<crate::sync::pl::Mutex<CancelProtocolValidator>>,
    /// Whether that validator tracks state machines. When it does not
    /// (release builds), runtime paths skip its lock entirely.
    cancel_protocol_tracking: bool,
    /// Cancellation debt accumulation monitor.
    debt_monitor: Arc<crate::observability::CancellationDebtMonitor>,
    /// Resource monitor for graceful degradation.
    ///
    /// Tracks memory, file descriptors, CPU load, and network connections,
    /// and triggers degradation policies when thresholds are exceeded.
    resource_monitor: Arc<ResourceMonitor>,
    /// Swarm pressure governor for admission control and resource envelope management.
    ///
    /// Provides comprehensive admission decisions, resource envelope tracking,
    /// and swarm coordination for distributed pressure management.
    #[cfg(feature = "full-runtime")]
    swarm_pressure_governor: SwarmPressureGovernor,
    /// The pressure handle every task context the runtime builds carries while
    /// resource sampling runs (`RuntimeBuilder::resource_sampling`). `None`
    /// otherwise, and then `Cx::pressure()` stays `None`.
    task_pressure: Option<Arc<crate::types::pressure::SystemPressure>>,
    /// Native completion diagnostics are opt-in. The queue owns no callbacks;
    /// samples travel with the existing post-lock completion effects.
    deadline_completions: Option<Arc<super::deadline_monitor::DeadlineCompletionQueue>>,
    /// Regions that need state advancement deferred until leak handling completes.
    ///
    /// During obligation leak handling, `abort_obligation` calls can trigger
    /// `advance_region_state`, which may run finalizers that acquire new obligations.
    /// This violates the quiescence invariant. We defer region state advancement
    /// until after leak handling completes to prevent reentrancy.
    ///
    /// This is a `BTreeSet`, not a `HashSet`, on purpose (GH#55): the deferred
    /// regions are drained and advanced in iteration order, and
    /// `advance_region_state` closes regions and walks the parent chain, waking
    /// and cancelling tasks as it goes. Draining a hash set would apply those
    /// advancements in ambient-hash-seed order, making lab replay diverge
    /// between runs with the same `LabConfig::seed`. Ordering by `RegionId`
    /// keeps the drain deterministic by construction rather than by remembering
    /// to sort at each use site.
    deferred_region_advancements: BTreeSet<RegionId>,
}

impl std::fmt::Debug for RuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeState")
            .field("regions", &self.regions)
            .field("tasks", &self.tasks)
            .field("obligations", &self.obligations)
            .field("now", &self.now)
            .field("instance_id", &self.instance_id)
            .field("root_region", &self.root_region)
            .field("trace", &self.trace)
            .field("metrics", &"<dyn MetricsProvider>")
            .field(
                "task_completion_observer_panics",
                &self.task_completion_observer_panics.load(Ordering::Relaxed),
            )
            .field(
                "task_spawn_observer_panics",
                &self.task_spawn_observer_panics.load(Ordering::Relaxed),
            )
            .field("io_driver", &self.io_driver)
            .field(
                "io_reactor_capability_snapshot",
                &self.io_reactor_capability_snapshot,
            )
            .field("timer_driver", &self.timer_driver)
            .field("logical_clock_mode", &self.logical_clock_mode)
            .field("cancel_attribution", &self.cancel_attribution)
            .field("entropy_source", &"<dyn EntropySource>")
            .field("observability", &self.observability.is_some())
            .field("blocking_pool", &self.blocking_pool.is_some())
            .field(
                "pending_cancel_dispatches",
                &self.pending_cancel_dispatches.len(),
            )
            .field(
                "outstanding_cancel_dispatches",
                &self.outstanding_cancel_dispatches.load(Ordering::Acquire),
            )
            .field(
                "has_pending_cancel_dispatch_coordinator",
                &self.pending_cancel_dispatch_wake.is_installed(),
            )
            .field("has_shard_tables", &self.shard_tables.is_some())
            .field("obligation_leak_response", &self.obligation_leak_response)
            .field("leak_escalation", &self.leak_escalation)
            .field("leak_count", &self.leak_count)
            .field("handling_leaks", &self.handling_leaks)
            .field("in_flight_leak_ids", &self.in_flight_leak_ids.len())
            .field("finalizing_region_count", &self.finalizing_regions.len())
            .field(
                "recently_closed_region_count",
                &self.recently_closed_regions.len(),
            )
            .field(
                "recently_closed_region_order_count",
                &self.recently_closed_region_order.len(),
            )
            .field(
                "pending_finalizer_regions",
                &self.pending_finalizer_ids.len(),
            )
            .field("async_finalizer_tasks", &self.async_finalizer_tasks.len())
            .field(
                "active_async_finalizers",
                &self.active_async_finalizers.len(),
            )
            .field(
                "active_manual_finalizers",
                &self.active_manual_finalizers.len(),
            )
            .field("finalizer_history_len", &self.finalizer_history.len())
            .field(
                "loser_drain_history_len",
                &self.loser_drain_history.snapshot().len(),
            )
            .field("next_finalizer_id", &self.next_finalizer_id)
            .field("region_table_epoch", &self.region_table_epoch)
            .field("task_table_epoch", &self.task_table_epoch)
            .field("obligation_table_epoch", &self.obligation_table_epoch)
            .field("state_verifier", &"<StateTransitionVerifier>")
            .field("cancel_protocol_validator", &"<CancelProtocolValidator>")
            .field("debt_monitor", &"<CancellationDebtMonitor>")
            .finish()
    }
}

impl RuntimeState {
    const RECENTLY_CLOSED_REGION_CAPACITY: usize = 4096;

    fn new_with_layout(
        capacity_hints: RuntimeCapacityHints,
        trace_capacity: usize,
        metrics: Arc<dyn MetricsProvider>,
    ) -> Self {
        // Create shared instances for pressure monitoring
        let resource_monitor = Arc::new(ResourceMonitor::new(MonitorConfig::default()));
        let debt_monitor = Arc::new(crate::observability::CancellationDebtMonitor::default());

        // RuntimeState owns the resource monitor and exposes the swarm-level
        // governor. The runtime-level PressureGovernor is attached by the
        // outer Runtime once the scheduler and state mutex are available.
        #[cfg(feature = "full-runtime")]
        let swarm_pressure_governor = SwarmPressureGovernor::new_without_pressure_governor(
            SwarmPressureGovernorConfig::default(),
            Arc::clone(&resource_monitor),
        );

        Self {
            instance_id: NEXT_RUNTIME_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            regions: RegionTable::with_capacity(capacity_hints.region_capacity),
            tasks: TaskTable::with_capacity(capacity_hints.task_capacity),
            obligations: ObligationTable::with_capacity(capacity_hints.obligation_capacity),
            admitted_obligations: DetHashMap::default(),
            obligation_conservation: None,
            now: Time::from_nanos(1_000_000_000),
            completion_time: None,
            root_region: None,
            trace: TraceBufferHandle::new(trace_capacity),
            lifecycle_observer: None,
            metrics,
            task_completion_observer_panics: Arc::new(AtomicU64::new(0)),
            task_spawn_observer_panics: Arc::new(AtomicU64::new(0)),
            io_driver: None,
            io_reactor_capability_snapshot: IoReactorCapabilitySnapshot::no_reactor(),
            timer_driver: None,
            logical_clock_mode: LogicalClockMode::Lamport,
            task_causality: false,
            cancel_attribution: CancelAttributionConfig::default(),
            entropy_source: Arc::new(OsEntropy),
            #[cfg(feature = "full-runtime")]
            spawn_authorization_key: None,
            #[cfg(feature = "full-runtime")]
            spawn_revocations: None,
            observability: None,
            blocking_pool: None,
            spawn_gateway: None,
            heap_retirements: Arc::new(
                crate::runtime::spawn_mailbox::RegionHeapRetirementMailbox::default(),
            ),
            obligation_gateway: None,
            pending_cancel_dispatches: Vec::new(),
            outstanding_cancel_dispatches: Arc::new(AtomicUsize::new(0)),
            pending_cancel_dispatch_ready: Arc::new(AtomicBool::new(false)),
            pending_cancel_dispatch_wake: Arc::new(
                crate::runtime::scheduler::three_lane::DeferredCancelWake::default(),
            ),
            task_watches: crate::monitor::TaskWatches::default(),
            down_history: VecDeque::new(),
            down_history_limit: None,
            shard_tables: None,
            // br-asupersync-qp2tfx: internal constructors Panic on obligation
            // leak so the lab/test paths surface bugs the same way the
            // user-facing default (Fail, set in br-gi61n1) does.
            obligation_leak_response: ObligationLeakResponse::Panic,
            leak_escalation: None,
            leak_count: 0,
            obligation_leak_monitor: None,
            leak_recovered_obligations: HashSet::new(),
            read_biased_draining_region_snapshot: ReadBiasedDrainingRegionSnapshot::default(),
            handling_leaks: 0,
            in_flight_leak_ids: HashSet::new(),
            finalizing_regions: SmallVec::new(),
            recently_closed_regions: HashSet::new(),
            recently_closed_region_outcomes: HashMap::new(),
            recently_closed_region_order: VecDeque::new(),
            pending_finalizer_ids: HashMap::new(),
            prepared_cleanup_limit: 0,
            prepared_cleanup_tasks: HashMap::new(),
            prepared_cleanup_retirements: Vec::new(),
            prepared_cleanup_retirement_ready: Arc::new(AtomicBool::new(false)),
            outstanding_prepared_retirements: Arc::new(AtomicUsize::new(0)),
            finalizer_debt: FinalizerDebt {
                monitor: Arc::clone(&debt_monitor),
                work_ids: HashMap::new(),
            },
            async_finalizer_tasks: HashMap::new(),
            async_finalizer_outcomes: HashMap::new(),
            active_async_finalizers: HashMap::new(),
            active_manual_finalizers: HashMap::new(),
            finalizer_history: Vec::new(),
            finalizer_history_closed_regions: VecDeque::new(),
            closed_region_history_limit: None,
            loser_drain_history: LoserDrainHistoryRecorder::new_handle(),
            supervision_history: SupervisionHistoryRecorder::new_handle(),
            reply_history: ReplyHistoryRecorder::new_handle(),
            next_finalizer_id: 0,
            region_table_epoch: EpochId::GENESIS,
            task_table_epoch: EpochId::GENESIS,
            obligation_table_epoch: EpochId::GENESIS,
            epoch_tracker: super::epoch_tracker::EpochConsistencyTracker::for_runtime_tables(),
            state_verifier: Arc::new(super::state_verifier::StateTransitionVerifier::new(
                super::state_verifier::StateVerifierConfig::default(),
            )),
            // Protocol validation feeds violation diagnostics only. It tracks
            // every task in this crate's tests and debug builds; release builds
            // keep an untracked validator, and spawn, completion and obligation
            // paths skip its global lock (br-asupersync-issue65-criticisms-kpmoy5.1.8).
            cancel_protocol_validator: Arc::new(crate::sync::pl::Mutex::new(
                if cfg!(any(test, debug_assertions)) {
                    CancelProtocolValidator::new(CancelValidationLevel::Basic)
                } else {
                    CancelProtocolValidator::untracked()
                },
            )),
            cancel_protocol_tracking: cfg!(any(test, debug_assertions)),
            debt_monitor,
            resource_monitor,
            #[cfg(feature = "full-runtime")]
            swarm_pressure_governor,
            task_pressure: None,
            deadline_completions: None,
            deferred_region_advancements: BTreeSet::new(),
        }
    }

    /// Creates a new empty runtime state without a reactor.
    ///
    /// This is equivalent to [`without_reactor()`](Self::without_reactor) and creates
    /// a runtime suitable for Lab mode or pure computation without I/O.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_metrics(Arc::new(NoOpMetrics))
    }

    /// Creates a new runtime state with an explicit metrics provider.
    #[must_use]
    pub fn new_with_metrics(metrics: Arc<dyn MetricsProvider>) -> Self {
        Self::new_with_layout(
            RuntimeCapacityHints::default(),
            TraceStorageProfile::Default.trace_buffer_capacity(),
            metrics,
        )
    }

    /// Returns the effective initial table capacities used by this runtime state.
    #[cfg(any(test, feature = "test-internals"))]
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn capacity_hints(&self) -> RuntimeCapacityHints {
        RuntimeCapacityHints::new(
            self.tasks.capacity(),
            self.regions.capacity(),
            self.obligations.capacity(),
        )
    }

    /// Creates a runtime state with a real reactor and metrics provider.
    ///
    /// The provided reactor will be wrapped in an [`IoDriver`] to handle
    /// waker dispatch. Use this constructor when you need real I/O support
    /// and want to preserve the runtime's metrics configuration.
    ///
    /// # Arguments
    ///
    /// * `reactor` - The platform-specific reactor (e.g., `EpollReactor` on Linux)
    /// * `metrics` - Metrics provider to attach to the runtime state
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(target_os = "linux")]
    /// # fn main() -> std::io::Result<()> {
    /// use asupersync::observability::NoOpMetrics;
    /// use asupersync::runtime::RuntimeState;
    /// use asupersync::runtime::reactor::EpollReactor;
    /// use std::sync::Arc;
    ///
    /// let reactor = Arc::new(EpollReactor::new()?);
    /// let state = RuntimeState::with_reactor_and_metrics(reactor, Arc::new(NoOpMetrics));
    /// # let _ = state;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(target_os = "linux"))]
    /// # fn main() {}
    /// ```
    #[must_use]
    pub fn with_reactor_and_metrics(
        reactor: Arc<dyn Reactor>,
        metrics: Arc<dyn MetricsProvider>,
    ) -> Self {
        let mut state = Self::new_with_metrics(metrics);
        state.set_io_driver(IoDriverHandle::new(reactor));
        state.timer_driver = Some(TimerDriverHandle::with_wall_clock());
        state.logical_clock_mode = LogicalClockMode::Hybrid;
        state
    }

    /// Creates a runtime state with a real reactor for production use.
    ///
    /// This uses a [`NoOpMetrics`] provider by default. Prefer
    /// [`with_reactor_and_metrics`](Self::with_reactor_and_metrics) if you
    /// need custom metrics.
    #[must_use]
    pub fn with_reactor(reactor: Arc<dyn Reactor>) -> Self {
        Self::with_reactor_and_metrics(reactor, Arc::new(NoOpMetrics))
    }

    /// Creates a runtime state with custom arena capacity hints.
    ///
    /// Pre-sizing arenas eliminates reallocation overhead during initial runtime setup.
    /// Use this when you have specific knowledge about expected task/region/obligation counts.
    ///
    /// # Arguments
    ///
    /// * `task_capacity` - Expected number of concurrent tasks
    /// * `region_capacity` - Expected number of concurrent regions
    /// * `obligation_capacity` - Expected number of concurrent obligations
    /// * `metrics` - Metrics provider to attach to the runtime state
    ///
    /// # Example
    ///
    /// ```ignore
    /// // Large-scale service with thousands of tasks
    /// let state = RuntimeState::with_capacity_hints(2048, 512, 1024, Arc::new(NoOpMetrics));
    /// ```
    #[must_use]
    pub fn with_capacity_hints(
        task_capacity: usize,
        region_capacity: usize,
        obligation_capacity: usize,
        metrics: Arc<dyn MetricsProvider>,
    ) -> Self {
        Self::with_capacity_hints_and_trace_capacity(
            task_capacity,
            region_capacity,
            obligation_capacity,
            TraceStorageProfile::Default.trace_buffer_capacity(),
            metrics,
        )
    }

    /// Creates a runtime state with custom arena and trace-buffer capacities.
    #[must_use]
    pub fn with_capacity_hints_and_trace_capacity(
        task_capacity: usize,
        region_capacity: usize,
        obligation_capacity: usize,
        trace_capacity: usize,
        metrics: Arc<dyn MetricsProvider>,
    ) -> Self {
        Self::new_with_layout(
            RuntimeCapacityHints::new(task_capacity, region_capacity, obligation_capacity),
            trace_capacity,
            metrics,
        )
    }

    /// Enable or disable the cached draining-region snapshot fast path.
    pub fn set_read_biased_region_snapshot(&mut self, enable: bool) {
        let initial_count = self.regions.draining_region_count();
        self.read_biased_draining_region_snapshot
            .configure(enable, initial_count);
    }

    /// Creates a runtime state without a reactor (Lab mode).
    ///
    /// Use this for deterministic testing or pure computation without I/O.
    /// This is equivalent to [`new()`](Self::new).
    #[must_use]
    pub fn without_reactor() -> Self {
        Self::new()
    }

    /// Returns a reference to the I/O driver handle, if present.
    ///
    /// Returns `None` if the runtime was created without a reactor.
    #[inline]
    #[must_use]
    pub fn io_driver(&self) -> Option<&IoDriverHandle> {
        self.io_driver.as_ref()
    }

    /// Returns a locked guard to the I/O driver, if present.
    ///
    /// Returns `None` if the runtime was created without a reactor.
    pub fn io_driver_mut(&self) -> Option<crate::sync::pl::MutexGuard<'_, IoDriver>> {
        self.io_driver.as_ref().map(IoDriverHandle::lock)
    }

    /// Returns a cloned handle to the I/O driver, if present.
    ///
    /// Returns `None` if the runtime was created without a reactor.
    #[inline]
    #[must_use]
    pub fn io_driver_handle(&self) -> Option<IoDriverHandle> {
        self.io_driver.clone()
    }

    /// Returns the immutable reactor selection and capability receipt.
    #[inline]
    #[must_use]
    pub const fn io_reactor_capability_snapshot(&self) -> IoReactorCapabilitySnapshot {
        self.io_reactor_capability_snapshot
    }

    /// Sets the I/O driver for this runtime.
    pub fn set_io_driver(&mut self, driver: IoDriverHandle) {
        self.io_reactor_capability_snapshot = driver.capability_snapshot();
        self.io_driver = Some(driver);
    }

    /// Retains a terminal reactor selection receipt when no I/O driver exists.
    pub(crate) fn set_unavailable_io_reactor_capability_snapshot(
        &mut self,
        snapshot: IoReactorCapabilitySnapshot,
    ) {
        debug_assert!(self.io_driver.is_none());
        debug_assert_eq!(
            snapshot.backend(),
            crate::runtime::reactor::IoReactorBackend::Unavailable
        );
        self.io_reactor_capability_snapshot = snapshot;
    }

    /// Returns a reference to the timer driver handle, if present.
    ///
    /// Returns `None` if the runtime was created without a timer driver.
    #[inline]
    #[must_use]
    pub fn timer_driver(&self) -> Option<&TimerDriverHandle> {
        self.timer_driver.as_ref()
    }

    /// Returns a cloned handle to the timer driver, if present.
    ///
    /// Returns `None` if the runtime was created without a timer driver.
    #[inline]
    #[must_use]
    pub fn timer_driver_handle(&self) -> Option<TimerDriverHandle> {
        self.timer_driver.clone()
    }

    /// Captures clock ownership without invoking a time-source callback.
    /// The caller releases its state guard before sampling this value.
    pub(crate) fn completion_time_source(&self) -> CompletionTimeSource {
        CompletionTimeSource {
            fallback: self.now,
            timer: self.timer_driver_handle(),
        }
    }

    #[inline]
    pub(crate) fn current_runtime_time(&self) -> Time {
        self.completion_time.unwrap_or_else(|| {
            self.timer_driver
                .as_ref()
                .map_or(self.now, TimerDriverHandle::now)
        })
    }

    /// Returns the producer-side spawn gateway, if installed
    /// (br-asupersync-hwjqyo / A2.2).
    #[inline]
    #[must_use]
    pub(crate) fn spawn_gateway(
        &self,
    ) -> Option<std::sync::Arc<crate::runtime::spawn_mailbox::SpawnGateway>> {
        self.spawn_gateway.clone()
    }

    pub(crate) fn heap_retirement_mailbox(
        &self,
    ) -> Arc<crate::runtime::spawn_mailbox::RegionHeapRetirementMailbox> {
        Arc::clone(&self.heap_retirements)
    }

    pub(crate) fn has_heap_retirements(&self) -> bool {
        self.heap_retirements.has_outstanding()
    }

    /// Installs the producer-side spawn gateway. Cloned into every `Cx`
    /// built after this point so `Cx::spawn` works without the state lock.
    pub(crate) fn set_spawn_gateway(
        &mut self,
        gateway: std::sync::Arc<crate::runtime::spawn_mailbox::SpawnGateway>,
    ) {
        self.resource_monitor.engine().attach_gateway(&gateway);
        self.spawn_gateway = Some(gateway);
    }

    /// The producer-side obligation mailbox gateway, if installed
    /// (br-asupersync-bi2462.13).
    #[inline]
    #[must_use]
    pub fn obligation_gateway(
        &self,
    ) -> Option<std::sync::Arc<crate::runtime::obligation_mailbox::ObligationGateway>> {
        self.obligation_gateway.clone()
    }

    /// Installs the obligation mailbox gateway. Cloned into every `Cx` built
    /// after this point so `Cx::try_register_obligation` works without the
    /// state lock.
    pub(crate) fn set_obligation_gateway(
        &mut self,
        gateway: std::sync::Arc<crate::runtime::obligation_mailbox::ObligationGateway>,
    ) {
        self.obligation_gateway = Some(gateway);
    }

    /// Apply up to `max` posts waiting on the obligation mailbox.
    ///
    /// Reserve / commit / abort / leak posts go through this state's
    /// authoritative obligation methods. Called where spawn admissions are
    /// drained. Returns how many posts were applied; `0` without a gateway.
    pub fn drain_obligation_posts(&mut self, max: usize) -> usize {
        self.drain_obligation_posts_with_task_table(max, None)
    }

    /// Uses the scheduler's authoritative holder table for ordinary bounded
    /// drains as well as the final completion drain.
    pub(crate) fn drain_obligation_posts_with_task_table(
        &mut self,
        max: usize,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
    ) -> usize {
        let Some(gateway) = self.obligation_gateway.clone() else {
            return 0;
        };
        let mailbox = std::sync::Arc::clone(gateway.mailbox());
        match dispatch_tasks {
            Some(tasks) => {
                crate::runtime::obligation_mailbox::apply_obligation_posts_with_task_table(
                    self,
                    &mailbox,
                    max,
                    Some(tasks),
                )
            }
            None => crate::runtime::obligation_mailbox::apply_obligation_posts(self, &mailbox, max),
        }
    }

    /// Native mailbox drain: retain close notifications and advisory callbacks
    /// in the caller's guard, including through a later leak-policy panic.
    /// The caller must dispatch only after releasing every state/table lock.
    pub(crate) fn drain_obligation_posts_deferred(
        &mut self,
        max: usize,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        observers: &mut LifecycleObserverBatch,
    ) -> usize {
        let Some(gateway) = self.obligation_gateway.clone() else {
            return 0;
        };
        crate::runtime::obligation_mailbox::apply_obligation_posts_with_observers(
            self,
            gateway.mailbox(),
            max,
            dispatch_tasks,
            Some(observers),
        )
    }

    /// Settles a finite backlog before a native worker retires a task holder.
    ///
    /// Capture once: concurrent producers must not extend this completion
    /// phase indefinitely. The queue's count includes publications in flight,
    /// so stop on an empty batch instead of waiting for those producers. Posts
    /// whose push returned during the completed poll are already visible.
    pub(crate) fn drain_obligation_posts_before_completion(
        &mut self,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
    ) -> usize {
        self.drain_obligation_posts_before_completion_with_observers(dispatch_tasks, None)
    }

    /// Production completion drain; the execution guard owns observations
    /// even if a later configured leak-policy panic interrupts the sweep.
    pub(crate) fn drain_obligation_posts_before_completion_deferred(
        &mut self,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        observers: &mut LifecycleObserverBatch,
    ) -> usize {
        self.drain_obligation_posts_before_completion_with_observers(
            dispatch_tasks,
            Some(observers),
        )
    }

    fn drain_obligation_posts_before_completion_with_observers(
        &mut self,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        mut observers: Option<&mut LifecycleObserverBatch>,
    ) -> usize {
        let Some(gateway) = self.obligation_gateway.clone() else {
            return 0;
        };
        let mailbox = gateway.mailbox();
        let mut remaining = mailbox.len();
        let mut applied = 0;
        while remaining > 0 {
            let batch = crate::runtime::obligation_mailbox::apply_obligation_posts_with_observers(
                self,
                mailbox,
                remaining.min(64),
                dispatch_tasks,
                observers.as_deref_mut(),
            );
            if batch == 0 {
                break;
            }
            remaining -= batch;
            applied += batch;
        }
        applied
    }

    /// Fence checked admissions before capturing a terminal holder's backlog.
    /// The admission gate includes Reserve publication, so after this returns
    /// no accepted Reserve for this generation can appear behind that cutoff.
    pub(crate) fn revoke_obligation_admission_before_completion(
        &self,
        task_id: TaskId,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
    ) {
        let dispatch =
            dispatch_tasks.or_else(|| self.shard_tables.as_ref().map(|shards| &shards.tasks));
        if let Some(tasks) = dispatch {
            let tasks = tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cx) = tasks.task(task_id).and_then(|record| record.cx.as_ref()) {
                cx.revoke_obligation_admission();
            }
        } else if let Some(cx) = self
            .tasks
            .task(task_id)
            .and_then(|record| record.cx.as_ref())
        {
            cx.revoke_obligation_admission();
        }
    }

    /// Whether obligation posts are waiting to be applied.
    #[must_use]
    pub fn has_pending_obligation_posts(&self) -> bool {
        self.obligation_gateway
            .as_ref()
            .is_some_and(|gateway| !gateway.mailbox().is_empty())
    }

    /// Returns a cloned handle to the blocking pool, if present.
    #[inline]
    #[must_use]
    pub fn blocking_pool_handle(&self) -> Option<BlockingPoolHandle> {
        self.blocking_pool.clone()
    }

    /// The state transition verifier. The runtime does not feed it; see its module docs.
    #[inline]
    #[must_use]
    pub fn state_verifier(&self) -> &Arc<super::state_verifier::StateTransitionVerifier> {
        &self.state_verifier
    }

    /// The verifier's statistics: zero unless callers validate transitions through it.
    #[must_use]
    pub fn state_verifier_stats(&self) -> super::state_verifier::StateVerifierStatsSnapshot {
        self.state_verifier.stats()
    }

    /// Gets a reference to the cancel protocol validator.
    #[inline]
    #[must_use]
    pub fn cancel_protocol_validator(
        &self,
    ) -> &Arc<crate::sync::pl::Mutex<CancelProtocolValidator>> {
        &self.cancel_protocol_validator
    }

    /// The validator's lock, or `None` when it tracks nothing: an untracked
    /// validator answers every call with "valid" and records nothing, so
    /// callers skip the global lock and return that answer themselves.
    #[inline]
    fn tracked_cancel_protocol_validator(
        &self,
    ) -> Option<crate::sync::pl::MutexGuard<'_, CancelProtocolValidator>> {
        self.cancel_protocol_tracking
            .then(|| self.cancel_protocol_validator.lock())
    }

    /// Runs the runtime on an untracked validator, as release builds do.
    #[cfg(test)]
    pub(crate) fn use_untracked_cancel_protocol_validator(&mut self) {
        *self.cancel_protocol_validator.lock() = CancelProtocolValidator::untracked();
        self.cancel_protocol_tracking = false;
    }

    /// Validates a region state transition using the cancel protocol validator.
    fn validate_region_protocol_transition(
        &self,
        region_id: RegionId,
        event: RegionEvent,
        context: &RegionContext,
    ) -> TransitionResult {
        let Some(mut validator) = self.tracked_cancel_protocol_validator() else {
            return TransitionResult::Valid;
        };
        validator.validate_region_transition(region_id, event, context)
    }

    fn validate_live_region_protocol_transition(
        &self,
        region_id: RegionId,
        event: RegionEvent,
        operation: &'static str,
    ) {
        self.validate_live_region_protocol_transition_in(
            &AdmissionRegionTarget::Embedded,
            region_id,
            event,
            operation,
        );
    }

    /// Core of [`Self::validate_live_region_protocol_transition`] with the
    /// region-record read routed through the region-table target (E2 S4c-2c-i,
    /// br-asupersync-m9wsza).
    ///
    /// CAUTION (sharded shape): this acquires the cancel-protocol validator
    /// mutex after the record read. A caller holding shard guards must NOT
    /// route through here — the guard-held completion arm defers validator
    /// transitions via effect payloads instead (u5jdvw/118ayd discipline).
    fn validate_live_region_protocol_transition_in(
        &self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
        event: RegionEvent,
        operation: &'static str,
    ) {
        if !self.cancel_protocol_tracking {
            return;
        }
        let context = {
            let Some(region) = regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())
            else {
                return;
            };
            RegionContext {
                region_id,
                parent_region: region.parent,
                created_at: region.created_at,
                validation_level: CancelValidationLevel::Basic,
            }
        };
        let validation_result =
            self.validate_region_protocol_transition(region_id, event, &context);
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            log_cancel_protocol_violation(operation, &validation_result);
        }
    }

    /// Validates a task state transition using the cancel protocol validator.
    fn validate_task_protocol_transition(
        &self,
        task_id: TaskId,
        event: TaskEvent,
        context: &TaskContext,
    ) -> TransitionResult {
        let Some(mut validator) = self.tracked_cancel_protocol_validator() else {
            return TransitionResult::Valid;
        };
        validator.validate_task_transition_without_logging(task_id, event, context)
    }

    #[allow(dead_code)]
    fn validate_live_task_protocol_transition(
        &self,
        task_id: TaskId,
        event: TaskEvent,
        operation: &'static str,
    ) {
        if let Some(validation_result) = self.live_task_protocol_violation(task_id, event) {
            log_cancel_protocol_violation(operation, &validation_result);
        }
    }

    fn live_task_protocol_violation(
        &self,
        task_id: TaskId,
        event: TaskEvent,
    ) -> Option<TransitionResult> {
        self.live_task_protocol_violation_in(&AdmissionTaskTarget::Embedded, task_id, event)
    }

    /// Core of [`Self::live_task_protocol_violation`] with the task-record
    /// read routed through the task-table target (E2 S4c-2c-ii,
    /// br-asupersync-m9wsza): the embedded read silently skipped validation
    /// for shard-A-resident tasks on sharded builds.
    ///
    /// CAUTION (sharded shape): acquires the validator mutex after the
    /// record read — guard-held callers must defer via effect payloads
    /// instead (u5jdvw/118ayd discipline).
    fn live_task_protocol_violation_in(
        &self,
        tasks: &AdmissionTaskTarget<'_>,
        task_id: TaskId,
        event: TaskEvent,
    ) -> Option<TransitionResult> {
        if !self.cancel_protocol_tracking {
            return None;
        }
        let context = {
            let task = tasks.resolve_ref(&self.tasks).task(task_id)?;
            TaskContext {
                task_id,
                region_id: task.owner,
                spawned_at: task.created_at,
                validation_level: CancelValidationLevel::Basic,
            }
        };
        let validation_result = self.validate_task_protocol_transition(task_id, event, &context);
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            Some(validation_result)
        } else {
            None
        }
    }

    /// Validates an obligation state transition using the cancel protocol validator.
    fn validate_obligation_protocol_transition(
        &self,
        obligation_id: ObligationId,
        event: ObligationEvent,
        context: &ObligationContext,
    ) -> TransitionResult {
        let Some(mut validator) = self.tracked_cancel_protocol_validator() else {
            return TransitionResult::Valid;
        };
        validator.validate_obligation_transition(obligation_id, event, context)
    }

    fn track_new_region_in_cancel_protocol_validator(
        &self,
        region_id: RegionId,
        parent_region: Option<RegionId>,
        created_at: Time,
    ) {
        {
            let Some(mut validator) = self.tracked_cancel_protocol_validator() else {
                return;
            };
            validator.register_region(region_id);
        }

        let context = RegionContext {
            region_id,
            parent_region,
            created_at,
            validation_level: CancelValidationLevel::Basic,
        };
        let validation_result =
            self.validate_region_protocol_transition(region_id, RegionEvent::Activate, &context);
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            log_cancel_protocol_violation("region creation", &validation_result);
        }
    }

    /// Sets the blocking pool handle for this runtime.
    pub fn set_blocking_pool(&mut self, handle: BlockingPoolHandle) {
        self.resource_monitor
            .engine()
            .attach_blocking_pool(handle.clone());
        self.blocking_pool = Some(handle);
    }

    /// Sets the timer driver for this runtime.
    pub fn set_timer_driver(&mut self, driver: TimerDriverHandle) {
        self.timer_driver = Some(driver);
    }

    /// Returns the logical clock mode for new task contexts.
    #[must_use]
    pub fn logical_clock_mode(&self) -> &LogicalClockMode {
        &self.logical_clock_mode
    }

    /// Sets the logical clock mode for new task contexts.
    ///
    /// This replaces the opt-in lab task-causality policy for subsequently
    /// constructed contexts. Existing contexts keep their clocks.
    pub fn set_logical_clock_mode(&mut self, mode: LogicalClockMode) {
        self.logical_clock_mode = mode;
        self.task_causality = false;
    }

    pub(crate) fn enable_lab_task_causality(&mut self) {
        self.logical_clock_mode = LogicalClockMode::Vector {
            node: crate::trace::distributed::vclock::NodeId::new("lab"),
        };
        self.task_causality = true;
    }

    pub(crate) fn task_causality_runtime(&self) -> Option<u64> {
        self.task_causality.then_some(self.instance_id)
    }

    /// Builds one component per full generational task identity. A parent
    /// snapshot is trusted only when it came from this opt-in runtime.
    pub(crate) fn build_task_logical_clock(
        &self,
        task: TaskId,
        parent: Option<&(u64, LogicalTime)>,
    ) -> crate::trace::distributed::LogicalClockHandle {
        if !self.task_causality {
            return self.build_runtime_logical_clock();
        }
        let clock = LogicalClockMode::Vector {
            node: crate::trace::distributed::vclock::NodeId::new(format!(
                "lab-task:{:016x}",
                task.as_u64()
            )),
        }
        .build_handle(self.timer_driver_handle());
        if let Some((runtime, time)) = parent
            && *runtime == self.instance_id
        {
            let _ = clock.receive(time);
        }
        clock
    }

    fn build_runtime_logical_clock(&self) -> crate::trace::distributed::LogicalClockHandle {
        match self.completion_time {
            Some(now) => self
                .logical_clock_mode
                .build_handle_at(self.timer_driver_handle(), now),
            None => self
                .logical_clock_mode
                .build_handle(self.timer_driver_handle()),
        }
    }

    /// Returns the cancel attribution configuration for this runtime.
    #[must_use]
    pub fn cancel_attribution_config(&self) -> CancelAttributionConfig {
        self.cancel_attribution
    }

    /// Sets the cancel attribution configuration for this runtime.
    pub fn set_cancel_attribution_config(&mut self, config: CancelAttributionConfig) {
        self.cancel_attribution = config;
    }

    /// Returns the entropy source for this runtime.
    #[inline]
    #[must_use]
    pub fn entropy_source(&self) -> Arc<dyn EntropySource> {
        self.entropy_source.clone()
    }

    /// Sets the entropy source for this runtime.
    pub fn set_entropy_source(&mut self, source: Arc<dyn EntropySource>) {
        self.entropy_source = source;
    }

    /// Configures runtime observability for new tasks.
    pub fn set_observability_config(&mut self, config: ObservabilityConfig) {
        self.observability = Some(RuntimeObservability::new(config));
    }

    /// Clears runtime observability configuration.
    pub fn clear_observability_config(&mut self) {
        self.observability = None;
    }

    /// Builds the observability state for a new task-like execution context.
    #[must_use]
    pub(crate) fn observability_for_task(
        &self,
        region: RegionId,
        task: TaskId,
    ) -> Option<ObservabilityState> {
        self.observability
            .as_ref()
            .map(|obs| obs.for_task(region, task))
    }

    /// Sets the response policy when obligation leaks are detected.
    pub fn set_obligation_leak_response(&mut self, response: ObligationLeakResponse) {
        self.obligation_leak_response = response;
    }

    /// Sets the escalation policy for obligation leaks.
    pub fn set_leak_escalation(&mut self, escalation: Option<LeakEscalation>) {
        self.leak_escalation = escalation;
    }

    /// Returns the cumulative count of obligation leaks.
    #[must_use]
    pub fn leak_count(&self) -> u64 {
        self.leak_count
    }

    /// Enables cross-table obligation projection checks after mailbox drains
    /// and before region reclamation. The first disagreement remains latched.
    ///
    /// Checks reconcile actual arena records, checked-credit decisions, ticket
    /// bindings, and region accounting. Queued checked Reserve/Handoff receipts
    /// explicitly defer equality; terminal receipts can be checked before they
    /// apply. A lifetime arena ledger starts with the current pending marking
    /// and preserves subsequent terminal counts across record reaping. Queued
    /// posts remain outside its coverage. A permit whose reservation this state
    /// refused after a default call had returned it is counted in the report's
    /// `untracked`. The native runtime defaults to disabled; the lab enables it.
    pub fn enable_obligation_conservation_checks(&mut self) {
        if let Some(shards) = self.shard_tables.as_ref() {
            shards
                .obligations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .enable_lifetime_checks();
        } else {
            self.obligations.enable_lifetime_checks();
        }
        self.obligation_conservation.get_or_insert_with(
            crate::runtime::obligation_conservation::ObligationConservationMonitor::new,
        );
        let _ = self.check_obligation_conservation();
    }

    /// Latest enabled checkpoint's coverage and first latched fault.
    #[must_use]
    pub fn obligation_conservation_report(
        &self,
    ) -> Option<crate::runtime::obligation_conservation::ObligationConservationReport> {
        self.obligation_conservation
            .as_ref()
            .map(crate::runtime::obligation_conservation::ObligationConservationMonitor::snapshot)
    }

    /// Inspects actual obligation projections now, even when automatic checking
    /// is disabled. An enabled monitor retains its first observed violation.
    /// A report with deferred regions does not establish projection equality.
    #[must_use]
    pub fn check_obligation_conservation(
        &mut self,
    ) -> crate::runtime::obligation_conservation::ObligationConservationReport {
        let gateway = self.obligation_gateway.clone();
        let report = self.inspect_obligation_projection(
            gateway.as_ref().map(|gateway| gateway.mailbox().as_ref()),
            crate::runtime::obligation_conservation::ObligationConservationCheckpoint::Inspection,
        );
        if let Some(monitor) = self.obligation_conservation.as_mut() {
            monitor.record(report);
            monitor.snapshot()
        } else {
            report
        }
    }

    /// A default call holds a permit whose reservation was just refused.
    pub(crate) fn note_untracked_permit(
        &mut self,
        kind: ObligationKind,
        region: RegionId,
        holder: TaskId,
    ) {
        if let Some(monitor) = self.obligation_conservation.as_mut() {
            monitor.note_untracked(kind, region, holder);
        }
    }

    pub(crate) fn check_obligation_conservation_after_drain(
        &mut self,
        mailbox: &crate::runtime::obligation_mailbox::ObligationMailbox,
    ) {
        if self.obligation_conservation.is_none() {
            return;
        }
        let report = self.inspect_obligation_projection(
            Some(mailbox),
            crate::runtime::obligation_conservation::ObligationConservationCheckpoint::MailboxDrain,
        );
        if let Some(monitor) = self.obligation_conservation.as_mut() {
            monitor.record(report);
        }
    }

    fn inspect_obligation_projection(
        &self,
        mailbox: Option<&crate::runtime::obligation_mailbox::ObligationMailbox>,
        checkpoint: crate::runtime::obligation_conservation::ObligationConservationCheckpoint,
    ) -> crate::runtime::obligation_conservation::ObligationConservationReport {
        // Regions remain embedded in sharded runtimes; obligations are in C.
        // The scanner never takes another runtime/shard lock beneath a region
        // admission gate, and no user callbacks run during inspection.
        if let Some(shards) = self.shard_tables.as_ref() {
            let obligations = shards
                .obligations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::runtime::obligation_conservation::inspect_projection(
                &self.regions,
                &obligations,
                &self.admitted_obligations,
                mailbox,
                checkpoint,
            )
        } else {
            crate::runtime::obligation_conservation::inspect_projection(
                &self.regions,
                &self.obligations,
                &self.admitted_obligations,
                mailbox,
                checkpoint,
            )
        }
    }

    /// Enables an obligation leak monitor, a
    /// [`LeakMonitor::change_detector`](crate::obligation::eprocess::LeakMonitor::change_detector)
    /// over `horizon` resolutions: the probability of a false alarm within
    /// them is at most `alpha`, and its alarm latches. Choose `horizon` to
    /// cover the monitored period.
    ///
    /// From this call on, every obligation this state commits or aborts feeds
    /// the monitor its age at resolution, exactly once, and every leaked
    /// obligation (still reserved when its holder completes) raises the alarm
    /// through `observe_leak`, including one the `Recover` policy aborts. The
    /// first alarm is reported as a warning event. Obligations resolved
    /// earlier are not observed, and a second call replaces the monitor and
    /// its evidence. Live obligations are never rescanned, so one held
    /// indefinitely is not observed; bound that with a budget deadline.
    ///
    /// # Panics
    /// If `config` or `horizon` is invalid (see
    /// [`LeakMonitor::change_detector`](crate::obligation::eprocess::LeakMonitor::change_detector)).
    pub fn enable_obligation_leak_monitor(
        &mut self,
        config: crate::obligation::eprocess::MonitorConfig,
        horizon: u64,
    ) {
        self.obligation_leak_monitor = Some(crate::sync::pl::Mutex::new(
            crate::obligation::eprocess::LeakMonitor::change_detector(config, horizon),
        ));
    }

    /// The obligation leak monitor's current snapshot, or `None` when no
    /// monitor is enabled.
    #[must_use]
    pub fn obligation_leak_monitor_snapshot(
        &self,
    ) -> Option<crate::obligation::eprocess::MonitorSnapshot> {
        self.obligation_leak_monitor
            .as_ref()
            .map(|monitor| monitor.lock().snapshot())
    }

    /// Feeds an enabled leak monitor one committed or aborted obligation's
    /// age. The monitor's mutex is a leaf: nothing else is locked while it is
    /// held, and the alarm event is emitted after it is released.
    fn observe_obligation_age_with_observers(
        &self,
        age_ns: u64,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.feed_obligation_leak_monitor(|monitor| monitor.observe(age_ns), observers);
    }

    /// Reports a leaked obligation to an enabled leak monitor. A leak is
    /// conclusive evidence, not an age: feeding a fast leak's age would count
    /// it as on time.
    fn observe_obligation_leak_with_observers(
        &self,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.feed_obligation_leak_monitor(
            crate::obligation::eprocess::LeakMonitor::observe_leak,
            observers,
        );
    }

    fn feed_obligation_leak_monitor(
        &self,
        feed: impl FnOnce(&mut crate::obligation::eprocess::LeakMonitor),
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        let Some(monitor) = &self.obligation_leak_monitor else {
            return;
        };
        let alarm = {
            let mut monitor = monitor.lock();
            let before = monitor.alert_count();
            feed(&mut monitor);
            (monitor.alert_count() != before).then(|| monitor.snapshot())
        };
        if let Some(snapshot) = alarm {
            self.emit_lifecycle_observation(
                observers,
                LifecycleObserverEffect::LeakAlarm(snapshot),
            );
        }
    }

    /// Returns a handle to the trace buffer.
    #[inline]
    #[must_use]
    pub fn trace_handle(&self) -> TraceBufferHandle {
        self.trace.clone()
    }

    /// Returns the configured hot trace-ring capacity.
    #[must_use]
    pub fn trace_buffer_capacity(&self) -> usize {
        self.trace.capacity()
    }

    /// Returns the stable identity of this runtime state instance.
    #[inline]
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// Returns the metrics provider for this runtime.
    #[inline]
    #[must_use]
    pub fn metrics_provider(&self) -> Arc<dyn MetricsProvider> {
        self.metrics.clone()
    }

    /// Snapshot of the E-shard (config) surface for constructing a
    /// `ShardedState` whose shard A a dispatch-table scheduler aliases
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2 subsystem 3d).
    ///
    /// The driver handles must be live — the sharded construction path
    /// extracts its E/D bundle from this copy. The remaining fields mirror
    /// this state's config surface but stay dormant until task minting moves
    /// from the unified lifecycle owner onto `ShardedState` itself; the
    /// blocking-pool handle in particular is installed on the unified state
    /// after scheduler construction and is therefore `None` here.
    pub(crate) fn sharded_construction_config(
        &self,
    ) -> crate::runtime::sharded_state::ShardedConfig {
        crate::runtime::sharded_state::ShardedConfig {
            io_driver: self.io_driver.clone(),
            timer_driver: self.timer_driver.clone(),
            logical_clock_mode: self.logical_clock_mode.clone(),
            cancel_attribution: self.cancel_attribution,
            entropy_source: Arc::clone(&self.entropy_source),
            blocking_pool: self.blocking_pool.clone(),
            obligation_leak_response: self.obligation_leak_response,
            leak_escalation: self.leak_escalation,
            observability: self.observability.as_ref().map(|observability| {
                crate::runtime::sharded_state::ShardedObservability::new(
                    observability.config.clone(),
                )
            }),
        }
    }

    /// Returns the number of task-completion observer dispatches whose direct
    /// or lifecycle metrics callback, final provider destructor, or tracing
    /// subscriber panicked.
    ///
    /// The counter is updated atomically without invoking another callback, so
    /// it remains safe on the observer-panic path.
    #[inline]
    #[must_use]
    pub fn task_completion_observer_panic_count(&self) -> u64 {
        self.task_completion_observer_panics.load(Ordering::Relaxed)
    }

    /// Returns the number of task-spawn observer dispatches whose metrics
    /// callback, tracing callback, or final provider destructor panicked.
    ///
    /// The counter is atomic and callback-free, so a hostile observer cannot
    /// recursively trigger another observation while this value is updated.
    #[inline]
    #[must_use]
    pub fn task_spawn_observer_panic_count(&self) -> u64 {
        self.task_spawn_observer_panics.load(Ordering::Relaxed)
    }

    /// Sets the metrics provider for this runtime.
    pub fn set_metrics_provider(&mut self, provider: Arc<dyn MetricsProvider>) {
        self.metrics = provider;
    }

    /// Returns the cancellation debt monitor for this runtime.
    ///
    /// Registered finalizers remain pending until they retire; completed
    /// obligation aborts do not create pending work. Scheduled finalizers also
    /// contribute processing-rate samples after their lifecycle observations
    /// are dispatched. Manual and bootstrap cleanup settle pending counts
    /// without sampling a clock under the caller's runtime lock.
    #[inline]
    #[must_use]
    pub fn debt_monitor(&self) -> Arc<crate::observability::CancellationDebtMonitor> {
        self.debt_monitor.clone()
    }

    /// Returns a shared reference to a task record by ID.
    #[inline]
    #[must_use]
    pub fn task(&self, task_id: TaskId) -> Option<&TaskRecord> {
        self.tasks.task(task_id)
    }

    /// Records the protocol request event for a cancellation first observed
    /// and acknowledged inside a task poll.
    ///
    /// The receipt contains plain state/reason data. An invalid transition is
    /// returned as a preformatted closed value so the caller can enqueue its
    /// tracing diagnostic with the cancellation effects and release every
    /// task-table/runtime-state lock before subscriber dispatch.
    pub(crate) fn checkpoint_cancel_materialization_violation(
        &self,
        task_id: TaskId,
        receipt: &CheckpointCancelAck,
    ) -> Option<String> {
        if !receipt.newly_materialized() {
            return None;
        }
        let context = TaskContext {
            task_id,
            region_id: receipt.region_id,
            spawned_at: receipt.spawned_at,
            validation_level: CancelValidationLevel::Basic,
        };
        let validation_result =
            self.validate_task_protocol_transition(task_id, TaskEvent::RequestCancel, &context);
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            Some(format!("{validation_result:?}"))
        } else {
            None
        }
    }

    /// Sharded counterpart to checkpoint validation with an explicit proof
    /// that terminal retirement may already have overtaken the copied receipt.
    pub(crate) fn external_checkpoint_cancel_materialization_violation(
        &self,
        task_id: TaskId,
        receipt: &CheckpointCancelAck,
        allow_retired_noop: bool,
    ) -> Option<String> {
        if !receipt.newly_materialized() {
            return None;
        }
        let context = TaskContext {
            task_id,
            region_id: receipt.region_id,
            spawned_at: receipt.spawned_at,
            validation_level: CancelValidationLevel::Basic,
        };
        let validation_result = {
            let mut validator = self.tracked_cancel_protocol_validator()?;
            if allow_retired_noop && validator.task_state(task_id).is_none() {
                return None;
            }
            validator.validate_task_transition_without_logging(
                task_id,
                TaskEvent::RequestCancel,
                &context,
            )
        };
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            Some(format!("{validation_result:?}"))
        } else {
            None
        }
    }

    /// Records the protocol request event for a handle command applied to an
    /// authoritative TaskRecord owned by an external scheduler shard.
    ///
    /// The shard mutation must finish before this is called. Only copied task
    /// identity data crosses the boundary, and any invalid result is returned
    /// as a closed value for post-lock diagnostic dispatch.
    pub(crate) fn external_handle_cancel_request_violation(
        &self,
        task_id: TaskId,
        region_id: RegionId,
        spawned_at: Time,
        allow_retired_noop: bool,
    ) -> Option<String> {
        let context = TaskContext {
            task_id,
            region_id,
            spawned_at,
            validation_level: CancelValidationLevel::Basic,
        };
        let validation_result = {
            let mut validator = self.tracked_cancel_protocol_validator()?;
            // External completion validates and removes the task machine in one
            // validator critical section. When the caller proves the record was
            // already detached, a missing machine means completion overtook this
            // copied receipt and synthesized the request before terminal
            // validation. A still-live unregistered fixture remains a violation.
            if allow_retired_noop && validator.task_state(task_id).is_none() {
                return None;
            }
            validator.validate_task_transition_without_logging(
                task_id,
                TaskEvent::RequestCancel,
                &context,
            )
        };
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            Some(format!("{validation_result:?}"))
        } else {
            None
        }
    }

    fn validate_and_retire_external_task_protocol(
        &self,
        task_id: TaskId,
        task_event: TaskEvent,
        context: &TaskContext,
        cancellation_materialized: bool,
        observers: &mut Vec<LifecycleObserverEffect>,
    ) {
        let (request_result, completion_result) = {
            let Some(mut validator) = self.tracked_cancel_protocol_validator() else {
                return;
            };
            let request_result = if cancellation_materialized
                && matches!(
                    validator.task_state(task_id),
                    Some(crate::cancel::protocol_state_machines::TaskState::Running)
                ) {
                Some(validator.validate_task_transition_without_logging(
                    task_id,
                    TaskEvent::RequestCancel,
                    context,
                ))
            } else {
                None
            };
            let completion_result =
                validator.validate_task_transition_without_logging(task_id, task_event, context);
            // Keep terminal validation and retirement indivisible so a delayed
            // external request receipt cannot land between them.
            validator.remove_task(task_id);
            (request_result, completion_result)
        };
        if let Some(result) = request_result
            && matches!(
                result,
                TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
            )
        {
            observers.push(LifecycleObserverEffect::ProtocolViolation(
                "external-shard synthesized cancellation request",
                result,
            ));
        }
        if matches!(
            completion_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            observers.push(LifecycleObserverEffect::ProtocolViolation(
                "external-shard task completion",
                completion_result,
            ));
        }
    }

    /// Consumes a task checkpoint acknowledgement through the runtime-owned
    /// task table and records a missing RequestCancel validator event exactly
    /// once when the Cx observation won the race with command delivery.
    pub(crate) fn consume_task_checkpoint_cancel_ack(
        &mut self,
        task_id: TaskId,
    ) -> CancellationEffects<Option<CheckpointCancelAck>> {
        let Some(effects) = self.update_task(task_id, TaskRecord::consume_checkpoint_cancel_ack)
        else {
            return CancellationEffects::ready(None);
        };
        let (receipt, mut wakes) = effects.into_parts();
        if let Some(receipt) = receipt.as_ref() {
            if let Some(observer) = self.lifecycle_observer.as_ref() {
                let now = self.current_runtime_time();
                if receipt.newly_materialized() {
                    observer.record(
                        now,
                        crate::trace::LifecycleEventKind::TaskCancelRequested {
                            task: crate::trace::SlotIdentity::from_task(task_id),
                            region: crate::trace::SlotIdentity::from_region(receipt.region_id),
                            reason_kind: receipt.effective_reason.kind.into(),
                            cleanup_poll_quota: receipt
                                .effective_reason
                                .cleanup_budget()
                                .poll_quota,
                            cleanup_cost_quota: receipt
                                .effective_reason
                                .cleanup_budget()
                                .cost_quota,
                        },
                    );
                }
                observer.record(
                    now,
                    crate::trace::LifecycleEventKind::TaskCancelAcknowledged {
                        task: crate::trace::SlotIdentity::from_task(task_id),
                        region: crate::trace::SlotIdentity::from_region(receipt.region_id),
                        reason_kind: receipt.effective_reason.kind.into(),
                    },
                );
            }
            if let Some(validation_result) =
                self.checkpoint_cancel_materialization_violation(task_id, receipt)
            {
                wakes.push_cancel_protocol_violation(
                    "checkpoint cancellation materialization",
                    validation_result,
                );
            }
        }
        CancellationEffects::new(receipt, wakes)
    }

    /// Requests cancellation of a task.
    ///
    /// O(1) — maintained incrementally for O(1) Lyapunov snapshots.
    pub fn cancel_task(
        &mut self,
        task_id: TaskId,
        reason: &CancelReason,
    ) -> CancellationEffects<bool> {
        let budget = reason.cleanup_budget();
        self.cancel_task_with_budget(task_id, reason, budget)
    }

    /// Replays an already-witnessed request with its effective cleanup budget,
    /// including any region/shutdown ceiling applied by the source runtime.
    pub(crate) fn cancel_task_with_budget(
        &mut self,
        task_id: TaskId,
        reason: &CancelReason,
        budget: Budget,
    ) -> CancellationEffects<bool> {
        // The task's Cx may have been cancelled before, for a stronger reason.
        // The event states what the record keeps of the two.
        let Some((effects, owner, kept_kind, kept_budget)) = self.update_task(task_id, |record| {
            let owner = record.owner;
            let effects = record.request_cancel_with_budget_and_publication(reason.clone(), budget);
            let kept_kind = record
                .cancel_reason()
                .map_or(reason.kind, CancelReason::kind);
            let kept_budget = record.cleanup_budget().unwrap_or(budget);
            (effects, owner, kept_kind, kept_budget)
        }) else {
            return CancellationEffects::ready(false);
        };
        let ((newly_cancelled, changed, publication), mut wakes) = effects.into_parts();
        if newly_cancelled {
            self.record_lifecycle_event(
                self.current_runtime_time(),
                crate::trace::LifecycleEventKind::TaskCancelRequested {
                    task: crate::trace::SlotIdentity::from_task(task_id),
                    region: crate::trace::SlotIdentity::from_region(owner),
                    reason_kind: kept_kind.into(),
                    cleanup_poll_quota: kept_budget.poll_quota,
                    cleanup_cost_quota: kept_budget.cost_quota,
                },
            );
            if let Some(validation_result) =
                self.live_task_protocol_violation(task_id, TaskEvent::RequestCancel)
            {
                wakes.push_cancel_protocol_violation(
                    "task cancellation",
                    format!("{validation_result:?}"),
                );
            }
        }
        CancellationEffects::new(changed && publication.is_published(), wakes)
    }

    /// Applies a task-handle cancellation command and returns the effective
    /// cancel-lane priority captured with the initial-publication decision.
    ///
    /// Unlike [`Self::cancel_task`], a stronger request for an already
    /// cancelling task still returns a priority so the scheduler can promote
    /// its existing lane entry. The publication bit comes from the same Cx
    /// critical section as the cancellation mutation, preventing admission
    /// from racing a later gate re-read.
    pub(crate) fn cancel_task_for_handle(
        &mut self,
        task_id: TaskId,
        reason: &CancelReason,
    ) -> CancellationEffects<Option<HandleCancelRoute>> {
        let Some((effects, owner, kept_kind, kept_budget)) = self.update_task(task_id, |record| {
            let owner = record.owner;
            let effects = record.request_cancel_for_handle(reason);
            // As in `cancel_task_with_budget`: what the record keeps.
            let kept_kind = record
                .cancel_reason()
                .map_or(reason.kind, CancelReason::kind);
            let kept_budget = record
                .cleanup_budget()
                .unwrap_or_else(|| reason.cleanup_budget());
            (effects, owner, kept_kind, kept_budget)
        }) else {
            return CancellationEffects::ready(None);
        };
        let (update, mut wakes) = effects.into_parts();
        if update.newly_cancelled {
            self.record_lifecycle_event(
                self.current_runtime_time(),
                crate::trace::LifecycleEventKind::TaskCancelRequested {
                    task: crate::trace::SlotIdentity::from_task(task_id),
                    region: crate::trace::SlotIdentity::from_region(owner),
                    reason_kind: kept_kind.into(),
                    cleanup_poll_quota: kept_budget.poll_quota,
                    cleanup_cost_quota: kept_budget.cost_quota,
                },
            );
            if let Some(validation_result) =
                self.live_task_protocol_violation(task_id, TaskEvent::RequestCancel)
            {
                wakes.push_cancel_protocol_violation(
                    "task-handle cancellation",
                    format!("{validation_result:?}"),
                );
            }
        }
        CancellationEffects::new(update.route, wakes)
    }

    /// Publishes a delegated handle-cancel lane while this RuntimeState keeps
    /// the authoritative task record unavailable to already-awake workers.
    /// The closure must only mutate scheduler queues and return a closed token;
    /// Wakers, evidence, tracing, and worker notification happen after this
    /// method releases RuntimeState.
    pub(crate) fn publish_handle_cancel_lane<T>(
        &mut self,
        task_id: TaskId,
        publish_lane: impl FnOnce(u8, bool, Option<usize>) -> Option<T>,
    ) -> CancellationEffects<Option<T>> {
        self.update_task(task_id, |record| {
            record.publish_delegated_cancel_lane(publish_lane)
        })
        .unwrap_or_else(|| CancellationEffects::ready(None))
    }

    /// Parks an otherwise-unreturnable cancellation batch for the owner of the
    /// outer runtime-state lock.
    ///
    /// This operation is callback-free. Abandoning `RuntimeState` before the
    /// batch is taken leaks the opaque value and Waker targets rather than
    /// invoking their destructors under an unknown lock.
    pub(crate) fn defer_cancel_dispatch(
        &mut self,
        effects: CancellationEffects<Vec<(TaskId, u8)>>,
    ) {
        self.pending_cancel_dispatches.reserve(1);
        let tracked = self.track_cancel_dispatch(effects);
        self.pending_cancel_dispatches.push(tracked);
        self.pending_cancel_dispatch_ready
            .store(true, Ordering::Release);
        // The mutex unlock hook leaves a concrete permit and wakes the reactor
        // after releasing RuntimeState. A worker that parks between the final
        // queue check and that notification consumes the permit on arrival.
        self.pending_cancel_dispatch_wake.request();
    }

    /// Tracks a batch before its producer releases the outer state lock.
    /// Direct root-drain publication needs the same completion token as the
    /// deferred queue: cancelling an empty root can remove its region before
    /// its returned metrics and Waker callbacks have run.
    pub(crate) fn track_cancel_dispatch(
        &self,
        effects: CancellationEffects<Vec<(TaskId, u8)>>,
    ) -> TrackedCancellationEffects {
        // Match fetch_update's CAS loop on stable and nightly. The pinned
        // nightly deprecates that method; try_update is absent on stable.
        // Keep Acquire loads and AcqRel updates, and refuse overflow without
        // storing or wrapping the count of outstanding callback batches.
        let mut outstanding = self.outstanding_cancel_dispatches.load(Ordering::Acquire);
        loop {
            let Some(next) = outstanding.checked_add(1) else {
                panic!("cancellation dispatch count exhausted: {outstanding}");
            };
            match self.outstanding_cancel_dispatches.compare_exchange_weak(
                outstanding,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => outstanding = observed,
            }
        }
        TrackedCancellationEffects {
            effects,
            outstanding: Arc::clone(&self.outstanding_cancel_dispatches),
        }
    }

    /// Installs the concrete parked-worker notifier for deferred cancellation.
    pub(crate) fn set_pending_cancel_dispatch_coordinator(
        &mut self,
        coordinator: &Arc<crate::runtime::scheduler::three_lane::WorkerCoordinator>,
    ) {
        self.pending_cancel_dispatch_wake.install(coordinator);
        // A former scheduler may have disappeared after a previous hook
        // claimed the signal. Installing a live target must re-notify any
        // cancellation batches that still await publication.
        if self.pending_cancel_dispatch_ready.load(Ordering::Acquire)
            || self
                .prepared_cleanup_retirement_ready
                .load(Ordering::Acquire)
        {
            self.pending_cancel_dispatch_wake.request();
        }
    }

    /// Shared notification signal for the owning mutex's post-unlock boundary.
    pub(crate) fn pending_cancel_dispatch_wake_handle(
        &self,
    ) -> Arc<crate::runtime::scheduler::three_lane::DeferredCancelWake> {
        Arc::clone(&self.pending_cancel_dispatch_wake)
    }

    /// Installs the shard-table handle bundle on a `with_sharded_state`
    /// build (E2 S4c-2c-iv, br-asupersync-m9wsza). After this, the public
    /// obligation-lifecycle wrappers resolve their C (and A read) targets
    /// from the bundle; region records stay embedded per the recorded
    /// fork decision (option C). The builder calls this exactly once,
    /// before the scheduler starts workers.
    pub(crate) fn install_shard_tables(
        &mut self,
        shards: Arc<crate::runtime::sharded_state::ShardedState>,
    ) {
        debug_assert!(
            self.shard_tables.is_none(),
            "shard tables installed twice on one RuntimeState"
        );
        debug_assert!(
            self.obligations.is_empty(),
            "shard tables must install before any obligation mints embedded"
        );
        if self.obligation_conservation.is_some() {
            shards
                .obligations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .enable_lifetime_checks();
        }
        self.shard_tables = Some(shards);
    }

    /// Returns the lock-free hint used by scheduler workers to discover
    /// deferred cancellation batches without adding a state-lock acquisition
    /// to the empty hot path.
    pub(crate) fn pending_cancel_dispatch_ready_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.pending_cancel_dispatch_ready)
    }

    /// Returns whether a parked-worker notifier has been installed for
    /// deferred cancellation batches. Construction-seam diagnostics only
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2 row T02): the
    /// zero-acquisition scheduler constructor defers this install to an
    /// explicit caller step, and tests pin that the convenience
    /// constructors and the builder actually perform it. Test-gated because
    /// no production path needs to query install state.
    #[cfg(test)]
    #[inline]
    pub(crate) fn has_pending_cancel_dispatch_coordinator(&self) -> bool {
        self.pending_cancel_dispatch_wake.is_installed()
    }

    /// Returns whether callback-free cancellation work still awaits owner-side
    /// publication. Used to avoid polling ordinary ready work ahead of a
    /// reentrant cancellation request.
    #[inline]
    pub(crate) fn has_deferred_cancel_dispatches(&self) -> bool {
        self.pending_cancel_dispatch_ready.load(Ordering::Acquire)
    }

    /// Returns whether a root-drain or deferred cancellation batch is queued
    /// or still being dispatched. The scheduler hint above only means there
    /// is a batch left to take; quiescence requires this stronger check.
    #[inline]
    pub(crate) fn has_outstanding_cancel_dispatches(&self) -> bool {
        self.outstanding_cancel_dispatches.load(Ordering::Acquire) != 0
    }

    /// Takes callback-free cancellation batches for post-unlock publication
    /// and dispatch by the state-lock owner. Each batch retains its completion
    /// token until its post-lock callback dispatch finishes.
    pub(crate) fn take_deferred_cancel_dispatches(&mut self) -> Vec<TrackedCancellationEffects> {
        let pending = std::mem::take(&mut self.pending_cancel_dispatches);
        self.pending_cancel_dispatch_ready
            .store(false, Ordering::Release);
        pending
    }

    /// The tasks of the batches that [`Self::take_deferred_cancel_dispatches`]
    /// would take, with their cancel-lane priorities, in the same order.
    pub(crate) fn deferred_cancel_tasks(&self) -> Vec<(TaskId, u8)> {
        self.pending_cancel_dispatches
            .iter()
            .filter_map(|batch| batch.effects.value())
            .flatten()
            .copied()
            .collect()
    }

    /// Completes a task with the given outcome.
    ///
    /// O(1) — maintained incrementally for O(1) Lyapunov snapshots.
    pub fn complete_task(
        &mut self,
        task_id: TaskId,
        outcome: crate::record::task::TaskOutcome,
    ) -> bool {
        let completion_time = self.completion_time;
        self.update_task(task_id, |record| {
            record.complete_at(outcome, completion_time)
        })
        .unwrap_or(false)
    }

    /// Returns a mutable reference to a task record by ID.
    ///
    /// NOTE: Direct use of `task_mut` bypasses O(1) Lyapunov counter updates.
    /// Prefer `update_task` which maintains incremental counters automatically.
    #[inline]
    pub fn task_mut(&mut self, task_id: TaskId) -> Option<&mut TaskRecord> {
        self.tasks.task_mut(task_id)
    }

    /// Safely updates a task record and maintains incremental counters.
    ///
    /// O(1) — maintained incrementally for O(1) Lyapunov snapshots.
    #[inline]
    pub fn update_task<F, R>(&mut self, task_id: TaskId, f: F) -> Option<R>
    where
        F: FnOnce(&mut TaskRecord) -> R,
    {
        self.tasks.update_task(task_id, f)
    }

    /// Inserts a new task record into the arena.
    ///
    /// Returns the assigned arena index.
    #[inline]
    pub fn insert_task(&mut self, record: TaskRecord) -> ArenaIndex {
        self.tasks.insert_task(record)
    }

    /// Inserts a new task record produced by `f` into the arena.
    ///
    /// The closure receives the assigned `ArenaIndex`.
    #[inline]
    pub fn insert_task_with<F>(&mut self, f: F) -> ArenaIndex
    where
        F: FnOnce(ArenaIndex) -> TaskRecord,
    {
        self.tasks.insert_task_with(f)
    }

    /// Inserts a pooled task record produced by `f` into the arena.
    ///
    /// The closure receives the assigned `ArenaIndex` and a recycled
    /// `TaskRecord` that should be fully initialized for the new task.
    #[inline]
    pub fn insert_pooled_task_with<F>(&mut self, f: F) -> ArenaIndex
    where
        F: FnOnce(ArenaIndex, &mut TaskRecord),
    {
        self.tasks
            .insert_pooled_task_with_at(f, self.completion_time)
    }

    /// Removes a task record from the arena.
    ///
    /// Returns the removed record if it existed.
    #[inline]
    pub fn remove_task(&mut self, task_id: TaskId) -> Option<TaskRecord> {
        let removed = self.tasks.remove_task(task_id);
        if removed.is_some() {
            self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
        }
        removed
    }

    /// Removes a task record from the arena and recycles it into the pool.
    #[inline]
    pub fn recycle_task(&mut self, task_id: TaskId) {
        self.tasks
            .remove_and_recycle_task_at(task_id, self.completion_time);
        // Drop the task's cancel-protocol state machine now that the task is
        // fully retired. Without this, `task_machines` grows without bound — one
        // ~100-byte entry per task ever spawned, since `register_task` runs on
        // every spawn and `TaskId`s carry generations so recycled slots mint
        // fresh keys rather than overwriting
        // (br-asupersync-cancelvalidator-leak-mdvuf9).
        if self.cancel_protocol_tracking {
            self.cancel_protocol_validator.lock().remove_task(task_id);
        }
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
    }

    /// Returns an iterator over all task records.
    pub fn tasks_iter(&self) -> impl Iterator<Item = (ArenaIndex, &TaskRecord)> {
        self.tasks.tasks_arena().iter()
    }

    /// Returns `true` if the task arena is empty.
    #[must_use]
    pub fn tasks_is_empty(&self) -> bool {
        self.tasks.tasks_arena().is_empty()
    }

    /// Returns the number of occupied task arena slots (live + terminal-but-
    /// not-yet-removed). Used by snapshot paths that need to pre-size a
    /// `Vec` while iterating under the state lock — a slight allocator
    /// optimisation when many tasks are live.
    #[inline]
    #[must_use]
    pub fn tasks_len(&self) -> usize {
        self.tasks.tasks_arena().len()
    }

    /// Provides direct access to the tasks arena.
    ///
    /// Used by intrusive data structures (LocalQueue) that operate on the arena.
    #[inline]
    #[must_use]
    pub fn tasks_arena(&self) -> &Arena<TaskRecord> {
        self.tasks.tasks_arena()
    }

    /// Provides mutable access to the tasks arena.
    ///
    /// Used by intrusive data structures (LocalQueue) that operate on the arena.
    #[inline]
    pub fn tasks_arena_mut(&mut self) -> &mut Arena<TaskRecord> {
        self.tasks.tasks_arena_mut()
    }

    /// Returns a shared reference to a region record by ID.
    #[inline]
    #[must_use]
    pub fn region(&self, region_id: RegionId) -> Option<&RegionRecord> {
        self.regions.get(region_id.arena_index())
    }

    /// Returns `true` if the region has already completed close and been
    /// removed from the live region table.
    #[inline]
    #[must_use]
    pub fn region_was_closed(&self, region_id: RegionId) -> bool {
        self.recently_closed_regions.contains(&region_id)
    }

    /// Returns the aggregated close outcome for a live or recently closed region.
    #[inline]
    #[must_use]
    pub fn region_close_outcome(
        &self,
        region_id: RegionId,
    ) -> Option<crate::record::task::TaskOutcome> {
        self.region(region_id)
            .and_then(RegionRecord::close_outcome)
            .or_else(|| {
                self.recently_closed_region_outcomes
                    .get(&region_id)
                    .cloned()
            })
    }

    /// Returns a mutable reference to a region record by ID.
    #[inline]
    pub fn region_mut(&mut self, region_id: RegionId) -> Option<&mut RegionRecord> {
        self.regions.get_mut(region_id.arena_index())
    }

    /// Returns an iterator over all region records.
    pub fn regions_iter(&self) -> impl Iterator<Item = (ArenaIndex, &RegionRecord)> {
        self.regions.iter()
    }

    /// Returns the number of regions in the table.
    #[must_use]
    pub fn regions_len(&self) -> usize {
        self.regions.len()
    }

    /// Returns `true` if there are no regions.
    #[must_use]
    pub fn regions_is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    /// Returns a shared reference to an obligation record by ID.
    #[must_use]
    pub fn obligation(&self, obligation_id: ObligationId) -> Option<&ObligationRecord> {
        self.obligations.get(obligation_id.arena_index())
    }

    /// Returns a mutable reference to an obligation record by ID.
    #[inline]
    pub fn obligation_mut(&mut self, obligation_id: ObligationId) -> Option<&mut ObligationRecord> {
        self.obligations.get_mut(obligation_id.arena_index())
    }

    /// Returns an iterator over all obligation records.
    pub fn obligations_iter(&self) -> impl Iterator<Item = (ArenaIndex, &ObligationRecord)> {
        self.obligations.iter()
    }

    /// Returns the number of obligations in the table.
    #[must_use]
    pub fn obligations_len(&self) -> usize {
        self.obligations.len()
    }

    /// Returns `true` if there are no obligations.
    #[must_use]
    pub fn obligations_is_empty(&self) -> bool {
        self.obligations.is_empty()
    }

    /// Returns `true` if this runtime has an I/O driver.
    #[inline]
    #[must_use]
    pub fn has_io_driver(&self) -> bool {
        self.io_driver.is_some()
    }

    /// Takes a point-in-time snapshot of the runtime state for debugging or visualization.
    ///
    /// The snapshot captures a consistent view of regions, tasks, obligations, and
    /// recent trace events. It is designed to be lightweight and serializable.
    #[must_use]
    pub fn snapshot(&self) -> RuntimeSnapshot {
        let now = self.current_runtime_time();
        let mut obligations_by_task: HashMap<TaskId, Vec<ObligationId>> =
            HashMap::with_capacity(self.obligations_len());
        let obligations: Vec<ObligationSnapshot> = self
            .obligations_iter()
            .map(|(_, record)| {
                obligations_by_task
                    .entry(record.holder)
                    .or_default()
                    .push(record.id);
                ObligationSnapshot::from_record(record)
            })
            .collect();

        let regions: Vec<RegionSnapshot> = self
            .regions_iter()
            .map(|(_, record)| RegionSnapshot::from_record(record))
            .collect();

        let tasks: Vec<TaskSnapshot> = self
            .tasks_iter()
            .map(|(_, record)| {
                let task_obligations = obligations_by_task
                    .get(&record.id)
                    .cloned()
                    .unwrap_or_default();
                TaskSnapshot::from_record(record, task_obligations)
            })
            .collect();

        let recent_events: Vec<EventSnapshot> = self
            .trace
            .snapshot()
            .iter()
            .map(EventSnapshot::from_event)
            .collect();

        RuntimeSnapshot {
            timestamp: now.as_nanos(),
            regions,
            tasks,
            obligations,
            recent_events,
            finalizer_history: self.finalizer_history.clone(),
            loser_drain_history: self.loser_drain_history(),
        }
    }

    /// Creates a root region and returns its ID.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if a root region already exists (double-init guard).
    pub fn create_root_region(&mut self, budget: Budget) -> RegionId {
        self.create_root_region_with_capability_budget(budget, CapabilityBudget::UNSPECIFIED)
    }

    /// Creates a root region with an explicit capability budget and returns its ID.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if a root region already exists (double-init guard).
    pub fn create_root_region_with_capability_budget(
        &mut self,
        budget: Budget,
        capability_budget: CapabilityBudget,
    ) -> RegionId {
        self.create_root_region_in(
            &mut AdmissionRegionTarget::Embedded,
            &mut LifecycleEffectsSink::Inline,
            budget,
            capability_budget,
        )
    }

    /// Core of [`Self::create_root_region_with_capability_budget`] against
    /// an explicit region-table target (E2 S4c-2b, br-asupersync-m9wsza):
    /// the root-region MINTING seam. The mint is the bare Shard B table op;
    /// the `root_region` residue field stays in the core (unobservable
    /// relative order within the critical section), and validator tracking,
    /// trace, metrics, and the epoch advance dispatch through the lifecycle
    /// sink outside any shard guard.
    ///
    /// REACHABILITY (same law as every seam above): callers pass `Embedded`
    /// today; the `External` arm becomes reachable with the S4c
    /// completion-arm wiring, where minting against ShardedState's shard B
    /// is what lets the completion/advance reads observe the same records.
    fn create_root_region_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        budget: Budget,
        capability_budget: CapabilityBudget,
    ) -> RegionId {
        debug_assert!(
            self.root_region.is_none(),
            "create_root_region called twice; previous root: {:?}",
            self.root_region
        );
        let now = self.current_runtime_time();
        let id = regions
            .resolve_mut(&mut self.regions)
            .create_root_with_capability_budget(budget, capability_budget, now);
        self.root_region = Some(id);

        self.emit_region_lifecycle_effect(
            effects,
            RegionLifecycleEffect::CreatedRoot { region_id: id, now },
        );

        id
    }

    /// Creates a child region under the given parent and returns its ID.
    ///
    /// The child's effective budget is the meet (tightest constraints) of the
    /// parent budget and the provided budget.
    ///
    /// This method includes graceful degradation checks - if resource pressure
    /// is high, the region creation may be rejected to preserve system stability.
    pub fn create_child_region(
        &mut self,
        parent: RegionId,
        budget: Budget,
    ) -> Result<RegionId, RegionCreateError> {
        self.create_child_region_with_priority(parent, budget, RegionPriority::Normal)
    }

    /// Creates a child region with an explicit resource-pressure priority.
    ///
    /// This preserves the default [`Self::create_child_region`] behavior for
    /// normal work while allowing callers to classify background or critical
    /// child regions before the resource-pressure admission check runs.
    pub fn create_child_region_with_priority(
        &mut self,
        parent: RegionId,
        budget: Budget,
        priority: RegionPriority,
    ) -> Result<RegionId, RegionCreateError> {
        self.create_child_region_with_capability_budget_and_priority(
            parent,
            budget,
            CapabilityBudget::UNSPECIFIED,
            CapabilityBudgetRequirements::NONE,
            priority,
        )
    }

    /// Creates a child region with explicit capability-budget admission.
    pub fn create_child_region_with_capability_budget(
        &mut self,
        parent: RegionId,
        budget: Budget,
        capability_budget: CapabilityBudget,
        requirements: CapabilityBudgetRequirements,
    ) -> Result<RegionId, RegionCreateError> {
        self.create_child_region_with_capability_budget_and_priority(
            parent,
            budget,
            capability_budget,
            requirements,
            RegionPriority::Normal,
        )
    }

    /// Creates a child region with explicit capability-budget and pressure priority.
    pub fn create_child_region_with_capability_budget_and_priority(
        &mut self,
        parent: RegionId,
        budget: Budget,
        capability_budget: CapabilityBudget,
        requirements: CapabilityBudgetRequirements,
        priority: RegionPriority,
    ) -> Result<RegionId, RegionCreateError> {
        self.create_child_region_in(
            &mut AdmissionRegionTarget::Embedded,
            &mut LifecycleEffectsSink::Inline,
            parent,
            budget,
            capability_budget,
            requirements,
            priority,
        )
    }

    /// Core of
    /// [`Self::create_child_region_with_capability_budget_and_priority`]
    /// against an explicit region-table target (E2 S4c-2b,
    /// br-asupersync-m9wsza): the child-region MINTING seam. The
    /// resource-pressure admission check is unified residue and stays in
    /// the core; the mint (parent link + capability admission) is the bare
    /// Shard B table op; pressure-priority registration, validator
    /// tracking, trace, metrics, envelope registration, and the epoch
    /// advance dispatch through the lifecycle sink outside any shard
    /// guard. Same reachability law as the root seam above.
    #[allow(clippy::too_many_arguments)]
    fn create_child_region_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        parent: RegionId,
        budget: Budget,
        capability_budget: CapabilityBudget,
        requirements: CapabilityBudgetRequirements,
        priority: RegionPriority,
    ) -> Result<RegionId, RegionCreateError> {
        self.check_resource_pressure_for_region(priority)?;

        let now = self.current_runtime_time();
        let id = regions
            .resolve_mut(&mut self.regions)
            .create_child_with_capability_budget(
                parent,
                budget,
                capability_budget,
                requirements,
                now,
            )?;

        self.emit_region_lifecycle_effect(
            effects,
            RegionLifecycleEffect::CreatedChild {
                region_id: id,
                parent,
                now,
                priority,
                budget,
                capability_budget,
                register_envelope: true,
            },
        );

        Ok(id)
    }

    /// Mints the sealed child region of one race branch
    /// (br-asupersync-issue65-criticisms-kpmoy5.2.2).
    ///
    /// A branch region is not separately admitted work: it only decides where
    /// an already-requested branch task runs, and a refused mint leaves the
    /// task in `parent` anyway. So it skips the region-admission pressure
    /// check (which cannot change whether the work runs, and was about 60% of
    /// a child region's creation cost) and registers no resource envelope
    /// with the swarm pressure governor (it is not a governed workload). The
    /// record is sealed before anything can advance it. Validator tracking,
    /// the trace event, metrics and the epoch advance are those of every
    /// child region.
    fn create_race_branch_region(
        &mut self,
        parent: RegionId,
        observers: Option<&mut LifecycleObserverBatch>,
    ) -> Result<RegionId, RegionCreateError> {
        let now = self.current_runtime_time();
        let id = self.regions.create_child_with_capability_budget(
            parent,
            Budget::INFINITE,
            CapabilityBudget::UNSPECIFIED,
            CapabilityBudgetRequirements::NONE,
            now,
        )?;
        // A nested race's branch falls back past its sealed parent, to the
        // same unsealed region its parent falls back to.
        let spawn_fallback = self
            .regions
            .get(parent.arena_index())
            .and_then(RegionRecord::spawn_fallback)
            .unwrap_or(parent);
        self.regions
            .get(id.arena_index())
            .expect("the branch region was minted above")
            .seal(spawn_fallback);
        let mut observers = observers.map(|batch| batch.for_metrics(&self.metrics));
        self.dispatch_region_lifecycle_effect(
            RegionLifecycleEffect::CreatedChild {
                region_id: id,
                parent,
                now,
                priority: RegionPriority::Normal,
                budget: Budget::INFINITE,
                capability_budget: CapabilityBudget::UNSPECIFIED,
                register_envelope: false,
            },
            &mut observers,
        );
        Ok(id)
    }

    /// Updates admission limits for a region.
    ///
    /// Returns `false` if the region does not exist.
    pub fn set_region_limits(&mut self, region: RegionId, limits: RegionLimits) -> bool {
        self.regions.set_limits(region, limits)
    }

    /// Returns the current admission limits for a region.
    #[must_use]
    pub fn region_limits(&self, region: RegionId) -> Option<RegionLimits> {
        self.regions.limits(region)
    }

    /// Returns the current capability budget for a region.
    #[must_use]
    pub fn region_capability_budget(&self, region: RegionId) -> Option<CapabilityBudget> {
        self.regions.capability_budget(region)
    }

    /// Returns the root key for spawn authorization verification.
    ///
    /// This method provides access to the cryptographic key used to verify
    /// spawn capability macaroons. Returns None if authorization is disabled
    /// or not configured for this runtime.
    #[cfg(feature = "full-runtime")]
    fn get_spawn_authorization_key(&self) -> Option<&crate::security::key::AuthKey> {
        self.spawn_authorization_key.as_ref()
    }

    /// Configure the root key used for spawn authorization.
    #[cfg(feature = "full-runtime")]
    pub fn set_spawn_authorization_key(&mut self, key: Option<crate::security::key::AuthKey>) {
        self.spawn_authorization_key = key;
    }

    /// Configure the revoked tokens that spawn authorization with
    /// [`Self::set_spawn_authorization_key`] refuses, with everything that
    /// was derived from them.
    #[cfg(feature = "full-runtime")]
    pub fn set_spawn_revocations(&mut self, revocations: Option<crate::cx::RevocationSet>) {
        self.spawn_revocations = revocations;
    }

    #[cfg(feature = "full-runtime")]
    fn spawn_capability_identifier(region: RegionId) -> String {
        format!("spawn:region_{}", region.as_u64())
    }

    /// Strict native policy is independent of the legacy state-owned key.
    /// A raw RuntimeState remains a host-authority API; only an explicitly
    /// configured runtime gateway enables this additional admission check.
    pub(crate) fn verify_required_spawn_authorization<Caps>(
        &self,
        caller: &crate::cx::Cx<Caps>,
        region: RegionId,
        budget: Budget,
    ) -> Result<(), SpawnError> {
        self.spawn_gateway.as_ref().map_or(Ok(()), |gateway| {
            gateway.verify_spawn_cx(caller, region, budget)
        })
    }

    #[cfg(feature = "full-runtime")]
    fn verify_spawn_authorization(
        &self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
    ) -> Result<(), SpawnError> {
        let Some(root_key) = self.get_spawn_authorization_key() else {
            return Ok(());
        };

        let spawn_capability = Self::spawn_capability_identifier(region);
        if let Some(revocations) = &self.spawn_revocations {
            // The age of an epoch needs the time. Without a set this check never had one, and
            // tokens with a time caveat still fail there.
            let context = crate::cx::macaroon::VerificationContext::new()
                .with_time(self.current_runtime_time().as_millis());
            return caller_cx
                .verify_unrevoked_capability(
                    root_key,
                    &spawn_capability,
                    &context,
                    &[],
                    revocations,
                )
                .map_err(|error| SpawnError::AuthorizationDenied {
                    region,
                    cx_id: format!("{:?}, refused by: {}", caller_cx.task_id(), error.rule()),
                });
        }
        let verification_context = crate::cx::macaroon::VerificationContext::new();
        caller_cx
            .verify_capability(root_key, &spawn_capability, &verification_context)
            .map_err(|_| SpawnError::AuthorizationDenied {
                region,
                cx_id: format!("{:?}", caller_cx.task_id()),
            })
    }

    /// Creates a system-level Cx for internal runtime operations.
    ///
    /// This Cx has elevated privileges and should only be used for
    /// runtime-internal operations like finalizers and builder tasks.
    pub(crate) fn create_system_cx(&self) -> crate::cx::Cx {
        crate::cx::Cx::new(
            self.root_region.unwrap_or_else(next_bootstrap_region_id),
            next_bootstrap_task_id(),
            Budget::INFINITE,
        )
    }

    /// Shared value for [`Self::create_task_infrastructure_in`]'s caller
    /// argument when no task-origin causal evidence is available. Ordinary
    /// runtime spawn paths pass this instead of minting a throwaway system
    /// `Cx` (several allocations and a global id draw) on every spawn
    /// (br-asupersync-issue65-criticisms-kpmoy5.1.9).
    pub(crate) fn unread_caller_cx() -> &'static crate::cx::Cx {
        static CALLER: std::sync::OnceLock<crate::cx::Cx> = std::sync::OnceLock::new();
        CALLER.get_or_init(|| {
            crate::cx::Cx::new(
                next_bootstrap_region_id(),
                next_bootstrap_task_id(),
                Budget::INFINITE,
            )
        })
    }

    /// Creates the infrastructure for a task (record, context, channel) without storing the future.
    ///
    /// This helper allows `create_task` and `spawn_local` to share the same setup logic
    /// while storing the future in different places (global vs thread-local).
    /// Embedded convenience over [`Self::create_task_infrastructure_in`],
    /// mirroring [`Self::admit_spawn_request`]: state-threaded callers mint
    /// into the embedded table, while scheduler-driven finalizer admission
    /// passes an explicit table target instead.
    #[allow(clippy::type_complexity)]
    pub(crate) fn create_task_infrastructure<T>(
        &mut self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
        budget: Budget,
        cleanup_task: bool,
    ) -> Result<
        (
            TaskId,
            crate::runtime::TaskHandle<T>,
            crate::cx::Cx,
            crate::runtime::task_handle::TaskResultSender<T>,
            TaskSpawnEffects,
        ),
        SpawnError,
    >
    where
        T: Send + 'static,
    {
        self.create_task_infrastructure_in(
            caller_cx,
            region,
            budget,
            cleanup_task,
            &mut AdmissionTaskTarget::Embedded,
            &AdmissionRegionTarget::Embedded,
        )
    }

    /// Task-infrastructure creation with an explicit task-table target
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2).
    ///
    /// When the scheduler runs against an external sharded [`TaskTable`],
    /// runtime-created tasks that its workers will dispatch — async
    /// finalizer tasks in particular — must mint their record, link their
    /// `Cx`, and read their spawn-trace logical tick from that external
    /// table, the one worker poll paths actually consult. Region
    /// admission/rollback bookkeeping, validator, epoch, and observability
    /// stay on `self`. Callers hold the unified state lock first and pass
    /// the already-locked table guard, matching the canonical B → A shard
    /// order.
    #[allow(clippy::type_complexity)]
    pub(crate) fn create_task_infrastructure_in<T>(
        &mut self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
        budget: Budget,
        cleanup_task: bool,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
    ) -> Result<
        (
            TaskId,
            crate::runtime::TaskHandle<T>,
            crate::cx::Cx,
            crate::runtime::task_handle::TaskResultSender<T>,
            TaskSpawnEffects,
        ),
        SpawnError,
    >
    where
        T: Send + 'static,
    {
        self.create_task_infrastructure_mode_in(
            caller_cx,
            region,
            budget,
            cleanup_task,
            tasks,
            regions,
            true,
        )
    }

    /// Creates the task record, region admission, capability context, and spawn
    /// effects without allocating a [`TaskHandle`](crate::runtime::TaskHandle)
    /// result channel (for callers that supply their own join state, such as
    /// `RuntimeHandle::spawn` and `RuntimeHandle::spawn_with_cx`).
    pub(crate) fn create_task_record_in(
        &mut self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
        budget: Budget,
        cleanup_task: bool,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
    ) -> Result<(TaskId, crate::cx::Cx, TaskSpawnEffects), SpawnError> {
        self.create_task_record_mode_in(caller_cx, region, budget, cleanup_task, tasks, regions, true)
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn create_task_infrastructure_mode_in<T>(
        &mut self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
        budget: Budget,
        cleanup_task: bool,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
        publish_spawn: bool,
    ) -> Result<
        (
            TaskId,
            crate::runtime::TaskHandle<T>,
            crate::cx::Cx,
            crate::runtime::task_handle::TaskResultSender<T>,
            TaskSpawnEffects,
        ),
        SpawnError,
    >
    where
        T: Send + 'static,
    {
        let (task_id, cx, spawn_effects) = self.create_task_record_mode_in(
            caller_cx,
            region,
            budget,
            cleanup_task,
            tasks,
            regions,
            publish_spawn,
        )?;
        let cx_weak = std::sync::Arc::downgrade(&cx.inner);

        // Create the inseparable terminal-publication capability and handle.
        let (result_tx, handle) =
            crate::runtime::task_handle::task_handle_channel::<T>(task_id, cx_weak);

        Ok((task_id, handle, cx, result_tx, spawn_effects))
    }

    #[allow(clippy::too_many_arguments)]
    fn create_task_record_mode_in(
        &mut self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
        budget: Budget,
        cleanup_task: bool,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
        publish_spawn: bool,
    ) -> Result<(TaskId, crate::cx::Cx, TaskSpawnEffects), SpawnError> {
        // Create the TaskRecord. A native completion's finalizer inherits
        // the timestamp sampled before entering the runtime-state lock.
        let now = self.current_runtime_time();
        let trace_now = self.completion_time;
        let idx = tasks.resolve(&mut self.tasks).insert_pooled_task_with_at(
            |idx, record| {
                // br-asupersync-j1e7zy: mutate the recycled record in place
                // instead of replacing it and discarding pooled allocations.
                // Both a recycled record and the miss-path constructor
                // already leave every field at its default.
                record.id = TaskId::from_arena(idx);
                record.owner = region;
                record.created_at = now;
                record.deadline = budget.deadline;
                record.polls_remaining = budget.poll_quota;
                #[cfg(feature = "tracing-integration")]
                {
                    record.created_instant = trace_now.unwrap_or_else(crate::time::wall_now);
                }
            },
            trace_now,
        );
        let task_id = TaskId::from_arena(idx);

        // Register task with cancel protocol validator
        if publish_spawn && self.cancel_protocol_tracking {
            let mut validator = self.cancel_protocol_validator.lock();
            validator.register_task(task_id, region);
        }

        // Validate task creation protocol transition
        let context = TaskContext {
            task_id,
            region_id: region,
            spawned_at: now,
            validation_level: CancelValidationLevel::Basic,
        };
        let validation_result = if publish_spawn {
            self.validate_task_protocol_transition(
                task_id,
                TaskEvent::Start, // Use Start event for task creation
                &context,
            )
        } else {
            TransitionResult::Valid
        };
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            log_cancel_protocol_violation("task creation", &validation_result);
            // Continue with creation but log violation
        }

        // Add task to the region's task list (E2/m9wsza: in whichever
        // region table the target resolves — embedded today, shard B once
        // region minting converts).
        if let Some(region_record) = regions.resolve_ref(&self.regions).get(region.arena_index()) {
            let admission = if !publish_spawn && cleanup_task {
                // Dormant prepared-cleanup reservations stay off the region's live task
                // list and are bounded by `prepared_cleanup_limit` rather than `max_tasks`.
                if region_record.state().can_accept_work() {
                    Ok(())
                } else {
                    Err(AdmissionError::Closed)
                }
            } else if cleanup_task {
                region_record.add_cleanup_task(task_id)
            } else {
                region_record.add_task(task_id)
            };
            if let Err(err) = admission {
                // Rollback task creation. Target-aware mirror of
                // `Self::recycle_task`: recycle the record in whichever
                // table minted it, then retire the validator state and
                // advance the task-table epoch exactly as the embedded
                // path does.
                tasks
                    .resolve(&mut self.tasks)
                    .remove_and_recycle_task_at(task_id, trace_now);
                if self.cancel_protocol_tracking {
                    self.cancel_protocol_validator.lock().remove_task(task_id);
                }
                self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
                return Err(match err {
                    AdmissionError::Closed => SpawnError::RegionClosed(region),
                    AdmissionError::LimitReached { limit, live, .. } => {
                        SpawnError::RegionAtCapacity {
                            region,
                            limit,
                            live,
                        }
                    }
                });
            }
        } else {
            // Rollback task creation (target-aware mirror of
            // `Self::recycle_task`, as above).
            tasks
                .resolve(&mut self.tasks)
                .remove_and_recycle_task_at(task_id, trace_now);
            if self.cancel_protocol_tracking {
                self.cancel_protocol_validator.lock().remove_task(task_id);
            }
            self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
            return Err(SpawnError::RegionNotFound(region));
        }

        // Create the task's capability context in a single shot (no chained
        // Arc::make_mut or RwLock::write calls, lazy observability/obligation
        // handles, inline Lamport clock on default mode).
        let entropy = crate::util::entropy::fork_contained(&self.entropy_source, task_id);
        let observability = self
            .observability
            .as_ref()
            .map(|obs| obs.for_task(region, task_id));
        let parent_causality = caller_cx.task_causality_snapshot();
        let logical_clock = if !self.task_causality
            && matches!(self.logical_clock_mode, LogicalClockMode::Lamport)
        {
            crate::cx::cx::TaskLogicalClock::inline_lamport()
        } else {
            crate::cx::cx::TaskLogicalClock::shared(
                self.build_task_logical_clock(task_id, parent_causality.as_ref()),
            )
        };
        let region_ref = regions.resolve_ref(&self.regions).get(region.arena_index());
        let cx = crate::cx::Cx::new_runtime_task(crate::cx::cx::RuntimeTaskCxParams {
            region,
            task: task_id,
            budget,
            cleanup_task,
            runtime_mask: crate::cx::cap::CapMask::all(),
            runnable_publication: crate::types::task_context::RunnablePublication::Published,
            retirement_barrier: None,
            caller_owned_poll_quota: false,
            spawn_fallback_region: None,
            spawn_fallback_permitted: true,
            observability,
            trace: Some(self.trace_handle()),
            loser_drain_history: Some(self.loser_drain_history_handle()),
            io_driver: self.io_driver_handle(),
            timer_driver: self.timer_driver_handle(),
            blocking_pool: self.blocking_pool_handle(),
            entropy,
            logical_clock,
            task_causality_runtime: self.task_causality_runtime(),
            pressure: self.task_pressure.clone(),
            spawn_gateway: self.spawn_gateway.clone(),
            pending_spawns: region_ref.map(crate::record::RegionRecord::pending_spawn_handle),
            obligation_gateway: self.obligation_gateway.clone(),
            obligation_admission: region_ref
                .map(|record| record.lazy_obligation_admission_for_task(task_id, cleanup_task)),
            pending_obligation_posts: region_ref
                .map(crate::record::RegionRecord::pending_obligation_post_handle),
        });

        // Link the shared state to the TaskRecord in the minting table.
        tasks
            .resolve(&mut self.tasks)
            .update_task(task_id, |record| {
                record.set_cx_inner(cx.inner.clone());
                record.set_cx(cx.clone());
            });

        // The spawn-trace logical tick must come from the minting table;
        // an embedded-table read would silently report `None` for
        // external-mode records (br-asupersync-sched-hot-path-perf-bt4y5f.2.2).
        let spawn_effects = if publish_spawn {
            self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
            let logical_time =
                self.logical_time_from_table(tasks.resolve_ref(&self.tasks), task_id);
            self.prepare_task_spawn_effects_with_logical_time_and_role(
                task_id,
                region,
                budget,
                TaskSpawnSource::Direct,
                now,
                logical_time,
                cleanup_task,
            )
        } else {
            TaskSpawnEffects::unregistered()
        };

        Ok((task_id, cx, spawn_effects))
    }

    /// Creates a task and stores its future for polling.
    ///
    /// This is the core spawn primitive. It:
    /// 1. Creates a TaskRecord in the specified region
    /// 2. Wraps the future to send its result through a oneshot channel
    /// 3. Stores the wrapped future for the executor to poll
    /// 4. Returns a TaskHandle for awaiting the result
    ///
    /// # Arguments
    /// * `region` - The region that will own this task
    /// * `budget` - The budget for this task
    /// * `future` - The future to execute
    ///
    /// # Returns
    /// A Result containing `(TaskId, TaskHandle)` on success, or `SpawnError` on failure.
    ///
    /// # Security Note
    /// This method does not perform authorization checks. For secure task creation,
    /// use `create_task_with_auth` which verifies caller permissions.
    ///
    /// # Example
    /// ```ignore
    /// let (task_id, handle) = state.create_task(region, budget, async { 42 })?;
    /// // Later: scheduler.schedule(task_id);
    /// // Even later: let result = handle.join(cx)?;
    /// ```
    pub fn create_task<F, T>(
        &mut self,
        region: RegionId,
        budget: Budget,
        future: F,
    ) -> Result<(TaskId, crate::runtime::TaskHandle<T>), SpawnError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        // Use system Cx for legacy compatibility - no authorization check
        let system_cx = self.create_system_cx();
        let (task_id, handle, cx, result_tx, spawn_effects) =
            self.create_task_infrastructure(&system_cx, region, budget, false)?;

        // Wrap the future to send the result through the channel. Panics must
        // surface as `JoinError::Panicked` rather than silently closing the
        // channel and looking like cancellation to the join handle.
        let wrapped_future = async move {
            // This legacy state-threaded API does not own a scheduler lane.
            // First poll proves the stored task was published and runs outside
            // the caller's runtime-state lock.
            spawn_effects.dispatch();
            run_state_task_to_terminal(future, cx, result_tx).await
        };

        // Store the wrapped future with task_id for poll tracing
        self.tasks
            .store_spawned_task(task_id, StoredTask::new_with_id(wrapped_future, task_id));

        Ok((task_id, handle))
    }

    /// Creates and stores a direct task while returning its one-shot spawn
    /// effects to the caller.
    ///
    /// This is for runtime owners that also own the scheduler publication
    /// boundary. They must inject the returned task into a ready/cancel lane,
    /// release scheduler locks, and then dispatch the returned effects.
    pub(crate) fn create_task_with_deferred_spawn_effects<F, T>(
        &mut self,
        region: RegionId,
        budget: Budget,
        future: F,
    ) -> Result<(TaskId, crate::runtime::TaskHandle<T>, TaskSpawnEffects), SpawnError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.create_task_with_deferred_spawn_effects_in(
            region,
            budget,
            future,
            &mut AdmissionTaskTarget::Embedded,
            &AdmissionRegionTarget::Embedded,
        )
    }

    /// Deferred-effects task creation with an explicit task-table target
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2 subsystem 3d,
    /// E1.1 row B09).
    ///
    /// The legacy non-mailbox spawn fallback must mint into the table the
    /// dispatching scheduler consults. Callers with an external dispatch
    /// table pass its already-locked guard (taken after the unified state
    /// lock, canonical B → A); embedded callers go through
    /// [`Self::create_task_with_deferred_spawn_effects`].
    pub(crate) fn create_task_with_deferred_spawn_effects_in<F, T>(
        &mut self,
        region: RegionId,
        budget: Budget,
        future: F,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
    ) -> Result<(TaskId, crate::runtime::TaskHandle<T>, TaskSpawnEffects), SpawnError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let system_cx = Self::unread_caller_cx();
        let (task_id, handle, cx, result_tx, spawn_effects) =
            self.create_task_infrastructure_in(system_cx, region, budget, false, tasks, regions)?;
        let wrapped_future = run_state_task_to_terminal(future, cx, result_tx);

        tasks
            .resolve(&mut self.tasks)
            .store_spawned_task(task_id, StoredTask::new_with_id(wrapped_future, task_id));

        Ok((task_id, handle, spawn_effects))
    }

    /// Stores a spawned task's future into the minting-table target
    /// (E1.2 subsystem 3d). Callers that minted a record through
    /// [`Self::create_task_infrastructure_in`] must store the future in the
    /// same table so worker dispatch can resolve it.
    pub(crate) fn store_spawned_task_in(
        &mut self,
        tasks: &mut AdmissionTaskTarget<'_>,
        task_id: TaskId,
        stored: StoredTask,
    ) {
        tasks
            .resolve(&mut self.tasks)
            .store_spawned_task(task_id, stored);
    }

    /// Admits one spawn-mailbox request into the runtime
    /// (br-asupersync-dx-core-api-v2-u1z5hn.1.3).
    ///
    /// Runs under the state lock the scheduler already holds at its
    /// admission point. Mirrors [`Self::create_task_infrastructure`] —
    /// task-record allocation, cancel-protocol registration, region
    /// admission, capability-context linkage, spawn trace — but the future
    /// arrives pre-erased (the producer owns the completion slot), so no
    /// oneshot channel or [`crate::runtime::TaskHandle`] is built.
    ///
    /// The request's provisional task id (spawn-mailbox namespace) is
    /// replaced by the canonical arena id; `StoredTask::set_task_id` records
    /// the mapping for poll tracing, and the `TaskAdmitted` trace event
    /// carries the arena id (pairing with `TaskSpawnEnqueued` by per-region
    /// FIFO order). The pending-spawn credit is released only after the task
    /// is in the region's task list and its future stored
    /// (decrement-after-successor-visibility).
    ///
    /// On denial the request travels back to the caller, who must resolve it
    /// (`resolve_cancelled` / `resolve_failed`) **after** releasing the state
    /// lock — completion slots are user code and must not run under the
    /// runtime lock.
    pub(crate) fn admit_spawn_request(
        &mut self,
        parts: crate::runtime::spawn_mailbox::SpawnRequestParts,
    ) -> SpawnAdmission {
        self.admit_spawn_request_in(
            parts,
            &mut AdmissionTaskTarget::Embedded,
            &AdmissionRegionTarget::Embedded,
            None,
        )
    }

    /// Mailbox spawn admission with an explicit task-table target
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2).
    ///
    /// When the scheduler runs against an external sharded [`TaskTable`],
    /// admission must create the task record, wire its `Cx`, and store its
    /// future in that external table — the table every worker poll path
    /// actually consults — while region liveness, quota, validator, and
    /// epoch bookkeeping stay on `self`. The caller holds the unified
    /// state lock and passes the already-locked external table guard, so
    /// the acquisition order is the canonical B → A.
    ///
    /// `observers` receives the `region_created` observation of a race branch,
    /// for delivery after both locks. Without a batch it is delivered here.
    pub(crate) fn admit_spawn_request_in(
        &mut self,
        mut parts: crate::runtime::spawn_mailbox::SpawnRequestParts,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
        observers: Option<&mut LifecycleObserverBatch>,
    ) -> SpawnAdmission {
        if parts
            .admitted_slot
            .as_ref()
            .is_some_and(|slot| !slot.try_reserve())
        {
            let error = SpawnError::AdmissionSlotAlreadyReserved {
                task_id: parts.task_id,
            };
            return SpawnAdmission::Denied { parts, error };
        }
        parts.region =
            self.spawn_target_region(parts.region, parts.admitted_slot.as_deref(), regions);
        if let Some(gateway) = self.spawn_gateway.as_ref()
            && gateway.spawn_authorization_required()
            && let Err(error) = gateway.verify_spawn_authority(
                parts
                    .admitted_slot
                    .as_deref()
                    .and_then(crate::runtime::spawn_mailbox::AdmittedTaskSlot::spawn_authority),
                self.spawn_authorization_region(parts.region, regions),
                parts.budget,
            )
        {
            return SpawnAdmission::Denied { parts, error };
        }
        let budget = parts.budget;
        let branch = self.mint_branch_region_in(&parts, regions, observers);
        if let Some((child, _)) = &branch {
            // From here on the request belongs to the branch region: spawn
            // observers, the trace and a denial's region re-advance all name
            // the region that owns (or would have owned) the task.
            parts.region = *child;
        }
        let region = parts.region;
        let (task_id, cx, now) = match self.admit_spawn_record_in(
            region,
            budget,
            parts.admitted_slot.as_deref(),
            tasks,
            regions,
        ) {
            Ok(admitted) => admitted,
            // A minted branch region is sealed and still empty here. Every
            // scheduler re-advances a denied request's region, which closes
            // it and then re-advances the requested parent.
            Err(error) => return SpawnAdmission::Denied { parts, error },
        };
        if let Some((child, slot)) = branch {
            let record = regions
                .resolve_ref(&self.regions)
                .get(child.arena_index())
                .expect("the branch region holds the task just admitted");
            slot.publish(
                child,
                Arc::clone(&record.close_notify),
                record.close_receipt_handle(),
            );
        }
        self.finish_send_spawn_admission_in(parts, task_id, &cx, now, tasks)
    }

    /// The region a spawn is admitted into: the requested one or, once that
    /// region has closed for good and the spawn came from a context of that
    /// sealed race-branch region, its fallback, the nearest unsealed ancestor
    /// (br-asupersync-k27oxe). A race winner's context kept past the race so
    /// keeps spawning where it did when branches ran in the caller's region.
    /// A region still closing, such as a race loser being drained, keeps
    /// denying the spawn, so no work escapes its drain.
    fn spawn_target_region(
        &self,
        requested: RegionId,
        slot: Option<&crate::runtime::spawn_mailbox::AdmittedTaskSlot>,
        regions: &AdmissionRegionTarget<'_>,
    ) -> RegionId {
        let Some(fallback) =
            slot.and_then(crate::runtime::spawn_mailbox::AdmittedTaskSlot::spawn_fallback)
        else {
            return requested;
        };
        let record = regions
            .resolve_ref(&self.regions)
            .get(requested.arena_index());
        // Placement is checked again at admission. A request queued while an
        // owned subtree was open must never escape after that subtree closes.
        if record.is_some_and(|record| !record.permits_spawn_fallback()) {
            return requested;
        }
        let closed = record
            .is_none_or(|record| record.state() == crate::record::region::RegionState::Closed);
        if closed { fallback } else { requested }
    }

    /// Only the runtime's sealed race regions share their unsealed parent's
    /// authorization target. Read the authoritative record, not token input.
    fn spawn_authorization_region(
        &self,
        requested: RegionId,
        regions: &AdmissionRegionTarget<'_>,
    ) -> RegionId {
        regions
            .resolve_ref(&self.regions)
            .get(requested.arena_index())
            .and_then(RegionRecord::spawn_fallback)
            .unwrap_or(requested)
    }

    /// Mints the sealed child region a race-branch spawn requested, under the
    /// requested region (br-asupersync-issue65-criticisms-kpmoy5.2.2).
    ///
    /// Returns `None` when no branch region was requested, when the requested
    /// region carries admission limits, or when the mint is refused (parent
    /// closed or missing, or an external region table). The task is
    /// then admitted into the requested region exactly as before, so a
    /// refusal never changes whether the spawn itself is admitted. A region
    /// with limits keeps the branch in the region so the branch and its work
    /// still count against those limits; limits are per region and a child
    /// region would not inherit them.
    fn mint_branch_region_in(
        &mut self,
        parts: &crate::runtime::spawn_mailbox::SpawnRequestParts,
        regions: &AdmissionRegionTarget<'_>,
        observers: Option<&mut LifecycleObserverBatch>,
    ) -> Option<(
        RegionId,
        Arc<crate::runtime::spawn_mailbox::BranchRegionSlot>,
    )> {
        let slot = Arc::clone(parts.admitted_slot.as_ref()?.branch_region()?);
        if !matches!(regions, AdmissionRegionTarget::Embedded) {
            return None;
        }
        let limits = self.regions.limits(parts.region)?;
        if limits.max_children.is_some()
            || limits.max_tasks.is_some()
            || limits.max_obligations.is_some()
            || limits.max_heap_bytes.is_some()
            || limits.curve_budget.is_some()
        {
            return None;
        }
        let forbid_fallback = slot.owns_subtree()
            || self
                .regions
                .get(parts.region.arena_index())
                .is_some_and(|record| !record.permits_spawn_fallback());
        let child = self
            .create_race_branch_region(parts.region, observers)
            .ok()?;
        if forbid_fallback {
            self.regions
                .get(child.arena_index())
                .expect("the branch region was minted above")
                .forbid_spawn_fallback();
        }
        // An owned subtree is a scope of its own: its descendants keep seeing
        // `ParentCancelled`. Only an ordinary race's branch carries the mark.
        if !slot.owns_subtree() {
            self.regions
                .get(child.arena_index())
                .expect("the branch region was minted above")
                .mark_race_branch();
        }
        Some((child, slot))
    }

    /// Payload-agnostic core of mailbox spawn admission, shared by the
    /// Send mailbox path ([`Self::admit_spawn_request`]) and the
    /// owner-pinned local lane ([`Self::admit_local_spawn_request_in`],
    /// br-asupersync-i9y5wb / A2.2a): region liveness, task-record
    /// creation, cancel-protocol registration, region quota admission
    /// (with rollback), and the admission-built capability context.
    fn admit_spawn_record_in(
        &mut self,
        region: RegionId,
        budget: Budget,
        slot: Option<&crate::runtime::spawn_mailbox::AdmittedTaskSlot>,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
    ) -> Result<(TaskId, crate::cx::Cx, Time), SpawnError> {
        use crate::runtime::spawn_mailbox::AdmittedTaskSlot;
        // Region liveness first: missing or non-Open regions deny without
        // touching the task table.
        let Some(region_record) = regions.resolve_ref(&self.regions).get(region.arena_index())
        else {
            return Err(SpawnError::RegionNotFound(region));
        };
        if !region_record.state().can_accept_work() {
            return Err(SpawnError::RegionClosed(region));
        }
        let spawn_fallback = region_record.spawn_fallback();
        let spawn_fallback_permitted = region_record.permits_spawn_fallback();

        let now = self.current_runtime_time();
        let trace_now = self.completion_time;
        let idx = tasks.resolve(&mut self.tasks).insert_pooled_task_with_at(
            |idx, record| {
                record.id = TaskId::from_arena(idx);
                record.owner = region;
                record.created_at = now;
                record.deadline = budget.deadline;
                record.polls_remaining = budget.poll_quota;
                #[cfg(feature = "tracing-integration")]
                {
                    record.created_instant = trace_now.unwrap_or_else(crate::time::wall_now);
                }
            },
            trace_now,
        );
        let task_id = TaskId::from_arena(idx);

        if self.cancel_protocol_tracking {
            let mut validator = self.cancel_protocol_validator.lock();
            validator.register_task(task_id, region);
        }
        let context = TaskContext {
            task_id,
            region_id: region,
            spawned_at: now,
            validation_level: CancelValidationLevel::Basic,
        };
        let validation_result =
            self.validate_task_protocol_transition(task_id, TaskEvent::Start, &context);
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            log_cancel_protocol_violation("mailbox spawn admission", &validation_result);
        }

        // Region admission (quota + closed re-check under the region lock).
        let admission = regions
            .resolve_ref(&self.regions)
            .get(region.arena_index())
            .expect("region checked above")
            .add_task(task_id);
        if let Err(err) = admission {
            // Target-aware mirror of `Self::recycle_task`: recycle the record
            // in whichever table minted it, then retire the validator state
            // and advance the task-table epoch exactly as the embedded path
            // does.
            tasks
                .resolve(&mut self.tasks)
                .remove_and_recycle_task_at(task_id, trace_now);
            if self.cancel_protocol_tracking {
                self.cancel_protocol_validator.lock().remove_task(task_id);
            }
            self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
            let error = match err {
                AdmissionError::Closed => SpawnError::RegionClosed(region),
                AdmissionError::LimitReached { limit, live, .. } => SpawnError::RegionAtCapacity {
                    region,
                    limit,
                    live,
                },
            };
            return Err(error);
        }

        // Capability context, linked exactly as create_task_infrastructure
        // does, so cancellation and observability behave identically.
        let runtime_mask =
            slot.map_or_else(crate::cx::cap::CapMask::all, AdmittedTaskSlot::runtime_mask);
        // Every admitted mailbox task carrying an AdmittedTaskSlot receives a
        // canonical pending RetirementBarrier before the record is published or
        // polled: reuse the producer's pre-installed barrier when present, or
        // mint and publish one into the slot's OnceLock now so pending handles
        // dynamically observe scheduler retirement even if created before
        // admission (br-asupersync-yhueis / #110).
        let retirement_barrier = slot.map(AdmittedTaskSlot::ensure_retirement_barrier);
        // The handles the task inherits from its spawner. This context is the
        // task record's, which `Cx::current()` returns inside the task, so it
        // must carry them, not only the spawn closure's context
        // (br-asupersync-93zkbz).
        let mut inherited = slot.and_then(AdmittedTaskSlot::take_inherited_handles);
        let entropy = inherited.as_mut().map_or_else(
            || crate::util::entropy::fork_contained(&self.entropy_source, task_id),
            |inherited| inherited.deferred_entropy(task_id),
        );
        let observability = self
            .observability
            .as_ref()
            .map(|obs| obs.for_task(region, task_id));
        let logical_clock = if !self.task_causality
            && matches!(self.logical_clock_mode, LogicalClockMode::Lamport)
        {
            crate::cx::cx::TaskLogicalClock::inline_lamport()
        } else {
            crate::cx::cx::TaskLogicalClock::shared(self.build_task_logical_clock(
                task_id,
                inherited
                    .as_ref()
                    .and_then(|handles| handles.task_causality()),
            ))
        };
        let region_ref = regions.resolve_ref(&self.regions).get(region.arena_index());
        let mut cx = crate::cx::Cx::new_runtime_task(crate::cx::cx::RuntimeTaskCxParams {
            region,
            task: task_id,
            budget,
            cleanup_task: false,
            runtime_mask,
            runnable_publication: crate::types::task_context::RunnablePublication::Unpublished,
            retirement_barrier: retirement_barrier.clone(),
            caller_owned_poll_quota: slot.is_some_and(AdmittedTaskSlot::caller_owned_poll_quota),
            spawn_fallback_region: spawn_fallback,
            spawn_fallback_permitted,
            observability,
            trace: Some(self.trace_handle()),
            loser_drain_history: Some(self.loser_drain_history_handle()),
            io_driver: self.io_driver_handle(),
            timer_driver: self.timer_driver_handle(),
            blocking_pool: self.blocking_pool_handle(),
            entropy,
            logical_clock,
            task_causality_runtime: self.task_causality_runtime(),
            pressure: self.task_pressure.clone(),
            spawn_gateway: self.spawn_gateway.clone(),
            pending_spawns: region_ref.map(crate::record::RegionRecord::pending_spawn_handle),
            obligation_gateway: self.obligation_gateway.clone(),
            obligation_admission: region_ref
                .map(|record| record.lazy_obligation_admission(task_id)),
            pending_obligation_posts: region_ref
                .map(crate::record::RegionRecord::pending_obligation_post_handle),
        });
        if let Some(inherited) = inherited {
            cx.adopt_inherited_handles(inherited);
        }
        if let Some(barrier) = &retirement_barrier {
            // Admission can retire before the lazy factory ever runs. Attach
            // its clock now so even that terminal join witnesses retirement.
            barrier.attach_task_causality(&cx);
        }
        tasks
            .resolve(&mut self.tasks)
            .update_task(task_id, |record| {
                record.set_cx_inner(cx.inner.clone());
                record.set_cx(cx.clone());
            });

        Ok((task_id, cx, now))
    }

    /// Mints a child region for a producer holding only an ambient `&Cx`.
    ///
    /// Builds the child principal capability context exactly as mailbox task
    /// admission does (`admit_spawn_record_in`) so spawning through it rides
    /// the standard gateway path with the child's pending-spawn credits.
    /// Returns the caller-shared slot plus the mint outcome for publication
    /// once the runtime lock is released.
    ///
    /// Reports `region_created` to the metrics provider before it returns, so
    /// a caller that holds the runtime lock uses
    /// [`Self::open_child_region_command_deferred`].
    pub(crate) fn open_child_region_command(
        &mut self,
        request: crate::runtime::spawn_mailbox::CreateRegionRequest,
    ) -> (
        std::sync::Arc<crate::runtime::spawn_mailbox::AdmittedRegionSlot>,
        Result<crate::runtime::spawn_mailbox::AdmittedRegion, RegionCreateError>,
    ) {
        self.open_child_region_command_with_observers(request, None)
    }

    /// Native open boundary: `region_created` goes to the caller's batch, which
    /// is delivered after the runtime lock and before the slot is published.
    pub(crate) fn open_child_region_command_deferred(
        &mut self,
        request: crate::runtime::spawn_mailbox::CreateRegionRequest,
        observers: &mut LifecycleObserverBatch,
    ) -> (
        std::sync::Arc<crate::runtime::spawn_mailbox::AdmittedRegionSlot>,
        Result<crate::runtime::spawn_mailbox::AdmittedRegion, RegionCreateError>,
    ) {
        self.open_child_region_command_with_observers(request, Some(observers))
    }

    fn open_child_region_command_with_observers(
        &mut self,
        request: crate::runtime::spawn_mailbox::CreateRegionRequest,
        observers: Option<&mut LifecycleObserverBatch>,
    ) -> (
        std::sync::Arc<crate::runtime::spawn_mailbox::AdmittedRegionSlot>,
        Result<crate::runtime::spawn_mailbox::AdmittedRegion, RegionCreateError>,
    ) {
        // A race winner's context kept past its sealed region opens children
        // where its spawns now land (br-asupersync-inleqi M2), the same rule
        // as `spawn_target_region`.
        let parent = match request.parent_fallback {
            Some(fallback)
                if self.region(request.parent).is_none_or(|record| {
                    record.permits_spawn_fallback()
                        && record.state() == crate::record::region::RegionState::Closed
                }) =>
            {
                fallback
            }
            _ => request.parent,
        };
        let outcome = self.mint_child_region_parts(
            parent,
            request.budget,
            request.capability_budget,
            request.requirements,
            request.priority,
            request.principal_task_id,
            request.opener_task_id,
            observers,
        );
        if let (Ok(child), Some(limits)) = (&outcome, request.limits) {
            // Both native and lab dispatch publish the returned slot only
            // after this command. Install limits under the same runtime-state
            // guard, before any caller can receive the principal and submit
            // work. A separate follow-up command would leave an admission gap.
            self.region(child.region_id)
                .expect("successful child mint retains its region record")
                .set_limits(limits);
        }
        (request.slot, outcome)
    }

    /// Close arm of a region lifecycle command.
    ///
    /// Both arms funnel through [`Self::cancel_request`]: that walk is the
    /// only sanctioned emitter of the authoritative `RegionCloseBegin` trace
    /// event (`dispatch_region_closed_effects` documents the pairing), so a
    /// normal close carries an explicit completion reason instead of calling
    /// the subscriber-free `begin_close` directly. Remaining live tasks are
    /// cancelled exactly as the structured-close protocol requires.
    pub(crate) fn close_region_command(&mut self, region_id: RegionId, reason: &CancelReason) {
        let effects = self.cancel_request(region_id, reason, None);
        self.advance_region_state(region_id);
        self.defer_cancel_dispatch(effects);
    }

    pub(crate) fn close_region_command_with_budget(
        &mut self,
        region_id: RegionId,
        reason: &CancelReason,
        shutdown_budget: Budget,
    ) {
        self.close_region_command_in_task_table(
            region_id,
            reason,
            Some(shutdown_budget),
            None,
            None,
        );
    }

    /// Scheduler routing includes its external-only task table, which need
    /// not install a complete ShardedState bundle.
    /// Applies a monitor or link command (kpmoy5.6.1). A target is live while
    /// its record exists and is not terminal; it is looked up in the table
    /// that owns task records for this runtime shape (shard A, the worker's
    /// external dispatch table, or the embedded table), locked after this
    /// state in canonical B -> A order. The caller wakes a returned waker,
    /// and enqueues a returned retry again, after releasing the state lock.
    pub(crate) fn apply_watch_command(
        &mut self,
        command: crate::monitor::WatchCommand,
        task_table: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
    ) -> crate::monitor::WatchApply {
        fn live_owner(table: &TaskTable, task: TaskId) -> Option<RegionId> {
            table
                .task(task)
                .filter(|record| !record.state.is_terminal())
                .map(|record| record.owner)
        }
        let shards = self.shard_tables.clone();
        let external = match (shards.as_ref(), task_table) {
            (Some(shards), _) => Some(
                shards
                    .tasks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
            (None, Some(table)) => Some(
                table
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
            (None, None) => None,
        };
        let embedded = &self.tasks;
        self.task_watches
            .apply(command, |task| match external.as_deref() {
                Some(table) => live_owner(table, task),
                None => live_owner(embedded, task),
            })
    }

    /// `drain_now`, when given, is a clock read the caller took before this
    /// state lock. The cancelled regions' drains are stamped with it before
    /// the lock is released: a task already running there could otherwise
    /// finish and close its region before the deferred batch is drained and
    /// stamps it (br-asupersync-x9mmxl). No clock is read under the lock.
    pub(crate) fn close_region_command_in_task_table(
        &mut self,
        region_id: RegionId,
        reason: &CancelReason,
        shutdown_budget: Option<Budget>,
        task_table: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        drain_now: Option<Time>,
    ) {
        if self.shard_tables.is_some() || task_table.is_none() {
            let effects =
                self.cancel_request_with_shutdown_budget(region_id, reason, None, shutdown_budget);
            self.advance_region_state(region_id);
            // After the advance: a region that closed inside the cancel had
            // nothing to drain and must keep its stamp unset.
            if let Some(now) = drain_now {
                effects.stamp_drains_at(now);
            }
            self.defer_cancel_dispatch(effects);
            return;
        }
        let mut deferred = Vec::new();
        let effects = {
            let table = task_table.expect("external-only table selected above");
            let guard = table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut tasks = AdmissionTaskTarget::External(guard);
            let mut regions = AdmissionRegionTarget::Embedded;
            let mut obligations = CompletionObligationTarget::Embedded;
            let mut sink = LifecycleEffectsSink::Buffered(&mut deferred);
            let effects = self.cancel_request_in(
                &mut regions,
                &mut tasks,
                &mut obligations,
                &mut sink,
                region_id,
                reason,
                None,
                shutdown_budget,
            );
            self.advance_region_state_in(
                &mut regions,
                &tasks,
                &mut obligations,
                &mut sink,
                region_id,
            );
            effects
        };
        self.dispatch_lifecycle_effects(deferred);
        // After the close effects, for the same reason as above.
        if let Some(now) = drain_now {
            effects.stamp_drains_at(now);
        }
        self.defer_cancel_dispatch(effects);
    }

    /// Native queued close/cancel boundary. Keep close notifications on the
    /// caller's post-lock batch even when a later region leak escalates.
    ///
    /// The manual wrappers above remain synchronous. Native heap destruction,
    /// waiter callbacks and lifecycle observations belong to the caller-owned
    /// post-lock delivery boundary.
    pub(crate) fn close_region_command_deferred(
        &mut self,
        region_id: RegionId,
        reason: &CancelReason,
        shutdown_budget: Option<Budget>,
        task_table: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        drain_now: Option<Time>,
        observers: &mut LifecycleObserverBatch,
    ) {
        // Capture the provider before mutation, then split the batch fields:
        // functional close work must never enter a buffer that the configured
        // leak-policy panic flushes inline.
        let _ = observers.for_metrics(&self.metrics);
        let observer_effects = &mut observers
            .payloads
            .last_mut()
            .expect("observer payload")
            .effects;
        let close_wakes = &mut observers.region_close_wakes;
        let mut deferred = Vec::new();
        let effects = {
            let shards = self.shard_tables.clone();
            // Canonical order: the caller owns RuntimeState/B, then this
            // scope takes the authoritative task table/A and obligations/C.
            let mut tasks = match (shards.as_ref(), task_table) {
                (Some(shards), _) => AdmissionTaskTarget::External(
                    shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                (None, Some(table)) => AdmissionTaskTarget::External(
                    table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                (None, None) => AdmissionTaskTarget::Embedded,
            };
            let mut obligations = match shards.as_ref() {
                Some(shards) => CompletionObligationTarget::External(
                    shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                None => CompletionObligationTarget::Embedded,
            };
            let mut regions = AdmissionRegionTarget::Embedded;
            let mut sink = if matches!(&tasks, AdmissionTaskTarget::External(_)) {
                LifecycleEffectsSink::NativeBuffered {
                    buffer: &mut deferred,
                    close_wakes,
                }
            } else {
                LifecycleEffectsSink::NativeCompletion {
                    observers: &mut *observer_effects,
                    close_wakes,
                }
            };
            let effects = self.cancel_request_in(
                &mut regions,
                &mut tasks,
                &mut obligations,
                &mut sink,
                region_id,
                reason,
                None,
                shutdown_budget,
            );
            self.advance_region_state_in(
                &mut regions,
                &tasks,
                &mut obligations,
                &mut sink,
                region_id,
            );
            effects
        };
        self.dispatch_lifecycle_effects_with_observers(deferred, Some(observer_effects));
        // Preserve the original drain-stamp/cancel-publication order. Empty
        // regions have already closed, so they never acquire a drain stamp.
        if let Some(now) = drain_now {
            effects.stamp_drains_at(now);
        }
        self.defer_cancel_dispatch(effects);
    }

    /// Continues close after a native heap's destructors have finished.
    ///
    /// This is deliberately separate from close/cancel commands: reclaiming
    /// successful work must not manufacture a cancellation cause or consume
    /// a cancellation acknowledgement. The arena generation and private heap
    /// retirement identity must both match before any lifecycle work resumes.
    pub(crate) fn resume_region_heap_retirement_deferred(
        &mut self,
        retired: crate::record::region::RegionHeapRetired,
        task_table: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        observers: &mut LifecycleObserverBatch,
    ) {
        let region_id = retired.region;
        let Some(region) = self.region(region_id) else {
            return;
        };
        if !region.acknowledge_heap_retirement(retired) {
            return;
        }

        self.advance_region_state_deferred(region_id, task_table, observers);
    }

    /// Native continuation after a non-cancelling lifecycle barrier is released.
    pub(crate) fn advance_region_state_deferred(
        &mut self,
        region_id: RegionId,
        task_table: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        observers: &mut LifecycleObserverBatch,
    ) {
        let _ = observers.for_metrics(&self.metrics);
        let observer_effects = &mut observers
            .payloads
            .last_mut()
            .expect("observer payload")
            .effects;
        let close_wakes = &mut observers.region_close_wakes;
        let mut deferred = Vec::new();
        {
            let shards = self.shard_tables.clone();
            let tasks = match (shards.as_ref(), task_table) {
                (Some(shards), _) => AdmissionTaskTarget::External(
                    shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                (None, Some(table)) => AdmissionTaskTarget::External(
                    table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                (None, None) => AdmissionTaskTarget::Embedded,
            };
            let mut obligations = match shards.as_ref() {
                Some(shards) => CompletionObligationTarget::External(
                    shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                None => CompletionObligationTarget::Embedded,
            };
            let mut sink = if matches!(&tasks, AdmissionTaskTarget::External(_)) {
                LifecycleEffectsSink::NativeBuffered {
                    buffer: &mut deferred,
                    close_wakes,
                }
            } else {
                LifecycleEffectsSink::NativeCompletion {
                    observers: &mut *observer_effects,
                    close_wakes,
                }
            };
            self.advance_region_state_in(
                &mut AdmissionRegionTarget::Embedded,
                &tasks,
                &mut obligations,
                &mut sink,
                region_id,
            );
        }
        self.dispatch_lifecycle_effects_with_observers(deferred, Some(observer_effects));
    }

    /// Mint-and-wire core behind [`Self::open_child_region_command`].
    fn mint_child_region_parts(
        &mut self,
        parent: RegionId,
        budget: Budget,
        capability_budget: crate::types::CapabilityBudget,
        requirements: crate::types::CapabilityBudgetRequirements,
        priority: RegionPriority,
        principal_task_id: TaskId,
        opener_task_id: TaskId,
        observers: Option<&mut LifecycleObserverBatch>,
    ) -> Result<crate::runtime::spawn_mailbox::AdmittedRegion, RegionCreateError> {
        let mut effects = match observers {
            Some(batch) => LifecycleEffectsSink::Completion(batch.for_metrics(&self.metrics)),
            None => LifecycleEffectsSink::Inline,
        };
        let child_region = self.create_child_region_in(
            &mut AdmissionRegionTarget::Embedded,
            &mut effects,
            parent,
            budget,
            capability_budget,
            requirements,
            priority,
        )?;
        let record_budget = self
            .region(child_region)
            .map_or(budget, crate::record::RegionRecord::budget);
        let observability = self
            .observability
            .as_ref()
            .map(|obs| obs.for_task(child_region, principal_task_id));
        // The principal has its own provisional mailbox id that no task record
        // carries (CreateRegionRequest::principal_task_id), so it shares the
        // live opener's clock, looked up by the opener's id. Looking it up by
        // the provisional id never matched (ea5a02c57).
        let principal_clock = self
            .task(opener_task_id)
            .and_then(|task| task.cx.as_ref())
            .filter(|cx| {
                self.task_causality && cx.task_causality_runtime() == Some(self.instance_id)
            });
        let principal_causality = principal_clock.and_then(|cx| cx.task_causality_runtime());
        let logical_clock = principal_clock.map_or_else(
            || {
                if self.task_causality {
                    // A principal without a live task is unattributed. A
                    // shared fallback vector component would manufacture
                    // order between unrelated principals.
                    crate::trace::distributed::LogicalClockHandle::default()
                } else {
                    self.build_runtime_logical_clock()
                }
            },
            |cx| cx.logical_clock_handle(),
        );
        let principal_cx = crate::cx::Cx::new_with_drivers_and_clock(
            child_region,
            principal_task_id,
            record_budget,
            observability,
            self.io_driver_handle(),
            None,
            self.timer_driver_handle(),
            Some(crate::util::entropy::fork_contained(
                &self.entropy_source,
                principal_task_id,
            )),
            logical_clock,
        )
        .with_task_causality_runtime(principal_causality)
        .with_blocking_pool_handle(self.blocking_pool_handle())
        .with_spawn_gateway(self.spawn_gateway.clone())
        .with_pending_spawn_counter(
            self.region(child_region)
                .map(crate::record::RegionRecord::pending_spawn_handle),
        )
        .with_obligation_gateway(
            self.obligation_gateway.clone(),
            self.region(child_region)
                .map(crate::record::RegionRecord::pending_obligation_post_handle),
        );
        let principal_cx = self.with_task_pressure(principal_cx);
        // Mirror the mailbox-admission wiring so the principal context
        // observes and records exactly what an admitted task context would:
        // trace events flow to the runtime trace buffer, and cancellation
        // loser-drain history stays attributable.
        // This child-region principal carries a provisional mailbox id; it does
        // not mint a task owned by the child. Do not manufacture checked
        // holder authority here. Actual child tasks receive their own handle
        // at the two task-minting seams above.
        principal_cx.set_trace_buffer(self.trace_handle());
        principal_cx.set_loser_drain_history_handle(self.loser_drain_history_handle());
        // Carry the envelope the region record admitted (the parent's envelope
        // narrowed by the requested child budget). Work spawned through this
        // context inherits it; without it a child region's tasks ran with an
        // unspecified envelope (asupersync-bi2462.46).
        let region_capability_budget = self.region(child_region).map_or(
            capability_budget,
            crate::record::RegionRecord::capability_budget,
        );
        let applied = principal_cx.apply_child_capability_budget(
            region_capability_budget,
            crate::types::CapabilityBudgetRequirements::NONE,
        );
        debug_assert!(
            applied.is_ok(),
            "an unspecified context accepts any admitted region envelope"
        );
        if let Some(region) = self.region_mut(child_region) {
            region.set_principal_cx(Arc::downgrade(&principal_cx.inner));
        }
        let close_notify = self
            .region(child_region)
            .map(|region| region.close_notify.clone())
            .expect("child region record was minted above");
        Ok(crate::runtime::spawn_mailbox::AdmittedRegion {
            region_id: child_region,
            parent,
            cx: principal_cx,
            close_notify,
            close_receipt: self
                .region(child_region)
                .expect("child region record was minted above")
                .close_receipt_handle(),
            heap: self
                .region(child_region)
                .expect("child region record was minted above")
                .heap_access(),
        })
    }

    /// Send-path admission tail: stores the payload centrally under the
    /// canonical arena id and publishes the admitted identity.
    fn finish_send_spawn_admission_in(
        &mut self,
        parts: crate::runtime::spawn_mailbox::SpawnRequestParts,
        task_id: TaskId,
        cx: &crate::cx::Cx,
        now: Time,
        tasks: &mut AdmissionTaskTarget<'_>,
    ) -> SpawnAdmission {
        let region = parts.region;
        let budget = parts.budget;
        // Store the work under the canonical arena id. Factory payloads are
        // wrapped in a LazyFactoryTask so the user factory runs at first
        // poll on a worker — never here under the state lock
        // (br-asupersync-4h8lye / A2.1).
        let crate::runtime::spawn_mailbox::SpawnRequestParts {
            payload,
            pending_reservation,
            admitted_slot,
            ..
        } = parts;
        let stored = match payload {
            crate::runtime::spawn_mailbox::SpawnPayload::Task(mut task) => {
                task.set_task_id(task_id);
                task
            }
            crate::runtime::spawn_mailbox::SpawnPayload::JoinTask {
                mut task,
                cancel_lease,
            } => {
                task.set_task_id(task_id);
                // Admitted successfully: the stored task now owns completion,
                // so release the unadmitted-cancel producer lease.
                drop(cancel_lease);
                task
            }
            crate::runtime::spawn_mailbox::SpawnPayload::Factory(factory) => {
                StoredTask::new_with_id(
                    crate::runtime::spawn_mailbox::LazyFactoryTask::new(factory, cx.clone()),
                    task_id,
                )
            }
            crate::runtime::spawn_mailbox::SpawnPayload::Admittable(task) => {
                task.into_stored_task(cx.clone(), task_id)
            }
        };
        tasks
            .resolve(&mut self.tasks)
            .store_spawned_task(task_id, stored);
        let cx_inner = std::sync::Arc::downgrade(&cx.inner);
        if let Some(slot) = admitted_slot.as_ref() {
            slot.publish_reserved(crate::runtime::spawn_mailbox::AdmittedTask::pending(
                task_id,
                cx_inner.clone(),
            ));
        }
        let cancel_publication =
            crate::runtime::spawn_mailbox::AdmissionPublication::new(cx_inner, admitted_slot);

        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
        let logical_time = self.logical_time_from_table(tasks.resolve_ref(&self.tasks), task_id);
        let spawn_effects = self.prepare_task_spawn_effects_with_logical_time(
            task_id,
            region,
            budget,
            TaskSpawnSource::Mailbox,
            now,
            logical_time,
        );

        // Successor state (task list + stored future) is visible; release
        // the pending-spawn credit last.
        drop(pending_reservation);

        SpawnAdmission::Admitted {
            task_id,
            priority: budget.priority,
            cancel_publication,
            spawn_effects,
        }
    }

    /// Admits an owner-pinned local spawn request
    /// (br-asupersync-i9y5wb / A2.2a).
    ///
    /// Shares the full admission core with [`Self::admit_spawn_request`]
    /// (record, cancel-protocol registration, region quota, Cx linkage,
    /// pending-credit release ordering); only storage differs. The built
    /// [`LocalStoredTask`] is returned to the calling worker, which must
    /// store it in its thread-local task slot and schedule it on the
    /// non-stealable local queue after releasing the state lock. Denials are
    /// returned for out-of-lock resolution exactly like the Send path.
    /// Owner-pinned local spawn admission with an explicit task-table target
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2). See
    /// [`Self::admit_spawn_request_in`] for the external-table contract.
    /// Embedded callers pass [`AdmissionTaskTarget::Embedded`]; there is no
    /// separate embedded wrapper because the scheduler drain is the only
    /// production caller.
    pub(crate) fn admit_local_spawn_request_in(
        &mut self,
        mut request: crate::runtime::spawn_mailbox::LocalSpawnRequest,
        tasks: &mut AdmissionTaskTarget<'_>,
        regions: &AdmissionRegionTarget<'_>,
    ) -> LocalSpawnAdmission {
        let Some(worker_id) = crate::runtime::scheduler::three_lane::current_worker_id() else {
            return LocalSpawnAdmission::Denied {
                request,
                error: SpawnError::LocalSchedulerUnavailable,
            };
        };
        if request
            .admitted_slot
            .as_ref()
            .is_some_and(|slot| !slot.try_reserve())
        {
            let error = SpawnError::AdmissionSlotAlreadyReserved {
                task_id: request.task_id,
            };
            return LocalSpawnAdmission::Denied { request, error };
        }
        request.region =
            self.spawn_target_region(request.region, request.admitted_slot.as_deref(), regions);
        // Only the private current-thread root accounting producer can set
        // this flag. It represents the already-running caller, not new work.
        let caller_root = request
            .admitted_slot
            .as_deref()
            .is_some_and(crate::runtime::spawn_mailbox::AdmittedTaskSlot::caller_owned_poll_quota);
        if !caller_root
            && let Some(gateway) = self.spawn_gateway.as_ref()
            && gateway.spawn_authorization_required()
            && let Err(error) = gateway.verify_spawn_authority(
                request
                    .admitted_slot
                    .as_deref()
                    .and_then(crate::runtime::spawn_mailbox::AdmittedTaskSlot::spawn_authority),
                self.spawn_authorization_region(request.region, regions),
                request.budget,
            )
        {
            return LocalSpawnAdmission::Denied { request, error };
        }
        let region = request.region;
        let budget = request.budget;
        let (task_id, cx, now) = match self.admit_spawn_record_in(
            region,
            budget,
            request.admitted_slot.as_deref(),
            tasks,
            regions,
        ) {
            Ok(admitted) => admitted,
            Err(error) => return LocalSpawnAdmission::Denied { request, error },
        };
        tasks
            .resolve(&mut self.tasks)
            .update_task(task_id, |record| {
                record.pin_to_worker(worker_id);
            });

        let crate::runtime::spawn_mailbox::LocalSpawnRequest {
            factory,
            pending_reservation,
            admitted_slot,
            ..
        } = request;

        // The factory runs at first poll on the owner worker — never here
        // under the state lock (same discipline as the Send path).
        let stored = LocalStoredTask::new_with_id(
            crate::runtime::spawn_mailbox::LocalLazyFactoryTask::new(factory, cx.clone()),
            task_id,
        )
        .with_retirement_gateway(self.spawn_gateway.as_ref());
        let cx_inner = std::sync::Arc::downgrade(&cx.inner);
        if let Some(slot) = admitted_slot.as_ref() {
            slot.publish_reserved(crate::runtime::spawn_mailbox::AdmittedTask::pending(
                task_id,
                cx_inner.clone(),
            ));
        }
        let cancel_publication =
            crate::runtime::spawn_mailbox::AdmissionPublication::new(cx_inner, admitted_slot);

        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
        let logical_time = self.logical_time_from_table(tasks.resolve_ref(&self.tasks), task_id);
        let spawn_effects = self.prepare_task_spawn_effects_with_logical_time(
            task_id,
            region,
            budget,
            TaskSpawnSource::Local,
            now,
            logical_time,
        );

        // The task is already visible in the region's task list
        // (admission core ran `add_task`), so the pending credit can be
        // released before the worker finishes thread-local storage.
        drop(pending_reservation);

        LocalSpawnAdmission::Admitted {
            task_id,
            priority: budget.priority,
            stored,
            cancel_publication,
            spawn_effects,
        }
    }

    /// Creates a task with authorization checks.
    ///
    /// This is the secure version of `create_task` that verifies the caller
    /// has permission to create tasks in the target region before proceeding.
    /// Use this method for new code that needs capability-based security.
    ///
    /// # Arguments
    /// * `caller_cx` - The capability context for authorization
    /// * `region` - The region that will own this task
    /// * `budget` - The budget for this task
    /// * `future` - The future to execute
    ///
    /// # Returns
    /// A Result containing `(TaskId, TaskHandle)` on success, or `SpawnError` on failure.
    ///
    /// # Errors
    /// * `SpawnError::AuthorizationDenied` - Caller lacks permission to create tasks in the region
    /// * Other spawn errors as before (region not found, closed, at capacity, etc.)
    ///
    /// # Example
    /// ```ignore
    /// let (task_id, handle) = state.create_task_with_auth(&cx, region, budget, async { 42 })?;
    /// // Later: scheduler.schedule(task_id);
    /// // Even later: let result = handle.join(cx)?;
    /// ```
    pub fn create_task_with_auth<F, T>(
        &mut self,
        caller_cx: &crate::cx::Cx,
        region: RegionId,
        budget: Budget,
        future: F,
    ) -> Result<(TaskId, crate::runtime::TaskHandle<T>), SpawnError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        use crate::runtime::StoredTask;

        #[cfg(feature = "full-runtime")]
        self.verify_spawn_authorization(caller_cx, region)?;

        let (task_id, handle, cx, result_tx, spawn_effects) =
            self.create_task_infrastructure(caller_cx, region, budget, false)?;

        // Wrap the future to send the result through the channel. Panics must
        // surface as `JoinError::Panicked` rather than silently closing the
        // channel and looking like cancellation to the join handle.
        let wrapped_future = async move {
            spawn_effects.dispatch();
            run_state_task_to_terminal(future, cx, result_tx).await
        };

        // Store the wrapped future with task_id for poll tracing
        self.tasks
            .store_spawned_task(task_id, StoredTask::new_with_id(wrapped_future, task_id));

        Ok((task_id, handle))
    }

    fn logical_tick(&self, cx: &crate::cx::Cx) -> LogicalTime {
        match self.completion_time {
            Some(now) => cx.logical_tick_at(now),
            None => cx.logical_tick(),
        }
    }

    fn logical_time_for_task(&self, task_id: TaskId) -> Option<LogicalTime> {
        let record = self.task(task_id)?;
        let cx = record.cx.as_ref()?;
        Some(self.logical_tick(cx))
    }

    pub(crate) fn record_trace_event<F>(&self, build: F)
    where
        F: FnOnce(u64) -> TraceEvent,
    {
        self.trace.record_event(build);
    }

    /// Enables opt-in bounded formal lifecycle observation on this runtime state.
    pub fn enable_lifecycle_observation(
        &mut self,
        runtime_kind: crate::trace::LifecycleRuntimeKind,
        seed: Option<u64>,
        config: crate::trace::LifecycleObservationConfig,
    ) -> crate::trace::LifecycleObserverHandle {
        let handle = crate::trace::LifecycleObserverHandle::new(runtime_kind, seed, config);
        self.lifecycle_observer = Some(handle.clone());
        handle
    }

    /// Disables opt-in bounded formal lifecycle observation on this runtime state.
    pub fn disable_lifecycle_observation(&mut self) {
        self.lifecycle_observer = None;
    }

    /// Returns a clone of the bounded lifecycle observer handle when enabled.
    #[must_use]
    pub(crate) fn lifecycle_observer_handle(
        &self,
    ) -> Option<crate::trace::LifecycleObserverHandle> {
        self.lifecycle_observer.clone()
    }

    /// Snapshots the bounded formal lifecycle trace when observation is enabled.
    #[must_use]
    pub fn lifecycle_trace_snapshot(&self) -> Option<crate::trace::LifecycleTraceSnapshot> {
        self.lifecycle_observer
            .as_ref()
            .map(crate::trace::LifecycleObserverHandle::snapshot)
    }

    #[inline]
    pub(crate) fn record_lifecycle_event(
        &self,
        time: Time,
        kind: crate::trace::LifecycleEventKind,
    ) {
        if let Some(observer) = self.lifecycle_observer.as_ref() {
            observer.record(time, kind);
        }
    }

    /// Records an explicit `Open -> Closing` region transition for callers
    /// (such as `Scope::region`) that call `RegionRecord::begin_close` directly.
    pub(crate) fn record_region_close_begin(&self, region_id: RegionId, parent: Option<RegionId>) {
        let now = self.current_runtime_time();
        self.record_trace_event(|seq| {
            TraceEvent::new(
                seq,
                now,
                TraceEventKind::RegionCloseBegin,
                TraceData::Region {
                    region: region_id,
                    parent,
                },
            )
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::RegionStateChanged {
                region: crate::trace::SlotIdentity::from_region(region_id),
                parent: parent.map(crate::trace::SlotIdentity::from_region),
                from: crate::trace::LifecycleRegionState::Open,
                to: crate::trace::LifecycleRegionState::Closing,
                cause: crate::trace::RegionTransitionCause::CloseBegin,
            },
        );
    }

    /// Records an unsupported forced task retirement (for example, unstarted
    /// orphan task recycling on panic unwind without cooperative cleanup).
    pub(crate) fn record_forced_task_retirement(&self, task_id: TaskId, region_id: RegionId) {
        let now = self.current_runtime_time();
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::TaskCompleted {
                task: crate::trace::SlotIdentity::from_task(task_id),
                region: crate::trace::SlotIdentity::from_region(region_id),
                severity: crate::trace::LifecycleSeverity::Cancelled,
                retirement: crate::trace::TaskRetirementMode::ForcedRetirement,
            },
        );
    }

    pub(crate) fn notify_runtime_epoch_advance(&mut self, module: super::epoch_tracker::ModuleId) {
        let cursor = match module {
            super::epoch_tracker::ModuleId::RegionTable => &mut self.region_table_epoch,
            super::epoch_tracker::ModuleId::TaskTable => &mut self.task_table_epoch,
            super::epoch_tracker::ModuleId::ObligationTable => &mut self.obligation_table_epoch,
            _ => return,
        };
        let from_epoch = *cursor;
        let to_epoch = from_epoch.next();
        *cursor = to_epoch;
        // The counters always advance; only the tracker's bookkeeping (and
        // the clock read it needs) is skipped when the tracker is disabled.
        if self.epoch_tracker.is_enabled() {
            let now = self.current_runtime_time();
            self.epoch_tracker
                .notify_epoch_transition(module, from_epoch, to_epoch, now);
        }
    }

    /// Creates one bounded epoch telemetry delivery token for use after
    /// publishing the associated mutation and releasing runtime locks. The
    /// token does not remove receipts from the outbox until it is dispatched.
    #[must_use]
    pub fn take_epoch_telemetry(&self) -> super::epoch_tracker::EpochTelemetryDispatch {
        self.epoch_tracker.drain_telemetry()
    }

    /// Records a task's Complete event together with its terminal outcome,
    /// which a schedule capture keeps (br-asupersync-bi2462.8). The logical
    /// time is read from `self.tasks`, as the completion path always has.
    fn record_task_completion_trace_event<F>(&self, task: &TaskRecord, outcome: Severity, build: F)
    where
        F: FnOnce(u64) -> TraceEvent,
    {
        let logical_time = self.logical_time_for_task(task.id);
        // The passed record is authoritative on embedded and detached-shard
        // completion paths. Waker retirement closes registrations but preserves
        // its Cx cancellation flag and reason. A derived fiber Cx is never used.
        let cancellation = if self.trace.cancellation_capture_enabled() {
            task.cx_inner.as_ref().map(|inner| {
                let inner = inner.read();
                TerminalCancellationState {
                    requested: inner.is_cancel_requested(),
                    reason: inner.cancel_reason.clone(),
                }
            })
        } else {
            None
        };
        self.trace
            .record_completion_event_with_cancellation(outcome, cancellation, move |seq| {
                stamp_logical_time(build(seq), logical_time)
            });
    }

    /// Records a task trace event with the task's logical time supplied by
    /// the caller. Deferred-effect dispatch paths must read the logical tick
    /// from the table that actually holds the task record
    /// (br-asupersync-m9wsza / E2 S3a), mirroring
    /// [`Self::prepare_task_spawn_effects_with_logical_time`].
    fn record_task_trace_event_with_logical_time<F>(
        &self,
        logical_time: Option<LogicalTime>,
        build: F,
    ) where
        F: FnOnce(u64) -> TraceEvent,
    {
        self.trace
            .record_event(move |seq| stamp_logical_time(build(seq), logical_time));
    }

    pub(crate) fn prepare_task_spawn_effects(
        &self,
        task_id: TaskId,
        region: RegionId,
        budget: Budget,
        source: TaskSpawnSource,
        spawned_at: Time,
    ) -> TaskSpawnEffects {
        self.prepare_task_spawn_effects_with_logical_time(
            task_id,
            region,
            budget,
            source,
            spawned_at,
            self.logical_time_for_task(task_id),
        )
    }

    /// Core of [`Self::prepare_task_spawn_effects`] with the logical time
    /// supplied by the caller. External-table admission paths must read the
    /// spawned task's logical tick from the table that actually holds the
    /// record (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2);
    /// the embedded wrapper above preserves the historical read from
    /// `self.tasks`.
    pub(crate) fn prepare_task_spawn_effects_with_logical_time(
        &self,
        task_id: TaskId,
        region: RegionId,
        budget: Budget,
        source: TaskSpawnSource,
        spawned_at: Time,
        logical_time: Option<LogicalTime>,
    ) -> TaskSpawnEffects {
        self.prepare_task_spawn_effects_with_logical_time_and_role(
            task_id,
            region,
            budget,
            source,
            spawned_at,
            logical_time,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_task_spawn_effects_with_logical_time_and_role(
        &self,
        task_id: TaskId,
        region: RegionId,
        budget: Budget,
        source: TaskSpawnSource,
        spawned_at: Time,
        logical_time: Option<LogicalTime>,
        is_finalizer: bool,
    ) -> TaskSpawnEffects {
        self.record_lifecycle_event(
            spawned_at,
            crate::trace::LifecycleEventKind::TaskSpawned {
                task: crate::trace::SlotIdentity::from_task(task_id),
                region: crate::trace::SlotIdentity::from_region(region),
                is_finalizer,
            },
        );
        let mut effects = TaskSpawnEffects::new(
            Arc::clone(&self.metrics),
            self.trace_handle(),
            task_id,
            region,
            spawned_at,
            logical_time,
            budget,
            source,
            &self.task_spawn_observer_panics,
        );
        effects.attach_epoch_telemetry(self.take_epoch_telemetry());
        effects
    }

    /// Reads a task's logical tick from an explicit table. Mirror of
    /// [`Self::logical_time_for_task`] for external-table admission.
    fn logical_time_from_table(&self, tasks: &TaskTable, task_id: TaskId) -> Option<LogicalTime> {
        let record = tasks.task(task_id)?;
        let cx = record.cx.as_ref()?;
        Some(self.logical_tick(cx))
    }

    fn prepare_task_completion_observer(
        &self,
        task: &TaskRecord,
        waiter_count: usize,
    ) -> TaskCompletionObserver {
        let now = self.current_runtime_time();
        // A schedule capture keeps this terminal outcome beside the Complete
        // event, so a replay can check outcomes too (br-asupersync-bi2462.8).
        let severity = match &task.state {
            TaskState::Completed(outcome) => outcome.severity(),
            _ => Severity::Err,
        };
        self.record_task_completion_trace_event(task, severity, |seq| {
            TraceEvent::complete(seq, now, task.id, task.owner)
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::TaskCompleted {
                task: crate::trace::SlotIdentity::from_task(task.id),
                region: crate::trace::SlotIdentity::from_region(task.owner),
                severity: severity.into(),
                retirement: crate::trace::TaskRetirementMode::Cooperative,
            },
        );

        let duration = Duration::from_nanos(now.duration_since(task.created_at()));
        let outcome_kind = match &task.state {
            TaskState::Completed(outcome) => OutcomeKind::from(outcome),
            _ => OutcomeKind::Err,
        };
        let outcome_label = match &task.state {
            TaskState::Completed(Outcome::Ok(())) => "Ok",
            TaskState::Completed(Outcome::Err(_)) => "Err",
            TaskState::Completed(Outcome::Cancelled(_)) => "Cancelled",
            TaskState::Completed(Outcome::Panicked(_)) => "Panicked",
            _ => "Unknown",
        };
        let deadline_exceeded = matches!(
            &task.state,
            TaskState::Completed(Outcome::Cancelled(reason)) if reason.kind == CancelKind::Deadline
        );

        let mut observer = TaskCompletionObserver::completed(
            Arc::clone(&self.metrics),
            task.id,
            task.owner,
            outcome_kind,
            outcome_label,
            duration,
            waiter_count,
            deadline_exceeded,
            &self.task_completion_observer_panics,
        );
        observer.deadline_completion = self.deadline_completions.as_ref().map(|queue| {
            super::deadline_monitor::DeadlineCompletionObservation::capture(queue, task, now)
        });
        observer
    }

    fn capture_obligation_backtrace() -> Option<Arc<Backtrace>> {
        if cfg!(debug_assertions) {
            Some(Arc::new(Backtrace::capture()))
        } else {
            None
        }
    }

    /// Collect obligation leaks matching `predicate` by scanning the full
    /// obligation table, reading through the completion obligation target
    /// (E2 S4b, br-asupersync-m9wsza) — the full-iter sibling of
    /// [`Self::collect_obligation_leaks_for_holder`], used by the region
    /// Finalizing arm where no holder index applies. An operation the kernel
    /// still runs is no leak: the region waits for its settlement.
    fn collect_obligation_leaks<F>(
        &self,
        obligations: &CompletionObligationTarget<'_>,
        mut predicate: F,
    ) -> Vec<LeakedObligationInfo>
    where
        F: FnMut(&ObligationRecord) -> bool,
    {
        let now = self.current_runtime_time();
        obligations
            .resolve_ref(&self.obligations)
            .iter()
            .filter_map(|(_, record)| {
                if !record.is_pending()
                    || !predicate(record)
                    || self.obligation_is_region_held(record.id)
                {
                    return None;
                }
                Some(Self::leaked_obligation_info(now, record))
            })
            .collect()
    }

    /// Whether the region answers for this obligation instead of its holder:
    /// the kernel may run the operation longer than the holder lives.
    pub(crate) fn obligation_is_region_held(&self, obligation: ObligationId) -> bool {
        self.admitted_obligations
            .get(&obligation)
            .is_some_and(|credit| credit.is_region_held())
    }

    /// Snapshot one pending obligation record as leak-audit input.
    fn leaked_obligation_info(now: Time, record: &ObligationRecord) -> LeakedObligationInfo {
        LeakedObligationInfo {
            id: record.id,
            kind: record.kind,
            holder: record.holder,
            region: record.region,
            acquired_at: record.acquired_at,
            held_duration_ns: now.duration_since(record.reserved_at),
            description: record.description.clone(),
            acquire_backtrace: record.acquire_backtrace.clone(),
        }
    }

    /// Collect obligation leaks for a specific task holder using the
    /// secondary index, reading through the completion obligation target
    /// (E2 S3b, br-asupersync-m9wsza).
    fn collect_obligation_leaks_for_holder(
        &self,
        obligations: &CompletionObligationTarget<'_>,
        task_id: TaskId,
    ) -> Vec<LeakedObligationInfo> {
        let now = self.current_runtime_time();
        let table = obligations.resolve_ref(&self.obligations);
        table
            .ids_for_holder(task_id)
            .iter()
            .filter_map(|id| {
                let record = table.get(id.arena_index())?;
                if !record.is_pending() || self.obligation_is_region_held(record.id) {
                    return None;
                }
                Some(Self::leaked_obligation_info(now, record))
            })
            .collect()
    }

    /// Retires one leak-handling frame and advances any regions that became
    /// eligible while leak mutations were protected from reentrancy.
    fn finish_obligation_leak_batch(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        leak_ids: &[ObligationId],
    ) {
        self.handling_leaks = self.handling_leaks.saturating_sub(1);
        for &id in leak_ids {
            self.in_flight_leak_ids.remove(&id);
        }

        // Only the outermost frame may replay deferred advancements. This
        // cleanup must also run before a configured leak panic escapes: callers
        // may catch that panic, and leaving the queue behind can strand a region
        // in Finalizing indefinitely (br-asupersync-0tv9bv).
        if self.handling_leaks == 0 && !self.deferred_region_advancements.is_empty() {
            for region_id in self.take_deferred_region_advancements() {
                self.advance_region_state_in(regions, tasks, obligations, effects, region_id);
            }
        }
    }

    /// Leak-policy handler with the pending dedup read routed through the
    /// completion obligation target (E2 S3b/S4b, br-asupersync-m9wsza).
    /// Only that read is target-aware today: the leak-mark/recover-abort
    /// mutations and policy escalation below still run against the embedded
    /// wrappers, and on the sharded shape the whole handler dispatches
    /// outside shard guards — panic-on-leak must never fire while a shard
    /// guard is held.
    #[allow(clippy::needless_pass_by_value)]
    /// Routes discovered obligation leaks through the configured response
    /// policy against the caller's table targets and sink (E2 S4c-2c-iv,
    /// br-asupersync-m9wsza): every mutation runs through the `_in` settle
    /// cores so a caller holding the shard-C guard never re-enters the
    /// wrapper-side shard resolution (self-deadlock on the C mutex).
    ///
    /// HAZARD (recorded): the `Panic` response unwinds while the caller's
    /// shard guards are held on the sharded shape; the `ContendedMutex`
    /// poison is tolerated everywhere (`unwrap_or_else(into_inner)`), and
    /// the fail-fast is deliberate, but a future effects-split may move
    /// the panic outside the guards entirely.
    fn handle_obligation_leaks(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        error: ObligationLeakError,
    ) {
        if error.leaks.is_empty() {
            return;
        }

        let mut new_leaks = Vec::new();
        for leak in &error.leaks {
            if !self.in_flight_leak_ids.contains(&leak.id)
                && matches!(
                    self.claim_obligation_resolution_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        leak.id,
                        Some(leak.holder),
                        ObligationResolution::Leak,
                    ),
                    Ok(Some(ObligationResolution::Leak))
                )
            {
                new_leaks.push(leak.clone());
            }
        }

        if new_leaks.is_empty() {
            return;
        }

        let leak_ids: Vec<ObligationId> = new_leaks.iter().map(|leak| leak.id).collect();
        self.in_flight_leak_ids.extend(leak_ids.iter().copied());
        self.handling_leaks = self.handling_leaks.saturating_add(1);

        // Track cumulative leaks for escalation.
        self.leak_count = self.leak_count.saturating_add(leak_ids.len() as u64);

        // Determine the effective response: check escalation threshold first.
        let mut response = if let Some(ref esc) = self.leak_escalation {
            if self.leak_count >= esc.threshold {
                esc.escalate_to
            } else {
                self.obligation_leak_response
            }
        } else {
            self.obligation_leak_response
        };

        // PREVENT DOUBLE PANIC: If we are already panicking, we must not panic again.
        if matches!(response, ObligationLeakResponse::Panic) && std::thread::panicking() {
            self.emit_walk_observation(
                effects,
                LifecycleObserverEffect::LeakPanicDowngraded(error.task_id),
            );
            response = ObligationLeakResponse::Log;
        }

        match response {
            ObligationLeakResponse::Panic => {
                // Mark leaked first so trace/metrics capture the event before panicking.
                for &id in &leak_ids {
                    let _ =
                        self.mark_obligation_leaked_in(regions, tasks, obligations, effects, id);
                }
                let msg = error.to_string();
                // This is a runtime invariant violation. We fail-fast to surface the bug, but we
                // avoid the `panic!` macro so UBS doesn't treat this as a library panic surface.
                crate::tracing_compat::error!(
                    task_id = ?error.task_id,
                    region_id = ?error.region_id,
                    completion = %error
                        .completion
                        .map_or("unknown", TaskCompletionKind::as_str),
                    leak_count = leak_ids.len(),
                    cumulative_leaks = self.leak_count,
                    details = %error,
                    "obligation leaks detected (fail-fast)"
                );
                self.finish_obligation_leak_batch(regions, tasks, obligations, effects, &leak_ids);
                // This panic unwinds through the completion walk, which drops
                // what it buffered for post-unlock dispatch: deliver it inline
                // first, as before deferral (r29-e8 review of 6d9daa46c).
                self.flush_completion_observations_inline(effects);
                std::panic::panic_any(msg);
            }
            ObligationLeakResponse::Log => {
                for &id in &leak_ids {
                    let _ =
                        self.mark_obligation_leaked_in(regions, tasks, obligations, effects, id);
                }
                self.emit_leak_batch_observation(effects, &error, response, leak_ids.len());
            }
            ObligationLeakResponse::Silent => {
                for &id in &leak_ids {
                    let _ =
                        self.mark_obligation_leaked_in(regions, tasks, obligations, effects, id);
                }
            }
            ObligationLeakResponse::Recover => {
                let monitored = self.obligation_leak_monitor.is_some();
                for &id in &leak_ids {
                    // A recovered leak is still a leak to the monitor, not an
                    // abort on time: its abort effect, dispatched now or later,
                    // skips the age it would otherwise report.
                    if monitored {
                        self.leak_recovered_obligations.insert(id);
                    }
                    // Abort instead of marking leaked — performs resource cleanup.
                    let aborted = self.abort_obligation_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        id,
                        ObligationAbortReason::Error,
                    );
                    if monitored {
                        if aborted.is_ok() {
                            let mut observations = Vec::new();
                            self.observe_obligation_leak_with_observers(&mut Some(
                                &mut observations,
                            ));
                            for observation in observations {
                                self.emit_walk_observation(effects, observation);
                            }
                        } else {
                            self.leak_recovered_obligations.remove(&id);
                        }
                    }
                }
                self.emit_leak_batch_observation(effects, &error, response, leak_ids.len());
            }
        }

        self.finish_obligation_leak_batch(regions, tasks, obligations, effects, &leak_ids);
    }

    fn emit_leak_batch_observation(
        &self,
        effects: &mut LifecycleEffectsSink<'_>,
        error: &ObligationLeakError,
        response: ObligationLeakResponse,
        leak_count: usize,
    ) {
        self.emit_walk_observation(
            effects,
            LifecycleObserverEffect::LeakBatch {
                task_id: error.task_id,
                region_id: error.region_id,
                completion: error
                    .completion
                    .map_or("unknown", TaskCompletionKind::as_str),
                leak_count,
                cumulative_leaks: self.leak_count,
                details: error.to_string(),
                response,
            },
        );
    }

    /// Creates and registers an obligation for the given task and region.
    ///
    /// This records the obligation in the registry and emits a trace event.
    /// Returns an error if the region is closed or admission limits are reached.
    ///
    /// On `with_sharded_state` builds (E2 S4c-2c-iv, fork option C) the
    /// mint targets shard C with the holder checks against shard A, so
    /// the completion C-phases observe the records the mint produced —
    /// the reachability law that kept every External arm dormant is
    /// satisfied by this wrapper.
    #[allow(clippy::result_large_err)]
    #[track_caller]
    pub fn create_obligation(
        &mut self,
        kind: ObligationKind,
        holder: TaskId,
        region: RegionId,
        description: Option<String>,
    ) -> Result<ObligationId, Error> {
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                let result = {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.create_obligation_in(
                        &AdmissionRegionTarget::Embedded,
                        &tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        kind,
                        holder,
                        region,
                        description,
                        None,
                        true,
                    )
                };
                self.dispatch_lifecycle_effects(deferred);
                result
            }
            None => self.create_obligation_in(
                &AdmissionRegionTarget::Embedded,
                &AdmissionTaskTarget::Embedded,
                &mut CompletionObligationTarget::Embedded,
                &mut LifecycleEffectsSink::Inline,
                kind,
                holder,
                region,
                description,
                None,
                true,
            ),
        }
    }

    /// Completion may run with a dispatch table independent of the unified
    /// state's task arena. Use that exact table for every posted operation's
    /// holder clock and region advancement, retaining the state's obligation
    /// backing. All observer effects run after A/C guards are released.
    #[allow(clippy::result_large_err)]
    pub(crate) fn apply_obligation_post_from_dispatch_table(
        &mut self,
        request: crate::runtime::obligation_mailbox::QueuedObligationPost,
        obligation: Option<ObligationId>,
        dispatch_tasks: Option<&Arc<crate::sync::ContendedMutex<TaskTable>>>,
        observers: Option<&mut LifecycleObserverBatch>,
    ) -> Result<Option<ObligationId>, Error> {
        use crate::runtime::obligation_mailbox::{ObligationOp, QueuedObligationPost};
        // A terminal post or ownership handoff can close its region and walk
        // into a parent whose leak policy panics. Retain the functional close
        // work on the native caller's guard before that walk can unwind; an
        // advisory-only buffer would dispatch foreign Wakers under these locks.
        let (observers, close_wakes) = if let Some(batch) = observers {
            let _ = batch.for_metrics(&self.metrics);
            (
                Some(&mut batch.payloads.last_mut().expect("observer payload").effects),
                Some(&mut batch.region_close_wakes),
            )
        } else {
            (None, None)
        };
        let mut deferred = Vec::new();
        let result = {
            let shards = self.shard_tables.clone();
            let tasks = match dispatch_tasks.or_else(|| shards.as_ref().map(|shards| &shards.tasks))
            {
                Some(tasks) => AdmissionTaskTarget::External(
                    tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                None => AdmissionTaskTarget::Embedded,
            };
            let mut obligations = match shards.as_ref() {
                Some(shards) => CompletionObligationTarget::External(
                    shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                ),
                None => CompletionObligationTarget::Embedded,
            };
            let mut regions = AdmissionRegionTarget::Embedded;
            let mut effects = match close_wakes {
                Some(close_wakes) => LifecycleEffectsSink::NativeBuffered {
                    buffer: &mut deferred,
                    close_wakes,
                },
                None => LifecycleEffectsSink::Buffered(&mut deferred),
            };
            match request {
                QueuedObligationPost::Handoff { .. } => {
                    let id = obligation
                        .ok_or_else(|| Error::new(ErrorKind::ObligationAlreadyResolved))?;
                    self.project_obligation_handoff_in(
                        &mut regions,
                        &tasks,
                        &mut obligations,
                        &mut effects,
                        id,
                    )
                    .map(|()| None)
                }
                QueuedObligationPost::Operation { post, admission } => match post.op {
                    ObligationOp::Reserve => self
                        .create_obligation_in(
                            &regions,
                            &tasks,
                            &mut obligations,
                            &mut effects,
                            post.kind,
                            post.holder,
                            post.region,
                            None,
                            admission,
                            false,
                        )
                        .map(Some),
                    ObligationOp::Commit | ObligationOp::Abort | ObligationOp::Leak => {
                        let id = obligation
                            .ok_or_else(|| Error::new(ErrorKind::ObligationAlreadyResolved))?;
                        match post.op {
                            ObligationOp::Commit => self
                                .commit_obligation_in(
                                    &mut regions,
                                    &tasks,
                                    &mut obligations,
                                    &mut effects,
                                    id,
                                )
                                .map(|_| None),
                            ObligationOp::Abort => self
                                .abort_obligation_in(
                                    &mut regions,
                                    &tasks,
                                    &mut obligations,
                                    &mut effects,
                                    id,
                                    post.abort_reason,
                                )
                                .map(|_| None),
                            ObligationOp::Leak => self
                                .report_obligation_leak_in(
                                    &mut regions,
                                    &tasks,
                                    &mut obligations,
                                    &mut effects,
                                    id,
                                )
                                .map(|()| None),
                            ObligationOp::Reserve => unreachable!("handled reserve above"),
                        }
                    }
                },
            }
        };
        self.dispatch_lifecycle_effects_with_observers(deferred, observers);
        result
    }

    /// Apply one accepted successor once, preserving the original arena ID.
    /// One receipt cannot chase an unbounded stream of concurrent transfers.
    /// Callers already own A/C targets. Admission gates never acquire them.
    #[allow(clippy::result_large_err)]
    fn project_obligation_handoff_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
    ) -> Result<(), Error> {
        let Some(source) = self.admitted_obligations.get(&obligation).cloned() else {
            return Ok(());
        };
        let Some(destination) = source.successor() else {
            return Ok(());
        };
        let (old_ticket, old_holder, old_region) = source.binding();
        let (new_ticket, new_holder, new_region) = destination.binding();
        obligations
            .resolve_mut(&mut self.obligations)
            .rebind_pending(obligation, new_holder, new_region)?;
        destination.bind_ticket(obligation);
        self.admitted_obligations.insert(obligation, destination);
        source.finish_application();
        let message = crate::trace::event::ObligationHandoff {
            id: obligation,
            source_ticket: old_ticket,
            destination_ticket: new_ticket,
            source_holder: old_holder,
            destination_holder: new_holder,
            source_region: old_region,
            destination_region: new_region,
        }
        .to_message();
        let now = self.current_runtime_time();
        self.emit_obligation_lifecycle_effect(
            effects,
            ObligationLifecycleEffect::Handoff {
                obligation,
                from_holder: old_holder,
                from_region: old_region,
                to_holder: new_holder,
                to_region: new_region,
                message,
                now,
            },
        );
        // The source application barrier is retired only after the arena
        // and destination ticket agree on the new owner.
        if old_region != new_region {
            self.advance_region_state_in(regions, tasks, obligations, effects, old_region);
        }
        Ok(())
    }

    /// Atomically claim the current owner, rechecking after any handoff race.
    /// `holder` fences completion audits; direct ID-based settlement uses None.
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    fn claim_obligation_resolution_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
        holder: Option<TaskId>,
        desired: ObligationResolution,
    ) -> Result<Option<ObligationResolution>, Error> {
        if holder.is_none() {
            if let Some(credit) = self.admitted_obligations.get(&obligation) {
                // The consumed-token protocol permits only one transfer at a
                // time per lineage. This fence allows that already-admitted
                // transfer to finish but prevents an unbounded succession
                // while direct settlement owns RuntimeState/table guards.
                credit.fence_transfers();
            }
        }
        loop {
            if let Some(holder) = holder {
                if obligations
                    .resolve_ref(&self.obligations)
                    .get(obligation.arena_index())
                    .is_none_or(|record| record.holder != holder || !record.is_pending())
                {
                    return Ok(None);
                }
            }
            let Some(credit) = self.admitted_obligations.get(&obligation) else {
                return Ok(Some(desired));
            };
            if let Some(winner) = credit.claim_resolution(desired) {
                return Ok(Some(winner));
            }
            self.project_obligation_handoff_in(regions, tasks, obligations, effects, obligation)?;
        }
    }

    /// Core of [`Self::create_obligation`] against explicit table targets
    /// (E2 S4c-2a, br-asupersync-m9wsza): the obligation MINTING seam. The
    /// admission checks are a Shard B read (region existence + quota
    /// reserve) plus a Shard A read (holder existence/ownership and the
    /// logical tick for the reserve trace event — fixing the last sharded
    /// logical-time divergence site); the mint is the Shard C table op;
    /// validator registration/transition, span/log, trace, metrics, and
    /// both epoch advances dispatch through the lifecycle sink outside any
    /// shard guard.
    ///
    /// REACHABILITY (E2 S4c-2c-iv): the public wrapper resolves the
    /// External C (mint) and A (holder read) arms from
    /// `RuntimeState::shard_tables` on sharded builds, so the completion
    /// reads observe the same shard-C records this mint produced.
    #[allow(clippy::result_large_err, clippy::too_many_arguments)]
    #[track_caller]
    fn create_obligation_in(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        kind: ObligationKind,
        holder: TaskId,
        region: RegionId,
        description: Option<String>,
        admission: Option<Arc<crate::runtime::obligation_mailbox::AdmittedObligation>>,
        check_holder_admission: bool,
    ) -> Result<ObligationId, Error> {
        let holder_logical_time = if admission.is_some() {
            // The credit already admitted this exact holder and region. Close,
            // quota consumption by later work, and holder retirement cannot
            // retroactively refuse its arena projection.
            self.logical_time_from_table(tasks.resolve_ref(&self.tasks), holder)
        } else {
            let Some(region_record) = regions.resolve_ref(&self.regions).get(region.arena_index())
            else {
                return Err(Error::new(ErrorKind::RegionClosed).with_message("region not found"));
            };

            let tasks = tasks.resolve_ref(&self.tasks);
            let Some(task_record) = tasks.task(holder) else {
                return Err(Error::new(ErrorKind::TaskNotOwned)
                    .with_message(format!("holder task {holder:?} not found")));
            };

            if task_record.owner != region {
                return Err(Error::new(ErrorKind::TaskNotOwned).with_message(format!(
                    "holder task {holder:?} is owned by region {:?}, not {region:?}",
                    task_record.owner
                )));
            }

            if check_holder_admission
                && (task_record.state.is_terminal()
                    || task_record
                        .cx
                        .as_ref()
                        .is_some_and(|cx| !cx.obligation_admission_is_live()))
            {
                return Err(Error::new(ErrorKind::TaskNotOwned)
                    .with_message("holder no longer accepts obligation admission"));
            }

            let direct_admission = if check_holder_admission {
                task_record
                    .cx
                    .as_ref()
                    .and_then(|cx| cx.reserve_direct_obligation(holder, region))
            } else {
                None
            };
            if let Some(result) = direct_admission {
                use crate::runtime::obligation_mailbox::ObligationAdmissionError as CheckedError;
                result.map_err(|error| {
                    let kind = match error {
                        CheckedError::RegionClosed => ErrorKind::RegionClosed,
                        CheckedError::HolderNotLive | CheckedError::HolderMismatch => {
                            ErrorKind::TaskNotOwned
                        }
                        CheckedError::LimitReached { .. }
                        | CheckedError::CapacityExhausted
                        | CheckedError::RuntimeUnavailable => ErrorKind::AdmissionDenied,
                    };
                    Error::new(kind).with_message(error.to_string())
                })?;
            } else if let Err(err) = region_record.try_reserve_obligation() {
                return Err(match err {
                    AdmissionError::Closed => {
                        Error::new(ErrorKind::RegionClosed).with_message("region closed")
                    }
                    AdmissionError::LimitReached { limit, live, .. } => {
                        Error::new(ErrorKind::AdmissionDenied).with_message(format!(
                            "region {region:?} obligation limit {limit} reached (live {live})"
                        ))
                    }
                });
            }

            self.logical_time_from_table(tasks, holder)
        };

        let acquired_at = SourceLocation::from_panic_location(std::panic::Location::caller());
        let acquire_backtrace = Self::capture_obligation_backtrace();
        let now = self.current_runtime_time();

        // Create the obligation first to get the ID
        let obligation_id = obligations.resolve_mut(&mut self.obligations).create(
            super::obligation_table::ObligationCreateArgs {
                kind,
                holder,
                region,
                now,
                description,
                acquired_at,
                acquire_backtrace,
            },
        );

        if let Some(admission) = admission {
            self.admitted_obligations.insert(obligation_id, admission);
        }

        // Reserving an obligation increments the owning region's pending
        // count, so the region-table epoch must advance alongside the
        // obligation table — both advances live in the reserve effects.
        self.emit_obligation_lifecycle_effect(
            effects,
            ObligationLifecycleEffect::Reserve {
                obligation: obligation_id,
                kind,
                holder,
                region,
                now,
                holder_logical_time,
            },
        );

        Ok(obligation_id)
    }

    /// Shard-phase reads for an obligation settle (commit/abort): the
    /// validator context and the holder's logical tick, taken against
    /// explicit tables (a Shard C read plus a Shard A read). Sharded-shape
    /// callers run this and the subsequent [`ObligationTable::commit`] /
    /// [`ObligationTable::abort`] table op under held shard guards and
    /// dispatch the deferred settle effects only after release
    /// (br-asupersync-m9wsza / E2 S3a): the validator mutex, tracing,
    /// metrics, and the debt monitor must never be reached while a shard
    /// guard is held.
    fn settle_obligation_reads(
        &self,
        obligations: &ObligationTable,
        tasks: &TaskTable,
        obligation: ObligationId,
    ) -> ObligationSettleReads {
        obligations.get(obligation.arena_index()).map_or(
            ObligationSettleReads {
                validator_context: None,
                holder_logical_time: None,
            },
            |record| ObligationSettleReads {
                validator_context: Some(ObligationContext {
                    obligation_id: obligation,
                    region_id: record.region,
                    created_at: record.reserved_at,
                    validation_level: CancelValidationLevel::Basic,
                }),
                holder_logical_time: self.logical_time_from_table(tasks, record.holder),
            },
        )
    }

    /// Deferred cancel-protocol validator transition for an obligation
    /// settle. Historically this ran before the table op; it is dispatched
    /// after the shard-phase core so the validator mutex is never acquired
    /// while a shard guard is held (validator stays unified through E2). The
    /// transition still fires for any settle attempt whose record existed at
    /// entry — including table-op failures such as a double-commit —
    /// preserving the historical diagnostic surface.
    fn dispatch_obligation_settle_validation(
        &self,
        obligation: ObligationId,
        event: ObligationEvent,
        context: &ObligationContext,
        op_label: &'static str,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        let validation_result = if observers.is_some() {
            self.tracked_cancel_protocol_validator().map_or(
                TransitionResult::Valid,
                |mut validator| {
                    validator
                        .validate_obligation_transition_without_logging(obligation, event, context)
                },
            )
        } else {
            self.validate_obligation_protocol_transition(obligation, event, context)
        };
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            self.emit_lifecycle_observation(
                observers,
                LifecycleObserverEffect::ProtocolViolation(op_label, validation_result),
            );
            // Continue with the settle but log the violation
        }
    }

    /// Dispatches one obligation-settle effect payload (E2 S4c,
    /// br-asupersync-m9wsza). The unified wrappers route every inline
    /// dispatch through this method, so the S4c buffered drain replays
    /// payloads through exactly the code the embedded shape exercises.
    fn dispatch_obligation_lifecycle_effect(
        &mut self,
        effect: ObligationLifecycleEffect,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        match effect {
            ObligationLifecycleEffect::Handoff {
                obligation,
                from_holder,
                from_region,
                to_holder,
                to_region,
                message,
                now,
            } => {
                self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::RegionTable);
                self.record_trace_event(|seq| TraceEvent::user_trace(seq, now, message));
                self.record_lifecycle_event(
                    now,
                    crate::trace::LifecycleEventKind::ObligationTransferred {
                        obligation: crate::trace::SlotIdentity::from_obligation(obligation),
                        from_holder: crate::trace::SlotIdentity::from_task(from_holder),
                        from_region: crate::trace::SlotIdentity::from_region(from_region),
                        to_holder: crate::trace::SlotIdentity::from_task(to_holder),
                        to_region: crate::trace::SlotIdentity::from_region(to_region),
                    },
                );
                self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::ObligationTable);
            }
            ObligationLifecycleEffect::Reserve {
                obligation,
                kind,
                holder,
                region,
                now,
                holder_logical_time,
            } => {
                self.dispatch_obligation_reserve_effects(
                    obligation,
                    kind,
                    holder,
                    region,
                    now,
                    holder_logical_time,
                    observers,
                );
            }
            ObligationLifecycleEffect::SettleValidation {
                obligation,
                event,
                context,
                op_label,
            } => {
                self.dispatch_obligation_settle_validation(
                    obligation, event, &context, op_label, observers,
                );
            }
            ObligationLifecycleEffect::Commit {
                info,
                now,
                holder_logical_time,
            } => {
                self.dispatch_obligation_commit_effects(&info, now, holder_logical_time, observers);
            }
            ObligationLifecycleEffect::Abort {
                info,
                now,
                holder_logical_time,
            } => {
                self.dispatch_obligation_abort_effects(&info, now, holder_logical_time, observers);
            }
            ObligationLifecycleEffect::Leak {
                info,
                now,
                holder_logical_time,
            } => {
                self.dispatch_obligation_leak_effects(&info, now, holder_logical_time, observers);
            }
        }
    }

    /// Deferred validator + instrumentation effects for a freshly minted
    /// obligation (E2 S4c-2a, br-asupersync-m9wsza): the exact historical
    /// post-mint sequence — region-table epoch advance (the reserve
    /// incremented the owning region's pending count), validator
    /// registration, Reserve protocol transition + verdict logging,
    /// span/log, trace event (with the pre-captured holder logical time),
    /// creation metric, and the obligation-table epoch advance. Dispatched
    /// outside any shard guard.
    fn dispatch_obligation_reserve_effects(
        &mut self,
        obligation: ObligationId,
        kind: ObligationKind,
        holder: TaskId,
        region: RegionId,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::RegionTable);

        // Register obligation with cancel protocol validator
        if self.cancel_protocol_tracking {
            let mut validator = self.cancel_protocol_validator.lock();
            validator.register_obligation(obligation);
        }

        // Validate obligation creation protocol transition
        let context = ObligationContext {
            obligation_id: obligation,
            region_id: region,
            created_at: now,
            validation_level: CancelValidationLevel::Basic,
        };
        self.dispatch_obligation_settle_validation(
            obligation,
            ObligationEvent::Reserve {
                token: obligation.as_u64().saturating_add(1),
            },
            &context,
            "obligation creation",
            observers,
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::Reserve {
                obligation,
                kind,
                holder,
                region,
            },
        );

        self.record_task_trace_event_with_logical_time(holder_logical_time, |seq| {
            TraceEvent::obligation_reserve(seq, now, obligation, holder, region, kind)
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::ObligationReserved {
                obligation: crate::trace::SlotIdentity::from_obligation(obligation),
                holder: crate::trace::SlotIdentity::from_task(holder),
                region: crate::trace::SlotIdentity::from_region(region),
                kind: kind.into(),
            },
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::ObligationCreated(region),
        );

        // Notify epoch tracker of obligation creation
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::ObligationTable);
    }

    /// Routes an obligation-lifecycle effect to its sink: inline dispatch at
    /// the historical position (unified shape) or buffered for post-release
    /// dispatch (sharded shape) — E2 S4c.
    fn emit_obligation_lifecycle_effect(
        &mut self,
        sink: &mut LifecycleEffectsSink<'_>,
        effect: ObligationLifecycleEffect,
    ) {
        match sink {
            LifecycleEffectsSink::Inline => {
                self.dispatch_obligation_lifecycle_effect(effect, &mut None)
            }
            LifecycleEffectsSink::Buffered(buffer)
            | LifecycleEffectsSink::NativeBuffered { buffer, .. } => {
                buffer.push(LifecycleEffect::Obligation(effect));
            }
            LifecycleEffectsSink::Completion(observers)
            | LifecycleEffectsSink::NativeCompletion { observers, .. } => {
                self.dispatch_obligation_lifecycle_effect(effect, &mut Some(observers));
            }
        }
    }

    /// Routes the post-settle validator-machine removal to the sink
    /// (E2 S4c-2c-iii): inline it acquires the validator mutex at the
    /// historical slot between the settle dispatch and the advance walk;
    /// buffered it replays at the same relative position after guard
    /// release (the validator mutex must never be taken under shard
    /// guards — u5jdvw/118ayd discipline).
    fn emit_obligation_validator_remove(
        &mut self,
        sink: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
    ) {
        match sink {
            LifecycleEffectsSink::Inline
            | LifecycleEffectsSink::Completion(_)
            | LifecycleEffectsSink::NativeCompletion { .. } => {
                if self.cancel_protocol_tracking {
                    self.cancel_protocol_validator
                        .lock()
                        .remove_obligation(obligation);
                }
            }
            LifecycleEffectsSink::Buffered(buffer)
            | LifecycleEffectsSink::NativeBuffered { buffer, .. } => {
                buffer.push(LifecycleEffect::ValidatorRemoveObligation(obligation));
            }
        }
    }

    /// Replays a drained buffer of deferred lifecycle effects in exact
    /// push order (E2 S4c-2c-iii, br-asupersync-m9wsza). The wrapper-side
    /// resolution arms call this after releasing every shard guard; each
    /// payload dispatches through the same code the Inline shape
    /// exercises on every operation.
    pub(crate) fn dispatch_lifecycle_effects(&mut self, effects: Vec<LifecycleEffect>) {
        self.dispatch_lifecycle_effects_with_observers(effects, None);
    }

    fn dispatch_lifecycle_effects_with_observers(
        &mut self,
        effects: Vec<LifecycleEffect>,
        mut observers: Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        for effect in effects {
            match effect {
                LifecycleEffect::Obligation(effect) => {
                    self.dispatch_obligation_lifecycle_effect(effect, &mut observers);
                }
                LifecycleEffect::Region(effect) => {
                    self.dispatch_region_lifecycle_effect(effect, &mut observers);
                }
                LifecycleEffect::Observer(effect) => {
                    self.emit_lifecycle_observation(&mut observers, effect)
                }
                LifecycleEffect::ValidatorRemoveObligation(obligation) => {
                    if self.cancel_protocol_tracking {
                        self.cancel_protocol_validator
                            .lock()
                            .remove_obligation(obligation);
                    }
                }
            }
        }
    }

    fn emit_lifecycle_observation(
        &self,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
        effect: LifecycleObserverEffect,
    ) {
        if let Some(observers) = observers {
            observers.push(effect);
        } else {
            contain_metrics_hook(|| effect.dispatch(&*self.metrics));
        }
    }

    /// Delivers the observations a completion walk has buffered so far, inline
    /// and each panic-contained, for a walk about to unwind.
    fn flush_completion_observations_inline(&self, sink: &mut LifecycleEffectsSink<'_>) {
        if let LifecycleEffectsSink::Completion(buffer)
        | LifecycleEffectsSink::NativeCompletion {
            observers: buffer, ..
        } = sink
        {
            for effect in buffer.drain(..) {
                // Finalizer pending debt is already retired. Its optional
                // processing-rate observation can sample a user clock, so
                // abandon that sample when leak recovery flushes under the
                // runtime lock instead of the usual post-unlock boundary.
                if matches!(
                    effect,
                    LifecycleObserverEffect::FinalizerDebtCompleted { .. }
                ) {
                    continue;
                }
                contain_metrics_hook(|| effect.dispatch(&*self.metrics));
            }
        }
    }

    fn emit_walk_observation(
        &self,
        sink: &mut LifecycleEffectsSink<'_>,
        effect: LifecycleObserverEffect,
    ) {
        match sink {
            LifecycleEffectsSink::Inline => self.emit_lifecycle_observation(&mut None, effect),
            LifecycleEffectsSink::Buffered(buffer)
            | LifecycleEffectsSink::NativeBuffered { buffer, .. } => {
                buffer.push(LifecycleEffect::Observer(effect))
            }
            LifecycleEffectsSink::Completion(buffer)
            | LifecycleEffectsSink::NativeCompletion {
                observers: buffer, ..
            } => buffer.push(effect),
        }
    }

    /// Deferred instrumentation effects for a committed obligation: span/log,
    /// trace event (with the pre-captured holder logical time), metrics, and
    /// the obligation-table epoch advance. Dispatched outside any shard guard
    /// (br-asupersync-m9wsza / E2 S3a).
    fn dispatch_obligation_commit_effects(
        &mut self,
        info: &ObligationCommitInfo,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.emit_lifecycle_observation(observers, LifecycleObserverEffect::Commit(info.clone()));

        self.record_task_trace_event_with_logical_time(holder_logical_time, |seq| {
            TraceEvent::obligation_commit(
                seq,
                now,
                info.id,
                info.holder,
                info.region,
                info.kind,
                info.duration,
            )
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::ObligationCommitted {
                obligation: crate::trace::SlotIdentity::from_obligation(info.id),
                holder: crate::trace::SlotIdentity::from_task(info.holder),
                region: crate::trace::SlotIdentity::from_region(info.region),
                kind: info.kind.into(),
            },
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::ObligationDischarged(info.region),
        );
        self.observe_obligation_age_with_observers(info.duration, observers);

        // Notify epoch tracker of obligation commit
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::ObligationTable);
    }

    /// Marks an obligation as committed and emits a trace event.
    ///
    /// Returns the duration the obligation was held (nanoseconds).
    ///
    /// On `with_sharded_state` builds (E2 S4c-2c-iv, fork option C) the
    /// wrapper locks shard A (holder logical-time read) then shard C (the
    /// settle mutation) in canonical order, runs the core with a buffered
    /// sink, releases both guards, and replays the deferred effects.
    #[allow(clippy::result_large_err)]
    pub fn commit_obligation(&mut self, obligation: ObligationId) -> Result<u64, Error> {
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                let result = {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.commit_obligation_in(
                        &mut AdmissionRegionTarget::Embedded,
                        &tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        obligation,
                    )
                };
                self.dispatch_lifecycle_effects(deferred);
                result
            }
            None => self.commit_obligation_in(
                &mut AdmissionRegionTarget::Embedded,
                &AdmissionTaskTarget::Embedded,
                &mut CompletionObligationTarget::Embedded,
                &mut LifecycleEffectsSink::Inline,
                obligation,
            ),
        }
    }

    /// Core of [`Self::commit_obligation`] against explicit table targets
    /// with all deferred effects sink-routed (E2 S4c-2c-iii,
    /// br-asupersync-m9wsza). A guard-held caller resolves C for the
    /// settle mutation, A for the pre-settle logical-time read, and B for
    /// the region's obligation-count resolve, buffering the validator
    /// transition, instrumentation, validator removal, and the advance
    /// walk's payloads for post-release dispatch in push order.
    #[allow(clippy::result_large_err)]
    fn commit_obligation_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
    ) -> Result<u64, Error> {
        if let Some(winner) = self.claim_obligation_resolution_in(
            regions,
            tasks,
            obligations,
            effects,
            obligation,
            None,
            ObligationResolution::Commit,
        )? {
            match winner {
                ObligationResolution::Commit => {}
                ObligationResolution::Abort(reason) => {
                    return self.abort_obligation_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                        reason,
                    );
                }
                ObligationResolution::Leak => {
                    return self.mark_obligation_leaked_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                    );
                }
            }
        }
        let now = self.current_runtime_time();
        // Shard-phase core (br-asupersync-m9wsza / E2 S3a): pre-settle reads
        // (Shard C + Shard A) and the Shard C table mutation. Sharded-shape
        // callers run these against held shard guards and dispatch the
        // deferred effects below only after release.
        let reads = self.settle_obligation_reads(
            obligations.resolve_ref(&self.obligations),
            tasks.resolve_ref(&self.tasks),
            obligation,
        );
        let result = obligations
            .resolve_mut(&mut self.obligations)
            .commit(obligation, now);

        if let Some(context) = reads.validator_context {
            self.emit_obligation_lifecycle_effect(
                effects,
                ObligationLifecycleEffect::SettleValidation {
                    obligation,
                    event: ObligationEvent::Commit,
                    context,
                    op_label: "obligation commit",
                },
            );
        }
        let info = result?;
        let region = info.region;
        let duration = info.duration;
        self.emit_obligation_lifecycle_effect(
            effects,
            ObligationLifecycleEffect::Commit {
                info,
                now,
                holder_logical_time: reads.holder_logical_time,
            },
        );

        if let Some(credit) = self.admitted_obligations.remove(&obligation) {
            credit.finish_application();
        } else if let Some(region_record) =
            regions.resolve_ref(&self.regions).get(region.arena_index())
        {
            region_record.resolve_obligation();
        }

        // The obligation is resolved; drop its cancel-protocol state machine so
        // `obligation_machines` doesn't leak one entry per obligation ever
        // reserved (br-asupersync-cancelvalidator-leak-mdvuf9). Finalizers run by
        // `advance_region_state` acquire fresh obligation ids, so this removal
        // does not affect them.
        self.emit_obligation_validator_remove(effects, obligation);

        self.advance_region_state_in(regions, tasks, obligations, effects, region);

        Ok(duration)
    }

    /// Deferred instrumentation effects for an aborted obligation: span/log,
    /// trace event (with the pre-captured holder logical time), metrics, and
    /// the obligation-table epoch advance.
    /// Dispatched outside any shard guard (br-asupersync-m9wsza / E2 S3a).
    fn dispatch_obligation_abort_effects(
        &mut self,
        info: &ObligationAbortInfo,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.emit_lifecycle_observation(observers, LifecycleObserverEffect::Abort(info.clone()));

        self.record_task_trace_event_with_logical_time(holder_logical_time, |seq| {
            TraceEvent::obligation_abort(
                seq,
                now,
                info.id,
                info.holder,
                info.region,
                info.kind,
                info.duration,
                info.reason,
            )
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::ObligationAborted {
                obligation: crate::trace::SlotIdentity::from_obligation(info.id),
                holder: crate::trace::SlotIdentity::from_task(info.holder),
                region: crate::trace::SlotIdentity::from_region(info.region),
                kind: info.kind.into(),
                reason: info.reason.into(),
            },
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::ObligationDischarged(info.region),
        );
        if !self.leak_recovered_obligations.remove(&info.id) {
            self.observe_obligation_age_with_observers(info.duration, observers);
        }

        // Notify epoch tracker of obligation abort
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::ObligationTable);
    }

    /// Marks an obligation as aborted and emits a trace event.
    ///
    /// Returns the duration the obligation was held (nanoseconds).
    ///
    /// Sharded-shape wrapper resolution mirrors
    /// [`Self::commit_obligation`].
    #[allow(clippy::result_large_err)]
    pub fn abort_obligation(
        &mut self,
        obligation: ObligationId,
        reason: ObligationAbortReason,
    ) -> Result<u64, Error> {
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                let result = {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.abort_obligation_in(
                        &mut AdmissionRegionTarget::Embedded,
                        &tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        obligation,
                        reason,
                    )
                };
                self.dispatch_lifecycle_effects(deferred);
                result
            }
            None => self.abort_obligation_in(
                &mut AdmissionRegionTarget::Embedded,
                &AdmissionTaskTarget::Embedded,
                &mut CompletionObligationTarget::Embedded,
                &mut LifecycleEffectsSink::Inline,
                obligation,
                reason,
            ),
        }
    }

    /// Core of [`Self::abort_obligation`] against explicit table targets
    /// with all deferred effects sink-routed (E2 S4c-2c-iii,
    /// br-asupersync-m9wsza) — see [`Self::commit_obligation_in`].
    #[allow(clippy::result_large_err)]
    fn abort_obligation_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
        reason: ObligationAbortReason,
    ) -> Result<u64, Error> {
        if let Some(winner) = self.claim_obligation_resolution_in(
            regions,
            tasks,
            obligations,
            effects,
            obligation,
            None,
            ObligationResolution::Abort(reason),
        )? {
            match winner {
                ObligationResolution::Commit => {
                    return self.commit_obligation_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                    );
                }
                ObligationResolution::Leak if !self.in_flight_leak_ids.contains(&obligation) => {
                    return self.mark_obligation_leaked_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                    );
                }
                ObligationResolution::Abort(accepted) if accepted != reason => {
                    return self.abort_obligation_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                        accepted,
                    );
                }
                ObligationResolution::Abort(_) | ObligationResolution::Leak => {}
            }
        }
        let now = self.current_runtime_time();
        // Shard-phase core (br-asupersync-m9wsza / E2 S3a): see
        // `commit_obligation`.
        let reads = self.settle_obligation_reads(
            obligations.resolve_ref(&self.obligations),
            tasks.resolve_ref(&self.tasks),
            obligation,
        );
        let result = obligations
            .resolve_mut(&mut self.obligations)
            .abort(obligation, now, reason);

        if let Some(context) = reads.validator_context {
            self.emit_obligation_lifecycle_effect(
                effects,
                ObligationLifecycleEffect::SettleValidation {
                    obligation,
                    event: ObligationEvent::Abort {
                        reason: format!("{reason:?}"),
                    },
                    context,
                    op_label: "obligation abort",
                },
            );
        }
        let info = result?;
        let region = info.region;
        let duration = info.duration;
        self.emit_obligation_lifecycle_effect(
            effects,
            ObligationLifecycleEffect::Abort {
                info,
                now,
                holder_logical_time: reads.holder_logical_time,
            },
        );

        if let Some(credit) = self.admitted_obligations.remove(&obligation) {
            credit.finish_application();
        } else if let Some(region_record) =
            regions.resolve_ref(&self.regions).get(region.arena_index())
        {
            region_record.resolve_obligation();
        }

        // The obligation is resolved (aborted); drop its cancel-protocol state
        // machine so `obligation_machines` doesn't leak
        // (br-asupersync-cancelvalidator-leak-mdvuf9).
        self.emit_obligation_validator_remove(effects, obligation);

        // During leak handling, defer region state advancement to prevent reentrancy.
        // Finalizers run by advance_region_state could acquire new obligations, violating
        // the quiescence invariant and triggering recursive leak handling.
        if self.handling_leaks > 0 {
            self.deferred_region_advancements.insert(region);
        } else {
            self.advance_region_state_in(regions, tasks, obligations, effects, region);
        }

        Ok(duration)
    }

    /// Marks an obligation as leaked and emits a trace + error event.
    ///
    /// Returns the duration the obligation was held (nanoseconds).
    #[allow(clippy::result_large_err)]
    pub fn mark_obligation_leaked(&mut self, obligation: ObligationId) -> Result<u64, Error> {
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                let result = {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.mark_obligation_leaked_in(
                        &mut AdmissionRegionTarget::Embedded,
                        &tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        obligation,
                    )
                };
                self.dispatch_lifecycle_effects(deferred);
                result
            }
            None => self.mark_obligation_leaked_in(
                &mut AdmissionRegionTarget::Embedded,
                &AdmissionTaskTarget::Embedded,
                &mut CompletionObligationTarget::Embedded,
                &mut LifecycleEffectsSink::Inline,
                obligation,
            ),
        }
    }

    /// Route a leak reported by a dropped `ObligationToken` (the obligation
    /// mailbox `Leak` post, br-asupersync-bi2462.13) through the same policy
    /// as the completion-time audit.
    ///
    /// The leak counts toward [`Self::leak_count`], honours the configured
    /// [`LeakEscalation`], and under `Recover` auto-aborts the obligation
    /// instead of marking it leaked. [`Self::mark_obligation_leaked`] alone
    /// resolves the record and emits the trace event but never reaches the
    /// policy, so a dropped token could not escalate. Returns `Err` when the
    /// obligation is unknown or already resolved.
    pub(crate) fn report_obligation_leak(&mut self, obligation: ObligationId) -> Result<(), Error> {
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                let result = {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.report_obligation_leak_in(
                        &mut AdmissionRegionTarget::Embedded,
                        &tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        obligation,
                    )
                };
                self.dispatch_lifecycle_effects(deferred);
                result
            }
            None => self.report_obligation_leak_in(
                &mut AdmissionRegionTarget::Embedded,
                &AdmissionTaskTarget::Embedded,
                &mut CompletionObligationTarget::Embedded,
                &mut LifecycleEffectsSink::Inline,
                obligation,
            ),
        }
    }

    /// Core of [`Self::report_obligation_leak`] against explicit table
    /// targets: snapshot the pending record, then hand it to
    /// [`Self::handle_obligation_leaks`] exactly like a completion audit
    /// would (holder attributed, no completion kind).
    fn report_obligation_leak_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
    ) -> Result<(), Error> {
        match self.claim_obligation_resolution_in(
            regions,
            tasks,
            obligations,
            effects,
            obligation,
            None,
            ObligationResolution::Leak,
        )? {
            Some(ObligationResolution::Commit) => {
                return self
                    .commit_obligation_in(regions, tasks, obligations, effects, obligation)
                    .map(|_| ());
            }
            Some(ObligationResolution::Abort(reason)) => {
                return self
                    .abort_obligation_in(regions, tasks, obligations, effects, obligation, reason)
                    .map(|_| ());
            }
            Some(ObligationResolution::Leak) | None => {}
        }
        let now = self.current_runtime_time();
        let leak = {
            let record = obligations
                .resolve_ref(&self.obligations)
                .get(obligation.arena_index())
                .ok_or_else(|| {
                    Error::new(ErrorKind::ObligationAlreadyResolved)
                        .with_message("obligation not found")
                })?;
            if !record.is_pending() {
                return Err(Error::new(ErrorKind::ObligationAlreadyResolved));
            }
            Self::leaked_obligation_info(now, record)
        };
        let error = ObligationLeakError {
            task_id: Some(leak.holder),
            region_id: leak.region,
            completion: None,
            leaks: vec![leak],
        };
        self.handle_obligation_leaks(regions, tasks, obligations, effects, error);
        Ok(())
    }

    /// Core of [`Self::mark_obligation_leaked`] against explicit table
    /// targets with all deferred effects sink-routed (E2 S4c-2c-iii,
    /// br-asupersync-m9wsza) — see [`Self::commit_obligation_in`]; leak
    /// marking has no cancel-protocol validator transition or removal to
    /// preserve.
    #[allow(clippy::result_large_err)]
    fn mark_obligation_leaked_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        obligation: ObligationId,
    ) -> Result<u64, Error> {
        if let Some(winner) = self.claim_obligation_resolution_in(
            regions,
            tasks,
            obligations,
            effects,
            obligation,
            None,
            ObligationResolution::Leak,
        )? {
            match winner {
                ObligationResolution::Commit => {
                    return self.commit_obligation_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                    );
                }
                ObligationResolution::Abort(reason) => {
                    return self.abort_obligation_in(
                        regions,
                        tasks,
                        obligations,
                        effects,
                        obligation,
                        reason,
                    );
                }
                ObligationResolution::Leak => {}
            }
        }
        let now = self.current_runtime_time();
        // Shard-phase core (br-asupersync-m9wsza / E2 S3): the Shard C
        // table mutation plus the Shard A logical-time read. Sharded-shape
        // callers run these against held shard guards and dispatch the
        // deferred effects below only after release.
        let info = obligations
            .resolve_mut(&mut self.obligations)
            .mark_leaked(obligation, now)?;
        let holder_logical_time =
            self.logical_time_from_table(tasks.resolve_ref(&self.tasks), info.holder);
        let region = info.region;
        let duration = info.duration;

        self.emit_obligation_lifecycle_effect(
            effects,
            ObligationLifecycleEffect::Leak {
                info,
                now,
                holder_logical_time,
            },
        );

        if let Some(credit) = self.admitted_obligations.remove(&obligation) {
            credit.finish_application();
        } else if let Some(region_record) =
            regions.resolve_ref(&self.regions).get(region.arena_index())
        {
            region_record.resolve_obligation();
        }

        self.advance_region_state_in(regions, tasks, obligations, effects, region);

        Ok(duration)
    }

    /// Deferred instrumentation effects for a leaked obligation: trace
    /// event (with the pre-captured holder logical time), metrics, and the
    /// response-gated error span/log. Dispatched outside any shard guard
    /// (br-asupersync-m9wsza / E2 S3).
    fn dispatch_obligation_leak_effects(
        &self,
        info: &ObligationLeakInfo,
        now: Time,
        holder_logical_time: Option<LogicalTime>,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.record_task_trace_event_with_logical_time(holder_logical_time, |seq| {
            TraceEvent::obligation_leak(
                seq,
                now,
                info.id,
                info.holder,
                info.region,
                info.kind,
                info.duration,
            )
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::ObligationLeaked {
                obligation: crate::trace::SlotIdentity::from_obligation(info.id),
                holder: crate::trace::SlotIdentity::from_task(info.holder),
                region: crate::trace::SlotIdentity::from_region(info.region),
                kind: info.kind.into(),
            },
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::ObligationLeaked(info.region),
        );
        self.observe_obligation_leak_with_observers(observers);
        if self.obligation_leak_response != ObligationLeakResponse::Silent {
            self.emit_lifecycle_observation(observers, LifecycleObserverEffect::Leak(info.clone()));
        }
    }

    /// Gets a mutable reference to a stored future for polling.
    ///
    /// Returns `None` if no future is stored for this task.
    #[inline]
    pub fn get_stored_future(&mut self, task_id: TaskId) -> Option<&mut StoredTask> {
        self.tasks.get_stored_future(task_id)
    }

    /// Removes and returns a stored future.
    ///
    /// Called when a task completes to clean up the future storage.
    #[inline]
    pub fn remove_stored_future(&mut self, task_id: TaskId) -> Option<StoredTask> {
        self.tasks.remove_stored_future(task_id)
    }

    /// Stores a spawned task's future for execution.
    ///
    /// This is called by state-threaded boot paths to register a `StoredTask`
    /// with the runtime. The task must already have a `TaskRecord` created by
    /// the scope's stored-task construction path.
    ///
    /// # Arguments
    /// * `task_id` - The ID of the task (from the TaskHandle)
    /// * `stored` - The StoredTask containing the wrapped future
    ///
    /// # Example
    /// ```ignore
    /// let handle = scope.spawn_registered(&mut state, &cx, |_| async { 42 })?;
    /// // The executor can now poll the stored task.
    /// ```
    #[inline]
    pub fn store_spawned_task(&mut self, task_id: TaskId, stored: StoredTask) {
        self.tasks.store_spawned_task(task_id, stored);
    }

    /// Returns the number of non-terminal tasks.
    ///
    /// O(1) — delegates to [`TaskTable::live_task_count`], a counter each
    /// record's phase cell keeps exact (br-asupersync-afv6z4, bzict6).
    /// Pre-fix this method scanned the arena via `tasks_iter()` and
    /// filtered by `state.is_terminal()` on every call, costing O(N)
    /// in the arena's high-water-mark size — silently O(N²) when a
    /// caller (e.g., `LyapunovGovernor::StateSnapshot::from_runtime_state`,
    /// region-close checks, doctor diagnostics) invokes it inside
    /// another arena walk. The xxcss5 work
    /// (1f942f8e0/86d9793a2/665de00fe/adadea72) wired the
    /// `phase_counts`-backed incremental counter on `TaskTable`
    /// precisely so this delegation could be O(1); this commit
    /// closes the gap that work missed.
    ///
    /// **Edge cases preserved:**
    /// - *claim-but-not-spawned*: a task that has been registered
    ///   in the table but has not yet been admitted to a region
    ///   (state = `Created`) counts as live. `phase_counts` includes
    ///   the `Created` phase bucket, so the result matches the
    ///   pre-fix `!is_terminal()` predicate.
    /// - *in-flight cancel*: a task in `CancelRequested`,
    ///   `Draining`, or `Finalizing` is non-terminal. Each of these
    ///   has its own bucket in `phase_counts`, so they're all
    ///   counted, again matching the pre-fix filter.
    /// - The terminal phase (`Completed`) is the only bucket excluded
    ///   from the sum, mirroring `is_terminal()`.
    #[inline]
    #[must_use]
    pub fn live_task_count(&self) -> usize {
        self.tasks.live_task_count()
    }

    /// Counts live regions.
    #[must_use]
    pub fn live_region_count(&self) -> usize {
        self.regions_iter()
            .filter(|(_, r)| !r.state().is_terminal())
            .count()
    }

    /// Counts pending obligations.
    ///
    /// O(1) — delegates to `ObligationTable::pending_count()` which maintains
    /// an incremental counter. On sharded builds the count reads shard C
    /// (E2 S4c-2c-iv), where obligations actually live.
    #[inline]
    #[must_use]
    pub fn pending_obligation_count(&self) -> usize {
        match self.shard_tables.as_ref() {
            Some(shards) => shards
                .obligations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_count(),
            None => self.obligations.pending_count(),
        }
    }

    /// Returns the pending obligation count for a specific kind.
    ///
    /// O(1) — maintained incrementally in `ObligationTable`
    /// (br-asupersync-xxcss5). Lets the Lyapunov governor build a state
    /// snapshot without iterating the obligation arena.
    #[inline]
    #[must_use]
    pub fn pending_obligation_count_for_kind(&self, kind: crate::record::ObligationKind) -> usize {
        match self.shard_tables.as_ref() {
            Some(shards) => shards
                .obligations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_count_for_kind(kind),
            None => self.obligations.pending_count_for_kind(kind),
        }
    }

    /// Returns the sum of `reserved_at.as_nanos()` across all pending
    /// obligations. Combined with virtual-time `now`, yields the total
    /// pending-obligation age in O(1).
    #[inline]
    #[must_use]
    pub fn pending_obligation_reserved_at_sum_ns(&self) -> u128 {
        match self.shard_tables.as_ref() {
            Some(shards) => shards
                .obligations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_reserved_at_sum_ns(),
            None => self.obligations.pending_reserved_at_sum_ns(),
        }
    }

    #[inline]
    pub(crate) fn draining_region_count_for_snapshot(&self) -> usize {
        self.read_biased_draining_region_snapshot
            .read_or_scan(&self.regions)
    }

    #[cfg(any(test, feature = "test-internals"))]
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn read_biased_region_snapshot_enabled(&self) -> bool {
        self.read_biased_draining_region_snapshot.enabled()
    }

    #[cfg(any(test, feature = "test-internals"))]
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn read_biased_region_snapshot_stats(&self) -> ReadBiasedRegionSnapshotStats {
        self.read_biased_draining_region_snapshot.stats()
    }

    #[cfg(any(test, feature = "test-internals"))]
    #[allow(dead_code)]
    /// Invalidates the cached draining-region snapshot so the next read uses
    /// the authoritative region-table scan.
    pub fn invalidate_read_biased_region_snapshot_for_testing(&self) {
        self.read_biased_draining_region_snapshot.invalidate();
    }

    fn note_read_biased_region_snapshot_transition(
        &self,
        old_state: RegionState,
        new_state: RegionState,
    ) {
        self.read_biased_draining_region_snapshot
            .note_transition(old_state, new_state);
    }

    /// Returns true if the runtime is quiescent (no live work).
    ///
    /// A runtime is quiescent when:
    /// - No live tasks are running
    /// - No pending obligations exist
    /// - No root-drain or deferred cancellation batch is still outstanding
    /// - No I/O sources are registered (if I/O driver is present)
    /// - No region is still in the close lifecycle
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        // E2 S4c-2c-iv (fork option C): pending obligations live in shard
        // C on sharded builds — an embedded read would be vacuously zero
        // and block_on could observe quiescent-while-holding-obligations.
        match self.shard_tables.as_ref() {
            Some(shards) => {
                let obligations_guard = shards
                    .obligations
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let obligations = CompletionObligationTarget::External(obligations_guard);
                self.is_quiescent_in(&AdmissionRegionTarget::Embedded, &obligations)
            }
            None => self.is_quiescent_in(
                &AdmissionRegionTarget::Embedded,
                &CompletionObligationTarget::Embedded,
            ),
        }
    }

    /// Core of [`Self::is_quiescent`] with the region (Shard B) and
    /// obligation (Shard C) reads routed through table targets
    /// (E2 S4c-2c-ii, br-asupersync-m9wsza).
    ///
    /// FLIP-CRITICAL: on a sharded build whose region records live in
    /// shard B, the embedded `regions.iter().all(..)` would be VACUOUSLY
    /// true over an empty table and `block_on` would observe
    /// quiescent-while-closing. The sharded wrapper must resolve the real
    /// tables here before any minting flip. The task-side count and the
    /// dispatch/io residue checks stay on `self`; sharded task liveness is
    /// already covered by the builder's dispatch-table check
    /// (`Runtime::is_quiescent`).
    fn is_quiescent_in(
        &self,
        regions: &AdmissionRegionTarget<'_>,
        obligations: &CompletionObligationTarget<'_>,
    ) -> bool {
        // Short-circuit: each check is progressively more expensive, so bail
        // early if any preceding condition is already false.
        self.live_task_count() == 0
            && obligations.resolve_ref(&self.obligations).pending_count() == 0
            && !self.has_outstanding_cancel_dispatches()
            && !self.has_prepared_cleanup_retirements()
            && !self.heap_retirements.has_outstanding()
            && self.io_driver.as_ref().is_none_or(IoDriverHandle::is_empty)
            && regions.resolve_ref(&self.regions).iter().all(|(_, r)| {
                r.finalizers_empty()
                    && !r.state().is_closing()
                    && r.pending_spawn_count() == 0
                    && r.pending_obligations() == 0
                    && r.unapplied_obligation_count() == 0
            })
    }

    /// Applies a precomputed region-policy action after a child reaches a
    /// terminal outcome.
    ///
    /// The caller must invoke `Policy::on_child_outcome` before acquiring the
    /// outer `RuntimeState` lock. Policy implementations are user code and may
    /// reenter the runtime, panic, or own hostile destructors; this mutation
    /// boundary therefore accepts only the closed callback-free action value.
    ///
    /// Returns the policy action taken and a list of tasks that need to be
    /// moved to the cancel lane in the scheduler.
    pub fn apply_policy_action(
        &mut self,
        region: RegionId,
        child: TaskId,
        action: PolicyAction,
    ) -> CancellationEffects<(PolicyAction, SmallVec<[(TaskId, u8); 4]>)> {
        let sibling_effects = if let PolicyAction::CancelSiblings(reason) = &action {
            self.cancel_sibling_tasks(
                &AdmissionRegionTarget::Embedded,
                &mut AdmissionTaskTarget::Embedded,
                region,
                child,
                reason,
            )
        } else {
            CancellationEffects::ready(SmallVec::new())
        };
        let (tasks_to_schedule, wakes) = sibling_effects.into_parts();
        CancellationEffects::new((action, tasks_to_schedule), wakes)
    }

    /// Implements `inv.cancel.propagates_down` (#6, SEM-INV-003):
    /// cancel(region) -> cancel all non-Completed children.
    fn cancel_sibling_tasks(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        tasks: &mut AdmissionTaskTarget<'_>,
        region: RegionId,
        child: TaskId,
        reason: &CancelReason,
    ) -> CancellationEffects<SmallVec<[(TaskId, u8); 4]>> {
        let sibling_candidates = {
            let Some(region_record) = regions.resolve_ref(&self.regions).get(region.arena_index())
            else {
                return CancellationEffects::ready(SmallVec::new());
            };
            region_record.task_ids_small()
        };
        let mut tasks_to_cancel =
            SmallVec::with_capacity(sibling_candidates.len().saturating_sub(1));
        let mut wakes = CancelWakeEffects::empty();
        // Cancellation already carries its logical request time. Reusing that
        // closed value avoids invoking an arbitrary TimeSource callback while
        // callers hold the outer RuntimeState lock.
        let now = reason.timestamp;

        for &task_id in &sibling_candidates {
            if task_id == child {
                continue;
            }
            let budget = reason.cleanup_budget();
            // Bracket publication, not just its later trace event: an already
            // awake worker can observe the Cx flag before Request is recorded.
            // Disabled captures take no trace lock and reserve no sequence.
            let capture_start = self.trace.begin_cancellation_publication(task_id);
            let res = tasks
                .resolve(&mut self.tasks)
                .update_task(task_id, |task_record| {
                    let first_request =
                        !task_record.state.is_terminal() && task_record.cancel_reason().is_none();
                    let capture_first_request = capture_start.is_some() && first_request;
                    let mut unwitnessed_cx_cancel = capture_first_request
                        && task_record.cx_inner.as_ref().is_some_and(|inner| {
                            let inner = inner.read();
                            inner.is_cancel_requested() || inner.cancel_reason.is_some()
                        });
                    let effects = task_record
                        .request_cancel_with_budget_and_publication(reason.clone(), budget);
                    // The task's Cx may have been cancelled before, for a
                    // stronger reason. The record keeps that reason and the
                    // tighter budget, so the trace and the lane take them too.
                    let stronger_reason = task_record
                        .cancel_reason()
                        .filter(|kept| first_request && *kept != reason)
                        .cloned();
                    let kept_budget = task_record.cleanup_budget().unwrap_or(budget);
                    // A Cx producer may race the precheck before the record
                    // takes its publication lock. Do not attest an incoming
                    // reason that the authoritative request already strengthened.
                    unwitnessed_cx_cancel |= capture_first_request && stronger_reason.is_some();
                    let captured_budget = capture_start.and_then(|_| task_record.cleanup_budget());
                    (
                        effects,
                        stronger_reason,
                        kept_budget,
                        captured_budget,
                        unwitnessed_cx_cancel,
                    )
                });
            let Some((
                effects,
                stronger_reason,
                kept_budget,
                captured_budget,
                unwitnessed_cx_cancel,
            )) = res
            else {
                self.trace
                    .finish_cancellation_publication(capture_start, None, None, false);
                continue;
            };
            let ((newly_cancelled, changed, publication), task_wakes) = effects.into_parts();
            wakes.merge(task_wakes);
            let mut request_sequence = None;
            if newly_cancelled {
                if let Some(validation_result) =
                    self.live_task_protocol_violation_in(tasks, task_id, TaskEvent::RequestCancel)
                {
                    wakes.push_cancel_protocol_violation(
                        "sibling task cancellation",
                        format!("{validation_result:?}"),
                    );
                }
                // Logical time reads the table that owns the record (the
                // embedded read silently lost logical time for shard-A
                // tasks — the S3a divergence class).
                let holder_logical_time =
                    self.logical_time_from_table(tasks.resolve_ref(&self.tasks), task_id);
                let kept_reason = stronger_reason.as_ref().unwrap_or(reason);
                self.record_task_trace_event_with_logical_time(holder_logical_time, |seq| {
                    request_sequence = Some(seq);
                    TraceEvent::cancel_request(seq, now, task_id, region, kept_reason.clone())
                });
                self.record_lifecycle_event(
                    now,
                    crate::trace::LifecycleEventKind::TaskCancelRequested {
                        task: crate::trace::SlotIdentity::from_task(task_id),
                        region: crate::trace::SlotIdentity::from_region(region),
                        reason_kind: kept_reason.kind.into(),
                        cleanup_poll_quota: kept_budget.poll_quota,
                        cleanup_cost_quota: kept_budget.cost_quota,
                    },
                );
            }
            self.trace.finish_cancellation_publication(
                capture_start,
                request_sequence,
                captured_budget,
                unwitnessed_cx_cancel || (changed && !newly_cancelled),
            );
            if changed && publication.is_published() {
                tasks_to_cancel.push((task_id, kept_budget.priority));
            }
        }
        CancellationEffects::new(tasks_to_cancel, wakes)
    }

    /// Requests cancellation for a region and all its descendants.
    ///
    /// This implements the CANCEL-REQUEST transition from the formal semantics.
    /// Cancellation propagates down the region tree:
    /// - The target region's cancel_reason is set/strengthened
    /// - All descendant regions are marked with `ParentCancelled`
    /// - All tasks in affected regions are moved to `CancelRequested` state
    ///
    /// Returns a list of (TaskId, priority) pairs for tasks that should be
    /// moved to the cancel lane. The caller is responsible for updating the
    /// scheduler.
    ///
    /// The returned effect token covers auxiliary task-cancellation Wakers,
    /// task-cancel tracing, cancellation-request metrics, and cancellation
    /// protocol diagnostics. It is not a universal callback-free boundary:
    /// affected regions with no children or tasks are still advanced
    /// synchronously below, and that existing close/finalizer path may invoke
    /// finalizers, close waiters, heap payload destructors, tracing, and
    /// region-close metrics before this method returns.
    ///
    /// # Arguments
    /// * `region_id` - The region to cancel
    /// * `reason` - The reason for cancellation
    /// * `source_task` - The task that initiated cancellation, if known
    ///
    /// # Example
    /// ```ignore
    /// let effects = state.cancel_request(region, &CancelReason::timeout(), None);
    /// let (tasks_to_schedule, wakes) = effects.into_parts();
    /// for &(task_id, priority) in &tasks_to_schedule {
    ///     scheduler.move_to_cancel_lane(task_id, priority);
    /// }
    /// wakes.dispatch();
    /// ```
    #[allow(clippy::too_many_lines)]
    pub fn cancel_request(
        &mut self,
        region_id: RegionId,
        reason: &CancelReason,
        source_task: Option<TaskId>,
    ) -> CancellationEffects<Vec<(TaskId, u8)>> {
        self.cancel_request_with_shutdown_budget(region_id, reason, source_task, None)
    }

    fn cancel_request_with_shutdown_budget(
        &mut self,
        region_id: RegionId,
        reason: &CancelReason,
        source_task: Option<TaskId>,
        shutdown_budget: Option<Budget>,
    ) -> CancellationEffects<Vec<(TaskId, u8)>> {
        // E2 S4c-2c-iv (fork option C; closes br-asupersync-mnebts): on
        // sharded builds the task pass writes through shard A — the
        // embedded pass silently missed shard-A-resident tasks — and the
        // no-live-work advance resolves shard C. The walk's trace pushes
        // and validator acquisitions run while these guards are held;
        // both are runtime-internal leaf locks (no user callbacks — those
        // ride the returned effects), matching the settle-core posture.
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                let result = {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.cancel_request_in(
                        &mut AdmissionRegionTarget::Embedded,
                        &mut tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        region_id,
                        reason,
                        source_task,
                        shutdown_budget,
                    )
                };
                self.dispatch_lifecycle_effects(deferred);
                result
            }
            None => self.cancel_request_in(
                &mut AdmissionRegionTarget::Embedded,
                &mut AdmissionTaskTarget::Embedded,
                &mut CompletionObligationTarget::Embedded,
                &mut LifecycleEffectsSink::Inline,
                region_id,
                reason,
                source_task,
                shutdown_budget,
            ),
        }
    }

    /// Core of [`Self::cancel_request`] against explicit table targets
    /// (E2 S4c-2c-ii, br-asupersync-m9wsza; also the seam for the
    /// br-asupersync-mnebts fix — the embedded task pass silently skipped
    /// shard-A-resident tasks on sharded builds).
    ///
    /// CAUTION (sharded shape): the walk emits trace events and acquires the
    /// validator mutex per region/task, and the no-live-work arm advances
    /// region state synchronously (finalizers, close waiters). A guard-held
    /// caller must NOT route through here as-is; the sharded wrapper design
    /// (S4c-2c-iv) decides between unified-window execution and an
    /// effects-split restructure before any External target reaches this
    /// walk. Threading the targets now keeps that flip a wrapper-side
    /// change.
    #[allow(clippy::too_many_lines)]
    fn cancel_request_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &mut AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        sink: &mut LifecycleEffectsSink<'_>,
        region_id: RegionId,
        reason: &CancelReason,
        source_task: Option<TaskId>,
        shutdown_budget: Option<Budget>,
    ) -> CancellationEffects<Vec<(TaskId, u8)>> {
        // Use a modest initial capacity instead of scanning the entire task
        // arena for live_task_count(). The Vec will grow if needed, but avoids
        // the O(arena_capacity) scan just for a size hint.
        let mut tasks_to_cancel = Vec::with_capacity(32);
        let mut wakes = CancelWakeEffects::empty();
        let _ = source_task;
        // Cancellation already carries its logical request time. Reusing that
        // closed value avoids invoking an arbitrary TimeSource callback while
        // callers hold the outer RuntimeState lock.
        let now = reason.timestamp;

        // Collect all regions to cancel (target + descendants) with depth information
        let mut regions_to_cancel =
            self.collect_region_and_descendants_with_depth(regions, region_id);

        // Sort by depth (ascending) to ensure parents are processed before children.
        // This is required for building proper cause chains.
        regions_to_cancel.sort_by_key(|node| node.depth);

        // Keep cleanup urgency separate from the diagnostic cause chain: a
        // descendant's ParentCancelled reason (or a truncated chain) must not
        // relax the budget of the cancellation that reached its parent.
        let mut region_reasons: HashMap<RegionId, (CancelReason, Budget)> =
            HashMap::with_capacity(regions_to_cancel.len());
        // This shutdown-budget map needs no allocation when no region has an
        // explicit ceiling. Still visit every descendant to retain its own
        // ceiling, including Some(Budget::INFINITE).
        let mut shutdown_budgets: HashMap<RegionId, Budget> = HashMap::new();
        let mut tightened_finalizers = HashSet::new();
        // A race cancels a branch through the branch's private region. The
        // branches of a race nested in it lie below that region, joined to it
        // by race-branch regions only, and get the reason itself: a caller
        // cannot see these regions, and the nested race's own cancellation
        // carries the same reason (br-asupersync-inleqi). Empty, without an
        // allocation, unless the target is a race branch.
        let mut nested_race_branches: HashSet<RegionId> = HashSet::new();

        // First pass: mark regions with cancellation reason and transition to Closing
        for node in &regions_to_cancel {
            let rid = node.id;

            // Parents precede descendants. Preserve an existing ceiling even
            // when this is a later ordinary Close/cancel command, and never
            // recompute an absolute deadline relative to the new request.
            let inherited = if rid == region_id {
                shutdown_budget
            } else {
                node.parent
                    .and_then(|parent| shutdown_budgets.get(&parent).copied())
            };
            if let Some(region) = regions.resolve_ref(&self.regions).get(rid.arena_index()) {
                if let Some(budget) = inherited
                    && region.tighten_shutdown_budget(budget)
                {
                    tightened_finalizers.insert(rid);
                }
                if let Some(budget) = region.shutdown_budget() {
                    shutdown_budgets.insert(rid, budget);
                }
                if region.is_race_branch()
                    && (rid == region_id
                        || node
                            .parent
                            .is_some_and(|parent| nested_race_branches.contains(&parent)))
                {
                    nested_race_branches.insert(rid);
                }
            }

            // Build the cancel reason with proper cause chain:
            // - Root region gets the original reason
            // - So do the branches of a race nested in a cancelled race branch
            // - Descendants get ParentCancelled chained to their parent's reason
            let region_reason = if rid == region_id || nested_race_branches.contains(&rid) {
                reason.clone()
            } else if let Some(parent_id) = node.parent {
                // Look up parent's reason from the map. Regions are
                // processed depth-ascending, so the parent's reason MUST
                // be in the map by the time we reach this child.
                //
                // br-asupersync-tnk8ny: If it's absent, that signals an
                // invariant break in the traversal — the previous
                // implementation silently fell back to `reason.clone()`
                // (the ROOT target's reason), which papered over the
                // bookkeeping bug AND poisoned the cause chain by
                // stamping the root reason as if it were the immediate
                // parent's. Now we synthesize a self-rooted ParentCancelled
                // diagnostic sentinel
                // (no `with_cause_limited` chain) so cause-chain
                // consumers see "depth>0 region with empty parent cause"
                // — a clear signal that something is wrong, instead of
                // a misleading "looks like the root" chain.
                let parent_reason = match region_reasons.get(&parent_id) {
                    Some((r, _)) => r.clone(),
                    None => {
                        // br-asupersync-u5jdvw: the tnk8ny error!-level
                        // diagnostic was lost when the 118ayd lock
                        // isolation removed tracing under the state lock.
                        // Re-emit it through the deferred cancel-observer
                        // path: this rides `wakes` and logs at error level
                        // AFTER the lock is released, so the operator
                        // signal is restored without reintroducing
                        // under-lock tracing.
                        wakes.push_cancel_protocol_violation(
                            "cancel-region-subtree parent-reason lookup",
                            format!(
                                "INVARIANT VIOLATION: parent region's cancel \
                                 reason missing from the traversal map \
                                 (child={rid:?}, parent={parent_id:?}, \
                                 root_target={region_id:?}); synthesizing a \
                                 self-rooted ParentCancelled sentinel"
                            ),
                        );
                        // Self-rooted sentinel: ParentCancelled stamped
                        // at the missing parent's region so post-mortem
                        // inspection can find the chain break. Do NOT
                        // chain the root target reason here — that would
                        // restore the very bug we're fixing.
                        CancelReason::with_origin(CancelKind::ParentCancelled, parent_id, now)
                    }
                };

                CancelReason::parent_cancelled()
                    .with_region(parent_id)
                    .with_timestamp(reason.timestamp)
                    .with_cause_limited(parent_reason, &self.cancel_attribution)
            } else {
                // Fallback: no parent but not root (shouldn't happen)
                CancelReason::parent_cancelled()
                    .with_timestamp(reason.timestamp)
                    .with_cause_limited(reason.clone(), &self.cancel_attribution)
            };

            // Meet the immediate reason's budget with its parent's effective
            // budget before the next generation truncates diagnostic causes.
            // Explicit shutdown ceilings are still applied independently below.
            let cleanup_budget = region_reason.cleanup_budget();
            let cleanup_budget = node
                .parent
                .and_then(|parent| region_reasons.get(&parent))
                .map_or(cleanup_budget, |(_, inherited)| {
                    cleanup_budget.combine_untraced(*inherited)
                });
            region_reasons.insert(rid, (region_reason.clone(), cleanup_budget));
            let region_cancel_kind = region_reason.kind;

            // A request can come after its region has closed or is gone. That
            // cancels nothing, so the trace does not say that it did. The
            // metric below counts requests, and counts this one as well.
            let region_cancel_observed = regions
                .resolve_ref(&self.regions)
                .get(rid.arena_index())
                .is_some_and(|region| region.state() != crate::record::region::RegionState::Closed);
            if region_cancel_observed {
                self.record_trace_event(|seq| {
                    TraceEvent::region_cancelled(seq, now, rid, region_reason.clone())
                });
            }

            let mut drain_stamp = None;
            let mut close_transition = None;
            let mut principal_cx = None;
            if let Some(region) = regions
                .resolve_mut(&mut self.regions)
                .get_mut(rid.arena_index())
            {
                if region_cancel_observed {
                    region.await_cancel_batches(wakes.batch_gates());
                    drain_stamp = Some(region.cancel_report_stamp());
                    principal_cx = region.principal_cx();
                }
                // Use the properly chained reason.
                // Try to transition to Closing with the reason.
                // If already Closing/Draining/etc., strengthen the reason instead.
                let old_state = region.state();
                // `cancel_request` is commonly called beneath the outer
                // RuntimeState lock. Use the subscriber-free transition here;
                // the runtime TraceBuffer event below remains authoritative.
                // The external Closing subscriber event/span update is omitted:
                // deferring just that transition could publish after a later
                // Draining/Closed event and rewind observer state. Task/metrics
                // cancellation observers still travel in `wakes` for dispatch.
                if region.begin_close_without_subscriber(Some(region_reason.clone())) {
                    let new_state = region.state();
                    close_transition = Some((region.parent, old_state, new_state));
                } else if region.state() != crate::record::region::RegionState::Closed {
                    region.strengthen_cancel_reason(region_reason.clone());
                }
            }
            if let Some(inner) = principal_cx {
                let principal_wakes = {
                    let mut guard = inner.write();
                    let newly_requested = !guard.is_cancel_requested();
                    guard.set_cancel_requested(true);
                    let reason_changed = if let Some(existing) = guard.cancel_reason.as_mut() {
                        existing.strengthen(&region_reason)
                    } else {
                        guard.cancel_reason = Some(region_reason);
                        true
                    };
                    if newly_requested || reason_changed || guard.cancel_wakers_pending {
                        let snapshot = guard.cancel_waker_snapshot();
                        guard.cancel_wakers_pending = false;
                        snapshot
                    } else {
                        smallvec::SmallVec::new()
                    }
                };
                if !principal_wakes.is_empty() {
                    wakes.merge(CancelWakeEffects::new(principal_wakes));
                }
            }
            if region_cancel_observed {
                self.record_lifecycle_event(
                    now,
                    crate::trace::LifecycleEventKind::RegionCancelRequested {
                        region: crate::trace::SlotIdentity::from_region(rid),
                        reason_kind: region_cancel_kind.into(),
                    },
                );
            }
            if let Some((region_parent, old_state, new_state)) = close_transition {
                self.record_trace_event(|seq| {
                    TraceEvent::new(
                        seq,
                        now,
                        TraceEventKind::RegionCloseBegin,
                        TraceData::Region {
                            region: rid,
                            parent: node.parent,
                        },
                    )
                });
                self.record_lifecycle_event(
                    now,
                    crate::trace::LifecycleEventKind::RegionStateChanged {
                        region: crate::trace::SlotIdentity::from_region(rid),
                        parent: region_parent.map(crate::trace::SlotIdentity::from_region),
                        from: old_state.into(),
                        to: new_state.into(),
                        cause: crate::trace::RegionTransitionCause::CancelRequest,
                    },
                );
            }
            // The drain stamp reads the clock when the report is dispatched,
            // not here under the state lock (br-asupersync-x9mmxl).
            wakes.push_region_cancellation_metric(
                Arc::clone(&self.metrics),
                rid,
                region_cancel_kind,
                drain_stamp.map(|stamp| CancelReportStamp {
                    stamp,
                    timer: self.timer_driver.clone(),
                    fallback_now: self.now,
                }),
            );
        }

        // Second pass: mark tasks for cancellation.
        // Reuse a single buffer across iterations to avoid per-region allocation.
        let mut task_id_buf = Vec::new();
        for node in &regions_to_cancel {
            let rid = node.id;
            // Need to get tasks list first to avoid borrow conflict
            task_id_buf.clear();
            if let Some(region) = regions.resolve_ref(&self.regions).get(rid.arena_index()) {
                region.copy_task_ids_into(&mut task_id_buf);
            }

            // Attribution remains local; cleanup urgency carries every parent.
            let (task_reason, cleanup_budget) = region_reasons
                .get(&rid)
                .cloned()
                .unwrap_or_else(|| (reason.clone(), reason.cleanup_budget()));

            for &task_id in &task_id_buf {
                let capture_start = self.trace.begin_cancellation_publication(task_id);
                let Some((
                    effects,
                    stronger_reason,
                    kept_budget,
                    task_live,
                    captured_budget,
                    unwitnessed_cx_cancel,
                )) = tasks.resolve(&mut self.tasks).update_task(task_id, |task| {
                    let first_request = !task.state.is_terminal() && task.cancel_reason().is_none();
                    let capture_first_request = capture_start.is_some() && first_request;
                    let mut unwitnessed_cx_cancel = capture_first_request
                        && task.cx_inner.as_ref().is_some_and(|inner| {
                            let inner = inner.read();
                            inner.is_cancel_requested() || inner.cancel_reason.is_some()
                        });
                    let task_budget = shutdown_budgets
                        .get(&rid)
                        .copied()
                        .map_or(cleanup_budget, |ceiling| {
                            cleanup_budget.combine_untraced(ceiling)
                        });
                    let effects = task.request_cancel_with_budget_and_publication(
                        task_reason.clone(),
                        task_budget,
                    );
                    // As for a cancelled sibling: what the record kept.
                    let stronger_reason = task
                        .cancel_reason()
                        .filter(|kept| first_request && *kept != &task_reason)
                        .cloned();
                    let kept_budget = task.cleanup_budget().unwrap_or(task_budget);
                    unwitnessed_cx_cancel |= capture_first_request && stronger_reason.is_some();
                    let captured_budget = capture_start.and_then(|_| task.cleanup_budget());
                    (
                        effects,
                        stronger_reason,
                        kept_budget,
                        !task.state.is_terminal(),
                        captured_budget,
                        unwitnessed_cx_cancel,
                    )
                })
                else {
                    self.trace
                        .finish_cancellation_publication(capture_start, None, None, false);
                    continue;
                };
                let ((newly_cancelled, changed, publication), task_wakes) = effects.into_parts();
                wakes.merge(task_wakes);

                let mut request_sequence = None;
                if newly_cancelled {
                    if let Some(validation_result) = self.live_task_protocol_violation_in(
                        tasks,
                        task_id,
                        TaskEvent::RequestCancel,
                    ) {
                        wakes.push_cancel_protocol_violation(
                            "region task cancellation",
                            format!("{validation_result:?}"),
                        );
                    }
                    // Logical time reads the table that owns the record (the
                    // embedded read silently lost logical time for shard-A
                    // tasks — the S3a divergence class).
                    let holder_logical_time =
                        self.logical_time_from_table(tasks.resolve_ref(&self.tasks), task_id);
                    let kept_reason = stronger_reason.as_ref().unwrap_or(&task_reason);
                    self.record_task_trace_event_with_logical_time(holder_logical_time, |seq| {
                        request_sequence = Some(seq);
                        TraceEvent::cancel_request(seq, now, task_id, rid, kept_reason.clone())
                    });
                    self.record_lifecycle_event(
                        now,
                        crate::trace::LifecycleEventKind::TaskCancelRequested {
                            task: crate::trace::SlotIdentity::from_task(task_id),
                            region: crate::trace::SlotIdentity::from_region(rid),
                            reason_kind: kept_reason.kind.into(),
                            cleanup_poll_quota: kept_budget.poll_quota,
                            cleanup_cost_quota: kept_budget.cost_quota,
                        },
                    );
                }

                // An already-cancelled masked finalizer may have the same task
                // budget while its separate explicit wrapper ceiling just
                // activated. It still needs a real scheduler publication.
                let finalizer_tightened = tightened_finalizers.contains(&rid)
                    && task_live
                    && self.async_finalizer_tasks.contains_key(&task_id);
                self.trace.finish_cancellation_publication(
                    capture_start,
                    request_sequence,
                    captured_budget,
                    unwitnessed_cx_cancel || (changed && !newly_cancelled) || finalizer_tightened,
                );
                if (changed || finalizer_tightened) && publication.is_published() {
                    tasks_to_cancel.push((task_id, kept_budget.priority));
                }
            }
        }

        // Ensure regions with pending finalizers and no live work can advance into
        // Finalizing immediately so finalizers are scheduled without waiting for
        // task completion.
        for node in &regions_to_cancel {
            let no_live_work = {
                let Some(region) = regions
                    .resolve_ref(&self.regions)
                    .get(node.id.arena_index())
                else {
                    continue;
                };
                region.child_count() == 0 && region.task_count() == 0
            };
            if no_live_work {
                self.advance_region_state_in(regions, tasks, obligations, sink, node.id);
            }
        }

        CancellationEffects::new(tasks_to_cancel, wakes)
    }

    /// Collects a region and all its descendants (recursive).
    ///
    /// Returns a Vec containing the region and all nested child regions.
    fn collect_region_and_descendants_with_depth(
        &self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
    ) -> Vec<CancelRegionNode> {
        let mut result = Vec::new();
        let mut stack = Vec::new();
        let mut child_buf = Vec::new();
        stack.push((region_id, None, 0usize));

        while let Some((rid, parent, depth)) = stack.pop() {
            result.push(CancelRegionNode {
                id: rid,
                parent,
                depth,
            });

            if let Some(region) = regions.resolve_ref(&self.regions).get(rid.arena_index()) {
                child_buf.clear();
                region.copy_child_ids_into(&mut child_buf);
                for &child_id in &child_buf {
                    stack.push((child_id, Some(rid), depth + 1));
                }
            }
        }

        result
    }

    /// Checks if a region can transition to finalization.
    ///
    /// A region can finalize when all its tasks and child regions have completed.
    /// Returns `true` if the region has no live work remaining.
    #[must_use]
    pub fn can_region_finalize(&self, region_id: RegionId) -> bool {
        self.can_region_finalize_in(
            &AdmissionRegionTarget::Embedded,
            &AdmissionTaskTarget::Embedded,
            region_id,
        )
    }

    /// Core of [`Self::can_region_finalize`] against explicit table targets
    /// (E2 S4b, br-asupersync-m9wsza): the finalize gate is a Shard B read
    /// (region record plus children) AND a Shard A read (per-task terminal
    /// check), so sharded callers must resolve both from held guards —
    /// `ShardGuard::for_task_completed` holds B→A→C in canonical order.
    /// Despite the historical `Admission` prefix, both target enums are the
    /// general embedded|external table seams (spawn admission threaded them
    /// in S2; region advance reuses them here).
    fn can_region_finalize_in(
        &self,
        regions: &AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        region_id: RegionId,
    ) -> bool {
        let regions = regions.resolve_ref(&self.regions);
        let Some(region) = regions.get(region_id.arena_index()) else {
            return false;
        };

        // Check all tasks are terminal. An id absent from the resolved table
        // is not evidence of completion: sharded schedulers keep live records
        // in an external TaskTable and remove the id from the region only at
        // the cross-cutting completion boundary.
        let tasks = tasks.resolve_ref(&self.tasks);
        // Iterate in place: cloning the member list on every completion of a
        // closing region made draining N tasks O(N^2) in allocation and copy.
        let all_tasks_done = region
            .tasks_completed(&|task_id| tasks.task(task_id).is_some_and(|t| t.state.is_terminal()));

        // Check all child regions are closed. In place, like the tasks: a
        // cloned child list on every advance made draining N child regions
        // O(N^2) (br-asupersync-exeimj). A child's state is an atomic, so no
        // second region lock is taken under this one.
        let all_children_closed = region.children_closed(&|child_id| {
            regions
                .get(child_id.arena_index())
                .is_none_or(|r| r.state().is_terminal())
        });

        // Pending (not-yet-admitted) spawn requests are un-admitted children:
        // the drain phase must first admit-then-cancel or resolve them, so
        // the region cannot enter Finalizing while any credit is outstanding
        // (br-asupersync-dx-core-api-v2-u1z5hn.1.2).
        let no_pending_spawns = region.pending_spawn_count() == 0;

        all_tasks_done && all_children_closed && no_pending_spawns
    }

    /// Notifies that a task has completed.
    ///
    /// This checks if the owning region can advance its state.
    /// Returns owned waiter and observer effects. The caller must publish
    /// callback-free waiter/finalizer queue work, release any runtime-state
    /// lock, commit any execution guard, and only then dispatch the observer
    /// payload. Legacy foreign-waker callbacks may follow as a separate,
    /// uncontained boundary.
    ///
    /// br-asupersync-ndhjfj: the task's `waiters` are taken in a SINGLE
    /// `update_task` critical section as the very first operation. The
    /// previous structure read task properties in one immutable-borrow
    /// scope and then re-acquired a mutable borrow later to take the
    /// waiters; while Rust's `&mut self` exclusion makes runtime
    /// races impossible today, the multi-step pattern was fragile
    /// against future refactors that might split `task_completed` into
    /// re-entrant paths. Taking the waiters atomically with the
    /// existence check forecloses that hazard. The remaining
    /// validation, completion tracing, and cleanup operations read
    /// task properties (id, owner, state, created_at) that are NOT
    /// mutated by the waiter-take, so the ordering change is
    /// behaviour-preserving.
    pub fn task_completed(&mut self, task_id: TaskId) -> TaskCompletionEffects {
        self.task_completed_with_observers(task_id, None)
    }

    /// Native completion also defers any late mailbox ownership projection.
    /// Direct state-threaded callers retain the public method's inline policy.
    pub(crate) fn task_completed_with_obligation_observers(
        &mut self,
        task_id: TaskId,
        observers: &mut LifecycleObserverBatch,
    ) -> TaskCompletionEffects {
        let mut effects = if observers.completion.is_retired(task_id) {
            // A parent-region leak can unwind after the task record and owner
            // membership are gone. Do not repeat its outcome/watch resolution.
            TaskCompletionEffects::unknown(task_id, &self.task_completion_observer_panics)
        } else {
            // This precedes even the late ownership-post drain in the
            // common core: a drain's configured leak panic must not lose
            // waiters already detached from the record. Keep the task-table
            // mutation inside its incremental update seam.
            let _ = self.update_task(task_id, |task| {
                observers.completion.stage_task(task);
            });
            self.task_completed_with_observers(task_id, Some(&mut *observers))
        };
        observers.completion.restore_waiters(task_id, &mut effects);
        effects
    }

    fn task_completed_with_observers(
        &mut self,
        task_id: TaskId,
        mut obligation_observers: Option<&mut LifecycleObserverBatch>,
    ) -> TaskCompletionEffects {
        // br-asupersync-ndhjfj: atomic existence-check + waiter-take.
        // If the task was already removed (or never existed), return
        // an empty waiter set with the same early-return semantics
        // the prior implementation provided.
        let Some(waiters) = self.update_task(task_id, |task| std::mem::take(&mut task.waiters))
        else {
            return TaskCompletionEffects::unknown(task_id, &self.task_completion_observer_panics);
        };

        self.revoke_obligation_admission_before_completion(task_id, None);
        // Preserve legacy receipt timing and already-materialized terminal
        // timing. Accepted ownership must be materialized before the holder
        // disappears, including direct calls outside the native scheduler.
        if self
            .obligation_gateway
            .as_ref()
            .is_some_and(|gateway| gateway.mailbox().has_pending_ownership_projection())
        {
            if let Some(observers) = obligation_observers.as_deref_mut() {
                self.drain_obligation_posts_before_completion_deferred(None, observers);
            } else {
                self.drain_obligation_posts_before_completion(None);
            }
        }

        let waiter_count = waiters.len().saturating_add(
            obligation_observers
                .as_deref()
                .map_or(0, |observers| observers.completion.waiters.len()),
        );
        let (owner, completion, close_outcome, observer, retired_cancel_wakers) = {
            let Some(task) = self.task(task_id) else {
                // Defensive: if the task vanished between the
                // update_task above and here, return the waiters we
                // already took rather than dropping them.
                return TaskCompletionEffects {
                    waiters,
                    observer: TaskCompletionObserver::unknown(
                        task_id,
                        &self.task_completion_observer_panics,
                    ),
                    retired_cancel_wakers: TaskCompletionRetirements::empty(),
                };
            };

            let task_event = match &task.state {
                crate::record::task::TaskState::Completed(Outcome::Cancelled(_)) => {
                    TaskEvent::DrainComplete
                }
                crate::record::task::TaskState::Completed(Outcome::Panicked(payload)) => {
                    TaskEvent::Panic {
                        message: payload.message().to_string(),
                    }
                }
                _ => TaskEvent::Complete,
            };
            let protocol_violation = self.live_task_protocol_violation(task_id, task_event);
            let mut retirement_barrier = None;
            let mut retired_cancel_wakers = if let Some(inner) = task.cx_inner.as_ref() {
                // br-asupersync-xgujaf — single write-lock; the previous
                // read-then-write split had a TOCTOU window where a concurrent
                // canceller could install a fresh waker between the read drop
                // and write acquire, and we'd silently clear it without ever
                // waking. Task completion is per-task (not a hot path), so the
                // saved write-lock acquisition was not worth the correctness
                // hazard. `take()` is idempotent on None (no allocation, no
                // wake) and keeps the cleared Waker alive only briefly inside
                // the guard scope.
                TaskCompletionRetirements::new({
                    let mut guard = inner.write();
                    retirement_barrier.clone_from(&guard.retirement_barrier);
                    guard.take_cancel_wakers()
                })
            } else {
                TaskCompletionRetirements::empty()
            };
            if let Some(observers) = obligation_observers.as_deref_mut() {
                observers
                    .completion
                    .stage_cancel_targets(&mut retired_cancel_wakers);
                observers
                    .completion
                    .stage_retirement_barrier(retirement_barrier);
            }

            let mut observer = self.prepare_task_completion_observer(task, waiter_count);
            if let Some(violation) = protocol_violation {
                observer
                    .lifecycle
                    .push(LifecycleObserverEffect::ProtocolViolation(
                        "task completion",
                        violation,
                    ));
            }
            let close_outcome = match &task.state {
                crate::record::task::TaskState::Completed(outcome) => Some(outcome.clone()),
                _ => None,
            };
            let owner = task.owner;
            let completion = TaskCompletionKind::from_state(&task.state);
            (
                owner,
                completion,
                close_outcome,
                observer,
                retired_cancel_wakers,
            )
        };
        // br-asupersync-ndhjfj: `waiters` was already taken atomically
        // at the top of the function under `update_task`. The previous
        // separate `task_mut` re-acquisition has been removed.
        let (close_wakes, completion_progress) = match obligation_observers {
            Some(observers) => (
                Some(&mut observers.region_close_wakes),
                Some(&mut observers.completion),
            ),
            None => (None, None),
        };
        self.finish_task_completion(
            task_id,
            owner,
            completion,
            close_outcome,
            waiters,
            observer,
            retired_cancel_wakers,
            true,
            close_wakes,
            completion_progress,
        )
    }

    /// Completes cross-cutting runtime bookkeeping for a task record owned by
    /// an external scheduler shard.
    ///
    /// The caller removes the record from its [`TaskTable`] first and retains
    /// ownership until this method returns. That keeps the shard lock out of
    /// validator, metrics, region, obligation, and finalizer paths while still
    /// preserving the same completion semantics as [`Self::task_completed`].
    ///
    /// Runtime callers use
    /// [`Self::task_completed_from_external_record_resuming_with_observers`];
    /// this observer-free form remains for the state tests.
    #[cfg(test)]
    pub(crate) fn task_completed_from_external_record(
        &mut self,
        task: &mut TaskRecord,
    ) -> TaskCompletionEffects {
        self.task_completed_from_external_record_resuming(task, &mut false)
    }

    /// Detached-record completion whose caller retains progress across a
    /// configured leak panic. Protocol retirement precedes the obligation
    /// audit and must not run again when the same owned record resumes cleanup.
    #[cfg(test)]
    pub(crate) fn task_completed_from_external_record_resuming(
        &mut self,
        task: &mut TaskRecord,
        protocol_retired: &mut bool,
    ) -> TaskCompletionEffects {
        self.task_completed_from_external_record_with_close_wakes(
            task,
            protocol_retired,
            None,
            None,
        )
    }

    /// Native detached-record completion retains functional close Wakers on
    /// the same execution guard as mailbox observations, including unwind.
    pub(crate) fn task_completed_from_external_record_resuming_with_observers(
        &mut self,
        task: &mut TaskRecord,
        protocol_retired: &mut bool,
        observers: &mut LifecycleObserverBatch,
    ) -> TaskCompletionEffects {
        let task_id = task.id;
        let mut effects = if observers.completion.is_retired(task_id) {
            TaskCompletionEffects::unknown(task_id, &self.task_completion_observer_panics)
        } else {
            observers.completion.stage_task(task);
            self.task_completed_from_external_record_with_close_wakes(
                task,
                protocol_retired,
                Some(&mut observers.region_close_wakes),
                Some(&mut observers.completion),
            )
        };
        observers.completion.restore_waiters(task_id, &mut effects);
        effects
    }

    fn task_completed_from_external_record_with_close_wakes(
        &mut self,
        task: &mut TaskRecord,
        protocol_retired: &mut bool,
        close_wakes: Option<&mut Vec<crate::record::region::RegionCloseWakes>>,
        mut completion_progress: Option<&mut NativeCompletionProgress>,
    ) -> TaskCompletionEffects {
        let task_id = task.id;
        let waiters = std::mem::take(&mut task.waiters);
        let waiter_count = waiters.len().saturating_add(
            completion_progress
                .as_deref()
                .map_or(0, |progress| progress.waiters.len()),
        );
        let task_event = match &task.state {
            TaskState::Completed(Outcome::Cancelled(_)) => TaskEvent::DrainComplete,
            TaskState::Completed(Outcome::Panicked(payload)) => TaskEvent::Panic {
                message: payload.message().to_string(),
            },
            _ => TaskEvent::Complete,
        };
        let context = TaskContext {
            task_id,
            region_id: task.owner,
            spawned_at: task.created_at,
            validation_level: CancelValidationLevel::Basic,
        };
        // `cancel_epoch` survives terminal completion, including a panic that
        // wins after cancellation was requested. Terminal state alone would
        // lose that ordering witness for Completed(Panicked).
        let cancellation_materialized = task.cancel_epoch > 0;
        let mut lifecycle = Vec::new();
        if !*protocol_retired {
            // Validator mutation is callback-free and removes the generation
            // before diagnostic dispatch. Retain progress even if that later
            // diagnostic unwinds before the completion audit begins.
            *protocol_retired = true;
            self.validate_and_retire_external_task_protocol(
                task_id,
                task_event,
                &context,
                cancellation_materialized,
                &mut lifecycle,
            );
        }

        let mut retirement_barrier = None;
        let mut retired_cancel_wakers =
            task.cx_inner
                .as_ref()
                .map_or_else(TaskCompletionRetirements::empty, |inner| {
                    TaskCompletionRetirements::new({
                        let mut guard = inner.write();
                        retirement_barrier.clone_from(&guard.retirement_barrier);
                        guard.take_cancel_wakers()
                    })
                });
        if let Some(progress) = completion_progress.as_deref_mut() {
            progress.stage_cancel_targets(&mut retired_cancel_wakers);
            progress.stage_retirement_barrier(retirement_barrier);
        }
        let mut observer = self.prepare_task_completion_observer(task, waiter_count);
        observer.lifecycle = lifecycle;
        let close_outcome = match &task.state {
            TaskState::Completed(outcome) => Some(outcome.clone()),
            _ => None,
        };
        let owner = task.owner;
        let completion = TaskCompletionKind::from_state(&task.state);
        self.finish_task_completion(
            task_id,
            owner,
            completion,
            close_outcome,
            waiters,
            observer,
            retired_cancel_wakers,
            false,
            close_wakes,
            completion_progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_task_completion(
        &mut self,
        task_id: TaskId,
        owner: RegionId,
        completion: TaskCompletionKind,
        close_outcome: Option<Outcome<(), Error>>,
        waiters: SmallVec<[TaskId; 4]>,
        mut observer: TaskCompletionObserver,
        retired_cancel_wakers: TaskCompletionRetirements,
        remove_embedded_record: bool,
        close_wakes: Option<&mut Vec<crate::record::region::RegionCloseWakes>>,
        mut completion_progress: Option<&mut NativeCompletionProgress>,
    ) -> TaskCompletionEffects {
        // E1.2 subsystem 3b (br-asupersync-sched-hot-path-perf-bt4y5f.2.2):
        // the cross-cutting completion tail, decomposed into shard-phase
        // table ops in canonical shard order. C (leak audit) → B (finalizer
        // barrier) → C (orphan abort) → A (record retire) → B (region unlink
        // + advance, itself a B→A→C composite) → D (epoch telemetry).
        //
        // E2 S4c-2c-iv (br-asupersync-m9wsza, fork option C): on
        // `with_sharded_state` builds the obligation table lives in shard
        // C, so the C-phases run against the held C guard with every
        // deferred effect buffered; the guard drops before the buffered
        // validator/trace/metrics/debt payloads replay in push order.
        // Regions and the completing task's record resolve Embedded: region
        // records stay embedded this round by design, and the task record
        // was either detached from shard A before entry (external arm) or
        // still lives embedded (unified arm) — identical logical-time
        // observations either way.
        //
        // Monitors and links (kpmoy5.6.1) are resolved right after the leak
        // audit, while the outcome is still borrowed (resolve_task_watches).
        // Native callers installed one timestamp before taking the outer
        // state lock. Reuse it for watches and every recursive cleanup phase;
        // the clock may be user code. State-threaded callers keep inline time.
        if let Some(progress) = completion_progress.as_deref_mut() {
            // A configured leak panic can interrupt the later region walk.
            // Keep one sample on the native recovery carrier, so retrying
            // completion neither loses it nor publishes a duplicate.
            let sample = observer.deadline_completion.take();
            if progress.deadline_completion.is_none() {
                progress.deadline_completion = sample;
            }
        }
        let watch_now = (!self.task_watches.is_empty()).then(|| self.current_runtime_time());
        let watch_effects;
        let mut lifecycle = std::mem::take(&mut observer.lifecycle);
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                {
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut regions = AdmissionRegionTarget::Embedded;
                    let tasks = AdmissionTaskTarget::Embedded;
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    let mut effects = match close_wakes {
                        Some(close_wakes) => LifecycleEffectsSink::NativeBuffered {
                            buffer: &mut deferred,
                            close_wakes,
                        },
                        None => LifecycleEffectsSink::Buffered(&mut deferred),
                    };
                    self.audit_completion_obligation_leaks(
                        &mut regions,
                        &tasks,
                        &mut obligations,
                        &mut effects,
                        task_id,
                        owner,
                        completion,
                    );
                    let resolved_watch_effects = watch_now.and_then(|now| {
                        self.resolve_task_watches(task_id, close_outcome.as_ref(), now)
                    });
                    watch_effects = match completion_progress.as_deref_mut() {
                        Some(progress) => {
                            progress.stage_watch_effects(resolved_watch_effects);
                            None
                        }
                        None => resolved_watch_effects,
                    };
                    self.retire_completed_finalizer_barrier(
                        task_id,
                        owner,
                        close_outcome.as_ref(),
                        &mut effects,
                    );
                    self.abort_orphaned_obligations_for_holder(
                        &mut regions,
                        &tasks,
                        &mut obligations,
                        &mut effects,
                        task_id,
                    );
                    self.retire_completed_task_record(task_id, remove_embedded_record);
                    self.unlink_completed_task_from_region_in(
                        &mut regions,
                        &tasks,
                        &mut obligations,
                        &mut effects,
                        task_id,
                        owner,
                        close_outcome,
                        completion_progress.as_deref_mut(),
                    );
                }
                self.dispatch_lifecycle_effects_with_observers(deferred, Some(&mut lifecycle));
            }
            None => {
                let mut regions = AdmissionRegionTarget::Embedded;
                let tasks = AdmissionTaskTarget::Embedded;
                let mut obligations = CompletionObligationTarget::Embedded;
                let mut effects = match close_wakes {
                    Some(close_wakes) => LifecycleEffectsSink::NativeCompletion {
                        observers: &mut lifecycle,
                        close_wakes,
                    },
                    None => LifecycleEffectsSink::Completion(&mut lifecycle),
                };
                self.audit_completion_obligation_leaks(
                    &mut regions,
                    &tasks,
                    &mut obligations,
                    &mut effects,
                    task_id,
                    owner,
                    completion,
                );
                let resolved_watch_effects = watch_now.and_then(|now| {
                    self.resolve_task_watches(task_id, close_outcome.as_ref(), now)
                });
                watch_effects = match completion_progress.as_deref_mut() {
                    Some(progress) => {
                        progress.stage_watch_effects(resolved_watch_effects);
                        None
                    }
                    None => resolved_watch_effects,
                };
                self.retire_completed_finalizer_barrier(
                    task_id,
                    owner,
                    close_outcome.as_ref(),
                    &mut effects,
                );
                self.abort_orphaned_obligations_for_holder(
                    &mut regions,
                    &tasks,
                    &mut obligations,
                    &mut effects,
                    task_id,
                );
                self.retire_completed_task_record(task_id, remove_embedded_record);
                self.unlink_completed_task_from_region_in(
                    &mut regions,
                    &tasks,
                    &mut obligations,
                    &mut effects,
                    task_id,
                    owner,
                    close_outcome,
                    completion_progress,
                );
            }
        }

        observer.lifecycle = lifecycle;
        observer.attach_epoch_telemetry(self.take_epoch_telemetry());
        observer.attach_watch_effects(watch_effects);
        TaskCompletionEffects {
            waiters,
            observer,
            retired_cancel_wakers,
        }
    }

    /// Resolves what a finished task's monitors and links owe (kpmoy5.6.1):
    /// the effects ride the completion observer and are delivered after the
    /// lock is released. Called after the leak audit: under the Panic leak
    /// policy the audit unwinds, and the unwind guard's re-completion must
    /// still find the watches, or their DOWN is lost while the lab history
    /// records it (br-asupersync-909482). It takes no lock and reads no clock
    /// (`now` is sampled by the caller), so the sharded walk may call it under
    /// the shard-C guard.
    fn resolve_task_watches(
        &mut self,
        task_id: TaskId,
        outcome: Option<&Outcome<(), Error>>,
        now: Time,
    ) -> Option<crate::monitor::WatchEffects> {
        let gateway = self.spawn_gateway.clone();
        let effects = self
            .task_watches
            .on_task_completed(task_id, outcome, now, gateway);
        if let Some(effects) = effects.as_ref() {
            self.down_history.extend(effects.down_deliveries());
            if let Some(limit) = self.down_history_limit {
                while self.down_history.len() > limit {
                    self.down_history.pop_front();
                }
            }
        }
        effects
    }

    /// Completion phase (Shard C): audits obligations still held by a task
    /// that completed without cancellation and routes them through leak
    /// handling (which may escalate per policy).
    fn audit_completion_obligation_leaks(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        task_id: TaskId,
        owner: RegionId,
        completion: TaskCompletionKind,
    ) {
        if !matches!(completion, TaskCompletionKind::Cancelled) {
            let leaks = self.collect_obligation_leaks_for_holder(obligations, task_id);
            if !leaks.is_empty() {
                self.handle_obligation_leaks(
                    regions,
                    tasks,
                    obligations,
                    effects,
                    ObligationLeakError {
                        task_id: Some(task_id),
                        region_id: owner,
                        completion: Some(completion),
                        leaks,
                    },
                );
            }
        }
    }

    /// Completion phase (Shard B): clears the per-region async-finalizer
    /// barrier when the completed task was a tracked finalizer task, and
    /// records the finalizer run in region lifecycle history.
    fn retire_completed_finalizer_barrier(
        &mut self,
        task_id: TaskId,
        owner: RegionId,
        outcome: Option<&Outcome<(), Error>>,
        effects: &mut LifecycleEffectsSink<'_>,
    ) {
        if let Some(finalizer_id) = self.async_finalizer_tasks.remove(&task_id) {
            let logical = self
                .async_finalizer_outcomes
                .remove(&task_id)
                .and_then(|slot| slot.lock().take());
            let cleanup = match outcome {
                // A panic during actual task retirement outranks the already
                // observed callback result. Mere task cancellation after a
                // successfully retired masked callback does not undo cleanup.
                Some(Outcome::Panicked(payload)) => Outcome::Panicked(payload.clone()),
                _ => logical.or_else(|| outcome.cloned()).unwrap_or_else(|| {
                    Outcome::Cancelled(CancelReason::user(
                        "finalizer retired without terminal outcome",
                    ))
                }),
            };
            let finalizer_succeeded = matches!(cleanup, Outcome::Ok(()));
            if let Some(region) = self.regions.get(owner.arena_index()) {
                // Record the real scheduled finalizer terminal before retiring
                // its identity/barrier. Ordinary child outcomes stay separate.
                region.record_cleanup_receipt(cleanup);
            }
            let should_clear_barrier = self
                .active_async_finalizers
                .get(&owner)
                .is_some_and(|active_task| *active_task == task_id);

            // EDGE CASE VALIDATION: Async finalizer barrier consistency check
            // Ensures that barrier tracking is consistent with task tracking
            if should_clear_barrier {
                self.active_async_finalizers.remove(&owner);

                // EDGE CASE VALIDATION: Validate barrier was properly set
                // This catches cases where the barrier tracking might be corrupted
                debug_assert!(
                    self.regions
                        .get(owner.arena_index())
                        .is_some_and(|r| r.state()
                            == crate::record::region::RegionState::Finalizing
                            || r.state() == crate::record::region::RegionState::Closed),
                    "br-asupersync-mg70eb: async finalizer barrier cleared for region in invalid state \
                     (region={:?}, task_id={:?}, finalizer_id={})",
                    owner,
                    task_id,
                    finalizer_id
                );
            } else {
                // EDGE CASE VALIDATION: Detect barrier tracking inconsistencies
                // This catches cases where a finalizer task completes but wasn't tracked as active
                debug_assert!(
                    self.active_async_finalizers.get(&owner) != Some(&task_id),
                    "br-asupersync-mg70eb: async finalizer task completed but barrier tracking is inconsistent \
                     (region={:?}, completed_task={:?}, tracked_task={:?}, finalizer_id={})",
                    owner,
                    task_id,
                    self.active_async_finalizers.get(&owner),
                    finalizer_id
                );
            }

            // E2 S4c-2c-i (br-asupersync-m9wsza): Embedded until the
            // guard-held completion sibling threads this phase's targets.
            self.record_finalizer_run_with_lifecycle(
                &AdmissionRegionTarget::Embedded,
                owner,
                finalizer_id,
                Some(task_id),
                finalizer_succeeded,
                effects,
            );
        }
    }

    /// Completion phase (Shard C): aborts pending obligations still held by
    /// the completed task so orphaned obligations cannot block region close
    /// (deadlock). Uses the holder secondary index for
    /// O(obligations_per_task) instead of O(arena_capacity). An operation the
    /// kernel still runs stays: whoever watches it settles it.
    ///
    /// Each abort runs through the settle core with the caller's targets
    /// and sink (E2 S4c-2c-iii): a guard-held completion buffers every
    /// abort's validator/instrumentation payloads and its advance-walk
    /// payloads in exact interleaved order.
    fn abort_orphaned_obligations_for_holder(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        task_id: TaskId,
    ) {
        let orphaned = obligations
            .resolve_ref(&self.obligations)
            .sorted_pending_ids_for_holder(task_id);
        for ob_id in orphaned {
            if self.obligation_is_region_held(ob_id) {
                continue;
            }
            if !matches!(
                self.claim_obligation_resolution_in(
                    regions,
                    tasks,
                    obligations,
                    effects,
                    ob_id,
                    Some(task_id),
                    ObligationResolution::Abort(ObligationAbortReason::Cancel),
                ),
                Ok(Some(_))
            ) {
                continue;
            }
            let _ = self.abort_obligation_in(
                regions,
                tasks,
                obligations,
                effects,
                ob_id,
                ObligationAbortReason::Cancel,
            );
        }
    }

    /// Completion phase (Shard A): retires the embedded task record, or
    /// notes the external retirement for epoch tracking.
    ///
    /// Embedded tables still own their record here. External-shard callers
    /// already detached it before taking the RuntimeState lock; external
    /// completion atomically retired its validator state with the terminal
    /// transition before entering the common tail.
    fn retire_completed_task_record(&mut self, task_id: TaskId, remove_embedded_record: bool) {
        if remove_embedded_record {
            self.recycle_task(task_id);
        } else {
            self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
        }
    }

    /// Completion phase (Shard B): removes the completed task from its owner
    /// region, records the close outcome, and advances region state if
    /// possible (e.g. if this was the last task). Region advancement is
    /// itself a B→A→C composite.
    #[allow(clippy::too_many_arguments)]
    fn unlink_completed_task_from_region_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        task_id: TaskId,
        owner: RegionId,
        close_outcome: Option<Outcome<(), Error>>,
        completion_progress: Option<&mut NativeCompletionProgress>,
    ) {
        if let Some(region) = regions.resolve_ref(&self.regions).get(owner.arena_index()) {
            if let Some(outcome) = close_outcome {
                region.record_close_outcome(outcome);
            }
            region.remove_task(task_id);
        }
        if let Some(progress) = completion_progress {
            // The task can no longer be recovered from its dispatch table.
            // Retain that commit before a child/parent close can trigger the
            // configured fail-fast policy for a different leaked holder.
            progress.mark_retired(task_id, owner);
        }

        self.advance_region_state_in(regions, tasks, obligations, effects, owner);
    }

    // =========================================================================
    // Async Finalizer Scheduling
    // =========================================================================

    /// Identifies runtime-owned cleanup tasks without running user code.
    /// Both synchronous and asynchronous finalizers use this task boundary.
    #[must_use]
    pub(crate) fn is_finalizer_task(&self, task_id: TaskId) -> bool {
        self.async_finalizer_tasks.contains_key(&task_id)
    }

    /// Drains finalizers for regions that are ready to run them.
    ///
    /// Both sync and async finalizers cross the task-publication boundary. In
    /// particular, a sync finalizer must not run here: production callers hold
    /// the runtime-state mutex while invoking this method. Scheduling at most
    /// one finalizer task per region preserves the LIFO barrier while ensuring
    /// arbitrary user code is first polled after that mutex has been released.
    pub fn drain_ready_async_finalizers(
        &mut self,
    ) -> SmallVec<[(TaskId, u8, TaskSpawnEffects); 2]> {
        self.drain_ready_async_finalizers_in(
            &AdmissionRegionTarget::Embedded,
            &mut AdmissionTaskTarget::Embedded,
        )
    }

    /// Whether any region is currently in the finalizing set.
    ///
    /// Completion paths that would otherwise lock an external task table
    /// (Shard A) purely to offer it as the finalizer minting target use
    /// this to keep the common no-finalizer case free of that
    /// acquisition; [`Self::drain_ready_async_finalizers_in`] performs the
    /// same check internally, so the guard is an optimization, not a
    /// correctness requirement.
    #[inline]
    #[must_use]
    pub(crate) fn has_finalizing_regions(&self) -> bool {
        !self.finalizing_regions.is_empty()
    }

    /// Whether the embedded scheduler has finalizer work ready for admission.
    ///
    /// Finalizer callbacks become runnable only when the scheduler mints their
    /// cleanup tasks. An empty task queue therefore does not establish idleness
    /// while one of these callbacks is ready. A parked async or externally
    /// driven manual finalizer still owns its region's LIFO barrier and must not
    /// make the scheduler spin on the callbacks waiting behind it.
    #[must_use]
    pub(crate) fn has_ready_async_finalizers(&self) -> bool {
        self.finalizing_regions.iter().any(|&region_id| {
            self.region_finalizer_is_ready(&AdmissionRegionTarget::Embedded, region_id)
        })
    }

    fn region_finalizer_is_ready(
        &self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
    ) -> bool {
        !self.active_async_finalizers.contains_key(&region_id)
            && !self.active_manual_finalizers.contains_key(&region_id)
            && regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())
                .is_some_and(|region| !region.finalizers_empty())
    }

    /// Finalizer drain with explicit region- and task-table targets
    /// (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2 for the task
    /// side; br-asupersync-m9wsza / E2 S4c-2c-i for the region side).
    ///
    /// Scheduler callers that dispatch against an external sharded
    /// [`TaskTable`] must pass its already-locked guard (taken after the
    /// unified state lock, canonical B → A) so scheduled finalizer tasks
    /// mint into the table their workers resolve injected `TaskId`s
    /// against. On the sharded shape the `regions` target is the held
    /// shard-B guard, acquired before the shard-A guard (canonical order).
    /// Embedded callers pass both `Embedded` arms through
    /// [`Self::drain_ready_async_finalizers`]. The finalizer barrier maps
    /// (`active_async_finalizers`, `active_manual_finalizers`,
    /// `pending_finalizer_ids`) and `finalizing_regions` are unified
    /// residue until S5 and stay on `self`.
    pub(crate) fn drain_ready_async_finalizers_in(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        tasks: &mut AdmissionTaskTarget<'_>,
    ) -> SmallVec<[(TaskId, u8, TaskSpawnEffects); 2]> {
        if self.finalizing_regions.is_empty() {
            return SmallVec::new();
        }
        let mut scheduled = SmallVec::new();
        let mut regions_to_process = SmallVec::<[RegionId; 8]>::new();

        for &region_id in &self.finalizing_regions {
            if self.region_finalizer_is_ready(regions, region_id) {
                regions_to_process.push(region_id);
            }
        }

        for region_id in regions_to_process {
            let Some((finalizer_id, finalizer)) =
                self.take_next_finalizer_tracked(regions, region_id)
            else {
                continue;
            };
            let (is_async, future): (bool, BoxedAsyncFinalizer) = match finalizer {
                Finalizer::Sync(finalizer) => (false, Box::pin(async move { finalizer() })),
                Finalizer::Async(future) => (true, future),
            };
            let shutdown_budget = regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())
                .expect("tracked finalizer belongs to a live region")
                .shutdown_budget_handle();
            match self.spawn_finalizer_task_in(
                region_id,
                finalizer_id,
                is_async,
                future,
                shutdown_budget,
                tasks,
            ) {
                Ok((task_id, priority, spawn_effects)) => {
                    scheduled.push((task_id, priority, spawn_effects));
                }
                Err(future) => {
                    // Preserve the barrier when task admission fails so the
                    // region cannot close with cleanup silently dropped. A
                    // wrapped sync callback is intentionally requeued as an
                    // async finalizer: the wrapper is now its lock-free
                    // execution boundary.
                    if let Some(region) = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                    {
                        region.add_finalizer(Finalizer::Async(future));
                    }
                    self.pending_finalizer_ids
                        .entry(region_id)
                        .or_default()
                        .push(finalizer_id);
                }
            }
        }

        scheduled
    }

    /// Executes failed-start async finalizers without promoting them to tasks.
    ///
    /// `CompiledApp::start` is a legacy state-threaded bootstrap API: on a
    /// partial-start error it must synchronously retire the temporary region
    /// tree before returning, but it owns no scheduler lane or post-lock
    /// callback boundary. Creating a normal finalizer task here would either
    /// emit its spawn observer before executable publication or execute an
    /// observed task with no published lane. This narrow rollback path instead
    /// preserves finalizer LIFO/accounting while polling the raw finalizer once.
    /// A pending finalizer is fail-closed as cancelled, matching the old
    /// bootstrap behavior that force-completed its one-poll task immediately.
    pub(crate) fn drive_failed_start_async_finalizer_inline(
        &mut self,
        region_id: RegionId,
    ) -> bool {
        // E2 S4c-2c-i (br-asupersync-m9wsza): see register_sync_finalizer.
        let regions = AdmissionRegionTarget::Embedded;
        if regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
            .is_none_or(|region| region.state() != crate::record::region::RegionState::Finalizing)
        {
            return false;
        }
        if self.active_async_finalizers.contains_key(&region_id)
            || self.active_manual_finalizers.contains_key(&region_id)
        {
            return false;
        }
        let Some((finalizer_id, finalizer)) = self.run_sync_finalizers_tracked(&regions, region_id)
        else {
            return false;
        };
        let Finalizer::Async(future) = finalizer else {
            return false;
        };

        self.validate_live_region_protocol_transition_in(
            &regions,
            region_id,
            RegionEvent::FinalizerStarted,
            "failed-start inline async finalizer",
        );
        self.record_lifecycle_event(
            self.current_runtime_time(),
            crate::trace::LifecycleEventKind::FinalizerStarted {
                region: crate::trace::SlotIdentity::from_region(region_id),
                finalizer_id,
                task: None,
                is_async: true,
            },
        );

        let deadline = self
            .current_runtime_time()
            .saturating_add_nanos(FINALIZER_TIME_BUDGET_NANOS);
        let cleanup_task = next_bootstrap_task_id();
        let cleanup_budget = finalizer_budget().with_deadline(deadline);
        let cleanup_cx = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Failed-start rollback is synchronous and one-poll only. Give it
            // runtime time/trace context and deterministic rollback entropy,
            // but deliberately no
            // spawn gateway, pending-spawn counter, I/O driver, or blocking
            // pool: work admitted through any of those handles could outlive
            // this call or keep the closing subtree non-quiescent.
            let entropy_seed = DetEntropy::mix_seed(
                region_id
                    .as_u64()
                    .wrapping_add(finalizer_id.rotate_left(29)),
            );
            let entropy: Arc<dyn EntropySource> = Arc::new(DetEntropy::new(entropy_seed));
            // This inline rollback never admits a lab task. Its bootstrap
            // identity is process-global, not a replay-stable task component.
            let logical_clock = if self.task_causality {
                crate::trace::distributed::LogicalClockHandle::default()
            } else {
                self.build_runtime_logical_clock()
            };
            let cx = crate::cx::Cx::new_with_drivers_and_clock(
                region_id,
                cleanup_task,
                cleanup_budget,
                None,
                None,
                None,
                self.timer_driver_handle(),
                Some(entropy),
                logical_clock,
            )
            .with_runtime_obligation_context();
            cx.inner.write().budget_deadline_exempt = true;
            cx.set_trace_buffer(self.trace_handle());
            cx.set_loser_drain_history_handle(self.loser_drain_history_handle());
            cx
        })) {
            Ok(cx) => cx,
            Err(payload) => {
                let message = payload_to_string(&payload);
                std::mem::forget(payload);
                if let Err(payload) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(future)))
                {
                    std::mem::forget(payload);
                }
                if let Some(region) = regions
                    .resolve_ref(&self.regions)
                    .get(region_id.arena_index())
                {
                    region.record_cleanup_outcome(Outcome::Panicked(
                        crate::types::PanicPayload::new(message),
                    ));
                }
                self.record_finalizer_run(&regions, region_id, finalizer_id);
                return true;
            }
        };
        let current_guard = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::cx::Cx::set_current(Some(cleanup_cx.clone()))
        })) {
            Ok(guard) => guard,
            Err(payload) => {
                let message = payload_to_string(&payload);
                std::mem::forget(payload);
                if let Err(payload) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(future)))
                {
                    std::mem::forget(payload);
                }
                if let Err(payload) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(cleanup_cx)))
                {
                    std::mem::forget(payload);
                }
                if let Some(region) = regions
                    .resolve_ref(&self.regions)
                    .get(region_id.arena_index())
                {
                    region.record_cleanup_outcome(Outcome::Panicked(
                        crate::types::PanicPayload::new(message),
                    ));
                }
                self.record_finalizer_run(&regions, region_id, finalizer_id);
                return true;
            }
        };
        let mut masked = MaskedFinalizer::new(future, Arc::clone(&cleanup_cx.inner));
        let waker = std::task::Waker::noop();
        let mut poll_cx = std::task::Context::from_waker(waker);
        let poll_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::pin::Pin::new(&mut masked).poll(&mut poll_cx)
        }));
        let polled_outcome: Outcome<(), Error> = match poll_result {
            Ok(Poll::Ready(())) => Outcome::Ok(()),
            Ok(Poll::Pending) => Outcome::Cancelled(CancelReason::shutdown()),
            Err(payload) => {
                let message = payload_to_string(&payload);
                std::mem::forget(payload);
                Outcome::Panicked(crate::types::PanicPayload::new(message))
            }
        };
        let close_outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(masked);
        })) {
            Ok(()) => polled_outcome,
            Err(payload) => {
                let message = payload_to_string(&payload);
                std::mem::forget(payload);
                Outcome::Panicked(crate::types::PanicPayload::new(message))
            }
        };

        let retirements = TaskCompletionRetirements::new({
            let mut inner = cleanup_cx.inner.write();
            inner.take_cancel_wakers()
        });
        // This state-threaded rollback path has no post-lock RawWaker
        // retirement boundary. Abandon only those detached wake targets; the
        // restricted cleanup Cx itself owns exclusively runtime-internal
        // handles and can be retired here without retaining a mailbox/driver
        // graph per failed start.
        drop(retirements);
        let close_outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(current_guard);
        })) {
            Ok(()) => close_outcome,
            Err(payload) => {
                let message = payload_to_string(&payload);
                std::mem::forget(payload);
                Outcome::Panicked(crate::types::PanicPayload::new(message))
            }
        };
        let close_outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(cleanup_cx);
        })) {
            Ok(()) => close_outcome,
            Err(payload) => {
                let message = payload_to_string(&payload);
                std::mem::forget(payload);
                Outcome::Panicked(crate::types::PanicPayload::new(message))
            }
        };

        if let Some(region) = regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
        {
            region.record_cleanup_outcome(close_outcome);
        }
        self.record_finalizer_run(&regions, region_id, finalizer_id);
        true
    }

    /// Spawns one async-finalizer task, minting into the caller's task-table
    /// target (br-asupersync-sched-hot-path-perf-bt4y5f.2.2 / E1.2): the
    /// record, stored future, and wake-notify must live in the table the
    /// dispatching scheduler's workers actually consult, or the injected
    /// `TaskId` can never be resolved (external mode) — while the finalizer
    /// barrier maps and region protocol bookkeeping stay on `self`.
    pub(crate) fn configure_prepared_cleanup(
        &mut self,
        capacity: usize,
    ) -> Result<(), PreparedCleanupError> {
        if capacity == 0 || capacity > 65_536 {
            return Err(PreparedCleanupError::Disabled);
        }
        if !self.prepared_cleanup_tasks.is_empty() || self.has_prepared_cleanup_retirements() {
            return Err(PreparedCleanupError::ReservationsActive);
        }
        self.prepared_cleanup_tasks
            .try_reserve(capacity)
            .map_err(|_| PreparedCleanupError::StorageUnavailable)?;
        self.prepared_cleanup_retirements
            .try_reserve(capacity)
            .map_err(|_| PreparedCleanupError::StorageUnavailable)?;
        self.prepared_cleanup_limit = capacity;
        Ok(())
    }

    pub(crate) fn has_prepared_cleanup_retirements(&self) -> bool {
        self.outstanding_prepared_retirements
            .load(Ordering::Acquire)
            != 0
    }

    /// Whether cleanup storage is still queued, excluding a destructor already
    /// running outside the state lock.
    pub(crate) fn has_queued_prepared_cleanup_retirements(&self) -> bool {
        !self.prepared_cleanup_retirements.is_empty()
    }

    pub(crate) fn prepared_cleanup_retirement_ready_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.prepared_cleanup_retirement_ready)
    }

    /// Detaches one unused task reservation for post-lock destruction.
    /// This preserves the startup-reserved queue allocation. Callback ordering
    /// and close eligibility remain governed by the separate manual receipts.
    pub(crate) fn pop_prepared_cleanup_retirement(&mut self) -> Option<PreparedCleanupRetirement> {
        let retirement = self.prepared_cleanup_retirements.pop();
        self.prepared_cleanup_retirement_ready.store(
            self.has_queued_prepared_cleanup_retirements(),
            Ordering::Release,
        );
        retirement
    }

    pub(crate) fn take_prepared_cleanup_retirements(&mut self) -> Vec<PreparedCleanupRetirement> {
        self.prepared_cleanup_retirement_ready
            .store(false, Ordering::Release);
        if self.prepared_cleanup_retirements.is_empty() {
            return Vec::new();
        }
        std::mem::take(&mut self.prepared_cleanup_retirements)
    }

    pub(crate) fn take_stopped_prepared_cleanup(&mut self) -> impl FnOnce() + Send + 'static {
        let pending = std::mem::take(&mut self.prepared_cleanup_tasks);
        move || drop(pending)
    }

    pub(crate) fn recycle_prepared_cleanup_retirement_storage(
        &mut self,
        batch: &mut Vec<PreparedCleanupRetirement>,
    ) {
        assert!(batch.is_empty());
        // Reuse the startup allocation after a sequential drain. Concurrent
        // handoffs may have allocated another queue while this batch drained;
        // this is capacity reuse, not an allocation-free activation guarantee.
        if self.prepared_cleanup_retirements.is_empty()
            && self.prepared_cleanup_retirements.capacity() < batch.capacity()
        {
            std::mem::swap(&mut self.prepared_cleanup_retirements, batch);
        }
    }

    /// Build real task/Cx/channel storage while startup allocation is permitted.
    /// Failure before publication returns the original future to its caller.
    /// Box/Arc allocation still follows the process allocator's OOM policy.
    pub(crate) fn prepare_async_cleanup_in<F>(
        &mut self,
        region: RegionId,
        future: F,
        tasks: &mut AdmissionTaskTarget<'_>,
        table_owner: Option<Arc<crate::sync::ContendedMutex<TaskTable>>>,
    ) -> Result<(), (PreparedCleanupError, F)>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.prepared_cleanup_limit == 0 {
            return Err((PreparedCleanupError::Disabled, future));
        }
        if self.prepared_cleanup_tasks.len().saturating_add(
            self.outstanding_prepared_retirements
                .load(Ordering::Acquire),
        ) >= self.prepared_cleanup_limit
        {
            return Err((PreparedCleanupError::AtCapacity, future));
        }
        if !self
            .regions
            .get(region.arena_index())
            .is_some_and(|r| r.state() == RegionState::Open)
        {
            return Err((PreparedCleanupError::RegionUnavailable, future));
        }
        let cx = self.create_system_cx();
        let infrastructure = match self.create_task_infrastructure_mode_in::<()>(
            &cx,
            region,
            finalizer_budget(),
            true,
            tasks,
            &AdmissionRegionTarget::Embedded,
            false,
        ) {
            Ok(value) => value,
            Err(error) => return Err((PreparedCleanupError::TaskAdmission(error), future)),
        };
        let task = infrastructure.0;
        assert!(tasks.resolve(&mut self.tasks).make_cleanup_dormant(task));
        // No task is published to a scheduler and no live task remains here.
        // Existing finalizer registration retains callback/LIFO/debt ownership.
        let id = self.next_finalizer_id;
        assert!(self.register_async_finalizer(region, future));
        assert!(
            self.prepared_cleanup_tasks
                .insert(
                    id,
                    PreparedCleanupTask {
                        infrastructure,
                        table: table_owner
                    }
                )
                .is_none()
        );
        Ok(())
    }

    fn spawn_finalizer_task_in(
        &mut self,
        region_id: RegionId,
        finalizer_id: u64,
        is_async: bool,
        future: BoxedAsyncFinalizer,
        shutdown_budget: crate::record::finalizer::ShutdownBudget,
        tasks: &mut AdmissionTaskTarget<'_>,
    ) -> Result<(TaskId, u8, TaskSpawnEffects), BoxedAsyncFinalizer> {
        // EDGE CASE VALIDATION: Check async finalizer barrier consistency before spawning
        // This prevents concurrent async finalizers from the same region, which violates LIFO ordering
        debug_assert!(
            !self.active_async_finalizers.contains_key(&region_id),
            "br-asupersync-mg70eb: async finalizer barrier violation - region already has active async finalizer \
             (region={:?})",
            region_id
        );
        debug_assert!(
            !self.active_manual_finalizers.contains_key(&region_id),
            "async finalizer scheduled while an external driver owns the region barrier \
             (region={region_id:?})"
        );

        let deadline = self
            .current_runtime_time()
            .saturating_add_nanos(FINALIZER_TIME_BUDGET_NANOS);
        let budget = finalizer_budget().with_deadline(deadline);

        // EDGE CASE VALIDATION: Validate budget parameters are sane
        // This catches invalid time computations that could cause finalizers to run forever
        debug_assert!(
            budget.deadline.is_some(),
            "br-asupersync-mg70eb: finalizer budget must have deadline to prevent unbounded execution \
             (region={:?}, finalizer_id={})",
            region_id,
            finalizer_id
        );
        debug_assert!(
            budget.poll_quota > 0,
            "br-asupersync-mg70eb: finalizer budget must have non-zero poll quota \
             (region={:?}, finalizer_id={}, poll_quota={})",
            region_id,
            finalizer_id,
            budget.poll_quota
        );

        let infrastructure = if let Some(prepared) =
            self.prepared_cleanup_tasks.remove(&finalizer_id)
        {
            let task = prepared.infrastructure.0;
            let region = self
                .regions
                .get(region_id.arena_index())
                .expect("finalizing region");
            if region.add_cleanup_task(task).is_err() {
                self.prepared_cleanup_tasks.insert(finalizer_id, prepared);
                return Err(future);
            }
            assert!(
                tasks.resolve(&mut self.tasks).activate_cleanup(task),
                "prepared task generation must remain reserved"
            );
            tasks.resolve(&mut self.tasks).update_task(task, |record| {
                record.deadline = budget.deadline;
                record.polls_remaining = budget.poll_quota;
            });
            {
                let mut inner = prepared.infrastructure.2.inner.write();
                inner.budget = budget;
                inner.budget_baseline = budget;
            }
            let now = self.current_runtime_time();
            tasks
                .resolve(&mut self.tasks)
                .update_task(task, |record| record.created_at = now);
            if self.cancel_protocol_tracking {
                self.cancel_protocol_validator
                    .lock()
                    .register_task(task, region_id);
            }
            let context = TaskContext {
                task_id: task,
                region_id,
                spawned_at: now,
                validation_level: CancelValidationLevel::Basic,
            };
            let transition =
                self.validate_task_protocol_transition(task, TaskEvent::Start, &context);
            if matches!(
                transition,
                TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
            ) {
                log_cancel_protocol_violation("prepared cleanup activation", &transition);
            }
            let logical_time = self.logical_time_from_table(tasks.resolve_ref(&self.tasks), task);
            self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::TaskTable);
            let mut infrastructure = prepared.infrastructure;
            infrastructure.4 = self.prepare_task_spawn_effects_with_logical_time_and_role(
                task,
                region_id,
                budget,
                TaskSpawnSource::Direct,
                now,
                logical_time,
                true,
            );
            infrastructure
        } else {
            let system_cx = self.create_system_cx();
            let Ok(infrastructure) = self.create_task_infrastructure_in::<()>(
                &system_cx,
                region_id,
                budget,
                true,
                tasks,
                &AdmissionRegionTarget::Embedded,
            ) else {
                // EDGE CASE VALIDATION: Log task creation failure for debugging
                // This helps identify resource exhaustion scenarios that could block finalizer execution
                debug!(
                    region_id = ?region_id,
                    finalizer_id = finalizer_id,
                    "br-asupersync-mg70eb: failed to create async finalizer task - returning future for requeueing"
                );
                return Err(future);
            };
            infrastructure
        };
        let (task_id, _handle, cx, result_tx, spawn_effects) = infrastructure;
        let cx_inner = Arc::clone(&cx.inner);
        let masked = MaskedFinalizer::new(future, cx_inner);
        // Keep task admission runnable under the legacy infrastructure budget;
        // the owned wrapper enforces even zero/expired explicit user ceilings
        // at the unlocked poll boundary, including later tightening.
        let bounded = crate::record::finalizer::BudgetedFinalizer::new(
            Box::pin(masked),
            shutdown_budget,
            self.timer_driver_handle(),
        );
        let terminal_outcome = Arc::new(crate::sync::pl::Mutex::new(None));
        let terminal_publication = Arc::clone(&terminal_outcome);

        let wrapped_future = async move {
            let outcome: Outcome<(), Error> = match (CatchUnwind { inner: bounded }).await {
                Ok(Outcome::Ok(())) => {
                    crate::runtime::task_handle::publish_terminal_result(result_tx, Ok(()));
                    Outcome::Ok(())
                }
                Ok(Outcome::Err(error)) => {
                    use crate::record::finalizer::FinalizerBudgetError;
                    let kind = match error {
                        FinalizerBudgetError::PollQuota { .. } => {
                            crate::error::ErrorKind::PollQuotaExhausted
                        }
                        FinalizerBudgetError::Deadline { .. } => {
                            crate::error::ErrorKind::DeadlineExceeded
                        }
                        FinalizerBudgetError::TimerUnavailable { .. } => {
                            crate::error::ErrorKind::InvalidStateTransition
                        }
                    };
                    // This infrastructure handle is not exposed. Its failure
                    // attribution accompanies the exact typed terminal error
                    // retained in the region's finalizer-only receipt.
                    crate::runtime::task_handle::publish_terminal_result(
                        result_tx,
                        Err(JoinError::Cancelled(CancelReason::user(
                            "finalizer shutdown budget exhausted",
                        ))),
                    );
                    Outcome::Err(
                        Error::new(kind)
                            .with_message(error.to_string())
                            .with_source(error),
                    )
                }
                Ok(Outcome::Cancelled(reason)) => {
                    crate::runtime::task_handle::publish_terminal_result(
                        result_tx,
                        Err(JoinError::Cancelled(reason.clone())),
                    );
                    Outcome::Cancelled(reason)
                }
                Ok(Outcome::Panicked(payload)) => {
                    crate::runtime::task_handle::publish_terminal_result(
                        result_tx,
                        Err(JoinError::Panicked(payload.clone())),
                    );
                    Outcome::Panicked(payload)
                }
                Err(payload) => {
                    let message = payload_to_string(&payload);
                    std::mem::forget(payload);
                    let panic_payload = crate::types::outcome::PanicPayload::new(message);
                    crate::runtime::task_handle::publish_terminal_result(
                        result_tx,
                        Err(JoinError::Panicked(panic_payload.clone())),
                    );
                    Outcome::Panicked(panic_payload)
                }
            };
            // BudgetedFinalizer has already retired its pinned callback and
            // timer. Completion bookkeeping reads this only after the real
            // task terminal, preserving later retirement panic precedence.
            *terminal_publication.lock() = Some(outcome.clone());
            outcome.map_err(|_| ())
        };

        tasks
            .resolve(&mut self.tasks)
            .store_spawned_task(task_id, StoredTask::new_with_id(wrapped_future, task_id));

        // Mark the task as notified since it will be immediately injected into
        // the ready queue by the caller (drain_ready_async_finalizers). The
        // record lives in whichever table admission minted it in.
        if let Some(record) = tasks.resolve_ref(&self.tasks).task(task_id) {
            record.wake_state.notify();
        }

        self.async_finalizer_tasks.insert(task_id, finalizer_id);
        self.async_finalizer_outcomes
            .insert(task_id, terminal_outcome);
        let previous = self.active_async_finalizers.insert(region_id, task_id);
        debug_assert!(
            previous.is_none(),
            "region {:?} already had an active async finalizer barrier: {:?}",
            region_id,
            previous
        );
        self.validate_live_region_protocol_transition(
            region_id,
            RegionEvent::FinalizerStarted,
            "async finalizer start",
        );
        self.record_lifecycle_event(
            self.current_runtime_time(),
            crate::trace::LifecycleEventKind::FinalizerStarted {
                region: crate::trace::SlotIdentity::from_region(region_id),
                finalizer_id,
                task: Some(crate::trace::SlotIdentity::from_task(task_id)),
                is_async,
            },
        );
        Ok((task_id, budget.priority, spawn_effects))
    }

    // =========================================================================
    // Finalizer Registration
    // =========================================================================

    /// Registers a synchronous finalizer for a region.
    ///
    /// Finalizers are stored in LIFO order and run when the region transitions
    /// to the Finalizing state, after all children have completed.
    ///
    /// # Arguments
    /// * `region_id` - The region to register the finalizer with
    /// * `f` - The synchronous cleanup function
    ///
    /// # Returns
    /// `true` if the finalizer was registered, `false` if the region doesn't exist
    /// or is not in a state that accepts finalizers.
    pub fn register_sync_finalizer<F>(&mut self, region_id: RegionId, f: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        // E2 S4c-2c-i (br-asupersync-m9wsza): region-record reads resolve
        // through the target; the flip slice replaces this local with
        // shard-table resolution.
        let regions = AdmissionRegionTarget::Embedded;
        let accepts_finalizers = regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
            .is_some_and(|region| !region.state().is_closing() && !region.state().is_terminal());
        if !accepts_finalizers {
            return false;
        }

        let finalizer_id = self.allocate_finalizer_id();
        {
            let Some(region) = regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())
            else {
                return false;
            };
            region.add_finalizer(Finalizer::Sync(Box::new(f)));
        }
        self.record_finalizer_registration(&regions, finalizer_id, region_id, false);

        // Track finalizer work in debt monitor
        let cancel_reason = CancelReason::user("sync_finalizer_registration");
        let work_id = self.debt_monitor.queue_work(
            crate::observability::WorkType::RegionCleanup,
            format!("sync_finalizer_{finalizer_id}_{region_id}"),
            5, // Medium priority for cleanup
            2, // Medium cost estimate
            &cancel_reason,
            CancelKind::Shutdown,
            Vec::new(),
        );
        self.finalizer_debt.work_ids.insert(finalizer_id, work_id);

        true
    }

    /// Registers an asynchronous finalizer for a region.
    ///
    /// Async finalizers run under a cancel mask to prevent interruption.
    /// They are driven to completion with a bounded budget.
    ///
    /// # Arguments
    /// * `region_id` - The region to register the finalizer with
    /// * `future` - The async cleanup future
    ///
    /// # Returns
    /// `true` if the finalizer was registered, `false` if the region doesn't exist
    /// or is not in a state that accepts finalizers.
    pub fn register_async_finalizer<F>(&mut self, region_id: RegionId, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // E2 S4c-2c-i (br-asupersync-m9wsza): see register_sync_finalizer.
        let regions = AdmissionRegionTarget::Embedded;
        let accepts_finalizers = regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
            .is_some_and(|region| !region.state().is_closing() && !region.state().is_terminal());
        if !accepts_finalizers {
            return false;
        }

        let finalizer_id = self.allocate_finalizer_id();
        {
            let Some(region) = regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())
            else {
                return false;
            };
            region.add_finalizer(Finalizer::Async(Box::pin(future)));
        }
        self.record_finalizer_registration(&regions, finalizer_id, region_id, true);

        // Track async finalizer work in debt monitor
        let cancel_reason = CancelReason::user("async_finalizer_registration");
        let work_id = self.debt_monitor.queue_work(
            crate::observability::WorkType::RegionCleanup,
            format!("async_finalizer_{finalizer_id}_{region_id}"),
            6, // Medium-high priority for async cleanup
            3, // Higher cost estimate for async work
            &cancel_reason,
            CancelKind::Shutdown,
            Vec::new(),
        );
        self.finalizer_debt.work_ids.insert(finalizer_id, work_id);

        true
    }

    fn allocate_finalizer_id(&mut self) -> u64 {
        let id = self.next_finalizer_id;
        self.next_finalizer_id = self
            .next_finalizer_id
            .checked_add(1)
            .expect("finalizer ID overflow");
        id
    }

    fn record_finalizer_registration(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        id: u64,
        region: RegionId,
        is_async: bool,
    ) {
        let now = self.current_runtime_time();
        self.validate_live_region_protocol_transition_in(
            regions,
            region,
            RegionEvent::FinalizerRegistered,
            "finalizer registration",
        );
        self.pending_finalizer_ids
            .entry(region)
            .or_default()
            .push(id);
        self.finalizer_history
            .push(FinalizerHistoryEvent::Registered {
                id,
                region,
                time: now,
            });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::FinalizerRegistered {
                region: crate::trace::SlotIdentity::from_region(region),
                finalizer_id: id,
                is_async,
            },
        );
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::RegionTable);
    }

    fn record_finalizer_run(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        region: RegionId,
        id: u64,
    ) {
        self.record_finalizer_run_with_lifecycle(
            regions,
            region,
            id,
            None,
            true,
            &mut LifecycleEffectsSink::Inline,
        );
    }

    fn record_finalizer_run_with_lifecycle(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        region: RegionId,
        id: u64,
        task: Option<TaskId>,
        succeeded: bool,
        effects: &mut LifecycleEffectsSink<'_>,
    ) {
        // Queue pop, async admission, and manual handoff are not completion:
        // the same receipt survives all of them until this terminal hook.
        // Remove pending accounting before any observation can unwind. A
        // scheduled finalizer's clock-dependent processing-rate sample follows
        // its deferred sink. The legacy sync/manual/bootstrap surfaces expose
        // no post-unlock observer boundary: they retire pending debt without
        // sampling a processing rate, rather than invoke a clock callback
        // while the caller may still own the runtime lock.
        if let Some(work_id) = self.finalizer_debt.work_ids.remove(&id)
            && let Some(work_type) = self.debt_monitor.remove_pending_work(work_id)
            && !matches!(effects, LifecycleEffectsSink::Inline)
        {
            self.emit_walk_observation(
                effects,
                LifecycleObserverEffect::FinalizerDebtCompleted {
                    monitor: Arc::clone(&self.debt_monitor),
                    work_type,
                },
            );
        }
        self.validate_live_region_protocol_transition_in(
            regions,
            region,
            RegionEvent::FinalizerCompleted,
            "finalizer completion",
        );
        let now = self.current_runtime_time();
        self.finalizer_history
            .push(FinalizerHistoryEvent::Ran { id, time: now });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::FinalizerCompleted {
                region: crate::trace::SlotIdentity::from_region(region),
                finalizer_id: id,
                task: task.map(crate::trace::SlotIdentity::from_task),
                succeeded,
            },
        );
    }

    /// Clears debt for finalizers destroyed after all runtime workers stop.
    /// External manual receipts still own their work until explicitly settled.
    /// Teardown is retirement, not successful execution, so it produces no
    /// finalizer-run history or processing-rate observation.
    pub(crate) fn retire_stopped_finalizer_debt(&mut self) {
        let manual = &self.active_manual_finalizers;
        let monitor = &self.debt_monitor;
        self.finalizer_debt.work_ids.retain(|id, work_id| {
            if manual.values().any(|active_id| active_id == id) {
                true
            } else {
                let _ = monitor.remove_pending_work(*work_id);
                false
            }
        });
    }

    fn record_finalizer_close(&mut self, region: RegionId) {
        debug_assert!(
            !self.active_manual_finalizers.contains_key(&region),
            "region closed with an unsettled manual finalizer receipt: {region:?}"
        );
        let now = self.current_runtime_time();
        self.pending_finalizer_ids.remove(&region);
        self.finalizer_history
            .push(FinalizerHistoryEvent::RegionClosed { region, time: now });
        if let Some(limit) = self.closed_region_history_limit {
            self.finalizer_history_closed_regions.push_back(region);
            if self.finalizer_history_closed_regions.len() > limit.saturating_mul(2) {
                self.forget_oldest_closed_region_history(limit);
            }
        }
    }

    /// Forgets the finalizer history of the oldest closed regions beyond `keep`.
    fn forget_oldest_closed_region_history(&mut self, keep: usize) {
        let excess = self
            .finalizer_history_closed_regions
            .len()
            .saturating_sub(keep);
        let regions: HashSet<RegionId> = self
            .finalizer_history_closed_regions
            .drain(..excess)
            .collect();
        let finalizers: HashSet<u64> = self
            .finalizer_history
            .iter()
            .filter_map(|event| match event {
                FinalizerHistoryEvent::Registered { id, region, .. }
                    if regions.contains(region) =>
                {
                    Some(*id)
                }
                _ => None,
            })
            .collect();
        self.finalizer_history.retain(|event| match event {
            FinalizerHistoryEvent::Registered { region, .. }
            | FinalizerHistoryEvent::RegionClosed { region, .. } => !regions.contains(region),
            FinalizerHistoryEvent::Ran { id, .. } => !finalizers.contains(id),
        });
    }

    /// Bounds the oracle-hydration histories for a long-running runtime.
    ///
    /// Both histories are append-only by default because the lab oracles replay
    /// them after a run. A native runtime never replays them, yet every region
    /// close and every drain-correct race appended to them for the life of the
    /// process. Once bounded, open regions and in-flight races stay complete,
    /// and only the most recent `limit` closed regions and completed races are
    /// kept (pruned in batches, so up to twice that many between prunes).
    pub(crate) fn bound_oracle_histories(&mut self, limit: usize) {
        self.closed_region_history_limit = Some(limit);
        self.loser_drain_history.retain_completed_races(limit);
        self.down_history_limit = Some(limit);
        while self.down_history.len() > limit {
            self.down_history.pop_front();
        }
    }

    /// `(watcher, monitored, completion time)` per delivered DOWN, oldest
    /// first (kpmoy5.6.1).
    pub(crate) fn down_history(&self) -> impl Iterator<Item = (TaskId, TaskId, Time)> + '_ {
        self.down_history.iter().copied()
    }

    fn pop_tracked_finalizer(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
    ) -> Option<(u64, Finalizer)> {
        let finalizer = {
            let region = regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())?;
            region.pop_finalizer()
        };
        let finalizer = match finalizer {
            Some(finalizer) => finalizer,
            None => {
                debug_assert!(
                    !self.pending_finalizer_ids.contains_key(&region_id),
                    "br-asupersync-mg70eb: finalizer ID tracking remains after finalizer stack drained \
                     (region={:?})",
                    region_id
                );
                return None;
            }
        };
        let (id, empty_after_pop) = {
            let ids = self
                .pending_finalizer_ids
                .get_mut(&region_id)
                .expect("finalizer id tracking missing for region");

            // EDGE CASE VALIDATION: Verify ID tracking consistency before popping
            // This catches cases where the finalizer stack and ID tracking get out of sync
            debug_assert!(
                !ids.is_empty(),
                "br-asupersync-mg70eb: finalizer ID tracking stack is empty but region has finalizers \
                 (region={:?})",
                region_id
            );

            let id = ids.pop().expect("finalizer id stack out of sync");

            // EDGE CASE VALIDATION: Validate finalizer ID is within expected range
            // This catches corruption where invalid IDs are tracked
            debug_assert!(
                id < self.next_finalizer_id,
                "br-asupersync-mg70eb: popped finalizer ID exceeds next_finalizer_id \
                 (region={:?}, popped_id={}, next_id={})",
                region_id,
                id,
                self.next_finalizer_id
            );

            (id, ids.is_empty())
        };
        if empty_after_pop {
            self.pending_finalizer_ids.remove(&region_id);
        }

        // EDGE CASE VALIDATION: Final consistency check after successful pop
        // Ensures the region and tracking state remain consistent
        if let Some(region) = regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
        {
            let has_more_finalizers = !region.finalizers_empty();
            let has_more_ids = self.pending_finalizer_ids.contains_key(&region_id);
            debug_assert_eq!(
                has_more_finalizers, has_more_ids,
                "br-asupersync-mg70eb: finalizer stack and ID tracking inconsistency after pop \
                 (region={:?}, has_finalizers={}, has_ids={}, popped_id={})",
                region_id, has_more_finalizers, has_more_ids, id
            );
        }

        Some((id, finalizer))
    }

    /// Pops the next finalizer from a region's finalizer stack.
    ///
    /// This is called during the Finalizing phase to get the next cleanup
    /// handler to run. Finalizers are returned in LIFO order.
    ///
    /// # Returns
    /// The next finalizer and its one-shot completion receipt, or `None` if the
    /// stack is empty or another manual finalizer is still active.
    pub fn pop_region_finalizer(
        &mut self,
        region_id: RegionId,
    ) -> Option<(Finalizer, ManualFinalizerReceipt)> {
        if self.active_manual_finalizers.contains_key(&region_id)
            || self.active_async_finalizers.contains_key(&region_id)
        {
            return None;
        }
        // E2 S4c-2c-i (br-asupersync-m9wsza): see register_sync_finalizer.
        let regions = AdmissionRegionTarget::Embedded;
        let (finalizer_id, finalizer) = self.pop_tracked_finalizer(&regions, region_id)?;
        Some(self.handoff_manual_finalizer(&regions, region_id, finalizer_id, finalizer))
    }

    /// Returns the number of pending finalizers for a region.
    #[must_use]
    pub fn region_finalizer_count(&self, region_id: RegionId) -> usize {
        self.regions
            .get(region_id.arena_index())
            .map_or(0, RegionRecord::finalizer_count)
    }

    /// Returns true if a region has no pending finalizers.
    #[must_use]
    pub fn region_finalizers_empty(&self, region_id: RegionId) -> bool {
        self.regions
            .get(region_id.arena_index())
            .is_none_or(RegionRecord::finalizers_empty)
    }

    /// Runs synchronous finalizers for a region until an async finalizer is encountered or the stack is empty.
    ///
    /// This method pops and executes sync finalizers in LIFO order.
    /// If an async finalizer is encountered, it and a one-shot receipt are
    /// returned immediately. The caller must await the finalizer and settle the
    /// receipt before calling this method again to process lower finalizers.
    ///
    /// # Returns
    /// An async finalizer and its receipt, or `None` if the stack is empty or a
    /// previous manual receipt is still active.
    pub fn run_sync_finalizers(
        &mut self,
        region_id: RegionId,
    ) -> Option<(Finalizer, ManualFinalizerReceipt)> {
        if self.active_manual_finalizers.contains_key(&region_id)
            || self.active_async_finalizers.contains_key(&region_id)
        {
            return None;
        }
        // E2 S4c-2c-i (br-asupersync-m9wsza): see register_sync_finalizer.
        let regions = AdmissionRegionTarget::Embedded;
        let (finalizer_id, finalizer) = self.run_sync_finalizers_tracked(&regions, region_id)?;
        Some(self.handoff_manual_finalizer(&regions, region_id, finalizer_id, finalizer))
    }

    fn handoff_manual_finalizer(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
        finalizer_id: u64,
        finalizer: Finalizer,
    ) -> (Finalizer, ManualFinalizerReceipt) {
        // The external driver owns the callback, so no native task will ever
        // activate this reservation. Release the exact table generation now,
        // but transfer all owned payloads into the native owner's bounded
        // retirement queue. The receipt remains safe to drop under this lock.
        let prepared_retirement =
            self.prepared_cleanup_tasks
                .remove(&finalizer_id)
                .map(|prepared| {
                    let task = prepared.infrastructure.0;
                    let record = if let Some(table) = &prepared.table {
                        table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take_dormant_cleanup(task)
                    } else {
                        self.tasks.take_dormant_cleanup(task)
                    }
                    .expect("manual handoff must own the prepared generation");
                    self.outstanding_prepared_retirements
                        .fetch_add(1, Ordering::AcqRel);
                    PreparedCleanupRetirement {
                        payload: Some(PreparedCleanupRetirementPayload {
                            _record: record,
                            _infrastructure: prepared.infrastructure,
                            _table: prepared.table,
                        }),
                        outstanding: Arc::clone(&self.outstanding_prepared_retirements),
                    }
                });
        if let Some(retirement) = prepared_retirement {
            self.prepared_cleanup_retirements.push(retirement);
            self.prepared_cleanup_retirement_ready
                .store(true, Ordering::Release);
            // Reuse the owning mutex's post-unlock notification boundary:
            // neither a native parker nor an embedding host may sleep through
            // a new retirement after observing an empty queue.
            self.pending_cancel_dispatch_wake.request();
        }
        self.validate_live_region_protocol_transition_in(
            regions,
            region_id,
            RegionEvent::FinalizerStarted,
            "manual finalizer handoff",
        );
        self.record_lifecycle_event(
            self.current_runtime_time(),
            crate::trace::LifecycleEventKind::FinalizerStarted {
                region: crate::trace::SlotIdentity::from_region(region_id),
                finalizer_id,
                task: None,
                is_async: matches!(finalizer, Finalizer::Async(_)),
            },
        );
        let previous = self
            .active_manual_finalizers
            .insert(region_id, finalizer_id);
        debug_assert!(
            previous.is_none(),
            "region {region_id:?} already had an active manual finalizer receipt: {previous:?}"
        );
        (
            finalizer,
            ManualFinalizerReceipt {
                runtime_instance_id: self.instance_id,
                region_id,
                finalizer_id,
                settled: false,
            },
        )
    }

    /// Records successful retirement of an externally driven finalizer.
    ///
    /// The receipt is one-shot. A second settlement attempt returns
    /// [`ManualFinalizerReceiptError::AlreadySettled`] without emitting a
    /// duplicate completion event.
    pub fn complete_manual_finalizer(
        &mut self,
        receipt: &mut ManualFinalizerReceipt,
    ) -> Result<(), ManualFinalizerReceiptError> {
        self.settle_manual_finalizer(receipt, false)
    }

    /// Abandons an externally driven finalizer and releases its close barrier.
    ///
    /// Abandonment records a cancelled close outcome before terminal finalizer
    /// accounting. It does not claim that the callback completed successfully.
    pub fn abandon_manual_finalizer(
        &mut self,
        receipt: &mut ManualFinalizerReceipt,
    ) -> Result<(), ManualFinalizerReceiptError> {
        self.settle_manual_finalizer(receipt, true)
    }

    fn settle_manual_finalizer(
        &mut self,
        receipt: &mut ManualFinalizerReceipt,
        abandoned: bool,
    ) -> Result<(), ManualFinalizerReceiptError> {
        if receipt.settled {
            return Err(ManualFinalizerReceiptError::AlreadySettled);
        }
        if receipt.runtime_instance_id != self.instance_id {
            return Err(ManualFinalizerReceiptError::WrongRuntime);
        }
        if self.active_manual_finalizers.get(&receipt.region_id) != Some(&receipt.finalizer_id) {
            return Err(ManualFinalizerReceiptError::NotActive);
        }

        // E2 S4c-2c-i (br-asupersync-m9wsza): see register_sync_finalizer.
        let regions = AdmissionRegionTarget::Embedded;
        if let Some(region) = regions
            .resolve_ref(&self.regions)
            .get(receipt.region_id.arena_index())
        {
            if abandoned {
                region.record_cleanup_outcome(Outcome::Cancelled(CancelReason::user(
                    "manual finalizer abandoned",
                )));
            } else {
                region.record_cleanup_receipt(Outcome::Ok(()));
            }
        }
        self.record_finalizer_run(&regions, receipt.region_id, receipt.finalizer_id);
        self.active_manual_finalizers.remove(&receipt.region_id);
        receipt.settled = true;
        Ok(())
    }

    fn take_next_finalizer_tracked(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
    ) -> Option<(u64, Finalizer)> {
        if let Some(region) = regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
        {
            debug_assert_eq!(
                region.state(),
                crate::record::region::RegionState::Finalizing,
                "br-asupersync-5mty2b: finalizers may only leave the runtime-state lock in Finalizing state \
                 (region={:?}, current_state={:?})",
                region_id,
                region.state()
            );
        }
        self.pop_tracked_finalizer(regions, region_id)
    }

    /// CAUTION (sharded shape): this executes user sync-finalizer callbacks
    /// inline and acquires the validator mutex per finalizer; callers must
    /// never route through here while holding shard guards (the drain path
    /// promotes finalizers to tasks instead — this loop is reached only from
    /// the state-threaded manual/bootstrap surfaces).
    fn run_sync_finalizers_tracked(
        &mut self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
    ) -> Option<(u64, Finalizer)> {
        loop {
            // VALIDATION GAP FIX: Assert region is in Finalizing state before executing finalizers
            // This prevents finalizers from running during invalid state transitions
            if let Some(region) = regions
                .resolve_ref(&self.regions)
                .get(region_id.arena_index())
            {
                debug_assert_eq!(
                    region.state(),
                    crate::record::region::RegionState::Finalizing,
                    "br-asupersync-vks0tm: finalizer execution must only occur in Finalizing state \
                     (region={:?}, current_state={:?})",
                    region_id,
                    region.state()
                );
            }

            let (finalizer_id, finalizer) = self.pop_tracked_finalizer(regions, region_id)?;

            match finalizer {
                Finalizer::Sync(f) => {
                    self.validate_live_region_protocol_transition_in(
                        regions,
                        region_id,
                        RegionEvent::FinalizerStarted,
                        "sync finalizer start",
                    );
                    self.record_lifecycle_event(
                        self.current_runtime_time(),
                        crate::trace::LifecycleEventKind::FinalizerStarted {
                            region: crate::trace::SlotIdentity::from_region(region_id),
                            finalizer_id,
                            task: None,
                            is_async: false,
                        },
                    );

                    // VALIDATION GAP FIX: Re-validate state after popping but before execution
                    // This catches rapid state transitions that might skip finalizers
                    if let Some(region) = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                    {
                        if region.state() != crate::record::region::RegionState::Finalizing {
                            // Region state changed unexpectedly - this is a critical validation failure
                            assert_eq!(
                                region.state(),
                                crate::record::region::RegionState::Finalizing,
                                "br-asupersync-vks0tm: critical finalizer validation gap detected - \
                                 region state changed from Finalizing to {:?} during finalizer execution \
                                 (region={:?}, finalizer_id={})",
                                region.state(),
                                region_id,
                                finalizer_id
                            );
                        }
                    }

                    // Run synchronously, catching panics to ensure remaining
                    // finalizers still execute and the region is not permanently
                    // stuck in Finalizing state.
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
                        Ok(()) => {
                            if let Some(region) = regions
                                .resolve_ref(&self.regions)
                                .get(region_id.arena_index())
                            {
                                region.record_cleanup_receipt(Outcome::Ok(()));
                            }
                        }
                        Err(payload) => {
                            // Log but continue — a panicking finalizer must not
                            // block region close or skip sibling finalizers.
                            let message = payload_to_string(&payload);
                            std::mem::forget(payload);
                            if let Some(region) = regions
                                .resolve_ref(&self.regions)
                                .get(region_id.arena_index())
                            {
                                region.record_cleanup_outcome(Outcome::Panicked(
                                    crate::types::outcome::PanicPayload::new(message),
                                ));
                            }
                        }
                    }

                    // VALIDATION GAP FIX: Validate state is still consistent after execution
                    // This ensures the finalizer didn't cause invalid state transitions
                    if let Some(region) = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                    {
                        debug_assert!(
                            region.state() == crate::record::region::RegionState::Finalizing
                                || region.state() == crate::record::region::RegionState::Closed,
                            "br-asupersync-vks0tm: finalizer execution left region in invalid state \
                             (region={:?}, state_after_finalizer={:?}, finalizer_id={})",
                            region_id,
                            region.state(),
                            finalizer_id
                        );
                    }

                    self.record_finalizer_run(regions, region_id, finalizer_id);
                }
                Finalizer::Async(_) => {
                    // VALIDATION GAP FIX: Validate async finalizers also respect state transitions
                    if let Some(region) = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                    {
                        debug_assert_eq!(
                            region.state(),
                            crate::record::region::RegionState::Finalizing,
                            "br-asupersync-vks0tm: async finalizer must be scheduled only in Finalizing state \
                             (region={:?}, current_state={:?}, finalizer_id={})",
                            region_id,
                            region.state(),
                            finalizer_id
                        );
                    }

                    // Stop and return the async barrier
                    return Some((finalizer_id, finalizer));
                }
            }
        }
    }

    /// Checks if a region can complete its close sequence.
    ///
    /// A region can complete close when:
    /// 1. It's in the Finalizing state
    /// 2. All finalizers have been executed
    /// 3. All tasks (including those spawned by finalizers) are terminal
    /// 4. All obligations are resolved
    ///
    /// # Returns
    /// `true` if the region can transition to Closed state.
    #[must_use]
    pub fn can_region_complete_close(&self, region_id: RegionId) -> bool {
        self.can_region_complete_close_in(&AdmissionRegionTarget::Embedded, region_id)
    }

    /// Core of [`Self::can_region_complete_close`] with the region-record
    /// reads routed through the region-table target (E2 S4b,
    /// br-asupersync-m9wsza). The finalizer-barrier reads
    /// (`pending_finalizer_ids`, `active_async_finalizers`,
    /// `active_manual_finalizers`) are unified residue until S5 and stay on
    /// `self`; on the sharded shape the caller holds the B guard for the
    /// region reads while the residue reads still require the unified lock.
    fn can_region_complete_close_in(
        &self,
        regions: &AdmissionRegionTarget<'_>,
        region_id: RegionId,
    ) -> bool {
        let Some(region) = regions
            .resolve_ref(&self.regions)
            .get(region_id.arena_index())
        else {
            return false;
        };

        if region.state() == crate::record::region::RegionState::Closed {
            return true;
        }

        // Must be in Finalizing state
        if region.state() != crate::record::region::RegionState::Finalizing
            || region.heap_retirement_pending()
        {
            return false;
        }

        // VALIDATION GAP FIX: Strengthen finalizer completion validation
        // This catches cases where finalizers might have been skipped due to rapid state transitions
        if !region.finalizers_empty() {
            // Additional validation: ensure we have proper tracking for pending finalizers
            debug_assert!(
                self.pending_finalizer_ids.contains_key(&region_id)
                    || region.finalizer_count() == 0,
                "br-asupersync-vks0tm: finalizer tracking inconsistency detected - \
                 region has finalizers but no tracked IDs (region={:?}, finalizer_count={})",
                region_id,
                region.finalizer_count()
            );
            return false;
        }

        // VALIDATION GAP FIX: Ensure finalizer ID tracking is properly cleaned up
        // This prevents leaked tracking state from interfering with future operations
        if self.pending_finalizer_ids.contains_key(&region_id) {
            debug_assert!(
                false,
                "br-asupersync-vks0tm: finalizer ID tracking leak detected - \
                 region reports no finalizers but tracking still exists (region={:?})",
                region_id
            );
            return false;
        }

        // br-asupersync-1erlwe: also wait for any active async finalizer
        // tasks to be fully cleared from `active_async_finalizers`. The
        // queue check above (`finalizers_empty`) only verifies that no
        // additional finalizers are pending; it does NOT cover the
        // window between `task_completed` removing the running async
        // finalizer task and the next `advance_region_state` cleanup
        // pass. Without this check, a concurrent `advance_region_state`
        // could observe `finalizers_empty == true` and transition the
        // region to Closed BEFORE the async-finalizer barrier is
        // observably released — producing a `region.closed` trace
        // event that precedes the corresponding `finalizer.completed`
        // event in the timeline. The `active_async_finalizers` map is
        // the single authoritative source of truth for "is an async
        // finalizer still in flight"; folding it into the close-
        // readiness predicate keeps trace events causally ordered.
        //
        // The Finalizing branch in `advance_region_state` (around
        // line 3190) already short-circuits on this same condition;
        // mirroring it here keeps the two codepaths' invariants
        // aligned so external `can_region_complete_close` consumers
        // (oracles, debug introspection) see the same readiness
        // verdict the state machine itself does.
        if self.active_async_finalizers.contains_key(&region_id) {
            return false;
        }

        // An external driver owns the top LIFO finalizer until it explicitly
        // completes or abandons the one-shot receipt. A dropped receipt keeps
        // this barrier active so close cannot silently skip cleanup.
        if self.active_manual_finalizers.contains_key(&region_id) {
            return false;
        }

        // All tasks must be fully completed and cleaned up.
        // We cannot just check if they are terminal, because their `task_completed`
        // cleanup might not have run yet, and closing the region clears the heap prematurely.
        if region.task_count() > 0 {
            return false;
        }

        // All obligations must be resolved
        if region.pending_obligations() > 0 || region.unapplied_obligation_count() > 0 {
            return false;
        }

        // All children must be fully closed and removed
        if region.child_count() > 0 {
            return false;
        }

        // No spawn requests may still be sitting in the mailbox for this
        // region (br-asupersync-dx-core-api-v2-u1z5hn.1.2). Mirrors the gate
        // inside RegionRecord::complete_close.
        if region.pending_spawn_count() > 0 {
            return false;
        }

        true
    }

    /// Takes the regions whose advancement was deferred during leak handling,
    /// in ascending `RegionId` order.
    ///
    /// GH#55: the returned order is the order in which regions are closed and
    /// their parent chains walked, so it feeds directly into wake and cancel
    /// ordering. It must depend only on the region identities themselves —
    /// never on an ambient hash seed — or two lab runs with the same
    /// `LabConfig::seed` can diverge.
    fn take_deferred_region_advancements(&mut self) -> Vec<RegionId> {
        std::mem::take(&mut self.deferred_region_advancements)
            .into_iter()
            .collect()
    }

    /// Advances the region state machine if possible.
    ///
    /// This method checks if the region can transition to the next state in its
    /// lifecycle (Closing -> Draining -> Finalizing -> Closed). It drives the
    /// transitions automatically when prerequisites (no children, no tasks, etc.)
    /// are met.
    ///
    /// This should be called whenever a task completes, a child region closes,
    /// or an obligation is resolved.
    ///
    /// Uses an iterative loop instead of recursion to bound stack depth and
    /// enable future migration to `ShardGuard`-based locking (where recursive
    /// self-calls would deadlock on non-reentrant mutexes).
    #[allow(clippy::too_many_lines)]
    /// Deferred cancel-protocol validation for the region finalize boundary
    /// (E2 S4b-2, br-asupersync-m9wsza): dispatched after the
    /// `begin_finalize` table op so the validator mutex is never acquired
    /// while a shard guard is held. Fires for any attempt whose record
    /// existed at entry — including a failed `begin_finalize` — matching
    /// the historical machine trajectory. No test pins the old
    /// pre-transition order (S4b-2 pre-analysis on the bead).
    fn dispatch_region_finalize_validation(
        &self,
        region_id: RegionId,
        finalization_event: RegionEvent,
        context: &RegionContext,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        let validation_result = if observers.is_some() {
            self.tracked_cancel_protocol_validator().map_or(
                TransitionResult::Valid,
                |mut validator| {
                    validator.validate_region_transition_without_logging(
                        region_id,
                        finalization_event,
                        context,
                    )
                },
            )
        } else {
            self.validate_region_protocol_transition(region_id, finalization_event, context)
        };
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            self.emit_lifecycle_observation(
                observers,
                LifecycleObserverEffect::ProtocolViolation(
                    "region finalize transition",
                    validation_result,
                ),
            );
            // Protocol violation detected - invalidate region snapshot cache
            // to ensure consistency is re-established via authoritative scan
            self.read_biased_draining_region_snapshot.invalidate();
            // Continue with transition but log violation
        }
    }

    /// Deferred validator finalized-accounting check for region close
    /// completion (E2 S4b-2, br-asupersync-m9wsza): dispatched after the
    /// `complete_close` table op so the validator mutex is never acquired
    /// while a shard guard is held. Every registered finalizer emits its
    /// own completion transition when it actually retires; closing a region
    /// before that accounting reaches Finalized is a protocol invariant
    /// violation, not an implicit extra completion — the check records it
    /// into the machine when accounting is not terminal.
    fn dispatch_region_close_validation(
        &self,
        region_id: RegionId,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        let validation_result = {
            // An untracked validator holds no region accounting, so this check
            // would report every close as a violation.
            let Some(mut validator) = self.tracked_cancel_protocol_validator() else {
                return;
            };
            let validator_state = validator.region_state(region_id).cloned();
            let already_finalized = matches!(
                validator_state,
                Some(crate::cancel::protocol_state_machines::RegionState::Finalized)
            );
            if already_finalized {
                TransitionResult::Valid
            } else {
                validator.record_region_invariant_violation_without_logging(
                    region_id,
                    "runtime region close requires terminal finalizer accounting",
                    format!("validator state at close: {validator_state:?}"),
                )
            }
        };
        if matches!(
            validation_result,
            TransitionResult::Invalid { .. } | TransitionResult::InvariantViolation { .. }
        ) {
            self.emit_lifecycle_observation(
                observers,
                LifecycleObserverEffect::ProtocolViolation(
                    "region close completion",
                    validation_result,
                ),
            );
            self.read_biased_draining_region_snapshot.invalidate();
        }
    }

    /// Deferred instrumentation effects for a completed region close: the
    /// `RegionCloseComplete` trace event (pairs with `RegionCloseBegin`
    /// emitted in `cancel_request`) and the `region_closed` lifetime metric
    /// (E2 S4b-2, br-asupersync-m9wsza). `created_at` is captured by the
    /// caller before the arena removal.
    fn dispatch_region_closed_effects(
        &self,
        region_id: RegionId,
        parent: Option<RegionId>,
        created_at: Time,
        cancel_reported_at: Option<Arc<AtomicU64>>,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        let now = self.current_runtime_time();
        self.record_trace_event(|seq| {
            TraceEvent::new(
                seq,
                now,
                TraceEventKind::RegionCloseComplete,
                TraceData::Region {
                    region: region_id,
                    parent,
                },
            )
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::RegionStateChanged {
                region: crate::trace::SlotIdentity::from_region(region_id),
                parent: parent.map(crate::trace::SlotIdentity::from_region),
                from: crate::trace::LifecycleRegionState::Finalizing,
                to: crate::trace::LifecycleRegionState::Closed,
                cause: crate::trace::RegionTransitionCause::CompleteClose,
            },
        );
        let lifetime = Duration::from_nanos(now.duration_since(created_at));
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::RegionClosed(region_id, lifetime),
        );
        // A cancelled region's drain runs from its first cancellation report
        // to this close (br-asupersync-x9mmxl). The stamp is written before
        // the scheduler publishes the cancelled tasks, so an unset stamp
        // means the region closed inside the cancel itself: an empty region
        // (ChildRegion::close is a cancel request too) had nothing to drain.
        // The inline cancel path still leaves a narrow window: tasks queued
        // under the lock can finish once it is released, before the
        // canceller dispatches the report. Such a drain is not reported.
        if let Some(stamp) = cancel_reported_at
            .map(|reported_at| reported_at.load(Ordering::Acquire))
            .filter(|&stamp| stamp != u64::MAX)
        {
            let drain = Duration::from_nanos(now.as_nanos().saturating_sub(stamp));
            self.emit_lifecycle_observation(
                observers,
                LifecycleObserverEffect::DrainCompleted(region_id, drain),
            );
        }
    }

    /// Deferred validator + instrumentation effects for a freshly minted
    /// root region (E2 S4c-2b, br-asupersync-m9wsza): the exact historical
    /// post-mint sequence — validator tracking, region-created trace event,
    /// metrics, and the region-table epoch advance. Dispatched outside any
    /// shard guard.
    fn dispatch_region_created_root_effects(
        &mut self,
        region_id: RegionId,
        now: Time,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.track_new_region_in_cancel_protocol_validator(region_id, None, now);
        self.record_trace_event(|seq| TraceEvent::region_created(seq, now, region_id, None));
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::RegionCreated {
                region: crate::trace::SlotIdentity::from_region(region_id),
                parent: None,
            },
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::RegionCreated(region_id, None),
        );

        // Notify epoch tracker of region creation
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::RegionTable);
    }

    /// Deferred validator + instrumentation effects for a freshly minted
    /// child region (E2 S4c-2b, br-asupersync-m9wsza): the exact historical
    /// post-mint sequence — pressure-priority registration, validator
    /// tracking, region-created trace event, metrics, resource-envelope
    /// registration with the swarm pressure governor, and the region-table
    /// epoch advance. Dispatched outside any shard guard.
    fn dispatch_region_created_child_effects(
        &mut self,
        region_id: RegionId,
        parent: RegionId,
        now: Time,
        priority: RegionPriority,
        envelope_budgets: Option<(Budget, CapabilityBudget)>,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        self.resource_monitor
            .engine()
            .set_region_priority(region_id, priority);
        self.track_new_region_in_cancel_protocol_validator(region_id, Some(parent), now);

        self.record_trace_event(|seq| {
            TraceEvent::region_created(seq, now, region_id, Some(parent))
        });
        self.record_lifecycle_event(
            now,
            crate::trace::LifecycleEventKind::RegionCreated {
                region: crate::trace::SlotIdentity::from_region(region_id),
                parent: Some(crate::trace::SlotIdentity::from_region(parent)),
            },
        );
        self.emit_lifecycle_observation(
            observers,
            LifecycleObserverEffect::RegionCreated(region_id, Some(parent)),
        );

        // Register resource envelope with swarm pressure governor
        #[cfg(feature = "full-runtime")]
        if let Some((_, capability_budget)) = envelope_budgets {
            let envelope = Self::declared_envelope_of_region(region_id, capability_budget);
            self.swarm_pressure_governor
                .register_region_envelope(region_id, envelope);
        }
        #[cfg(not(feature = "full-runtime"))]
        let _ = envelope_budgets;

        // Notify epoch tracker of region creation
        self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::RegionTable);
    }

    /// Dispatches one region-lifecycle effect payload (E2 S4b-3 / S4c-2b,
    /// br-asupersync-m9wsza). The unified shape routes every inline
    /// dispatch through this method, so the S4c buffered drain replays
    /// payloads through exactly the code the embedded shape exercises.
    fn dispatch_region_lifecycle_effect(
        &mut self,
        effect: RegionLifecycleEffect,
        observers: &mut Option<&mut Vec<LifecycleObserverEffect>>,
    ) {
        match effect {
            RegionLifecycleEffect::CreatedRoot { region_id, now } => {
                self.dispatch_region_created_root_effects(region_id, now, observers);
            }
            RegionLifecycleEffect::CreatedChild {
                region_id,
                parent,
                now,
                priority,
                budget,
                capability_budget,
                register_envelope,
            } => {
                self.dispatch_region_created_child_effects(
                    region_id,
                    parent,
                    now,
                    priority,
                    register_envelope.then_some((budget, capability_budget)),
                    observers,
                );
            }
            RegionLifecycleEffect::FinalizeValidation {
                region_id,
                finalization_event,
                context,
            } => {
                self.dispatch_region_finalize_validation(
                    region_id,
                    finalization_event,
                    &context,
                    observers,
                );
            }
            RegionLifecycleEffect::CloseValidation { region_id } => {
                self.dispatch_region_close_validation(region_id, observers);
            }
            RegionLifecycleEffect::SealedCloseBegin {
                region_id,
                parent,
                now,
            } => {
                self.record_trace_event(|seq| {
                    TraceEvent::new(
                        seq,
                        now,
                        TraceEventKind::RegionCloseBegin,
                        TraceData::Region {
                            region: region_id,
                            parent,
                        },
                    )
                });
                self.record_lifecycle_event(
                    now,
                    crate::trace::LifecycleEventKind::RegionStateChanged {
                        region: crate::trace::SlotIdentity::from_region(region_id),
                        parent: parent.map(crate::trace::SlotIdentity::from_region),
                        from: crate::trace::LifecycleRegionState::Open,
                        to: crate::trace::LifecycleRegionState::Closing,
                        cause: crate::trace::RegionTransitionCause::SealedAutoClose,
                    },
                );
            }
            RegionLifecycleEffect::StateChanged {
                region_id,
                parent,
                from,
                to,
                cause,
                now,
            } => {
                self.record_lifecycle_event(
                    now,
                    crate::trace::LifecycleEventKind::RegionStateChanged {
                        region: crate::trace::SlotIdentity::from_region(region_id),
                        parent: parent.map(crate::trace::SlotIdentity::from_region),
                        from: from.into(),
                        to: to.into(),
                        cause,
                    },
                );
            }
            RegionLifecycleEffect::RegionClosed {
                region_id,
                parent,
                created_at,
                cancel_reported_at,
            } => {
                self.dispatch_region_closed_effects(
                    region_id,
                    parent,
                    created_at,
                    cancel_reported_at,
                    observers,
                );
            }
            RegionLifecycleEffect::RemoveValidator { region_id } => {
                if self.cancel_protocol_tracking {
                    self.cancel_protocol_validator
                        .lock()
                        .remove_region(region_id);
                }
            }
        }
    }

    /// Routes a region-advance effect to its sink: inline dispatch at the
    /// historical walk position (unified shape) or buffered for
    /// post-release dispatch (sharded shape) — E2 S4b-3.
    fn emit_region_lifecycle_effect(
        &mut self,
        sink: &mut LifecycleEffectsSink<'_>,
        effect: RegionLifecycleEffect,
    ) {
        match sink {
            LifecycleEffectsSink::Inline => {
                self.dispatch_region_lifecycle_effect(effect, &mut None)
            }
            LifecycleEffectsSink::Buffered(buffer)
            | LifecycleEffectsSink::NativeBuffered { buffer, .. } => {
                buffer.push(LifecycleEffect::Region(effect));
            }
            LifecycleEffectsSink::Completion(observers)
            | LifecycleEffectsSink::NativeCompletion { observers, .. } => {
                self.dispatch_region_lifecycle_effect(effect, &mut Some(observers));
            }
        }
    }

    pub fn advance_region_state(&mut self, initial_region: RegionId) {
        // E2 S4c-2c-iv (fork option C): the walk's finalize gate scans the
        // task table (shard A) and its close fence + Finalizing-arm leak
        // reads touch the obligation table (shard C) — resolve both on
        // sharded builds, buffering the walk's deferred effects past the
        // guard scope.
        match self.shard_tables.clone() {
            Some(shards) => {
                let mut deferred = Vec::new();
                {
                    let tasks_guard = shards
                        .tasks
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let obligations_guard = shards
                        .obligations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tasks = AdmissionTaskTarget::External(tasks_guard);
                    let mut obligations = CompletionObligationTarget::External(obligations_guard);
                    self.advance_region_state_in(
                        &mut AdmissionRegionTarget::Embedded,
                        &tasks,
                        &mut obligations,
                        &mut LifecycleEffectsSink::Buffered(&mut deferred),
                        initial_region,
                    );
                }
                self.dispatch_lifecycle_effects(deferred);
            }
            None => {
                self.advance_region_state_in(
                    &mut AdmissionRegionTarget::Embedded,
                    &AdmissionTaskTarget::Embedded,
                    &mut CompletionObligationTarget::Embedded,
                    &mut LifecycleEffectsSink::Inline,
                    initial_region,
                );
            }
        }
    }

    /// Core of [`Self::advance_region_state`] against explicit table targets
    /// (E2 S4b, br-asupersync-m9wsza). The region-close progression walk is
    /// a Shard B surface (record transitions, child unlink, arena removal)
    /// with one Shard A read (the finalize gate's per-task terminal scan),
    /// one Shard C mutation (the region-finalized fence), and the
    /// Finalizing-arm leak path's C reads — all resolved through the
    /// targets, re-resolving per operation so `self` stays usable between
    /// table ops. Everything else is unified residue until S5 (validator,
    /// read-biased snapshot cache, finalizing/finalizer maps and history,
    /// recently-closed bookkeeping, epoch, trace, metrics) and stays on
    /// `self`.
    ///
    /// REACHABILITY (same law as the admission seams): every caller passes
    /// `Embedded` today. Region records are still minted into the unified
    /// embedded table, so routing this walk at ShardedState's shards before
    /// minting converts would walk an empty table. The `External` arms
    /// become reachable in the minting slices plus the S4c wiring that runs
    /// the walk under `ShardGuard::for_task_completed`-ordered guards with
    /// effects buffered past release.
    fn advance_region_state_in(
        &mut self,
        regions: &mut AdmissionRegionTarget<'_>,
        tasks: &AdmissionTaskTarget<'_>,
        obligations: &mut CompletionObligationTarget<'_>,
        effects: &mut LifecycleEffectsSink<'_>,
        initial_region: RegionId,
    ) {
        let mut current = Some(initial_region);

        while let Some(region_id) = current.take() {
            // Get state and parent without holding a long borrow on the table
            let (state, parent) = {
                let Some(region) = regions
                    .resolve_ref(&self.regions)
                    .get(region_id.arena_index())
                else {
                    break;
                };
                (region.state(), region.parent)
            };

            match state {
                crate::record::region::RegionState::Closing
                | crate::record::region::RegionState::Draining => {
                    // Only a region with terminal tasks and closed children may enter
                    // finalization. Non-quiescent Closing/Draining regions stay put while
                    // task cleanup, child close propagation, or finalizer scheduling makes
                    // progress.
                    let transition_to_finalizing = if self
                        .can_region_finalize_in(&*regions, tasks, region_id)
                    {
                        let Some(region) = regions
                            .resolve_ref(&self.regions)
                            .get(region_id.arena_index())
                        else {
                            break;
                        };

                        // Shard-phase reads (br-asupersync-m9wsza / E2 S4b-2):
                        // validator context and finalization event from the
                        // pre-transition record. Child draining is not a
                        // region-protocol event: that validator intentionally
                        // has no child-count state. Project cancellation or
                        // normal close exactly once, here at the runtime's
                        // actual finalization boundary.
                        let context = RegionContext {
                            region_id,
                            parent_region: region.parent,
                            created_at: region.created_at,
                            validation_level: CancelValidationLevel::Basic,
                        };
                        let finalization_event =
                            region
                                .cancel_reason()
                                .map_or(RegionEvent::RequestClose, |reason| RegionEvent::Cancel {
                                    reason: reason.to_string(),
                                });

                        // Atomic check-and-transition: begin_finalize() transitions
                        // Closing/Draining -> Finalizing under proper locking
                        let transition = {
                            let old_state = region.state();
                            if region.begin_finalize() {
                                Some((old_state, region.state()))
                            } else {
                                None
                            }
                        };

                        // Deferred validator transition: emitted after the
                        // table op so the validator mutex is never acquired
                        // while a shard guard is held (E2 S4b-2/3); fires for
                        // any attempt whose record existed at entry —
                        // including a failed begin_finalize — matching the
                        // historical machine trajectory.
                        self.emit_region_lifecycle_effect(
                            effects,
                            RegionLifecycleEffect::FinalizeValidation {
                                region_id,
                                finalization_event,
                                context,
                            },
                        );

                        if let Some((old_state, new_state)) = transition {
                            self.note_read_biased_region_snapshot_transition(old_state, new_state);
                            let now = self.current_runtime_time();
                            self.emit_region_lifecycle_effect(
                                effects,
                                RegionLifecycleEffect::StateChanged {
                                    region_id,
                                    parent,
                                    from: old_state,
                                    to: new_state,
                                    cause: crate::trace::RegionTransitionCause::BeginFinalize,
                                    now,
                                },
                            );
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    // Check if region needs to transition to Draining (has children but is Closing)
                    let Some(region) = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                    else {
                        break;
                    };
                    if region.child_count() > 0
                        && region.state() == crate::record::region::RegionState::Closing
                    {
                        // RegionStateMachine has no child-count dimension, so
                        // keep this runtime-only transition out of its event
                        // projection. Finalization above emits the eventual
                        // Cancel or RequestClose after every child has closed.
                        let old_state = region.state();
                        region.begin_drain();
                        let new_state = region.state();
                        self.note_read_biased_region_snapshot_transition(old_state, new_state);
                        if old_state != new_state {
                            let now = self.current_runtime_time();
                            self.emit_region_lifecycle_effect(
                                effects,
                                RegionLifecycleEffect::StateChanged {
                                    region_id,
                                    parent,
                                    from: old_state,
                                    to: new_state,
                                    cause: crate::trace::RegionTransitionCause::BeginDrain,
                                    now,
                                },
                            );
                        }

                        self.notify_runtime_epoch_advance(
                            super::epoch_tracker::ModuleId::RegionTable,
                        );
                    }

                    if transition_to_finalizing {
                        self.notify_runtime_epoch_advance(
                            super::epoch_tracker::ModuleId::RegionTable,
                        );
                        self.finalizing_regions.push(region_id);
                        // Re-process same region as Finalizing in next iteration
                        current = Some(region_id);
                    }
                }
                crate::record::region::RegionState::Finalizing => {
                    if self.active_async_finalizers.contains_key(&region_id)
                        || self.active_manual_finalizers.contains_key(&region_id)
                    {
                        break;
                    }

                    // Region progression is frequently called beneath the
                    // scheduler's runtime-state mutex and from RegionRunner's
                    // destructor. Never invoke a user finalizer here. The
                    // scheduler drains the top LIFO entry into a masked task,
                    // then polls it only after releasing the state mutex.
                    if regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                        .is_some_and(|region| !region.finalizers_empty())
                    {
                        break;
                    }

                    // If finalizing and obligations remain with no tracked tasks, mark leaks.
                    // Terminal task state is not enough here: `task_completed` still has to
                    // abort or leak-resolve orphaned obligations and unlink the task from the
                    // region. Finalizing leak detection must therefore wait for full task
                    // cleanup, not just a terminal outcome.
                    let region_awaits_leak_audit = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                        .is_some_and(|region| {
                            region.pending_obligations() > 0 && region.task_count() == 0
                        });
                    if region_awaits_leak_audit {
                        let leaks = self.collect_obligation_leaks(&*obligations, |record| {
                            record.region == region_id
                        });
                        if !leaks.is_empty() {
                            self.handle_obligation_leaks(
                                regions,
                                tasks,
                                obligations,
                                effects,
                                ObligationLeakError {
                                    task_id: None,
                                    region_id,
                                    completion: None,
                                    leaks,
                                },
                            );
                        }
                    }

                    // Check if we can complete close
                    if self.can_region_complete_close_in(&*regions, region_id) {
                        if let Some(monitor) = self.obligation_conservation.as_mut() {
                            if let Some(violation) =
                                crate::runtime::obligation_conservation::pending_at_close(
                                    region_id,
                                    obligations.resolve_ref(&self.obligations),
                                )
                            {
                                // Cached counters cannot prove their own zero.
                                // Keep the region and its heap alive when the
                                // actual arena marking disagrees with readiness.
                                monitor.refuse_close(violation);
                                break;
                            }
                        }
                        // Every registered finalizer emits its own completion
                        // transition when it actually retires. Closing a region
                        // before that accounting reaches Finalized is a protocol
                        // invariant violation, not an implicit extra completion.
                        // Shard-phase table op first (br-asupersync-m9wsza /
                        // E2 S4b-2); the validator finalized-accounting check
                        // dispatches after, so the validator mutex is never
                        // acquired while a shard guard is held. `created_at`
                        // is captured here, before the arena removal below,
                        // for the deferred region-closed effects.
                        let closed = {
                            let Some(region) = regions
                                .resolve_ref(&self.regions)
                                .get(region_id.arena_index())
                            else {
                                break;
                            };
                            let old_state = region.state();
                            let closed = match effects {
                                LifecycleEffectsSink::NativeBuffered { close_wakes, .. }
                                | LifecycleEffectsSink::NativeCompletion { close_wakes, .. } => {
                                    if let Some(wakes) =
                                        region.prepare_close_deferred(&self.heap_retirements)
                                    {
                                        close_wakes.push(wakes);
                                        region.state() == crate::record::region::RegionState::Closed
                                    } else {
                                        false
                                    }
                                }
                                _ => region.complete_close(),
                            };
                            let new_state = region.state();
                            (
                                closed,
                                old_state,
                                new_state,
                                region.created_at(),
                                region.cancel_reported_at(),
                            )
                        };

                        // Deferred validator accounting check: fires for any
                        // close attempt whose record existed at entry —
                        // including a failed complete_close — matching the
                        // historical machine trajectory.
                        self.emit_region_lifecycle_effect(
                            effects,
                            RegionLifecycleEffect::CloseValidation { region_id },
                        );

                        if closed.0 {
                            self.note_read_biased_region_snapshot_transition(closed.1, closed.2);
                            if let Some(pos) =
                                self.finalizing_regions.iter().position(|&r| r == region_id)
                            {
                                self.finalizing_regions.swap_remove(pos);
                            }
                            self.record_finalizer_close(region_id);

                            // Mark region as finalized in obligation table to prevent
                            // drop-late obligation commits/aborts after region close
                            obligations
                                .resolve_mut(&mut self.obligations)
                                .mark_region_finalized(region_id);

                            // Deferred instrumentation effects: trace event +
                            // lifetime metric (E2 S4b-2/3).
                            self.emit_region_lifecycle_effect(
                                effects,
                                RegionLifecycleEffect::RegionClosed {
                                    region_id,
                                    parent,
                                    created_at: closed.3,
                                    cancel_reported_at: closed.4,
                                },
                            );
                            self.resource_monitor.clear_region_priority(region_id);
                            // The governor admits new regions against its live
                            // envelope count; a closed region must release its
                            // envelope (and any workload lease bound to it).
                            #[cfg(feature = "full-runtime")]
                            let _ = self
                                .swarm_pressure_governor
                                .unregister_region_envelope(region_id);

                            if let Some(parent_id) = parent {
                                // A child's panic reaches its parent apart
                                // from cleanup outcomes, so the subtree's
                                // owner sees it (br-asupersync-b834ta).
                                // Its unfinished cancel batches hold back
                                // the announcement of the parent's close too.
                                let (cleanup_outcome, descendant_panic, cancel_batches) = regions
                                    .resolve_ref(&self.regions)
                                    .get(region_id.arena_index())
                                    .map_or_else(Default::default, |region| {
                                        (
                                            region.closed_cleanup_outcome(),
                                            region.closed_descendant_panic(),
                                            region.unfinished_cancel_batches(),
                                        )
                                    });
                                // Remove from parent
                                if let Some(parent_record) = regions
                                    .resolve_ref(&self.regions)
                                    .get(parent_id.arena_index())
                                {
                                    if let Some(outcome) = cleanup_outcome {
                                        parent_record.record_cleanup_receipt(outcome);
                                    }
                                    if let Some(payload) = descendant_panic {
                                        parent_record.record_descendant_panic(payload);
                                    }
                                    if !cancel_batches.is_empty() {
                                        parent_record.await_cancel_batches(&cancel_batches);
                                    }
                                    parent_record.remove_child(region_id);
                                }
                                // Advance parent in next iteration
                                current = Some(parent_id);
                            }

                            let close_outcome = regions
                                .resolve_ref(&self.regions)
                                .get(region_id.arena_index())
                                .and_then(|region| region.close_outcome());
                            if self.root_region == Some(region_id) {
                                self.root_region = None;
                            }
                            self.remember_closed_region(region_id, close_outcome);
                            // Cleanup: Remove the closed region from the arena to prevent memory leaks
                            regions
                                .resolve_mut(&mut self.regions)
                                .remove(region_id.arena_index());
                            // Keep the validator alive until the preceding
                            // close check and instrumentation have dispatched.
                            // Buffered shard walks must also retire it outside
                            // the table guards, in the same ordered effect sink.
                            self.emit_region_lifecycle_effect(
                                effects,
                                RegionLifecycleEffect::RemoveValidator { region_id },
                            );
                            self.notify_runtime_epoch_advance(
                                super::epoch_tracker::ModuleId::RegionTable,
                            );
                        }
                    }
                }
                crate::record::region::RegionState::Open => {
                    // A sealed region closes itself once its work is done,
                    // without cancelling anything: nothing is left to cancel
                    // (br-asupersync-issue65-criticisms-kpmoy5.2.2). Every task
                    // completion and child close re-drives this walk, so the
                    // check runs at the moment the last piece of work retires.
                    let sealed_and_idle = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                        .is_some_and(|region| {
                            region.is_sealed() && region.pending_obligation_post_count() == 0
                        })
                        && self.can_region_finalize_in(&*regions, tasks, region_id);
                    if !sealed_and_idle {
                        break;
                    }
                    let began = regions
                        .resolve_ref(&self.regions)
                        .get(region_id.arena_index())
                        .is_some_and(|region| region.begin_close_without_subscriber(None));
                    if !began {
                        break;
                    }
                    let now = self.current_runtime_time();
                    self.emit_region_lifecycle_effect(
                        effects,
                        RegionLifecycleEffect::SealedCloseBegin {
                            region_id,
                            parent,
                            now,
                        },
                    );
                    self.notify_runtime_epoch_advance(super::epoch_tracker::ModuleId::RegionTable);
                    // Re-process as Closing: with no live work it finalizes
                    // and closes in the following iterations.
                    current = Some(region_id);
                }
                crate::record::region::RegionState::Closed => {}
            }
        }
    }

    fn remember_closed_region(
        &mut self,
        region_id: RegionId,
        outcome: Option<crate::record::task::TaskOutcome>,
    ) {
        if !self.recently_closed_regions.insert(region_id) {
            return;
        }

        if let Some(outcome) = outcome {
            self.recently_closed_region_outcomes
                .insert(region_id, outcome);
        }

        self.recently_closed_region_order.push_back(region_id);
        while self.recently_closed_region_order.len() > Self::RECENTLY_CLOSED_REGION_CAPACITY {
            if let Some(evicted) = self.recently_closed_region_order.pop_front() {
                self.recently_closed_regions.remove(&evicted);
                self.recently_closed_region_outcomes.remove(&evicted);
            }
        }
    }

    pub(crate) fn finalizer_history(&self) -> &[FinalizerHistoryEvent] {
        &self.finalizer_history
    }

    #[must_use]
    pub(crate) fn loser_drain_history(&self) -> Vec<LoserDrainHistoryEvent> {
        self.loser_drain_history.snapshot()
    }

    #[must_use]
    pub(crate) fn loser_drain_history_handle(&self) -> LoserDrainHistoryHandle {
        Arc::clone(&self.loser_drain_history)
    }

    #[must_use]
    pub(crate) fn supervision_history(&self) -> Vec<SupervisionHistoryEvent> {
        self.supervision_history.snapshot()
    }

    #[must_use]
    pub(crate) fn supervision_history_handle(&self) -> SupervisionHistoryHandle {
        Arc::clone(&self.supervision_history)
    }

    #[must_use]
    pub(crate) fn reply_history(&self) -> Vec<ReplyHistoryEvent> {
        self.reply_history.snapshot()
    }

    #[must_use]
    pub(crate) fn reply_history_handle(&self) -> ReplyHistoryHandle {
        Arc::clone(&self.reply_history)
    }

    #[cfg(test)]
    pub(crate) fn record_finalizer_close_for_test(&mut self, region: RegionId) {
        self.record_finalizer_close(region);
    }

    #[cfg(test)]
    pub(crate) fn enqueue_finalizing_region_for_test(&mut self, region: RegionId) {
        if !self.finalizing_regions.contains(&region) {
            self.finalizing_regions.push(region);
        }
    }

    /// Returns a reference to the resource monitor for graceful degradation.
    ///
    /// The resource monitor tracks memory, file descriptors, CPU load, and network
    /// connections, and triggers degradation policies when thresholds are exceeded.
    pub fn resource_monitor(&self) -> Arc<ResourceMonitor> {
        Arc::clone(&self.resource_monitor)
    }

    /// Sets the pressure handle every task context built from now on carries
    /// (the resource sampler's), or clears it.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_task_pressure(
        &mut self,
        pressure: Option<Arc<crate::types::pressure::SystemPressure>>,
    ) {
        self.task_pressure = pressure;
    }

    /// The pressure handle task contexts carry while resource sampling runs.
    pub(crate) fn task_pressure(&self) -> Option<Arc<crate::types::pressure::SystemPressure>> {
        self.task_pressure.clone()
    }

    #[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
    pub(crate) fn set_deadline_completions(
        &mut self,
        queue: Arc<super::deadline_monitor::DeadlineCompletionQueue>,
    ) {
        self.deadline_completions = Some(queue);
    }

    pub(crate) fn deadline_completions(
        &self,
    ) -> Option<Arc<super::deadline_monitor::DeadlineCompletionQueue>> {
        self.deadline_completions.clone()
    }

    /// `cx` with the runtime's task pressure handle, when sampling runs.
    #[allow(dead_code)]
    fn with_task_pressure(&self, cx: crate::cx::Cx) -> crate::cx::Cx {
        match &self.task_pressure {
            Some(pressure) => cx.with_pressure(Arc::clone(pressure)),
            None => cx,
        }
    }

    /// Sets the priority for a region in the graceful degradation system.
    ///
    /// Higher priority regions (Critical, High) are preserved during resource
    /// pressure, while lower priority regions (Low, BestEffort) are shed first.
    ///
    /// # Arguments
    /// * `region_id` - The region to set the priority for
    /// * `priority` - The new priority level for the region
    ///
    /// # Returns
    /// * `true` if the region exists and priority was set
    /// * `false` if the region does not exist
    pub fn set_region_priority(&mut self, region_id: RegionId, priority: RegionPriority) -> bool {
        if self.regions.get(region_id.arena_index()).is_none() {
            return false;
        }
        self.resource_monitor
            .engine()
            .set_region_priority(region_id, priority);
        true
    }

    /// Checks if the runtime should accept new work based on resource pressure.
    ///
    /// Returns `true` if resource pressure is acceptable for new regions/tasks,
    /// or `false` if the runtime should apply backpressure.
    pub fn should_accept_new_work(&self) -> bool {
        let composite_level = self
            .resource_monitor
            .pressure()
            .composite_degradation_level();
        matches!(
            composite_level,
            DegradationLevel::None | DegradationLevel::Light
        )
    }

    /// Gets the current degradation level and statistics.
    ///
    /// This provides visibility into the current resource pressure state
    /// for monitoring and debugging purposes.
    pub fn degradation_stats(&self) -> DegradationStatsSnapshot {
        self.resource_monitor.engine().stats()
    }

    /// Applies resource-based work shedding decisions during region creation.
    ///
    /// This integrates the graceful degradation system with region creation
    /// by rejecting new regions when resource pressure is high and the
    /// requested region priority is below the shedding threshold.
    ///
    /// # Arguments
    /// * `priority` - Priority of the region being created
    ///
    /// # Returns
    /// * `Ok(())` if the region should be allowed
    /// * `Err(RegionCreateError)` if the region should be rejected due to resource pressure
    pub fn check_resource_pressure_for_region(
        &self,
        priority: RegionPriority,
    ) -> Result<(), RegionCreateError> {
        // First, check using the existing basic resource monitor for critical path compatibility
        let composite_level = self
            .resource_monitor
            .pressure()
            .composite_degradation_level();

        // For critical and high priority regions, always allow through basic check first
        if matches!(priority, RegionPriority::Critical | RegionPriority::High) {
            return Ok(());
        }

        #[cfg(feature = "full-runtime")]
        {
            let minimal_cx = self.create_minimal_cx_for_admission_check();

            match self
                .swarm_pressure_governor
                .check_region_admission(&minimal_cx, priority, None)
            {
                Ok(admission_decision) => match admission_decision.decision {
                    crate::observability::pressure_governor::AdmissionDecision::Admit
                    | crate::observability::pressure_governor::AdmissionDecision::AdmitWithBackpressure => {
                        Ok(())
                    }
                    crate::observability::pressure_governor::AdmissionDecision::Reject => {
                        Err(RegionCreateError::ResourcePressure {
                            requested_priority: priority,
                            reason: admission_decision.reason,
                        })
                    }
                },
                Err(err) => {
                    // Fall back to basic degradation check if swarm governor fails
                    let should_shed = match (composite_level, priority) {
                        (
                            DegradationLevel::Heavy | DegradationLevel::Emergency,
                            RegionPriority::Normal,
                        ) => true,
                        (
                            DegradationLevel::Moderate
                            | DegradationLevel::Heavy
                            | DegradationLevel::Emergency,
                            RegionPriority::Low | RegionPriority::BestEffort,
                        ) => true,
                        _ => false,
                    };

                    if should_shed {
                        return Err(RegionCreateError::ResourcePressure {
                            requested_priority: priority,
                            reason: format!(
                                "Resource pressure level {:?} prevents region creation at priority {:?} (swarm governor error: {})",
                                composite_level, priority, err
                            ),
                        });
                    }
                    Ok(())
                }
            }
        }
        #[cfg(not(feature = "full-runtime"))]
        {
            let should_shed = match (composite_level, priority) {
                (DegradationLevel::Heavy | DegradationLevel::Emergency, RegionPriority::Normal) => {
                    true
                }
                (
                    DegradationLevel::Moderate
                    | DegradationLevel::Heavy
                    | DegradationLevel::Emergency,
                    RegionPriority::Low | RegionPriority::BestEffort,
                ) => true,
                _ => false,
            };

            if should_shed {
                Err(RegionCreateError::ResourcePressure {
                    requested_priority: priority,
                    reason: format!(
                        "Resource pressure level {:?} prevents region creation at priority {:?}",
                        composite_level, priority
                    ),
                })
            } else {
                Ok(())
            }
        }
    }

    /// Creates a minimal Cx for internal admission checks during region creation.
    ///
    /// This creates a lightweight context that can be used for pressure governor
    /// admission decisions without requiring a full region hierarchy.
    fn create_minimal_cx_for_admission_check(&self) -> crate::cx::Cx {
        crate::cx::Cx::new(
            self.root_region.unwrap_or_else(next_bootstrap_region_id),
            next_bootstrap_task_id(),
            Budget::INFINITE,
        )
    }

    /// The envelope that a region declares; nothing is charged to it.
    ///
    /// Only `memory_bytes` has the unit of an envelope field. `cpu_units` and
    /// a cost quota count abstract units, a deadline is a point in time and
    /// `io_bytes` are not operations, so CPU and I/O keep the defaults.
    #[cfg(feature = "full-runtime")]
    fn declared_envelope_of_region(
        region_id: RegionId,
        capability_budget: CapabilityBudget,
    ) -> crate::observability::swarm_pressure_governor::ResourceEnvelope {
        let config = SwarmPressureGovernorConfig::default();
        crate::observability::swarm_pressure_governor::ResourceEnvelope::new(
            region_id,
            capability_budget
                .memory_bytes
                .unwrap_or(config.default_memory_budget_bytes),
            config.default_cpu_budget_ns_per_sec,
            config.default_io_budget_ops_per_sec,
        )
    }
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

/// Serializable identifier snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct IdSnapshot {
    /// Arena index for the entity.
    pub index: u32,
    /// Generation counter for ABA safety.
    pub generation: u32,
}

impl From<RegionId> for IdSnapshot {
    fn from(id: RegionId) -> Self {
        let arena = id.arena_index();
        Self {
            index: arena.index(),
            generation: arena.generation(),
        }
    }
}

impl From<TaskId> for IdSnapshot {
    fn from(id: TaskId) -> Self {
        let arena = id.arena_index();
        Self {
            index: arena.index(),
            generation: arena.generation(),
        }
    }
}

impl From<ObligationId> for IdSnapshot {
    fn from(id: ObligationId) -> Self {
        let arena = id.arena_index();
        Self {
            index: arena.index(),
            generation: arena.generation(),
        }
    }
}

/// Serializable budget snapshot.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct BudgetSnapshot {
    /// Deadline in nanoseconds, if any.
    pub deadline: Option<u64>,
    /// Poll quota for the budget.
    pub poll_quota: u32,
    /// Optional cost quota.
    pub cost_quota: Option<u64>,
    /// Scheduling priority (0-255).
    pub priority: u8,
}

impl From<Budget> for BudgetSnapshot {
    fn from(budget: Budget) -> Self {
        Self {
            deadline: budget.deadline.map(Time::as_nanos),
            poll_quota: budget.poll_quota,
            cost_quota: budget.cost_quota,
            priority: budget.priority,
        }
    }
}

/// Snapshot of the runtime state for debugging or visualization.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct RuntimeSnapshot {
    /// Snapshot timestamp in nanoseconds.
    pub timestamp: u64,
    /// Region snapshots.
    pub regions: Vec<RegionSnapshot>,
    /// Task snapshots.
    pub tasks: Vec<TaskSnapshot>,
    /// Obligation snapshots.
    pub obligations: Vec<ObligationSnapshot>,
    /// Recent trace events (if tracing is enabled).
    pub recent_events: Vec<EventSnapshot>,
    /// Finalizer lifecycle history for oracle hydration.
    ///
    /// A lab runtime keeps the full history. A native runtime keeps the events
    /// of open regions and of only its most recently closed regions.
    pub finalizer_history: Vec<FinalizerHistoryEvent>,
    /// Loser-drain race history for oracle hydration.
    ///
    /// A lab runtime keeps the full history. A native runtime keeps every
    /// in-flight race and only its most recently completed races.
    pub loser_drain_history: Vec<LoserDrainHistoryEvent>,
}

/// Serializable region snapshot.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct RegionSnapshot {
    /// Region identifier.
    pub id: IdSnapshot,
    /// Parent region identifier, if any.
    pub parent_id: Option<IdSnapshot>,
    /// Current region state.
    pub state: RegionStateSnapshot,
    /// Effective budget for the region.
    pub budget: BudgetSnapshot,
    /// Number of child regions.
    pub child_count: usize,
    /// Number of tasks owned by the region.
    pub task_count: usize,
    /// Optional human-friendly name.
    pub name: Option<String>,
}

impl RegionSnapshot {
    fn from_record(record: &RegionRecord) -> Self {
        let child_count = record.child_count();
        let task_count = record.task_count();
        Self {
            id: record.id.into(),
            parent_id: record.parent.map(IdSnapshot::from),
            state: RegionStateSnapshot::from(record.state()),
            budget: BudgetSnapshot::from(record.budget()),
            child_count,
            task_count,
            name: None,
        }
    }
}

/// Serializable region lifecycle state.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum RegionStateSnapshot {
    /// Region is open and accepting work.
    Open,
    /// Region has begun closing.
    Closing,
    /// Region is draining children.
    Draining,
    /// Region is running finalizers.
    Finalizing,
    /// Region is fully closed.
    Closed,
}

impl From<RegionState> for RegionStateSnapshot {
    fn from(state: RegionState) -> Self {
        match state {
            RegionState::Open => Self::Open,
            RegionState::Closing => Self::Closing,
            RegionState::Draining => Self::Draining,
            RegionState::Finalizing => Self::Finalizing,
            RegionState::Closed => Self::Closed,
        }
    }
}

/// Serializable task snapshot.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct TaskSnapshot {
    /// Task identifier.
    pub id: IdSnapshot,
    /// Owning region identifier.
    pub region_id: IdSnapshot,
    /// Current task state.
    pub state: TaskStateSnapshot,
    /// Optional human-friendly name.
    pub name: Option<String>,
    /// Estimated poll count since creation.
    pub poll_count: u64,
    /// Task creation time in nanoseconds.
    pub created_at: u64,
    /// Obligations currently held by the task.
    pub obligations: Vec<IdSnapshot>,
}

impl TaskSnapshot {
    fn from_record(record: &TaskRecord, obligations: Vec<ObligationId>) -> Self {
        let poll_count = record
            .cx_inner
            .as_ref()
            .map(|inner| inner.read())
            .map(|inner| inner.budget_baseline.poll_quota)
            .map_or(0, |baseline| {
                u64::from(baseline.saturating_sub(record.polls_remaining))
            });

        let obligations = obligations.into_iter().map(IdSnapshot::from).collect();

        Self {
            id: record.id.into(),
            region_id: record.owner.into(),
            state: TaskStateSnapshot::from_state(&record.state),
            name: None,
            poll_count,
            created_at: record.created_at().as_nanos(),
            obligations,
        }
    }
}

/// Serializable task lifecycle state.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum TaskStateSnapshot {
    /// Task created but not yet running.
    Created,
    /// Task is running normally.
    Running,
    /// Cancellation requested.
    CancelRequested {
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Task acknowledged cancellation and is cleaning up.
    Cancelling {
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Task is running finalizers.
    Finalizing {
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Task completed with an outcome.
    Completed {
        /// Completion outcome.
        outcome: OutcomeSnapshot,
    },
}

impl TaskStateSnapshot {
    fn from_state(state: &TaskState) -> Self {
        match state {
            TaskState::Created => Self::Created,
            TaskState::Running => Self::Running,
            TaskState::CancelRequested { reason, .. } => Self::CancelRequested {
                reason: CancelReasonSnapshot::from(reason),
            },
            TaskState::Cancelling { reason, .. } => Self::Cancelling {
                reason: CancelReasonSnapshot::from(reason),
            },
            TaskState::Finalizing { reason, .. } => Self::Finalizing {
                reason: CancelReasonSnapshot::from(reason),
            },
            TaskState::Completed(outcome) => Self::Completed {
                outcome: OutcomeSnapshot::from_outcome(outcome),
            },
        }
    }
}

/// Serializable cancellation kind.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum CancelKindSnapshot {
    /// Explicit user cancellation.
    User,
    /// Deadline or timeout cancellation.
    Timeout,
    /// Deadline budget exhaustion.
    Deadline,
    /// Poll quota exhaustion.
    PollQuota,
    /// Cost budget exhaustion.
    CostBudget,
    /// Fail-fast cancellation.
    FailFast,
    /// Race-loser cancellation.
    RaceLost,
    /// Parent region cancelled.
    ParentCancelled,
    /// Resource unavailability cancellation.
    ResourceUnavailable,
    /// Runtime shutdown cancellation.
    Shutdown,
    /// Linked task exit propagation (Spork).
    LinkedExit,
}

impl From<CancelKind> for CancelKindSnapshot {
    fn from(kind: CancelKind) -> Self {
        match kind {
            CancelKind::User => Self::User,
            CancelKind::Timeout => Self::Timeout,
            CancelKind::Deadline => Self::Deadline,
            CancelKind::PollQuota => Self::PollQuota,
            CancelKind::CostBudget => Self::CostBudget,
            CancelKind::FailFast => Self::FailFast,
            CancelKind::RaceLost => Self::RaceLost,
            CancelKind::ParentCancelled => Self::ParentCancelled,
            CancelKind::ResourceUnavailable => Self::ResourceUnavailable,
            CancelKind::Shutdown => Self::Shutdown,
            CancelKind::LinkedExit => Self::LinkedExit,
        }
    }
}

/// Serializable cancellation reason.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct CancelReasonSnapshot {
    /// Cancellation kind.
    pub kind: CancelKindSnapshot,
    /// Originating region identifier.
    pub origin_region: IdSnapshot,
    /// Originating task identifier, if any.
    pub origin_task: Option<IdSnapshot>,
    /// Timestamp when cancellation was requested (nanoseconds).
    pub timestamp: u64,
    /// Optional static message.
    pub message: Option<String>,
    /// Optional parent cause.
    pub cause: Option<Box<Self>>,
}

impl From<&CancelReason> for CancelReasonSnapshot {
    fn from(reason: &CancelReason) -> Self {
        Self {
            kind: CancelKindSnapshot::from(reason.kind()),
            origin_region: reason.origin_region.into(),
            origin_task: reason.origin_task.map(IdSnapshot::from),
            timestamp: reason.timestamp.as_nanos(),
            message: reason.message.clone(),
            cause: reason
                .cause
                .as_deref()
                .map(|cause| Box::new(Self::from(cause))),
        }
    }
}

/// Serializable task outcome summary.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum OutcomeSnapshot {
    /// Task completed successfully.
    Ok,
    /// Task completed with an application error.
    Err {
        /// Optional error message.
        message: Option<String>,
    },
    /// Task completed due to cancellation.
    Cancelled {
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Task panicked.
    Panicked {
        /// Optional panic message.
        message: Option<String>,
    },
}

impl OutcomeSnapshot {
    fn from_outcome(outcome: &Outcome<(), crate::error::Error>) -> Self {
        match outcome {
            Outcome::Ok(()) => Self::Ok,
            Outcome::Err(err) => Self::Err {
                message: Some(err.to_string()),
            },
            Outcome::Cancelled(reason) => Self::Cancelled {
                reason: CancelReasonSnapshot::from(reason),
            },
            Outcome::Panicked(payload) => Self::Panicked {
                message: Some(payload.message().to_string()),
            },
        }
    }
}

/// Serializable down/exit reason.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum DownReasonSnapshot {
    /// Process completed successfully.
    Normal,
    /// Process terminated with an application error.
    Error {
        /// Error message.
        message: String,
    },
    /// Process was cancelled.
    Cancelled {
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Process panicked.
    Panicked {
        /// Panic message.
        message: String,
    },
}

impl From<&crate::monitor::DownReason> for DownReasonSnapshot {
    fn from(reason: &crate::monitor::DownReason) -> Self {
        match reason {
            crate::monitor::DownReason::Normal => Self::Normal,
            crate::monitor::DownReason::Error(message) => Self::Error {
                message: message.clone(),
            },
            crate::monitor::DownReason::Cancelled(reason) => Self::Cancelled {
                reason: CancelReasonSnapshot::from(reason),
            },
            crate::monitor::DownReason::Panicked(payload) => Self::Panicked {
                message: payload.message().to_string(),
            },
        }
    }
}

/// Serializable obligation snapshot.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct ObligationSnapshot {
    /// Obligation identifier.
    pub id: IdSnapshot,
    /// Obligation kind.
    pub kind: ObligationKindSnapshot,
    /// Obligation state.
    pub state: ObligationStateSnapshot,
    /// Task holding the obligation.
    pub holder_task: IdSnapshot,
    /// Region owning the obligation.
    pub owning_region: IdSnapshot,
    /// Time when the obligation was created.
    pub created_at: u64,
}

impl ObligationSnapshot {
    fn from_record(record: &ObligationRecord) -> Self {
        Self {
            id: record.id.into(),
            kind: ObligationKindSnapshot::from(record.kind),
            state: ObligationStateSnapshot::from(record.state),
            holder_task: record.holder.into(),
            owning_region: record.region.into(),
            created_at: record.reserved_at.as_nanos(),
        }
    }
}

/// Serializable obligation kind.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum ObligationKindSnapshot {
    /// Send permit.
    SendPermit,
    /// Acknowledgement.
    Ack,
    /// Lease.
    Lease,
    /// I/O operation.
    IoOp,
    /// Semaphore permit.
    SemaphorePermit,
    /// Open database transaction.
    Transaction,
}

impl From<ObligationKind> for ObligationKindSnapshot {
    fn from(kind: ObligationKind) -> Self {
        match kind {
            ObligationKind::SendPermit => Self::SendPermit,
            ObligationKind::Ack => Self::Ack,
            ObligationKind::Lease => Self::Lease,
            ObligationKind::IoOp => Self::IoOp,
            ObligationKind::SemaphorePermit => Self::SemaphorePermit,
            ObligationKind::Transaction => Self::Transaction,
        }
    }
}

/// Serializable obligation state.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum ObligationStateSnapshot {
    /// Reserved but not yet resolved.
    Reserved,
    /// Committed successfully.
    Committed,
    /// Aborted cleanly.
    Aborted,
    /// Leaked (error).
    Leaked,
}

impl From<ObligationState> for ObligationStateSnapshot {
    fn from(state: ObligationState) -> Self {
        match state {
            ObligationState::Reserved => Self::Reserved,
            ObligationState::Committed => Self::Committed,
            ObligationState::Aborted => Self::Aborted,
            ObligationState::Leaked => Self::Leaked,
        }
    }
}

/// Serializable obligation abort reason.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum ObligationAbortReasonSnapshot {
    /// Aborted due to cancellation.
    Cancel,
    /// Aborted due to error.
    Error,
    /// Explicitly aborted.
    Explicit,
}

impl From<ObligationAbortReason> for ObligationAbortReasonSnapshot {
    fn from(reason: ObligationAbortReason) -> Self {
        match reason {
            ObligationAbortReason::Cancel => Self::Cancel,
            ObligationAbortReason::Error => Self::Error,
            ObligationAbortReason::Explicit => Self::Explicit,
        }
    }
}

/// Serializable trace event snapshot.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct EventSnapshot {
    /// Event schema version.
    pub version: u32,
    /// Sequence number.
    pub seq: u64,
    /// Event timestamp in nanoseconds.
    pub time: u64,
    /// Event kind.
    pub kind: EventKindSnapshot,
    /// Event data payload.
    pub data: EventDataSnapshot,
}

impl EventSnapshot {
    fn from_event(event: &TraceEvent) -> Self {
        Self {
            version: event.version,
            seq: event.seq,
            time: event.time.as_nanos(),
            kind: EventKindSnapshot::from(event.kind),
            data: EventDataSnapshot::from_trace_data(&event.data),
        }
    }
}

/// Serializable trace event kind.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum EventKindSnapshot {
    /// Task was spawned.
    Spawn,
    /// Task was scheduled.
    Schedule,
    /// Task yielded.
    Yield,
    /// Task was woken.
    Wake,
    /// Task was polled.
    Poll,
    /// Task completed.
    Complete,
    /// Cancellation requested.
    CancelRequest,
    /// Cancellation acknowledged.
    CancelAck,
    /// Worker-offload cancellation requested.
    WorkerCancelRequested,
    /// Worker-offload cancellation acknowledged.
    WorkerCancelAcknowledged,
    /// Worker-offload drain phase started.
    WorkerDrainStarted,
    /// Worker-offload drain phase completed.
    WorkerDrainCompleted,
    /// Worker-offload finalize phase completed.
    WorkerFinalizeCompleted,
    /// Region close started.
    RegionCloseBegin,
    /// Region close completed.
    RegionCloseComplete,
    /// Region created.
    RegionCreated,
    /// Region cancelled.
    RegionCancelled,
    /// Obligation reserved.
    ObligationReserve,
    /// Obligation committed.
    ObligationCommit,
    /// Obligation aborted.
    ObligationAbort,
    /// Obligation leaked.
    ObligationLeak,
    /// Time advanced.
    TimeAdvance,
    /// Timer scheduled.
    TimerScheduled,
    /// Timer fired.
    TimerFired,
    /// Timer cancelled.
    TimerCancelled,
    /// I/O interest requested.
    IoRequested,
    /// I/O ready.
    IoReady,
    /// I/O result.
    IoResult,
    /// I/O error.
    IoError,
    /// RNG seed.
    RngSeed,
    /// RNG value.
    RngValue,
    /// Replay checkpoint.
    Checkpoint,
    /// Futurelock detected.
    FuturelockDetected,
    /// Chaos injection occurred.
    ChaosInjection,
    /// User trace point.
    UserTrace,
    /// A monitor was established.
    MonitorCreated,
    /// A monitor was removed.
    MonitorDropped,
    /// A Down notification was delivered.
    DownDelivered,
    /// A link was established.
    LinkCreated,
    /// A link was removed.
    LinkDropped,
    /// An exit signal was delivered to a linked task.
    ExitDelivered,
    /// A spawn request was enqueued onto the spawn mailbox (pre-admission).
    TaskSpawnEnqueued,
    /// A mailbox spawn request was admitted into its region (task created).
    TaskAdmitted,
    /// A server request region installed its request budget.
    BudgetInstalled,
    /// A server request region's budget was consumed/resolved.
    BudgetConsumed,
}

impl From<TraceEventKind> for EventKindSnapshot {
    fn from(kind: TraceEventKind) -> Self {
        match kind {
            TraceEventKind::Spawn => Self::Spawn,
            TraceEventKind::Schedule => Self::Schedule,
            TraceEventKind::Yield => Self::Yield,
            TraceEventKind::Wake => Self::Wake,
            TraceEventKind::Poll => Self::Poll,
            TraceEventKind::Complete => Self::Complete,
            TraceEventKind::CancelRequest => Self::CancelRequest,
            TraceEventKind::CancelAck => Self::CancelAck,
            TraceEventKind::WorkerCancelRequested => Self::WorkerCancelRequested,
            TraceEventKind::WorkerCancelAcknowledged => Self::WorkerCancelAcknowledged,
            TraceEventKind::WorkerDrainStarted => Self::WorkerDrainStarted,
            TraceEventKind::WorkerDrainCompleted => Self::WorkerDrainCompleted,
            TraceEventKind::WorkerFinalizeCompleted => Self::WorkerFinalizeCompleted,
            TraceEventKind::RegionCloseBegin => Self::RegionCloseBegin,
            TraceEventKind::RegionCloseComplete => Self::RegionCloseComplete,
            TraceEventKind::RegionCreated => Self::RegionCreated,
            TraceEventKind::RegionCancelled => Self::RegionCancelled,
            TraceEventKind::ObligationReserve => Self::ObligationReserve,
            TraceEventKind::ObligationCommit => Self::ObligationCommit,
            TraceEventKind::ObligationAbort => Self::ObligationAbort,
            TraceEventKind::ObligationLeak => Self::ObligationLeak,
            TraceEventKind::TimeAdvance => Self::TimeAdvance,
            TraceEventKind::TimerScheduled => Self::TimerScheduled,
            TraceEventKind::TimerFired => Self::TimerFired,
            TraceEventKind::TimerCancelled => Self::TimerCancelled,
            TraceEventKind::IoRequested => Self::IoRequested,
            TraceEventKind::IoReady => Self::IoReady,
            TraceEventKind::IoResult => Self::IoResult,
            TraceEventKind::IoError => Self::IoError,
            TraceEventKind::RngSeed => Self::RngSeed,
            TraceEventKind::RngValue => Self::RngValue,
            TraceEventKind::Checkpoint => Self::Checkpoint,
            TraceEventKind::FuturelockDetected => Self::FuturelockDetected,
            TraceEventKind::ChaosInjection => Self::ChaosInjection,
            TraceEventKind::UserTrace => Self::UserTrace,
            TraceEventKind::MonitorCreated => Self::MonitorCreated,
            TraceEventKind::MonitorDropped => Self::MonitorDropped,
            TraceEventKind::DownDelivered => Self::DownDelivered,
            TraceEventKind::LinkCreated => Self::LinkCreated,
            TraceEventKind::LinkDropped => Self::LinkDropped,
            TraceEventKind::ExitDelivered => Self::ExitDelivered,
            TraceEventKind::TaskSpawnEnqueued => Self::TaskSpawnEnqueued,
            TraceEventKind::TaskAdmitted => Self::TaskAdmitted,
            TraceEventKind::BudgetInstalled => Self::BudgetInstalled,
            TraceEventKind::BudgetConsumed => Self::BudgetConsumed,
        }
    }
}

/// Serializable trace event payload.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub enum EventDataSnapshot {
    /// No additional data.
    None,
    /// Task-related event.
    Task {
        /// Task identifier.
        task: IdSnapshot,
        /// Region identifier.
        region: IdSnapshot,
    },
    /// Region-related event.
    Region {
        /// Region identifier.
        region: IdSnapshot,
        /// Parent region identifier.
        parent: Option<IdSnapshot>,
    },
    /// Obligation-related event.
    Obligation {
        /// Obligation identifier.
        obligation: IdSnapshot,
        /// Task holding the obligation.
        task: IdSnapshot,
        /// Owning region.
        region: IdSnapshot,
        /// Obligation kind.
        kind: ObligationKindSnapshot,
        /// Obligation state.
        state: ObligationStateSnapshot,
        /// Duration held in nanoseconds, if resolved.
        duration_ns: Option<u64>,
        /// Abort reason, if applicable.
        abort_reason: Option<ObligationAbortReasonSnapshot>,
    },
    /// Cancellation-related event.
    Cancel {
        /// Task identifier.
        task: IdSnapshot,
        /// Region identifier.
        region: IdSnapshot,
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Region cancellation event.
    RegionCancel {
        /// Region identifier.
        region: IdSnapshot,
        /// Cancellation reason.
        reason: CancelReasonSnapshot,
    },
    /// Time-related event.
    Time {
        /// Previous time in nanoseconds.
        old: u64,
        /// New time in nanoseconds.
        new: u64,
    },
    /// Timer event.
    Timer {
        /// Timer identifier.
        timer_id: u64,
        /// Deadline in nanoseconds, if applicable.
        deadline: Option<u64>,
    },
    /// I/O request event.
    IoRequested {
        /// I/O token.
        token: u64,
        /// Interest bitflags.
        interest: u8,
    },
    /// I/O ready event.
    IoReady {
        /// I/O token.
        token: u64,
        /// Readiness bitflags.
        readiness: u8,
    },
    /// I/O result event.
    IoResult {
        /// I/O token.
        token: u64,
        /// Bytes transferred.
        bytes: i64,
    },
    /// I/O error event.
    IoError {
        /// I/O token.
        token: u64,
        /// Error kind.
        kind: u8,
    },
    /// RNG seed event.
    RngSeed {
        /// Seed value.
        seed: u64,
    },
    /// RNG value event.
    RngValue {
        /// Generated value.
        value: u64,
    },
    /// Checkpoint event.
    Checkpoint {
        /// Monotonic sequence number.
        sequence: u64,
        /// Active task count.
        active_tasks: u32,
        /// Active region count.
        active_regions: u32,
    },
    /// Futurelock event data.
    Futurelock {
        /// Task identifier.
        task: IdSnapshot,
        /// Region identifier.
        region: IdSnapshot,
        /// Idle steps since last poll.
        idle_steps: u64,
        /// Obligations held at detection time.
        held: Vec<HeldObligationSnapshot>,
    },
    /// Monitor lifecycle event.
    Monitor {
        /// Monitor reference id.
        monitor_ref: u64,
        /// Watcher task id.
        watcher: IdSnapshot,
        /// Watcher region id.
        watcher_region: IdSnapshot,
        /// Monitored task id.
        monitored: IdSnapshot,
    },
    /// Down notification delivery.
    Down {
        /// Monitor reference id.
        monitor_ref: u64,
        /// Watcher task id.
        watcher: IdSnapshot,
        /// Monitored task id.
        monitored: IdSnapshot,
        /// Completion virtual time (nanoseconds).
        completion_vt: u64,
        /// Reason for termination.
        reason: DownReasonSnapshot,
    },
    /// Link lifecycle event.
    Link {
        /// Link reference id.
        link_ref: u64,
        /// One side task id.
        task_a: IdSnapshot,
        /// One side region id.
        region_a: IdSnapshot,
        /// Other side task id.
        task_b: IdSnapshot,
        /// Other side region id.
        region_b: IdSnapshot,
    },
    /// Exit signal delivery.
    Exit {
        /// Link reference id.
        link_ref: u64,
        /// Source task id.
        from: IdSnapshot,
        /// Target task id.
        to: IdSnapshot,
        /// Failure virtual time (nanoseconds).
        failure_vt: u64,
        /// Reason for termination.
        reason: DownReasonSnapshot,
    },
    /// User-defined message.
    Message(String),
    /// Chaos injection details.
    Chaos {
        /// Chaos kind.
        kind: String,
        /// Optional task identifier.
        task: Option<IdSnapshot>,
        /// Additional detail.
        detail: String,
    },
    /// Worker-offload lifecycle data.
    Worker {
        /// Worker runtime instance identifier.
        worker_id: String,
        /// Offloaded job identifier.
        job_id: u64,
        /// Deterministic decision sequence carried by the worker envelope.
        decision_seq: u64,
        /// Stable replay digest carried by the worker envelope.
        replay_hash: u64,
        /// Originating task identifier.
        task: IdSnapshot,
        /// Originating region identifier.
        region: IdSnapshot,
        /// Originating obligation identifier.
        obligation: IdSnapshot,
    },
    /// Server request-region budget data.
    Budget {
        /// Request task.
        task: IdSnapshot,
        /// Request region.
        region: IdSnapshot,
        /// Transport protocol token.
        protocol: String,
        /// Deadline in nanoseconds, if any.
        deadline_ns: Option<u64>,
        /// Poll quota.
        poll_quota: u64,
        /// Cost quota, if any.
        cost_quota: Option<u64>,
        /// Scheduling priority.
        priority: u8,
        /// Budget source token (install events).
        source: Option<String>,
        /// Elapsed nanoseconds (consume events).
        elapsed_ns: Option<u64>,
        /// Outcome token (consume events).
        outcome: Option<String>,
    },
}

impl EventDataSnapshot {
    #[allow(clippy::too_many_lines)]
    fn from_trace_data(data: &TraceData) -> Self {
        match data {
            TraceData::None => Self::None,
            TraceData::Task { task, region } => Self::Task {
                task: (*task).into(),
                region: (*region).into(),
            },
            TraceData::Budget {
                task,
                region,
                protocol,
                deadline_ns,
                poll_quota,
                cost_quota,
                priority,
                source,
                elapsed_ns,
                outcome,
            } => Self::Budget {
                task: (*task).into(),
                region: (*region).into(),
                protocol: protocol.clone(),
                deadline_ns: *deadline_ns,
                poll_quota: *poll_quota,
                cost_quota: *cost_quota,
                priority: *priority,
                source: source.clone(),
                elapsed_ns: *elapsed_ns,
                outcome: outcome.clone(),
            },
            TraceData::Region { region, parent } => Self::Region {
                region: (*region).into(),
                parent: parent.map(IdSnapshot::from),
            },
            TraceData::Obligation {
                obligation,
                task,
                region,
                kind,
                state,
                duration_ns,
                abort_reason,
            } => Self::Obligation {
                obligation: (*obligation).into(),
                task: (*task).into(),
                region: (*region).into(),
                kind: ObligationKindSnapshot::from(*kind),
                state: ObligationStateSnapshot::from(*state),
                duration_ns: *duration_ns,
                abort_reason: abort_reason.map(ObligationAbortReasonSnapshot::from),
            },
            TraceData::Cancel {
                task,
                region,
                reason,
            } => Self::Cancel {
                task: (*task).into(),
                region: (*region).into(),
                reason: CancelReasonSnapshot::from(reason),
            },
            TraceData::RegionCancel { region, reason } => Self::RegionCancel {
                region: (*region).into(),
                reason: CancelReasonSnapshot::from(reason),
            },
            TraceData::Time { old, new } => Self::Time {
                old: old.as_nanos(),
                new: new.as_nanos(),
            },
            TraceData::Timer { timer_id, deadline } => Self::Timer {
                timer_id: *timer_id,
                deadline: deadline.map(Time::as_nanos),
            },
            TraceData::IoRequested { token, interest } => Self::IoRequested {
                token: *token,
                interest: *interest,
            },
            TraceData::IoReady { token, readiness } => Self::IoReady {
                token: *token,
                readiness: *readiness,
            },
            TraceData::IoResult { token, bytes } => Self::IoResult {
                token: *token,
                bytes: *bytes,
            },
            TraceData::IoError { token, kind } => Self::IoError {
                token: *token,
                kind: *kind,
            },
            TraceData::RngSeed { seed } => Self::RngSeed { seed: *seed },
            TraceData::RngValue { value } => Self::RngValue { value: *value },
            TraceData::Checkpoint {
                sequence,
                active_tasks,
                active_regions,
            } => Self::Checkpoint {
                sequence: *sequence,
                active_tasks: *active_tasks,
                active_regions: *active_regions,
            },
            TraceData::Futurelock {
                task,
                region,
                idle_steps,
                held,
            } => Self::Futurelock {
                task: (*task).into(),
                region: (*region).into(),
                idle_steps: *idle_steps,
                held: held
                    .iter()
                    .map(|(obligation, kind)| HeldObligationSnapshot {
                        obligation: (*obligation).into(),
                        kind: ObligationKindSnapshot::from(*kind),
                    })
                    .collect(),
            },
            TraceData::Monitor {
                monitor_ref,
                watcher,
                watcher_region,
                monitored,
            } => Self::Monitor {
                monitor_ref: *monitor_ref,
                watcher: (*watcher).into(),
                watcher_region: (*watcher_region).into(),
                monitored: (*monitored).into(),
            },
            TraceData::Down {
                monitor_ref,
                watcher,
                monitored,
                completion_vt,
                reason,
            } => Self::Down {
                monitor_ref: *monitor_ref,
                watcher: (*watcher).into(),
                monitored: (*monitored).into(),
                completion_vt: completion_vt.as_nanos(),
                reason: DownReasonSnapshot::from(reason),
            },
            TraceData::Link {
                link_ref,
                task_a,
                region_a,
                task_b,
                region_b,
            } => Self::Link {
                link_ref: *link_ref,
                task_a: (*task_a).into(),
                region_a: (*region_a).into(),
                task_b: (*task_b).into(),
                region_b: (*region_b).into(),
            },
            TraceData::Exit {
                link_ref,
                from,
                to,
                failure_vt,
                reason,
            } => Self::Exit {
                link_ref: *link_ref,
                from: (*from).into(),
                to: (*to).into(),
                failure_vt: failure_vt.as_nanos(),
                reason: DownReasonSnapshot::from(reason),
            },
            TraceData::Message(message) => Self::Message(message.clone()),
            TraceData::Chaos { kind, task, detail } => Self::Chaos {
                kind: kind.clone(),
                task: task.map(IdSnapshot::from),
                detail: detail.clone(),
            },
            TraceData::Worker {
                worker_id,
                job_id,
                decision_seq,
                replay_hash,
                task,
                region,
                obligation,
            } => Self::Worker {
                worker_id: worker_id.clone(),
                job_id: *job_id,
                decision_seq: *decision_seq,
                replay_hash: *replay_hash,
                task: (*task).into(),
                region: (*region).into(),
                obligation: (*obligation).into(),
            },
        }
    }
}

/// Serializable representation of a held obligation at futurelock detection.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "full-serialization", derive(Serialize, Deserialize))]
pub struct HeldObligationSnapshot {
    /// Obligation identifier.
    pub obligation: IdSnapshot,
    /// Obligation kind.
    pub kind: ObligationKindSnapshot,
}

#[cfg(test)]
#[path = "state_completion_observer_test_support_inline_tests.rs"]
pub(crate) mod completion_observer_test_support;

#[cfg(test)]
#[path = "state_spawn_observer_test_support_inline_tests.rs"]
pub(crate) mod spawn_observer_test_support;

/// Delivers the lifecycle observations (region close and drain, obligation
/// metrics, leak and protocol logs, debt work) that a completion with suppressed
/// observers carries, inline and each panic-contained, as they were delivered
/// before they were deferred past the unlock (r29-e8 review of 6d9daa46c). The
/// rest of the token then drops, leaking its payload as its `Drop` documents.
/// Only for a suppression with no later unlock point; unwind paths carry these
/// in their [`TaskCompletionRetirements`] instead.
fn deliver_suppressed_lifecycle(mut observer: TaskCompletionObserver) {
    // This exceptional path can still own a runtime lock. Publishing only
    // runtime-owned facts is callback-free; the monitor dispatches them later.
    if let Some(completion) = observer.deadline_completion.take() {
        completion.publish();
    }
    if let Some(TaskCompletionObserverPayload::Completed { metrics, .. }) =
        observer.payload.as_ref()
    {
        for effect in observer.lifecycle.drain(..) {
            contain_metrics_hook(|| effect.dispatch(&**metrics));
        }
    }
    drop(observer);
}

/// Runs a metrics hook that the runtime calls under its own lock, so a
/// panicking provider cannot unwind through runtime bookkeeping. The payload
/// is user data whose drop could panic again; it is leaked, as elsewhere here.
fn contain_metrics_hook(hook: impl FnOnce()) {
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook)) {
        std::mem::forget(payload);
    }
}

#[cfg(test)]
#[path = "state_metamorphic.rs"]
mod state_metamorphic;
#[cfg(test)]
#[allow(clippy::too_many_lines)]
#[path = "state_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "state_obligation_transfer_epoch_tests_inline_tests.rs"]
mod obligation_transfer_epoch_tests;

#[cfg(test)]
#[path = "state_oracle_history_retention_tests_inline_tests.rs"]
mod oracle_history_retention_tests;

#[cfg(test)]
#[test]
fn captured_terminal_fast_cancellation_without_reason_is_refused() {
    let state = RuntimeState::new();
    let trace = state.trace_handle();
    let recorder = crate::trace::capture::ScheduleCaptureRecorder::new(trace.clone(), 1);
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    let budget = Budget::new();
    let reason = CancelReason::user("fast cancellation witness");
    let inner = Arc::new(crate::sync::pl::RwLock::new(
        crate::types::task_context::CxInner::new(region, task, budget),
    ));
    let mut record = TaskRecord::new(task, region, budget);
    record.set_cx_inner(Arc::clone(&inner));

    trace.record_event(|seq| TraceEvent::spawn(seq, Time::ZERO, task, region));
    let start = trace.begin_cancellation_publication(task);
    let mut request_sequence = None;
    trace.record_event(|seq| {
        request_sequence = Some(seq);
        TraceEvent::cancel_request(seq, Time::ZERO, task, region, reason.clone())
    });
    trace.finish_cancellation_publication(
        start,
        request_sequence,
        Some(reason.cleanup_budget()),
        false,
    );
    {
        let guard = inner.read();
        guard.fast_cancel.store(true, Ordering::Release);
        assert!(!guard.cancel_requested);
        assert!(guard.cancel_reason.is_none());
        assert!(guard.is_cancel_requested());
    }
    recorder.record(Some(0), |seq| {
        TraceEvent::poll(seq, Time::ZERO, task, region)
    });
    record.state = TaskState::Completed(Outcome::Ok(()));
    state.record_task_completion_trace_event(&record, Severity::Ok, |seq| {
        TraceEvent::complete(seq, Time::ZERO, task, region)
    });

    assert!(matches!(
        recorder
            .snapshot()
            .production_schedule_with_cancellation()
            .unwrap_err(),
        crate::trace::capture::ScheduleCaptureError::CancellationOrder {
            reason: "terminal cancellation reason is missing or differs from the witnessed request",
            ..
        }
    ));
}

#[cfg(test)]
#[path = "state_mailbox_observer_test_support.rs"]
pub(crate) mod mailbox_observer_test_support;

#[cfg(test)]
#[path = "state_close_wake_test_support.rs"]
pub(crate) mod close_wake_test_support;
