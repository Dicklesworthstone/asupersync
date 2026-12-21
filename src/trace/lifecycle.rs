//! Bounded runtime lifecycle observation and independent formal rule checker.
//!
//! This module exposes an opt-in, bounded observation path for core runtime
//! lifecycle transitions across both the native runtime and the deterministic
//! lab runtime, together with an independent decoder and transition-rule
//! verifier covering the published region, task, cancellation, obligation,
//! budget, and finalization rules (`asupersync_v4_formal_semantics.md`).
//!
//! Design properties:
//! - **Disabled by default**: when observation is not enabled, runtimes perform
//!   no extra locking, allocation, or trace recording, preserving public
//!   execution outcomes identically.
//! - **Explicitly bounded**: retained events never exceed the configured
//!   capacity. Overflow records `dropped_events > 0`, and the independent
//!   checker returns [`FormalLifecycleVerdict::Incomplete`] rather than
//!   silently passing a truncated trace.
//! - **Slot + generation identity**: every region, task, and obligation carries
//!   its arena `(slot, generation)` pair so reused slots are cleanly
//!   distinguished from stale identities.
//! - **Concurrency-preserving**: rules validate per-entity causal preconditions
//!   without forcing unrelated concurrent operations to serialize.
//! - **Forced-retirement discrimination**: unsupported forced retirement is
//!   explicitly distinguished from cooperative cancellation cleanup.

use crate::record::region::RegionState;
use crate::record::{ObligationAbortReason, ObligationKind};
use crate::sync::pl::Mutex;
use crate::types::{CancelKind, ObligationId, RegionId, Severity, TaskId, Time};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// Default bounded capacity for [`LifecycleObservationConfig`].
pub const DEFAULT_LIFECYCLE_OBSERVATION_CAPACITY: usize = 4096;

/// Explicit `(slot, generation)` arena identity preserved across slot reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct SlotIdentity {
    /// Arena slot index.
    pub slot: u32,
    /// Arena generation counter incremented whenever the slot is recycled.
    pub generation: u32,
}

impl SlotIdentity {
    /// Constructs a slot identity directly from raw `(slot, generation)` parts.
    #[must_use]
    pub const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Extracts `(slot, generation)` from a [`RegionId`].
    #[must_use]
    pub const fn from_region(id: RegionId) -> Self {
        let idx = id.arena_index();
        Self {
            slot: idx.index(),
            generation: idx.generation(),
        }
    }

    /// Extracts `(slot, generation)` from a [`TaskId`].
    #[must_use]
    pub const fn from_task(id: TaskId) -> Self {
        let idx = id.arena_index();
        Self {
            slot: idx.index(),
            generation: idx.generation(),
        }
    }

    /// Extracts `(slot, generation)` from an [`ObligationId`].
    #[must_use]
    pub const fn from_obligation(id: ObligationId) -> Self {
        let idx = id.arena_index();
        Self {
            slot: idx.index(),
            generation: idx.generation(),
        }
    }
}

impl fmt::Display for SlotIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "slot={}@gen={}", self.slot, self.generation)
    }
}

impl From<RegionId> for SlotIdentity {
    fn from(id: RegionId) -> Self {
        Self::from_region(id)
    }
}

impl From<TaskId> for SlotIdentity {
    fn from(id: TaskId) -> Self {
        Self::from_task(id)
    }
}

impl From<ObligationId> for SlotIdentity {
    fn from(id: ObligationId) -> Self {
        Self::from_obligation(id)
    }
}

/// Which runtime produced a [`LifecycleTraceSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleRuntimeKind {
    /// Production native runtime (`RuntimeBuilder` / `Runtime`).
    Native,
    /// Deterministic lab runtime (`LabRuntime`).
    Lab,
    /// Synthetic or mutated trace constructed directly by a test or tool.
    Synthetic,
}

/// Serializable mirror of [`RegionState`] for formal trace decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleRegionState {
    /// Region is open and accepting children, tasks, and finalizers.
    Open,
    /// Region close began; new regular spawns are rejected.
    Closing,
    /// Region is actively draining live children or tasks.
    Draining,
    /// All children and regular tasks finished; region finalizers execute LIFO.
    Finalizing,
    /// Terminal closed state (all children, tasks, obligations, and finalizers settled).
    Closed,
}

impl From<RegionState> for LifecycleRegionState {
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

/// Runtime transition cause attached to a region state edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum RegionTransitionCause {
    /// Explicit structured close began (`Scope::region` / close path).
    CloseBegin,
    /// Cancellation request initiated closing.
    CancelRequest,
    /// Sealed region automatically began closing after work became idle.
    SealedAutoClose,
    /// Closing region entered `Draining` to wait on live children.
    BeginDrain,
    /// All children and regular tasks completed; region entered `Finalizing`.
    BeginFinalize,
    /// Finalizers and obligations settled; region entered terminal `Closed`.
    CompleteClose,
}

/// Distinguishes cooperative cleanup from unsupported forced retirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum TaskRetirementMode {
    /// Task finished through normal return, error/panic, or cooperative
    /// cancellation cleanup.
    Cooperative,
    /// Task was retired forcibly without cooperative cancellation drain
    /// (for example, unstarted orphan recycling or forced teardown).
    ForcedRetirement,
}

/// Kind of budget charge observed on a live task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum BudgetChargeKind {
    /// One poll charged against the task's poll quota.
    PollQuota,
    /// Explicit cost units charged against the task's cost quota.
    CostQuota,
    /// Task deadline budget elapsed.
    DeadlineExceeded,
}

/// Serializable mirror of [`ObligationKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleObligationKind {
    /// Two-phase channel send permit.
    SendPermit,
    /// Message acknowledgement obligation.
    Ack,
    /// Resource lease obligation.
    Lease,
    /// Pending I/O operation obligation.
    IoOp,
    /// Semaphore permit obligation.
    SemaphorePermit,
    /// Database transaction obligation.
    Transaction,
}

impl From<ObligationKind> for LifecycleObligationKind {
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

/// Serializable mirror of [`ObligationAbortReason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleAbortReason {
    /// Aborted during cancellation cleanup.
    Cancel,
    /// Aborted due to an operation error.
    Error,
    /// Explicitly aborted by caller code.
    Explicit,
}

impl From<ObligationAbortReason> for LifecycleAbortReason {
    fn from(reason: ObligationAbortReason) -> Self {
        match reason {
            ObligationAbortReason::Cancel => Self::Cancel,
            ObligationAbortReason::Error => Self::Error,
            ObligationAbortReason::Explicit => Self::Explicit,
        }
    }
}

/// Serializable mirror of [`CancelKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleCancelKind {
    /// User-initiated cancellation.
    User,
    /// Timeout cancellation.
    Timeout,
    /// Deadline budget exhaustion.
    Deadline,
    /// Poll quota exhaustion.
    PollQuota,
    /// Cost quota exhaustion.
    CostBudget,
    /// Fail-fast sibling error propagation.
    FailFast,
    /// Race loser cancellation.
    RaceLost,
    /// Parent region cancellation propagation.
    ParentCancelled,
    /// Resource unavailability cancellation.
    ResourceUnavailable,
    /// Runtime shutdown cancellation.
    Shutdown,
    /// Linked task exit propagation.
    LinkedExit,
}

impl From<CancelKind> for LifecycleCancelKind {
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

/// Serializable mirror of [`Severity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleSeverity {
    /// Successful completion.
    Ok,
    /// Application error completion.
    Err,
    /// Cancelled completion.
    Cancelled,
    /// Panicked completion.
    Panicked,
}

impl From<Severity> for LifecycleSeverity {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Ok => Self::Ok,
            Severity::Err => Self::Err,
            Severity::Cancelled => Self::Cancelled,
            Severity::Panicked => Self::Panicked,
        }
    }
}

/// Formal lifecycle transition event emitted by the bounded observer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleEventKind {
    /// A region was created in state `Open`.
    RegionCreated {
        /// Newly minted region `(slot, generation)`.
        region: SlotIdentity,
        /// Owning parent region, or `None` for a root region.
        parent: Option<SlotIdentity>,
    },
    /// A region transitioned between formal [`LifecycleRegionState`] phases.
    RegionStateChanged {
        /// Region `(slot, generation)`.
        region: SlotIdentity,
        /// Parent region, if any.
        parent: Option<SlotIdentity>,
        /// State prior to the transition.
        from: LifecycleRegionState,
        /// State after the transition.
        to: LifecycleRegionState,
        /// Cause of the transition.
        cause: RegionTransitionCause,
    },
    /// Cancellation was requested on a region.
    RegionCancelRequested {
        /// Cancelled region `(slot, generation)`.
        region: SlotIdentity,
        /// Cancellation kind.
        reason_kind: LifecycleCancelKind,
    },
    /// A task was admitted and spawned into a region.
    TaskSpawned {
        /// Task `(slot, generation)`.
        task: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// True when spawned as a region finalizer task during `Finalizing`.
        is_finalizer: bool,
    },
    /// Cancellation was requested on a live task.
    TaskCancelRequested {
        /// Target task `(slot, generation)`.
        task: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Effective cancellation kind.
        reason_kind: LifecycleCancelKind,
        /// Cleanup poll quota installed by the cancellation budget.
        cleanup_poll_quota: u32,
        /// Cleanup cost quota installed by the cancellation budget.
        cleanup_cost_quota: Option<u64>,
    },
    /// A task cooperatively acknowledged cancellation at a checkpoint.
    TaskCancelAcknowledged {
        /// Task `(slot, generation)`.
        task: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Acknowledged cancellation kind.
        reason_kind: LifecycleCancelKind,
    },
    /// A task reached terminal completion or forced retirement.
    TaskCompleted {
        /// Task `(slot, generation)`.
        task: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Terminal outcome severity.
        severity: LifecycleSeverity,
        /// Cooperative cleanup vs unsupported forced retirement.
        retirement: TaskRetirementMode,
    },
    /// A two-phase obligation was reserved.
    ObligationReserved {
        /// Obligation `(slot, generation)`.
        obligation: SlotIdentity,
        /// Holder task `(slot, generation)`.
        holder: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Obligation kind.
        kind: LifecycleObligationKind,
    },
    /// A reserved obligation was committed.
    ObligationCommitted {
        /// Obligation `(slot, generation)`.
        obligation: SlotIdentity,
        /// Holder task `(slot, generation)`.
        holder: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Obligation kind.
        kind: LifecycleObligationKind,
    },
    /// A reserved obligation was aborted cleanly.
    ObligationAborted {
        /// Obligation `(slot, generation)`.
        obligation: SlotIdentity,
        /// Holder task `(slot, generation)`.
        holder: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Obligation kind.
        kind: LifecycleObligationKind,
        /// Abort reason.
        reason: LifecycleAbortReason,
    },
    /// A reserved obligation leaked without settlement.
    ObligationLeaked {
        /// Obligation `(slot, generation)`.
        obligation: SlotIdentity,
        /// Holder task `(slot, generation)`.
        holder: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Obligation kind.
        kind: LifecycleObligationKind,
    },
    /// A reserved obligation transferred ownership between live tasks/regions.
    ObligationTransferred {
        /// Obligation `(slot, generation)`.
        obligation: SlotIdentity,
        /// Previous holder task `(slot, generation)`.
        from_holder: SlotIdentity,
        /// Previous owning region `(slot, generation)`.
        from_region: SlotIdentity,
        /// New holder task `(slot, generation)`.
        to_holder: SlotIdentity,
        /// New owning region `(slot, generation)`.
        to_region: SlotIdentity,
    },
    /// A budget quota was charged on a live task.
    BudgetCharged {
        /// Charged task `(slot, generation)`.
        task: SlotIdentity,
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Budget resource charged.
        kind: BudgetChargeKind,
        /// Poll quota remaining after the charge.
        remaining_polls: u32,
        /// Cost quota remaining after the charge, if finite.
        remaining_cost: Option<u64>,
        /// True when the charged quota was already exhausted or reached zero.
        exhausted: bool,
    },
    /// A finalizer was registered onto an open region's LIFO stack.
    FinalizerRegistered {
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Unique runtime finalizer identifier.
        finalizer_id: u64,
        /// True for async finalizers, false for synchronous finalizers.
        is_async: bool,
    },
    /// A registered finalizer started executing during region finalization.
    FinalizerStarted {
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Finalizer identifier popped from the LIFO stack.
        finalizer_id: u64,
        /// Finalizer execution task, when scheduled as an async task.
        task: Option<SlotIdentity>,
        /// True for async finalizers, false for synchronous finalizers.
        is_async: bool,
    },
    /// A started finalizer finished executing.
    FinalizerCompleted {
        /// Owning region `(slot, generation)`.
        region: SlotIdentity,
        /// Completed finalizer identifier.
        finalizer_id: u64,
        /// Finalizer execution task, if scheduled as an async task.
        task: Option<SlotIdentity>,
        /// True when the finalizer completed without panic/cancellation.
        succeeded: bool,
    },
}

/// One sequenced formal lifecycle observation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleEvent {
    /// Strictly increasing observation sequence number.
    pub seq: u64,
    /// Runtime timestamp in nanoseconds at observation.
    pub time_ns: u64,
    /// Typed lifecycle transition payload.
    pub kind: LifecycleEventKind,
}

/// Configuration for opt-in bounded runtime lifecycle observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleObservationConfig {
    /// Maximum number of lifecycle events retained in memory.
    ///
    /// Events beyond this bound increment `dropped_events` without growing the
    /// retained vector, causing formal trace verification to report
    /// [`FormalLifecycleVerdict::Incomplete`].
    pub capacity: usize,
}

impl LifecycleObservationConfig {
    /// Creates a bounded lifecycle observation configuration with `capacity`.
    ///
    /// Capacities below `1` are clamped to `1`.
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity: if capacity == 0 { 1 } else { capacity },
        }
    }
}

impl Default for LifecycleObservationConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_LIFECYCLE_OBSERVATION_CAPACITY,
        }
    }
}

#[derive(Debug)]
struct LifecycleBuffer {
    events: Vec<LifecycleEvent>,
    capacity: usize,
    next_seq: u64,
    total_observed: u64,
    dropped_events: u64,
}

impl LifecycleBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            events: Vec::new(),
            capacity: capacity.max(1),
            next_seq: 0,
            total_observed: 0,
            dropped_events: 0,
        }
    }

    fn record(&mut self, time: Time, kind: LifecycleEventKind) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_observed = self.total_observed.saturating_add(1);
        if self.events.len() < self.capacity {
            self.events.push(LifecycleEvent {
                seq,
                time_ns: time.as_nanos(),
                kind,
            });
        } else {
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
    }
}

#[derive(Debug)]
struct LifecycleObserverInner {
    runtime_kind: LifecycleRuntimeKind,
    seed: Option<u64>,
    buffer: Mutex<LifecycleBuffer>,
}

/// Thread-safe, bounded handle for recording runtime lifecycle events.
#[derive(Debug, Clone)]
pub struct LifecycleObserverHandle {
    inner: Arc<LifecycleObserverInner>,
}

impl LifecycleObserverHandle {
    /// Creates a new bounded lifecycle observer handle.
    #[must_use]
    pub fn new(
        runtime_kind: LifecycleRuntimeKind,
        seed: Option<u64>,
        config: LifecycleObservationConfig,
    ) -> Self {
        Self {
            inner: Arc::new(LifecycleObserverInner {
                runtime_kind,
                seed,
                buffer: Mutex::new(LifecycleBuffer::new(config.capacity)),
            }),
        }
    }

    /// Records a single lifecycle event under the bounded leaf mutex.
    pub fn record(&self, time: Time, kind: LifecycleEventKind) {
        self.inner.buffer.lock().record(time, kind);
    }

    /// Takes an immutable point-in-time snapshot of all retained observations.
    #[must_use]
    pub fn snapshot(&self) -> LifecycleTraceSnapshot {
        let guard = self.inner.buffer.lock();
        LifecycleTraceSnapshot {
            runtime_kind: self.inner.runtime_kind,
            seed: self.inner.seed,
            capacity: guard.capacity,
            total_observed: guard.total_observed,
            dropped_events: guard.dropped_events,
            events: guard.events.clone(),
        }
    }
}

/// Immutable bounded lifecycle trace snapshot ready for independent decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleTraceSnapshot {
    /// Runtime that produced this trace.
    pub runtime_kind: LifecycleRuntimeKind,
    /// Deterministic seed when captured under the lab runtime.
    pub seed: Option<u64>,
    /// Maximum retained event capacity.
    pub capacity: usize,
    /// Total lifecycle observations emitted before the snapshot.
    pub total_observed: u64,
    /// Number of observations dropped because `capacity` was reached.
    pub dropped_events: u64,
    /// Retained lifecycle events in sequence order.
    pub events: Vec<LifecycleEvent>,
}

impl LifecycleTraceSnapshot {
    /// Returns true if any observations were dropped or omitted.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.dropped_events > 0 || self.total_observed > self.events.len() as u64
    }

    /// Serializes this snapshot to canonical JSON for independent decoding.
    #[cfg(feature = "full-serialization")]
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Decodes a serialized lifecycle trace JSON payload independently.
    #[cfg(feature = "full-serialization")]
    pub fn from_json(input: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(input)
    }
}

/// Options controlling end-of-trace terminal checks in [`check_lifecycle_trace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
#[allow(clippy::struct_excessive_bools)]
pub struct FormalLifecycleCheckOptions {
    /// Require every spawned task to reach `TaskCompleted` by trace end.
    pub require_all_tasks_completed: bool,
    /// Require every reserved obligation to be committed or aborted by trace end.
    pub require_all_obligations_settled: bool,
    /// Require every child region (`parent.is_some()`) to reach `Closed`.
    pub require_child_regions_closed: bool,
    /// Require every root region (`parent.is_none()`) to reach `Closed`.
    pub require_root_regions_closed: bool,
    /// Enforce LIFO ordering when starting registered finalizers.
    pub check_finalizer_lifo: bool,
}

impl FormalLifecycleCheckOptions {
    /// Strict terminal quiescence checks for a fully drained runtime/lab run.
    #[must_use]
    pub const fn terminal() -> Self {
        Self {
            require_all_tasks_completed: true,
            require_all_obligations_settled: true,
            require_child_regions_closed: true,
            require_root_regions_closed: true,
            check_finalizer_lifo: true,
        }
    }

    /// Terminal checks for a live runtime snapshot whose root region remains
    /// open while all child regions, tasks, obligations, and finalizers settled.
    #[must_use]
    pub const fn live_root_terminal_children() -> Self {
        Self {
            require_all_tasks_completed: true,
            require_all_obligations_settled: true,
            require_child_regions_closed: true,
            require_root_regions_closed: false,
            check_finalizer_lifo: true,
        }
    }
}

impl Default for FormalLifecycleCheckOptions {
    fn default() -> Self {
        Self::terminal()
    }
}

/// Named first formal rule violation detected while decoding a lifecycle trace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleRuleMismatch {
    /// Stable rule identifier (for example, `FML-OBL-003` or `FML-RETIRE-001`).
    pub rule_id: String,
    /// Published rule name from the formal semantics.
    pub rule_name: String,
    /// Zero-based index in `snapshot.events`, or `None` for end-of-trace checks.
    pub event_index: Option<usize>,
    /// Sequence number of the violating event, if applicable.
    pub event_seq: Option<u64>,
    /// Human-readable mismatch explanation.
    pub detail: String,
}

impl fmt::Display for LifecycleRuleMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.event_index, self.event_seq) {
            (Some(idx), Some(seq)) => write!(
                f,
                "{} ({}) at event[{idx}] seq={seq}: {}",
                self.rule_id, self.rule_name, self.detail
            ),
            _ => write!(
                f,
                "{} ({}) at trace-end: {}",
                self.rule_id, self.rule_name, self.detail
            ),
        }
    }
}

impl std::error::Error for LifecycleRuleMismatch {}

/// Verdict returned by the independent formal lifecycle rule checker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum FormalLifecycleVerdict {
    /// Every observed transition and terminal check satisfied the formal rules.
    Legal {
        /// Number of lifecycle events checked.
        checked_events: usize,
        /// Distinct region `(slot, generation)` identities observed.
        regions_observed: usize,
        /// Distinct task `(slot, generation)` identities observed.
        tasks_observed: usize,
        /// Distinct obligation `(slot, generation)` identities observed.
        obligations_observed: usize,
        /// Total budget charge events observed.
        budget_charges_observed: usize,
        /// Total finalizer registrations observed.
        finalizers_observed: usize,
        /// Number of times a retired arena slot was legally reused at a higher generation.
        slot_reuses_observed: usize,
    },
    /// The trace was truncated or incomplete and cannot be certified legal.
    Incomplete {
        /// Stable incompleteness identifier (`FML-TRUNC-001`).
        rule_id: String,
        /// Number of events retained in the snapshot.
        retained_events: usize,
        /// Total observations emitted before snapshot.
        total_observed: u64,
        /// Observations dropped due to bounded capacity.
        dropped_events: u64,
        /// Human-readable reason.
        detail: String,
    },
    /// The trace violated a formal transition or terminal settlement rule.
    Mismatch(LifecycleRuleMismatch),
}

impl FormalLifecycleVerdict {
    /// Returns true only when the verdict is [`FormalLifecycleVerdict::Legal`].
    #[must_use]
    pub const fn is_legal(&self) -> bool {
        matches!(self, Self::Legal { .. })
    }

    /// Returns true when the verdict is [`FormalLifecycleVerdict::Incomplete`].
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        matches!(self, Self::Incomplete { .. })
    }

    /// Returns the first mismatch if the verdict is [`FormalLifecycleVerdict::Mismatch`].
    #[must_use]
    pub const fn mismatch(&self) -> Option<&LifecycleRuleMismatch> {
        match self {
            Self::Mismatch(m) => Some(m),
            Self::Legal { .. } | Self::Incomplete { .. } => None,
        }
    }
}

/// Preserved artifact for the first schedule that failed formal verification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct DivergentScheduleArtifact {
    /// Deterministic seed that produced the divergence, if applicable.
    pub seed: Option<u64>,
    /// Runtime kind that produced the trace.
    pub runtime_kind: LifecycleRuntimeKind,
    /// Exact command to replay this schedule.
    pub replay_command: String,
    /// Named first mismatch or incomplete verdict.
    pub verdict: FormalLifecycleVerdict,
    /// Full bounded trace snapshot for the divergent schedule.
    pub trace: LifecycleTraceSnapshot,
}

/// Execution status for a single case in a [`LifecycleAuditReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum LifecycleCaseStatus {
    /// Case executed and satisfied its expected verdict.
    Passed,
    /// Case executed and produced an unexpected verdict.
    Failed,
    /// Case was not executed (reported separately from failures).
    Unrun,
}

/// Structured result of one verification case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleCaseReport {
    /// Stable case identifier.
    pub name: String,
    /// Pass/fail/unrun status.
    pub status: LifecycleCaseStatus,
    /// Seed used, if deterministic.
    pub seed: Option<u64>,
    /// Replay command for this case.
    pub replay_command: String,
    /// Observed verdict, when executed.
    pub verdict: Option<FormalLifecycleVerdict>,
    /// Concise detail string.
    pub detail: String,
}

/// Structured audit report separating passed, failed, and unrun cases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleAuditReport {
    /// Tested git revision or build label.
    pub tested_revision: String,
    /// Target triple or architecture/OS string.
    pub target: String,
    /// Enabled Cargo features.
    pub features: Vec<String>,
    /// Top-level replay command for the suite.
    pub replay_command: String,
    /// Count of passing cases.
    pub passed: usize,
    /// Count of failing cases.
    pub failed: usize,
    /// Count of unrun cases (kept strictly separate from `failed`).
    pub unrun: usize,
    /// First divergent schedule artifact observed, if any.
    pub first_divergent_schedule: Option<DivergentScheduleArtifact>,
    /// Individual case outcomes.
    pub cases: Vec<LifecycleCaseReport>,
}

/// Result of sweeping multiple seeds against the formal lifecycle checker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "full-serialization",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LifecycleSeedSweepReport {
    /// Total seeds passed into the sweep.
    pub total_seeds: usize,
    /// Seeds whose trace satisfied the formal checker.
    pub passed: usize,
    /// Seeds whose trace produced a mismatch or incomplete verdict.
    pub failed: usize,
    /// Seeds not executed.
    pub unrun: usize,
    /// Preserved seed, trace, verdict, and replay command for the FIRST
    /// divergent schedule observed during the sweep.
    pub first_divergent_schedule: Option<DivergentScheduleArtifact>,
}

/// Runs a deterministic seed sweep and preserves the first divergent schedule.
pub fn run_lifecycle_seed_sweep<F, R>(
    seeds: &[u64],
    options: FormalLifecycleCheckOptions,
    mut replay_command_for_seed: R,
    mut run_seed: F,
) -> LifecycleSeedSweepReport
where
    F: FnMut(u64) -> LifecycleTraceSnapshot,
    R: FnMut(u64) -> String,
{
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut first_divergent_schedule = None;

    for &seed in seeds {
        let trace = run_seed(seed);
        let verdict = check_lifecycle_trace(&trace, options);
        if verdict.is_legal() {
            passed += 1;
        } else {
            failed += 1;
            if first_divergent_schedule.is_none() {
                first_divergent_schedule = Some(DivergentScheduleArtifact {
                    seed: trace.seed.or(Some(seed)),
                    runtime_kind: trace.runtime_kind,
                    replay_command: replay_command_for_seed(seed),
                    verdict,
                    trace,
                });
            }
        }
    }

    LifecycleSeedSweepReport {
        total_seeds: seeds.len(),
        passed,
        failed,
        unrun: seeds.len().saturating_sub(passed + failed),
        first_divergent_schedule,
    }
}

/// Independently decodes JSON into a [`LifecycleTraceSnapshot`] and checks it
/// against the published formal transition rules.
#[cfg(feature = "full-serialization")]
pub fn decode_and_check_lifecycle_trace_json(
    json: &str,
    options: FormalLifecycleCheckOptions,
) -> Result<FormalLifecycleVerdict, serde_json::Error> {
    let snapshot = LifecycleTraceSnapshot::from_json(json)?;
    Ok(check_lifecycle_trace(&snapshot, options))
}

/// Independently checks a [`LifecycleTraceSnapshot`] against the published
/// formal region, task, cancellation, obligation, budget, and finalization rules.
#[must_use]
pub fn check_lifecycle_trace(
    snapshot: &LifecycleTraceSnapshot,
    options: FormalLifecycleCheckOptions,
) -> FormalLifecycleVerdict {
    if snapshot.is_truncated() {
        let dropped = snapshot.dropped_events.max(
            snapshot
                .total_observed
                .saturating_sub(snapshot.events.len() as u64),
        );
        return FormalLifecycleVerdict::Incomplete {
            rule_id: "FML-TRUNC-001".to_owned(),
            retained_events: snapshot.events.len(),
            total_observed: snapshot.total_observed,
            dropped_events: dropped,
            detail: format!(
                "bounded lifecycle log truncated: retained {} of {} observed events (capacity={}, dropped={dropped})",
                snapshot.events.len(),
                snapshot.total_observed,
                snapshot.capacity
            ),
        };
    }

    let mut checker = IndependentFormalChecker::new(options);
    let mut prev_seq: Option<u64> = None;

    for (idx, event) in snapshot.events.iter().enumerate() {
        if let Some(prev) = prev_seq
            && event.seq <= prev
        {
            return FormalLifecycleVerdict::Mismatch(mismatch(
                "FML-SEQ-001",
                "NonMonotonicSequence",
                Some(idx),
                Some(event.seq),
                format!(
                    "event sequence {} is not greater than previous {prev}",
                    event.seq
                ),
            ));
        }
        prev_seq = Some(event.seq);

        if let Some(m) = checker.step(idx, event) {
            return FormalLifecycleVerdict::Mismatch(m);
        }
    }

    if let Some(m) = checker.check_terminal() {
        return FormalLifecycleVerdict::Mismatch(m);
    }

    FormalLifecycleVerdict::Legal {
        checked_events: snapshot.events.len(),
        regions_observed: checker.regions.len(),
        tasks_observed: checker.tasks.len(),
        obligations_observed: checker.obligations.len(),
        budget_charges_observed: checker.budget_charges_observed,
        finalizers_observed: checker.finalizers_observed,
        slot_reuses_observed: checker.slot_reuses_observed,
    }
}

#[derive(Debug, Default)]
struct SlotGenerationLedger {
    live_by_slot: BTreeMap<u32, u32>,
    max_generation_by_slot: BTreeMap<u32, u32>,
    seen_identities: BTreeSet<SlotIdentity>,
}

impl SlotGenerationLedger {
    fn register(
        &mut self,
        entity_label: &str,
        id: SlotIdentity,
        idx: usize,
        seq: u64,
    ) -> Result<bool, LifecycleRuleMismatch> {
        if self.seen_identities.contains(&id) {
            return Err(mismatch(
                "FML-ID-001",
                "DuplicateEntityIdentity",
                Some(idx),
                Some(seq),
                format!("{entity_label} {id} created more than once"),
            ));
        }
        if let Some(&live_gen) = self.live_by_slot.get(&id.slot) {
            return Err(mismatch(
                "FML-ID-002",
                "LiveSlotAliasing",
                Some(idx),
                Some(seq),
                format!(
                    "{entity_label} {id} attempted to reuse slot {} while generation {live_gen} is still live",
                    id.slot
                ),
            ));
        }
        let reused = if let Some(&prev_max) = self.max_generation_by_slot.get(&id.slot) {
            if id.generation <= prev_max {
                return Err(mismatch(
                    "FML-ID-003",
                    "StaleSlotGenerationRegression",
                    Some(idx),
                    Some(seq),
                    format!(
                        "{entity_label} {id} reuses slot {} with non-advancing generation (previous max {prev_max})",
                        id.slot
                    ),
                ));
            }
            true
        } else {
            false
        };

        self.seen_identities.insert(id);
        self.live_by_slot.insert(id.slot, id.generation);
        self.max_generation_by_slot.insert(id.slot, id.generation);
        Ok(reused)
    }

    fn retire(&mut self, id: SlotIdentity) {
        if self.live_by_slot.get(&id.slot) == Some(&id.generation) {
            self.live_by_slot.remove(&id.slot);
        }
    }

    fn stale_slot_diagnostic(&self, entity_label: &str, id: SlotIdentity) -> Option<String> {
        if let Some(&live_gen) = self.live_by_slot.get(&id.slot)
            && live_gen != id.generation
        {
            return Some(format!(
                "stale {entity_label} identity {id}: slot {} is currently occupied by generation {live_gen}",
                id.slot
            ));
        }
        if let Some(&max_gen) = self.max_generation_by_slot.get(&id.slot)
            && max_gen != id.generation
        {
            return Some(format!(
                "stale {entity_label} identity {id}: slot {} has advanced to generation {max_gen}",
                id.slot
            ));
        }
        None
    }
}

#[derive(Debug)]
struct RegionModel {
    parent: Option<SlotIdentity>,
    state: LifecycleRegionState,
    live_children: BTreeSet<SlotIdentity>,
    live_regular_tasks: BTreeSet<SlotIdentity>,
    live_finalizer_tasks: BTreeSet<SlotIdentity>,
    pending_obligations: BTreeSet<SlotIdentity>,
    pending_finalizers: Vec<u64>,
    active_finalizers: BTreeSet<u64>,
}

#[derive(Debug)]
struct TaskModel {
    region: SlotIdentity,
    is_finalizer: bool,
    completed: bool,
    cancel_requested: bool,
    held_obligations: BTreeSet<SlotIdentity>,
    last_poll_quota: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObligationModelState {
    Reserved,
    Committed,
    Aborted,
}

#[derive(Debug)]
struct ObligationModel {
    holder: SlotIdentity,
    region: SlotIdentity,
    kind: LifecycleObligationKind,
    state: ObligationModelState,
}

struct IndependentFormalChecker {
    options: FormalLifecycleCheckOptions,
    region_slots: SlotGenerationLedger,
    task_slots: SlotGenerationLedger,
    obligation_slots: SlotGenerationLedger,
    regions: BTreeMap<SlotIdentity, RegionModel>,
    tasks: BTreeMap<SlotIdentity, TaskModel>,
    obligations: BTreeMap<SlotIdentity, ObligationModel>,
    budget_charges_observed: usize,
    finalizers_observed: usize,
    slot_reuses_observed: usize,
}

impl IndependentFormalChecker {
    fn new(options: FormalLifecycleCheckOptions) -> Self {
        Self {
            options,
            region_slots: SlotGenerationLedger::default(),
            task_slots: SlotGenerationLedger::default(),
            obligation_slots: SlotGenerationLedger::default(),
            regions: BTreeMap::new(),
            tasks: BTreeMap::new(),
            obligations: BTreeMap::new(),
            budget_charges_observed: 0,
            finalizers_observed: 0,
            slot_reuses_observed: 0,
        }
    }

    fn step(&mut self, idx: usize, event: &LifecycleEvent) -> Option<LifecycleRuleMismatch> {
        let seq = event.seq;
        match &event.kind {
            LifecycleEventKind::RegionCreated { region, parent } => {
                self.on_region_created(idx, seq, *region, *parent)
            }
            LifecycleEventKind::RegionStateChanged {
                region,
                parent,
                from,
                to,
                cause,
            } => self.on_region_state_changed(idx, seq, *region, *parent, *from, *to, *cause),
            LifecycleEventKind::RegionCancelRequested { region, .. } => {
                self.on_region_cancel_requested(idx, seq, *region)
            }
            LifecycleEventKind::TaskSpawned {
                task,
                region,
                is_finalizer,
            } => self.on_task_spawned(idx, seq, *task, *region, *is_finalizer),
            LifecycleEventKind::TaskCancelRequested { task, region, .. } => {
                self.on_task_cancel_requested(idx, seq, *task, *region)
            }
            LifecycleEventKind::TaskCancelAcknowledged { task, region, .. } => {
                self.on_task_cancel_acknowledged(idx, seq, *task, *region)
            }
            LifecycleEventKind::TaskCompleted {
                task,
                region,
                retirement,
                ..
            } => self.on_task_completed(idx, seq, *task, *region, *retirement),
            LifecycleEventKind::ObligationReserved {
                obligation,
                holder,
                region,
                kind,
            } => self.on_obligation_reserved(idx, seq, *obligation, *holder, *region, *kind),
            LifecycleEventKind::ObligationCommitted {
                obligation,
                holder,
                region,
                kind,
            } => self.on_obligation_settled(
                idx,
                seq,
                *obligation,
                *holder,
                *region,
                *kind,
                ObligationModelState::Committed,
            ),
            LifecycleEventKind::ObligationAborted {
                obligation,
                holder,
                region,
                kind,
                ..
            } => self.on_obligation_settled(
                idx,
                seq,
                *obligation,
                *holder,
                *region,
                *kind,
                ObligationModelState::Aborted,
            ),
            LifecycleEventKind::ObligationLeaked {
                obligation,
                holder,
                region,
                ..
            } => Some(mismatch(
                "FML-OBL-004",
                "ObligationLeaked",
                Some(idx),
                Some(seq),
                format!("obligation {obligation} held by task {holder} in region {region} leaked"),
            )),
            LifecycleEventKind::ObligationTransferred {
                obligation,
                from_holder,
                from_region,
                to_holder,
                to_region,
            } => self.on_obligation_transferred(
                idx,
                seq,
                *obligation,
                *from_holder,
                *from_region,
                *to_holder,
                *to_region,
            ),
            LifecycleEventKind::BudgetCharged {
                task,
                region,
                kind,
                remaining_polls,
                remaining_cost,
                exhausted,
            } => self.on_budget_charged(
                idx,
                seq,
                *task,
                *region,
                *kind,
                *remaining_polls,
                *remaining_cost,
                *exhausted,
            ),
            LifecycleEventKind::FinalizerRegistered {
                region,
                finalizer_id,
                ..
            } => self.on_finalizer_registered(idx, seq, *region, *finalizer_id),
            LifecycleEventKind::FinalizerStarted {
                region,
                finalizer_id,
                task,
                ..
            } => self.on_finalizer_started(idx, seq, *region, *finalizer_id, *task),
            LifecycleEventKind::FinalizerCompleted {
                region,
                finalizer_id,
                ..
            } => self.on_finalizer_completed(idx, seq, *region, *finalizer_id),
        }
    }

    fn on_region_created(
        &mut self,
        idx: usize,
        seq: u64,
        region: SlotIdentity,
        parent: Option<SlotIdentity>,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(parent_id) = parent {
            if let Some(detail) = self
                .region_slots
                .stale_slot_diagnostic("parent region", parent_id)
            {
                return Some(mismatch(
                    "FML-ID-004",
                    "StaleSlotIdentityReference",
                    Some(idx),
                    Some(seq),
                    detail,
                ));
            }
            let Some(parent_model) = self.regions.get(&parent_id) else {
                return Some(mismatch(
                    "FML-REGION-001",
                    "UnknownOrClosedParentRegion",
                    Some(idx),
                    Some(seq),
                    format!("child region {region} references unknown parent {parent_id}"),
                ));
            };
            if parent_model.state != LifecycleRegionState::Open {
                return Some(mismatch(
                    "FML-REGION-001",
                    "UnknownOrClosedParentRegion",
                    Some(idx),
                    Some(seq),
                    format!(
                        "child region {region} created under parent {parent_id} in state {:?}",
                        parent_model.state
                    ),
                ));
            }
        }

        match self.region_slots.register("region", region, idx, seq) {
            Ok(reused) => {
                if reused {
                    self.slot_reuses_observed += 1;
                }
            }
            Err(m) => return Some(m),
        }

        if let Some(parent_id) = parent
            && let Some(parent_model) = self.regions.get_mut(&parent_id)
        {
            parent_model.live_children.insert(region);
        }

        self.regions.insert(
            region,
            RegionModel {
                parent,
                state: LifecycleRegionState::Open,
                live_children: BTreeSet::new(),
                live_regular_tasks: BTreeSet::new(),
                live_finalizer_tasks: BTreeSet::new(),
                pending_obligations: BTreeSet::new(),
                pending_finalizers: Vec::new(),
                active_finalizers: BTreeSet::new(),
            },
        );
        None
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn on_region_state_changed(
        &mut self,
        idx: usize,
        seq: u64,
        region: SlotIdentity,
        parent: Option<SlotIdentity>,
        from: LifecycleRegionState,
        to: LifecycleRegionState,
        _cause: RegionTransitionCause,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }

        let Some(model) = self.regions.get(&region) else {
            return Some(mismatch(
                "FML-REGION-004",
                "TransitionOnUnknownOrClosedRegion",
                Some(idx),
                Some(seq),
                format!("region {region} transitioned {from:?} -> {to:?} before creation"),
            ));
        };

        if model.state == LifecycleRegionState::Closed {
            return Some(mismatch(
                "FML-REGION-004",
                "TransitionOnUnknownOrClosedRegion",
                Some(idx),
                Some(seq),
                format!("region {region} transitioned {from:?} -> {to:?} after reaching Closed"),
            ));
        }

        if model.parent != parent {
            return Some(mismatch(
                "FML-REGION-002",
                "RegionStateDesync",
                Some(idx),
                Some(seq),
                format!(
                    "region {region} parent mismatch: event reported {parent:?}, expected {:?}",
                    model.parent
                ),
            ));
        }

        if model.state != from {
            return Some(mismatch(
                "FML-REGION-002",
                "RegionStateDesync",
                Some(idx),
                Some(seq),
                format!(
                    "region {region} transition claims from={from:?}, but modeled state is {:?}",
                    model.state
                ),
            ));
        }

        let legal_edge = matches!(
            (from, to),
            (LifecycleRegionState::Open, LifecycleRegionState::Closing)
                | (
                    LifecycleRegionState::Closing,
                    LifecycleRegionState::Draining
                )
                | (
                    LifecycleRegionState::Closing | LifecycleRegionState::Draining,
                    LifecycleRegionState::Finalizing
                )
                | (
                    LifecycleRegionState::Finalizing,
                    LifecycleRegionState::Closed
                )
        );
        if !legal_edge {
            return Some(mismatch(
                "FML-REGION-003",
                "IllegalRegionStateTransition",
                Some(idx),
                Some(seq),
                format!("region {region} illegal transition {from:?} -> {to:?}"),
            ));
        }

        if to == LifecycleRegionState::Finalizing {
            if !model.live_children.is_empty() {
                return Some(mismatch(
                    "FML-REGION-005",
                    "PrematureRegionFinalizeWithLiveChildren",
                    Some(idx),
                    Some(seq),
                    format!(
                        "region {region} entered Finalizing with {} unclosed child region(s)",
                        model.live_children.len()
                    ),
                ));
            }
            if !model.live_regular_tasks.is_empty() {
                return Some(mismatch(
                    "FML-REGION-006",
                    "PrematureRegionFinalizeWithLiveTasks",
                    Some(idx),
                    Some(seq),
                    format!(
                        "region {region} entered Finalizing with {} live task(s)",
                        model.live_regular_tasks.len()
                    ),
                ));
            }
        }

        if to == LifecycleRegionState::Closed {
            if !model.live_regular_tasks.is_empty() || !model.live_finalizer_tasks.is_empty() {
                return Some(mismatch(
                    "FML-REGION-007",
                    "PrematureRegionCloseWithLiveTasks",
                    Some(idx),
                    Some(seq),
                    format!(
                        "region {region} closed with {} regular and {} finalizer live task(s)",
                        model.live_regular_tasks.len(),
                        model.live_finalizer_tasks.len()
                    ),
                ));
            }
            if !model.live_children.is_empty() {
                return Some(mismatch(
                    "FML-REGION-008",
                    "PrematureRegionCloseWithLiveChildren",
                    Some(idx),
                    Some(seq),
                    format!(
                        "region {region} closed with {} unclosed child region(s)",
                        model.live_children.len()
                    ),
                ));
            }
            if !model.pending_obligations.is_empty() {
                return Some(mismatch(
                    "FML-REGION-009",
                    "PrematureRegionCloseWithPendingObligations",
                    Some(idx),
                    Some(seq),
                    format!(
                        "region {region} closed with {} unresolved obligation(s)",
                        model.pending_obligations.len()
                    ),
                ));
            }
            if !model.pending_finalizers.is_empty() || !model.active_finalizers.is_empty() {
                return Some(mismatch(
                    "FML-REGION-010",
                    "PrematureRegionCloseWithPendingFinalizers",
                    Some(idx),
                    Some(seq),
                    format!(
                        "region {region} closed with {} pending and {} active finalizer(s)",
                        model.pending_finalizers.len(),
                        model.active_finalizers.len()
                    ),
                ));
            }
        }

        let parent_id = model.parent;
        if let Some(model_mut) = self.regions.get_mut(&region) {
            model_mut.state = to;
        }
        if to == LifecycleRegionState::Closed {
            if let Some(pid) = parent_id
                && let Some(parent_model) = self.regions.get_mut(&pid)
            {
                parent_model.live_children.remove(&region);
            }
            self.region_slots.retire(region);
        }
        None
    }

    fn on_region_cancel_requested(
        &mut self,
        idx: usize,
        seq: u64,
        region: SlotIdentity,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(model) = self.regions.get(&region) else {
            return Some(mismatch(
                "FML-CANCEL-001",
                "RegionCancelOnUnknownOrClosedRegion",
                Some(idx),
                Some(seq),
                format!("cancel requested on unknown region {region}"),
            ));
        };
        if model.state == LifecycleRegionState::Closed {
            return Some(mismatch(
                "FML-CANCEL-001",
                "RegionCancelOnUnknownOrClosedRegion",
                Some(idx),
                Some(seq),
                format!("cancel requested on already-closed region {region}"),
            ));
        }
        None
    }

    fn on_task_spawned(
        &mut self,
        idx: usize,
        seq: u64,
        task: SlotIdentity,
        region: SlotIdentity,
        is_finalizer: bool,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(region_model) = self.regions.get(&region) else {
            return Some(mismatch(
                "FML-TASK-001",
                "SpawnIntoInvalidRegionState",
                Some(idx),
                Some(seq),
                format!("task {task} spawned into unknown region {region}"),
            ));
        };
        let expected_state = if is_finalizer {
            LifecycleRegionState::Finalizing
        } else {
            LifecycleRegionState::Open
        };
        if region_model.state != expected_state {
            return Some(mismatch(
                "FML-TASK-001",
                "SpawnIntoInvalidRegionState",
                Some(idx),
                Some(seq),
                format!(
                    "task {task} (is_finalizer={is_finalizer}) spawned into region {region} in state {:?}, expected {expected_state:?}",
                    region_model.state
                ),
            ));
        }

        match self.task_slots.register("task", task, idx, seq) {
            Ok(reused) => {
                if reused {
                    self.slot_reuses_observed += 1;
                }
            }
            Err(m) => return Some(m),
        }

        self.tasks.insert(
            task,
            TaskModel {
                region,
                is_finalizer,
                completed: false,
                cancel_requested: false,
                held_obligations: BTreeSet::new(),
                last_poll_quota: None,
            },
        );
        if let Some(region_mut) = self.regions.get_mut(&region) {
            if is_finalizer {
                region_mut.live_finalizer_tasks.insert(task);
            } else {
                region_mut.live_regular_tasks.insert(task);
            }
        }
        None
    }

    fn on_task_cancel_requested(
        &mut self,
        idx: usize,
        seq: u64,
        task: SlotIdentity,
        region: SlotIdentity,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.task_slots.stale_slot_diagnostic("task", task) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(task_model) = self.tasks.get_mut(&task) else {
            return Some(mismatch(
                "FML-CANCEL-002",
                "TaskCancelOnUnknownOrCompletedTask",
                Some(idx),
                Some(seq),
                format!("cancel requested for unknown task {task}"),
            ));
        };
        if task_model.region != region {
            return Some(mismatch(
                "FML-TASK-002",
                "TaskActionOnUnknownOrWrongRegion",
                Some(idx),
                Some(seq),
                format!(
                    "cancel requested for task {task} in region {region}, expected {}",
                    task_model.region
                ),
            ));
        }
        if task_model.completed {
            return Some(mismatch(
                "FML-CANCEL-002",
                "TaskCancelOnUnknownOrCompletedTask",
                Some(idx),
                Some(seq),
                format!("cancel requested for already-completed task {task}"),
            ));
        }
        task_model.cancel_requested = true;
        // Cancellation may install a distinct cleanup poll budget.
        task_model.last_poll_quota = None;
        None
    }

    fn on_task_cancel_acknowledged(
        &mut self,
        idx: usize,
        seq: u64,
        task: SlotIdentity,
        region: SlotIdentity,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.task_slots.stale_slot_diagnostic("task", task) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(task_model) = self.tasks.get(&task) else {
            return Some(mismatch(
                "FML-TASK-002",
                "TaskActionOnUnknownOrWrongRegion",
                Some(idx),
                Some(seq),
                format!("cancel ack for unknown task {task}"),
            ));
        };
        if task_model.region != region {
            return Some(mismatch(
                "FML-TASK-002",
                "TaskActionOnUnknownOrWrongRegion",
                Some(idx),
                Some(seq),
                format!(
                    "cancel ack for task {task} in region {region}, expected {}",
                    task_model.region
                ),
            ));
        }
        if !task_model.cancel_requested {
            return Some(mismatch(
                "FML-CANCEL-003",
                "CancelAckWithoutRequest",
                Some(idx),
                Some(seq),
                format!("task {task} acknowledged cancellation before any cancel request"),
            ));
        }
        None
    }

    fn on_task_completed(
        &mut self,
        idx: usize,
        seq: u64,
        task: SlotIdentity,
        region: SlotIdentity,
        retirement: TaskRetirementMode,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.task_slots.stale_slot_diagnostic("task", task) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(task_model) = self.tasks.get(&task) else {
            return Some(mismatch(
                "FML-TASK-002",
                "TaskActionOnUnknownOrWrongRegion",
                Some(idx),
                Some(seq),
                format!("task {task} completed before spawn"),
            ));
        };
        if task_model.region != region {
            return Some(mismatch(
                "FML-TASK-002",
                "TaskActionOnUnknownOrWrongRegion",
                Some(idx),
                Some(seq),
                format!(
                    "task {task} completed in region {region}, expected {}",
                    task_model.region
                ),
            ));
        }
        if task_model.completed {
            return Some(mismatch(
                "FML-TASK-003",
                "DuplicateTaskCompletion",
                Some(idx),
                Some(seq),
                format!("task {task} completed more than once"),
            ));
        }
        if retirement == TaskRetirementMode::ForcedRetirement {
            return Some(mismatch(
                "FML-RETIRE-001",
                "UnsupportedForcedRetirement",
                Some(idx),
                Some(seq),
                format!(
                    "task {task} in region {region} retired via unsupported forced retirement instead of cooperative cleanup"
                ),
            ));
        }
        if !task_model.held_obligations.is_empty() {
            return Some(mismatch(
                "FML-OBL-005",
                "TaskCompletedWithUnsettledObligation",
                Some(idx),
                Some(seq),
                format!(
                    "task {task} completed while still holding {} unsettled obligation(s)",
                    task_model.held_obligations.len()
                ),
            ));
        }

        let is_finalizer = task_model.is_finalizer;
        if let Some(task_mut) = self.tasks.get_mut(&task) {
            task_mut.completed = true;
        }
        if let Some(region_mut) = self.regions.get_mut(&region) {
            if is_finalizer {
                region_mut.live_finalizer_tasks.remove(&task);
            } else {
                region_mut.live_regular_tasks.remove(&task);
            }
        }
        self.task_slots.retire(task);
        None
    }

    fn on_obligation_reserved(
        &mut self,
        idx: usize,
        seq: u64,
        obligation: SlotIdentity,
        holder: SlotIdentity,
        region: SlotIdentity,
        kind: LifecycleObligationKind,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.task_slots.stale_slot_diagnostic("holder task", holder) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(holder_model) = self.tasks.get(&holder) else {
            return Some(mismatch(
                "FML-OBL-001",
                "ObligationReserveInvalidOwnerOrRegion",
                Some(idx),
                Some(seq),
                format!("obligation {obligation} reserved by unknown task {holder}"),
            ));
        };
        if holder_model.completed || holder_model.region != region {
            return Some(mismatch(
                "FML-OBL-001",
                "ObligationReserveInvalidOwnerOrRegion",
                Some(idx),
                Some(seq),
                format!(
                    "obligation {obligation} reserved by task {holder} (completed={}, region={}) in region {region}",
                    holder_model.completed, holder_model.region
                ),
            ));
        }
        let Some(region_model) = self.regions.get(&region) else {
            return Some(mismatch(
                "FML-OBL-001",
                "ObligationReserveInvalidOwnerOrRegion",
                Some(idx),
                Some(seq),
                format!("obligation {obligation} reserved in unknown region {region}"),
            ));
        };
        if region_model.state == LifecycleRegionState::Closed {
            return Some(mismatch(
                "FML-OBL-001",
                "ObligationReserveInvalidOwnerOrRegion",
                Some(idx),
                Some(seq),
                format!("obligation {obligation} reserved in closed region {region}"),
            ));
        }

        match self
            .obligation_slots
            .register("obligation", obligation, idx, seq)
        {
            Ok(reused) => {
                if reused {
                    self.slot_reuses_observed += 1;
                }
            }
            Err(m) => return Some(m),
        }

        self.obligations.insert(
            obligation,
            ObligationModel {
                holder,
                region,
                kind,
                state: ObligationModelState::Reserved,
            },
        );
        if let Some(holder_mut) = self.tasks.get_mut(&holder) {
            holder_mut.held_obligations.insert(obligation);
        }
        if let Some(region_mut) = self.regions.get_mut(&region) {
            region_mut.pending_obligations.insert(obligation);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn on_obligation_settled(
        &mut self,
        idx: usize,
        seq: u64,
        obligation: SlotIdentity,
        holder: SlotIdentity,
        region: SlotIdentity,
        kind: LifecycleObligationKind,
        target_state: ObligationModelState,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self
            .obligation_slots
            .stale_slot_diagnostic("obligation", obligation)
        {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(model) = self.obligations.get_mut(&obligation) else {
            return Some(mismatch(
                "FML-OBL-002",
                "ObligationSettlementOwnerMismatch",
                Some(idx),
                Some(seq),
                format!("obligation {obligation} settled ({target_state:?}) before reserve"),
            ));
        };
        if model.state != ObligationModelState::Reserved {
            return Some(mismatch(
                "FML-OBL-003",
                "DuplicateObligationRelease",
                Some(idx),
                Some(seq),
                format!(
                    "obligation {obligation} settled as {target_state:?} after already reaching {:?}",
                    model.state
                ),
            ));
        }
        if model.holder != holder || model.region != region || model.kind != kind {
            return Some(mismatch(
                "FML-OBL-002",
                "ObligationSettlementOwnerMismatch",
                Some(idx),
                Some(seq),
                format!(
                    "obligation {obligation} settled by holder={holder} region={region} kind={kind:?}, expected holder={} region={} kind={:?}",
                    model.holder, model.region, model.kind
                ),
            ));
        }
        model.state = target_state;
        if let Some(holder_mut) = self.tasks.get_mut(&holder) {
            holder_mut.held_obligations.remove(&obligation);
        }
        if let Some(region_mut) = self.regions.get_mut(&region) {
            region_mut.pending_obligations.remove(&obligation);
        }
        self.obligation_slots.retire(obligation);
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn on_obligation_transferred(
        &mut self,
        idx: usize,
        seq: u64,
        obligation: SlotIdentity,
        from_holder: SlotIdentity,
        from_region: SlotIdentity,
        to_holder: SlotIdentity,
        to_region: SlotIdentity,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self
            .obligation_slots
            .stale_slot_diagnostic("obligation", obligation)
        {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(model) = self.obligations.get(&obligation) else {
            return Some(mismatch(
                "FML-OBL-007",
                "ObligationTransferInvalid",
                Some(idx),
                Some(seq),
                format!("obligation {obligation} transferred before reserve"),
            ));
        };
        if model.state != ObligationModelState::Reserved
            || model.holder != from_holder
            || model.region != from_region
        {
            return Some(mismatch(
                "FML-OBL-007",
                "ObligationTransferInvalid",
                Some(idx),
                Some(seq),
                format!(
                    "obligation {obligation} transfer source mismatch: expected reserved ({}, {}), got ({from_holder}, {from_region})",
                    model.holder, model.region
                ),
            ));
        }
        let dest_task_ok = self
            .tasks
            .get(&to_holder)
            .is_some_and(|t| !t.completed && t.region == to_region);
        let dest_region_ok = self
            .regions
            .get(&to_region)
            .is_some_and(|r| r.state != LifecycleRegionState::Closed);
        if !dest_task_ok || !dest_region_ok {
            return Some(mismatch(
                "FML-OBL-007",
                "ObligationTransferInvalid",
                Some(idx),
                Some(seq),
                format!(
                    "obligation {obligation} transfer target ({to_holder}, {to_region}) is not live"
                ),
            ));
        }
        if let Some(model_mut) = self.obligations.get_mut(&obligation) {
            model_mut.holder = to_holder;
            model_mut.region = to_region;
        }
        if let Some(old_holder) = self.tasks.get_mut(&from_holder) {
            old_holder.held_obligations.remove(&obligation);
        }
        if let Some(new_holder) = self.tasks.get_mut(&to_holder) {
            new_holder.held_obligations.insert(obligation);
        }
        if let Some(old_region) = self.regions.get_mut(&from_region) {
            old_region.pending_obligations.remove(&obligation);
        }
        if let Some(new_region) = self.regions.get_mut(&to_region) {
            new_region.pending_obligations.insert(obligation);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn on_budget_charged(
        &mut self,
        idx: usize,
        seq: u64,
        task: SlotIdentity,
        region: SlotIdentity,
        kind: BudgetChargeKind,
        remaining_polls: u32,
        remaining_cost: Option<u64>,
        exhausted: bool,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.task_slots.stale_slot_diagnostic("task", task) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(task_model) = self.tasks.get_mut(&task) else {
            return Some(mismatch(
                "FML-BUDGET-001",
                "BudgetChargeForUnknownOrCompletedTask",
                Some(idx),
                Some(seq),
                format!("budget charged on unknown task {task}"),
            ));
        };
        if task_model.completed || task_model.region != region {
            return Some(mismatch(
                "FML-BUDGET-001",
                "BudgetChargeForUnknownOrCompletedTask",
                Some(idx),
                Some(seq),
                format!(
                    "budget charged on task {task} (completed={}, region={}) in region {region}",
                    task_model.completed, task_model.region
                ),
            ));
        }
        match kind {
            BudgetChargeKind::PollQuota => {
                if exhausted && remaining_polls != 0 {
                    return Some(mismatch(
                        "FML-BUDGET-002",
                        "BudgetExhaustedWithNonZeroRemaining",
                        Some(idx),
                        Some(seq),
                        format!(
                            "task {task} poll quota marked exhausted with remaining_polls={remaining_polls}"
                        ),
                    ));
                }
                if let Some(prev) = task_model.last_poll_quota
                    && remaining_polls > prev
                {
                    return Some(mismatch(
                        "FML-BUDGET-003",
                        "BudgetPollQuotaIncreasedWithoutReset",
                        Some(idx),
                        Some(seq),
                        format!(
                            "task {task} poll quota increased from {prev} to {remaining_polls} without reset"
                        ),
                    ));
                }
                task_model.last_poll_quota = Some(remaining_polls);
            }
            BudgetChargeKind::CostQuota => {
                if exhausted && remaining_cost != Some(0) {
                    return Some(mismatch(
                        "FML-BUDGET-002",
                        "BudgetExhaustedWithNonZeroRemaining",
                        Some(idx),
                        Some(seq),
                        format!(
                            "task {task} cost quota marked exhausted with remaining_cost={remaining_cost:?}"
                        ),
                    ));
                }
            }
            BudgetChargeKind::DeadlineExceeded => {}
        }
        self.budget_charges_observed += 1;
        None
    }

    fn on_finalizer_registered(
        &mut self,
        idx: usize,
        seq: u64,
        region: SlotIdentity,
        finalizer_id: u64,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(region_model) = self.regions.get_mut(&region) else {
            return Some(mismatch(
                "FML-FINALIZER-001",
                "FinalizerRegisteredOnNonOpenRegion",
                Some(idx),
                Some(seq),
                format!("finalizer {finalizer_id} registered on unknown region {region}"),
            ));
        };
        if region_model.state != LifecycleRegionState::Open {
            return Some(mismatch(
                "FML-FINALIZER-001",
                "FinalizerRegisteredOnNonOpenRegion",
                Some(idx),
                Some(seq),
                format!(
                    "finalizer {finalizer_id} registered on region {region} in state {:?}",
                    region_model.state
                ),
            ));
        }
        region_model.pending_finalizers.push(finalizer_id);
        self.finalizers_observed += 1;
        None
    }

    fn on_finalizer_started(
        &mut self,
        idx: usize,
        seq: u64,
        region: SlotIdentity,
        finalizer_id: u64,
        task: Option<SlotIdentity>,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        if let Some(task_id) = task
            && let Some(detail) = self
                .task_slots
                .stale_slot_diagnostic("finalizer task", task_id)
        {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(region_model) = self.regions.get_mut(&region) else {
            return Some(mismatch(
                "FML-FINALIZER-002",
                "FinalizerStartedOutsideFinalizing",
                Some(idx),
                Some(seq),
                format!("finalizer {finalizer_id} started on unknown region {region}"),
            ));
        };
        if region_model.state != LifecycleRegionState::Finalizing {
            return Some(mismatch(
                "FML-FINALIZER-002",
                "FinalizerStartedOutsideFinalizing",
                Some(idx),
                Some(seq),
                format!(
                    "finalizer {finalizer_id} started on region {region} in state {:?}, expected Finalizing",
                    region_model.state
                ),
            ));
        }
        if self.options.check_finalizer_lifo {
            let Some(&top) = region_model.pending_finalizers.last() else {
                return Some(mismatch(
                    "FML-FINALIZER-003",
                    "FinalizerLifoOrderViolation",
                    Some(idx),
                    Some(seq),
                    format!(
                        "finalizer {finalizer_id} started on region {region} with empty pending stack"
                    ),
                ));
            };
            if top != finalizer_id {
                return Some(mismatch(
                    "FML-FINALIZER-003",
                    "FinalizerLifoOrderViolation",
                    Some(idx),
                    Some(seq),
                    format!(
                        "finalizer {finalizer_id} started out of LIFO order on region {region}; expected top {top}"
                    ),
                ));
            }
            region_model.pending_finalizers.pop();
        } else if let Some(pos) = region_model
            .pending_finalizers
            .iter()
            .position(|&id| id == finalizer_id)
        {
            region_model.pending_finalizers.remove(pos);
        } else {
            return Some(mismatch(
                "FML-FINALIZER-003",
                "FinalizerLifoOrderViolation",
                Some(idx),
                Some(seq),
                format!("unregistered finalizer {finalizer_id} started on region {region}"),
            ));
        }
        region_model.active_finalizers.insert(finalizer_id);
        None
    }

    fn on_finalizer_completed(
        &mut self,
        idx: usize,
        seq: u64,
        region: SlotIdentity,
        finalizer_id: u64,
    ) -> Option<LifecycleRuleMismatch> {
        if let Some(detail) = self.region_slots.stale_slot_diagnostic("region", region) {
            return Some(mismatch(
                "FML-ID-004",
                "StaleSlotIdentityReference",
                Some(idx),
                Some(seq),
                detail,
            ));
        }
        let Some(region_model) = self.regions.get_mut(&region) else {
            return Some(mismatch(
                "FML-FINALIZER-004",
                "FinalizerCompletedWithoutActiveStart",
                Some(idx),
                Some(seq),
                format!("finalizer {finalizer_id} completed on unknown region {region}"),
            ));
        };
        if !region_model.active_finalizers.remove(&finalizer_id) {
            return Some(mismatch(
                "FML-FINALIZER-004",
                "FinalizerCompletedWithoutActiveStart",
                Some(idx),
                Some(seq),
                format!(
                    "finalizer {finalizer_id} completed on region {region} without active start"
                ),
            ));
        }
        None
    }

    fn check_terminal(&self) -> Option<LifecycleRuleMismatch> {
        if self.options.require_all_obligations_settled {
            for (ob_id, ob) in &self.obligations {
                if ob.state == ObligationModelState::Reserved {
                    return Some(mismatch(
                        "FML-OBL-006",
                        "MissingObligationSettlement",
                        None,
                        None,
                        format!(
                            "obligation {ob_id} ({:?}) held by task {} in region {} remained Reserved at trace end",
                            ob.kind, ob.holder, ob.region
                        ),
                    ));
                }
            }
        }

        if self.options.require_all_tasks_completed {
            for (task_id, task) in &self.tasks {
                if !task.completed {
                    return Some(mismatch(
                        "FML-TASK-004",
                        "TaskNotCompletedAtTraceEnd",
                        None,
                        None,
                        format!(
                            "task {task_id} in region {} remained uncompleted at trace end",
                            task.region
                        ),
                    ));
                }
            }
        }

        for (region_id, region) in &self.regions {
            let must_close = if region.parent.is_some() {
                self.options.require_child_regions_closed
            } else {
                self.options.require_root_regions_closed
            };
            if must_close && region.state != LifecycleRegionState::Closed {
                return Some(mismatch(
                    "FML-REGION-011",
                    "RegionNotClosedAtTraceEnd",
                    None,
                    None,
                    format!(
                        "region {region_id} (parent={:?}) remained in state {:?} at trace end",
                        region.parent, region.state
                    ),
                ));
            }
        }

        None
    }
}

fn mismatch(
    rule_id: &'static str,
    rule_name: &'static str,
    event_index: Option<usize>,
    event_seq: Option<u64>,
    detail: String,
) -> LifecycleRuleMismatch {
    LifecycleRuleMismatch {
        rule_id: rule_id.to_owned(),
        rule_name: rule_name.to_owned(),
        event_index,
        event_seq,
        detail,
    }
}
