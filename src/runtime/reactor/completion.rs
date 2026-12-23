//! Experimental: not used by the runtime. Open defects: `asupersync-bi2462.177`.
//!
//! Completion-driven I/O reactor contract and backends (UCR-02).
//!
//! This module exposes an explicit completion-based reactor interface for file
//! and event I/O alongside (without replacing) the readiness [`Reactor`]
//! contract in [`crate::runtime::reactor`].
//!
//! # Contract Overview
//!
//! - **Submission identity ([`CompletionOpId`]):** Every accepted submission
//!   receives a generation-tagged `(slot, generation)` identity packed into a
//!   non-zero `u64`. Reusing a slot always advances its generation, so a late
//!   or stale completion can never match or wake a subsequent owner.
//! - **Buffer lifetime ([`CompletionBuffer`]):** Buffers are owned heap
//!   allocations transferred to the reactor on [`CompletionReactor::submit`]
//!   and returned to the caller on synchronous submission rejection, terminal
//!   completion, cancellation, or [`CompletionReactor::shutdown`]. Backends
//!   never borrow caller stack/slice references across asynchronous execution.
//! - **Single terminal result & cancellation:** Every accepted operation emits
//!   at most one terminal [`CompletionEvent`] (`Completed`, `Cancelled`, or
//!   `Failed`). Cancellation requested before completion suppresses duplicate
//!   completion delivery; cancellation requested after completion reports
//!   [`CompletionCancelOutcome::AlreadyCompleted`] or
//!   [`CompletionCancelOutcome::NotFoundOrStale`] without affecting any later
//!   occupant of the same slot.
//! - **Queue pressure & worker pump interaction:** Submission queues are
//!   strictly bounded. When full, [`CompletionReactor::submit`] fails
//!   synchronously with [`CompletionSubmitErrorKind::QueueFull`] and returns
//!   the caller's buffer untouched. Hosts can attach a pump wake hook via
//!   `attach_pump_waker` so ready completions wake a caller-driven worker pump
//!   (e.g. [`crate::runtime::Runtime::pump_step`]) without blocking file
//!   threads.

use super::Interest;
use crate::sync::pl::Mutex;
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_BUFFER_ID: AtomicU64 = AtomicU64::new(1);
static LEAKED_COMPLETION_BUFFERS: AtomicU64 = AtomicU64::new(0);

/// Process-wide count of [`CompletionBuffer`] allocations intentionally leaked
/// during reactor teardown because the kernel did not finish in-flight
/// operations before the teardown deadline.
///
/// A bounded leak prevents use-after-free when an uncancellable kernel
/// operation outlives reactor drop; normal operations always return buffers to
/// callers via [`CompletionEvent`] or [`CompletionShutdownReport`].
#[must_use]
pub fn leaked_completion_buffers() -> u64 {
    LEAKED_COMPLETION_BUFFERS.load(Ordering::Acquire)
}

/// Generation-tagged identity for a submitted completion operation.
///
/// Packing `(slot, generation)` with `generation >= 1` ensures `to_user_data()`
/// is always non-zero and strictly distinguishes recycled slot generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CompletionOpId {
    slot: u32,
    generation: u32,
}

impl CompletionOpId {
    /// Create a completion operation identity from its slot index and non-zero generation.
    #[must_use]
    pub const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Bounded submission table slot index.
    #[must_use]
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Monotonic slot generation (always non-zero for live reactor ids).
    #[must_use]
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Encode this identity into a stable 64-bit `user_data` cookie.
    #[must_use]
    pub const fn to_user_data(self) -> u64 {
        ((self.generation as u64) << 32) | (self.slot as u64)
    }

    /// Decode a 64-bit `user_data` cookie, rejecting invalid zero generations.
    #[must_use]
    pub const fn from_user_data(raw: u64) -> Option<Self> {
        let generation = (raw >> 32) as u32;
        if generation == 0 {
            return None;
        }
        let slot = (raw & 0xFFFF_FFFF) as u32;
        Some(Self { slot, generation })
    }
}

impl fmt::Display for CompletionOpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "op(slot={}, gen={})", self.slot, self.generation)
    }
}

/// Owned, heap-pinned byte buffer transferred across the completion boundary.
///
/// Using a boxed slice guarantees the backing address remains stable while the
/// struct moves between caller and reactor queues, which is required for
/// zero-copy kernel completion rings such as `io_uring`.
#[derive(Debug, PartialEq, Eq)]
pub struct CompletionBuffer {
    id: u64,
    data: Box<[u8]>,
    len: usize,
}

impl CompletionBuffer {
    /// Allocate a zero-initialized owned completion buffer of `capacity` bytes.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            id: NEXT_BUFFER_ID.fetch_add(1, Ordering::Relaxed),
            data: vec![0u8; capacity].into_boxed_slice(),
            len: capacity,
        }
    }

    /// Wrap an existing byte vector as an owned completion buffer.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        Self {
            id: NEXT_BUFFER_ID.fetch_add(1, Ordering::Relaxed),
            data: bytes.into_boxed_slice(),
            len,
        }
    }

    /// Unique identifier for buffer lifetime and leak accounting.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Logical valid byte length of this buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Total allocated byte capacity of this buffer.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` when the logical byte length is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Immutable view of the logical bytes (`0..len()`).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    /// Mutable view of the full backing capacity.
    #[must_use]
    pub fn as_mut_capacity_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Update the valid byte length (clamped to `capacity()`).
    pub fn set_len(&mut self, len: usize) {
        self.len = len.min(self.data.len());
    }

    /// Consume the buffer and return its valid bytes as a `Vec<u8>`.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        let mut vec = self.data.into_vec();
        vec.truncate(self.len);
        vec
    }
}

/// File or event I/O operation submitted to a [`CompletionReactor`].
#[derive(Debug)]
pub enum CompletionOp {
    /// Positional file read at byte `offset` into an owned buffer.
    FileReadAt {
        /// Platform file descriptor or host-defined handle.
        fd: i64,
        /// Byte offset within the file.
        offset: u64,
        /// Owned buffer filled by the completion backend.
        buffer: CompletionBuffer,
    },
    /// Positional file write at byte `offset` from an owned buffer.
    FileWriteAt {
        /// Platform file descriptor or host-defined handle.
        fd: i64,
        /// Byte offset within the file.
        offset: u64,
        /// Owned payload written by the completion backend.
        buffer: CompletionBuffer,
    },
    /// Flush file data/metadata (`fsync` or `fdatasync`).
    FileSync {
        /// Platform file descriptor or host-defined handle.
        fd: i64,
        /// When `true`, flush data only (`fdatasync`); otherwise full `fsync`.
        datasync: bool,
    },
    /// One-shot event readiness wait delivered as a completion.
    EventWait {
        /// Platform file descriptor or host-defined event handle.
        fd: i64,
        /// Interest mask to observe.
        interest: Interest,
    },
    /// No-op completion useful for ordering fences and pump wake verification.
    Nop,
}

impl CompletionOp {
    /// Extract the owned buffer if this operation carries one.
    #[must_use]
    pub fn into_buffer(self) -> Option<CompletionBuffer> {
        match self {
            Self::FileReadAt { buffer, .. } | Self::FileWriteAt { buffer, .. } => Some(buffer),
            Self::FileSync { .. } | Self::EventWait { .. } | Self::Nop => None,
        }
    }

    /// Returns `true` when this operation transfers an owned buffer.
    #[must_use]
    pub const fn has_buffer(&self) -> bool {
        matches!(self, Self::FileReadAt { .. } | Self::FileWriteAt { .. })
    }
}

/// Terminal outcome of a single completion operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionOutcome {
    /// Operation completed successfully with `bytes_transferred` (or readiness mask for `EventWait`).
    Completed {
        /// Bytes transferred for file ops, or backend result count for event ops.
        bytes_transferred: usize,
    },
    /// Operation terminated due to explicit cancellation or reactor shutdown.
    Cancelled,
    /// Operation failed with a typed I/O error classification.
    Failed {
        /// Standard I/O error kind.
        kind: io::ErrorKind,
        /// Optional raw OS error code if available.
        raw_os_error: Option<i32>,
    },
}

/// Terminal completion event returned by [`CompletionReactor::reap`] or shutdown.
#[derive(Debug, PartialEq, Eq)]
pub struct CompletionEvent {
    /// Stable generation-tagged identity returned by [`CompletionReactor::submit`].
    pub id: CompletionOpId,
    /// Terminal outcome for this operation.
    pub outcome: CompletionOutcome,
    /// Owned buffer returned to the caller if the operation carried one.
    pub buffer: Option<CompletionBuffer>,
}

impl CompletionEvent {
    /// Returns `true` when the outcome is [`CompletionOutcome::Completed`].
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        matches!(self.outcome, CompletionOutcome::Completed { .. })
    }

    /// Returns `true` when the outcome is [`CompletionOutcome::Cancelled`].
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(self.outcome, CompletionOutcome::Cancelled)
    }

    /// Returns `true` when the outcome is [`CompletionOutcome::Failed`].
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self.outcome, CompletionOutcome::Failed { .. })
    }
}

/// Classification for synchronous submission rejections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionSubmitErrorKind {
    /// Bounded submission queue is full; caller should reap completions or apply backpressure.
    QueueFull {
        /// Configured bounded capacity of the submission table.
        capacity: usize,
    },
    /// Reactor has started or finished shutting down and accepts no new work.
    ShuttingDown,
    /// Operation parameters are invalid for this backend.
    InvalidOperation {
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Underlying backend error during submission.
    Backend(io::ErrorKind),
}

/// Synchronous error returned from [`CompletionReactor::submit`], preserving caller buffer ownership.
///
/// A buffer is returned synchronously only when the operation was rejected
/// **before** entering the backend submission ring (for example `QueueFull`,
/// `ShuttingDown`, or `InvalidOperation`). Once an `io_uring` SQE has been
/// pushed into the submission ring, `submit()` returns `Ok(id)` even if the
/// immediate `ring.submit()` syscall fails so the slot and buffer remain
/// owned by the reactor until a terminal [`CompletionEvent`] is reaped.
#[derive(Debug)]
pub struct CompletionSubmitError {
    /// Reason submission was rejected.
    pub kind: CompletionSubmitErrorKind,
    /// Caller's buffer returned untouched when the operation was rejected
    /// before entering the backend submission ring.
    pub buffer: Option<CompletionBuffer>,
}

impl fmt::Display for CompletionSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            CompletionSubmitErrorKind::QueueFull { capacity } => {
                write!(f, "completion submission queue full (capacity={capacity})")
            }
            CompletionSubmitErrorKind::ShuttingDown => {
                f.write_str("completion reactor is shutting down")
            }
            CompletionSubmitErrorKind::InvalidOperation { reason } => {
                write!(f, "invalid completion operation: {reason}")
            }
            CompletionSubmitErrorKind::Backend(kind) => {
                write!(f, "completion backend submission error: {kind:?}")
            }
        }
    }
}

impl std::error::Error for CompletionSubmitError {}

/// Synchronous result of [`CompletionReactor::cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionCancelOutcome {
    /// Cancellation was accepted for an in-flight operation; a single terminal event will be reaped.
    CancelRequested,
    /// Operation had already completed before cancellation was processed; its completed outcome stands.
    AlreadyCompleted,
    /// Operation identity was already reaped, never existed, or belongs to a stale slot generation.
    NotFoundOrStale,
}

/// Live accounting snapshot of operations, buffers, queue pressure, and wakeups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionAccountingSnapshot {
    /// Maximum number of concurrent operations admitted in the submission table.
    pub capacity: usize,
    /// Operations currently in flight awaiting completion.
    pub in_flight_operations: usize,
    /// Terminal events queued waiting to be reaped by the caller.
    pub ready_completions: usize,
    /// Owned [`CompletionBuffer`]s currently held by the reactor (in-flight + un-reaped).
    pub held_buffers: usize,
    /// Cumulative accepted submissions.
    pub submitted_total: u64,
    /// Cumulative operations reaching `Completed`.
    pub completed_total: u64,
    /// Cumulative operations reaching `Cancelled`.
    pub cancelled_total: u64,
    /// Cumulative late/stale completions safely suppressed after cancel or slot reuse.
    pub late_completions_ignored: u64,
    /// Cumulative submissions rejected due to `QueueFull`.
    pub queue_full_rejections: u64,
    /// Cumulative pump wake notifications emitted when completions became ready.
    pub wake_notifications: u64,
}

/// Accounting and reclaimed-buffer report returned by [`CompletionReactor::shutdown`].
#[derive(Debug)]
pub struct CompletionShutdownReport {
    /// Outstanding operations still owned by the reactor after shutdown (must be `0`).
    pub outstanding_operations: usize,
    /// Outstanding buffers still owned by the reactor after shutdown (must be `0`).
    pub outstanding_buffers: usize,
    /// Every previously un-reaped or shutdown-cancelled event with its owned buffer returned.
    pub drained_events: Vec<CompletionEvent>,
    /// Cumulative late/stale completions safely suppressed over the reactor's lifetime.
    pub late_completions_ignored: u64,
}

/// Callback invoked when one or more completion events become ready for the worker pump.
pub type CompletionPumpWaker = Arc<dyn Fn() + Send + Sync>;

/// Completion-based reactor backend for file and event I/O.
///
/// **Experimental:** not used by the runtime. See the [module](crate::runtime::reactor::completion).
///
/// Kept intentionally distinct from the readiness [`super::Reactor`] trait so
/// hosts requiring readiness multiplexing retain their existing path.
pub trait CompletionReactor: Send + Sync {
    /// Bounded concurrent slot capacity of this completion reactor.
    fn capacity(&self) -> usize;

    /// Submit a file or event I/O operation, transferring buffer ownership to the reactor.
    ///
    /// On failure, any supplied [`CompletionBuffer`] is returned inside [`CompletionSubmitError`].
    fn submit(&self, op: CompletionOp) -> Result<CompletionOpId, CompletionSubmitError>;

    /// Request cancellation of an in-flight operation identified by `id`.
    ///
    /// Cancellation never produces a second terminal event for an already
    /// completed operation and never affects a newer occupant of a recycled slot.
    fn cancel(&self, id: CompletionOpId) -> CompletionCancelOutcome;

    /// Reap up to `max_events` terminal completions into `out`, returning the count appended.
    fn reap(
        &self,
        out: &mut Vec<CompletionEvent>,
        max_events: usize,
        timeout: Option<Duration>,
    ) -> io::Result<usize>;

    /// Inspect live operation, buffer, queue-pressure, and late-completion accounting.
    fn accounting(&self) -> CompletionAccountingSnapshot;

    /// Cancel all remaining in-flight operations, reclaim every buffer, and return full accounting.
    fn shutdown(&self) -> io::Result<CompletionShutdownReport>;
}

const fn next_generation(generation: u32) -> u32 {
    let next = generation.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Kind of operation recorded in a [`HostCompletionReactor`] slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPendingOpKind {
    /// Positional file read.
    FileReadAt {
        /// File descriptor or host handle.
        fd: i64,
        /// Byte offset.
        offset: u64,
        /// Buffer capacity in bytes.
        len: usize,
    },
    /// Positional file write.
    FileWriteAt {
        /// File descriptor or host handle.
        fd: i64,
        /// Byte offset.
        offset: u64,
        /// Payload length in bytes.
        len: usize,
    },
    /// File sync (`fsync` / `fdatasync`).
    FileSync {
        /// File descriptor or host handle.
        fd: i64,
        /// Whether data-only sync was requested.
        datasync: bool,
    },
    /// Event interest wait.
    EventWait {
        /// Event handle.
        fd: i64,
        /// Watched readiness interest.
        interest: Interest,
    },
    /// No-op completion fence.
    Nop,
}

/// Descriptor of an in-flight operation visible to a host/kernel driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostPendingSubmission {
    /// Generation-tagged operation identity.
    pub id: CompletionOpId,
    /// Submitted operation kind and parameters.
    pub kind: HostPendingOpKind,
    /// Optional owned buffer id currently held by the slot.
    pub buffer_id: Option<u64>,
    /// Whether cancellation has been requested for this operation.
    pub cancel_requested: bool,
}

#[derive(Debug)]
struct HostSlot {
    generation: u32,
    state: HostSlotState,
}

#[derive(Debug)]
enum HostSlotState {
    Vacant,
    InFlight {
        kind: HostPendingOpKind,
        buffer: Option<CompletionBuffer>,
        cancel_requested: bool,
    },
    ReadyNotReaped,
}

struct HostInner {
    capacity: usize,
    slots: Vec<HostSlot>,
    free_slots: VecDeque<u32>,
    ready: VecDeque<CompletionEvent>,
    shutting_down: bool,
    submitted_total: u64,
    completed_total: u64,
    cancelled_total: u64,
    late_completions_ignored: u64,
    queue_full_rejections: u64,
    wake_notifications: u64,
    pump_waker: Option<CompletionPumpWaker>,
}

impl HostInner {
    fn new(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        let mut free_slots = VecDeque::with_capacity(capacity);
        for idx in 0..capacity {
            slots.push(HostSlot {
                generation: 1,
                state: HostSlotState::Vacant,
            });
            free_slots.push_back(idx as u32);
        }
        Self {
            capacity,
            slots,
            free_slots,
            ready: VecDeque::new(),
            shutting_down: false,
            submitted_total: 0,
            completed_total: 0,
            cancelled_total: 0,
            late_completions_ignored: 0,
            queue_full_rejections: 0,
            wake_notifications: 0,
            pump_waker: None,
        }
    }

    fn count_in_flight(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot.state, HostSlotState::InFlight { .. }))
            .count()
    }

    fn count_held_buffers(&self) -> usize {
        let in_flight_bufs = self
            .slots
            .iter()
            .filter(|slot| {
                matches!(
                    slot.state,
                    HostSlotState::InFlight {
                        buffer: Some(_),
                        ..
                    }
                )
            })
            .count();
        let ready_bufs = self.ready.iter().filter(|ev| ev.buffer.is_some()).count();
        in_flight_bufs + ready_bufs
    }

    fn notify_pump(&mut self) -> Option<CompletionPumpWaker> {
        self.wake_notifications = self.wake_notifications.saturating_add(1);
        self.pump_waker.clone()
    }
}

/// Safe, cross-platform host-driven completion reactor (zero `unsafe`, zero blocking threads).
///
/// **Experimental:** not used by the runtime. See the [module](crate::runtime::reactor::completion).
///
/// Designed for host adapters (such as FrankenOS or caller-driven worker pumps)
/// that deliver asynchronous file/event completions directly into a bounded
/// generation-tagged submission table without spawning blocking file threads.
pub struct HostCompletionReactor {
    inner: Mutex<HostInner>,
}

impl fmt::Debug for HostCompletionReactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.accounting();
        f.debug_struct("HostCompletionReactor")
            .field("capacity", &snap.capacity)
            .field("in_flight", &snap.in_flight_operations)
            .field("ready", &snap.ready_completions)
            .field("held_buffers", &snap.held_buffers)
            .finish()
    }
}

impl HostCompletionReactor {
    /// Construct a bounded host completion reactor with `capacity` concurrent slots.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `capacity == 0` or exceeds `u32::MAX`.
    pub fn new(capacity: usize) -> io::Result<Self> {
        if capacity == 0 || u32::try_from(capacity).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "completion reactor capacity must be in 1..=u32::MAX",
            ));
        }
        Ok(Self {
            inner: Mutex::new(HostInner::new(capacity)),
        })
    }

    /// Attach or replace a pump wake callback triggered whenever a completion becomes ready.
    pub fn attach_pump_waker(&self, waker: CompletionPumpWaker) {
        self.inner.lock().pump_waker = Some(waker);
    }

    /// Inspect all currently in-flight submissions awaiting host completion delivery.
    #[must_use]
    pub fn pending_submissions(&self) -> Vec<HostPendingSubmission> {
        let inner = self.inner.lock();
        let mut out = Vec::new();
        for (idx, slot) in inner.slots.iter().enumerate() {
            if let HostSlotState::InFlight {
                kind,
                buffer,
                cancel_requested,
            } = &slot.state
            {
                out.push(HostPendingSubmission {
                    id: CompletionOpId::new(idx as u32, slot.generation),
                    kind: *kind,
                    buffer_id: buffer.as_ref().map(CompletionBuffer::id),
                    cancel_requested: *cancel_requested,
                });
            }
        }
        out
    }

    /// Deliver a completion for `id`, optionally copying read bytes into the slot's buffer.
    ///
    /// Returns `true` if `id` matched a live in-flight operation and produced its
    /// single terminal [`CompletionEvent`], or `false` if `id` was stale, already
    /// completed, or already cancelled (incrementing `late_completions_ignored`
    /// without waking the pump or touching any newer occupant of the slot).
    pub fn complete_host_op(
        &self,
        id: CompletionOpId,
        outcome: CompletionOutcome,
        read_bytes: Option<&[u8]>,
    ) -> bool {
        let waker = {
            let mut inner = self.inner.lock();
            let Some(slot) = inner.slots.get_mut(id.slot() as usize) else {
                inner.late_completions_ignored = inner.late_completions_ignored.saturating_add(1);
                return false;
            };
            if slot.generation != id.generation() {
                inner.late_completions_ignored = inner.late_completions_ignored.saturating_add(1);
                return false;
            }
            let prev = std::mem::replace(&mut slot.state, HostSlotState::ReadyNotReaped);
            let HostSlotState::InFlight {
                mut buffer,
                cancel_requested,
                ..
            } = prev
            else {
                slot.state = prev;
                inner.late_completions_ignored = inner.late_completions_ignored.saturating_add(1);
                return false;
            };

            let final_outcome = if cancel_requested {
                CompletionOutcome::Cancelled
            } else {
                if let (Some(src), Some(buf)) = (read_bytes, buffer.as_mut()) {
                    let copy_len = src.len().min(buf.capacity());
                    buf.as_mut_capacity_slice()[..copy_len].copy_from_slice(&src[..copy_len]);
                    buf.set_len(copy_len);
                }
                outcome
            };

            match final_outcome {
                CompletionOutcome::Completed { .. } => {
                    inner.completed_total = inner.completed_total.saturating_add(1);
                }
                CompletionOutcome::Cancelled => {
                    inner.cancelled_total = inner.cancelled_total.saturating_add(1);
                }
                CompletionOutcome::Failed { .. } => {}
            }

            inner.ready.push_back(CompletionEvent {
                id,
                outcome: final_outcome,
                buffer,
            });
            inner.notify_pump()
        };
        if let Some(wake) = waker {
            wake();
        }
        true
    }
}

impl CompletionReactor for HostCompletionReactor {
    fn capacity(&self) -> usize {
        self.inner.lock().capacity
    }

    fn submit(&self, op: CompletionOp) -> Result<CompletionOpId, CompletionSubmitError> {
        let mut inner = self.inner.lock();
        if inner.shutting_down {
            return Err(CompletionSubmitError {
                kind: CompletionSubmitErrorKind::ShuttingDown,
                buffer: op.into_buffer(),
            });
        }
        let Some(slot_idx) = inner.free_slots.pop_front() else {
            inner.queue_full_rejections = inner.queue_full_rejections.saturating_add(1);
            return Err(CompletionSubmitError {
                kind: CompletionSubmitErrorKind::QueueFull {
                    capacity: inner.capacity,
                },
                buffer: op.into_buffer(),
            });
        };

        let (kind, buffer) = match op {
            CompletionOp::FileReadAt { fd, offset, buffer } => (
                HostPendingOpKind::FileReadAt {
                    fd,
                    offset,
                    len: buffer.capacity(),
                },
                Some(buffer),
            ),
            CompletionOp::FileWriteAt { fd, offset, buffer } => (
                HostPendingOpKind::FileWriteAt {
                    fd,
                    offset,
                    len: buffer.len(),
                },
                Some(buffer),
            ),
            CompletionOp::FileSync { fd, datasync } => {
                (HostPendingOpKind::FileSync { fd, datasync }, None)
            }
            CompletionOp::EventWait { fd, interest } => {
                (HostPendingOpKind::EventWait { fd, interest }, None)
            }
            CompletionOp::Nop => (HostPendingOpKind::Nop, None),
        };

        let slot = &mut inner.slots[slot_idx as usize];
        debug_assert!(matches!(slot.state, HostSlotState::Vacant));
        let id = CompletionOpId::new(slot_idx, slot.generation);
        slot.state = HostSlotState::InFlight {
            kind,
            buffer,
            cancel_requested: false,
        };
        inner.submitted_total = inner.submitted_total.saturating_add(1);
        Ok(id)
    }

    fn cancel(&self, id: CompletionOpId) -> CompletionCancelOutcome {
        let (outcome, waker) = {
            let mut inner = self.inner.lock();
            let Some(slot) = inner.slots.get_mut(id.slot() as usize) else {
                return CompletionCancelOutcome::NotFoundOrStale;
            };
            if slot.generation != id.generation() {
                return CompletionCancelOutcome::NotFoundOrStale;
            }
            match &mut slot.state {
                HostSlotState::Vacant => (CompletionCancelOutcome::NotFoundOrStale, None),
                HostSlotState::ReadyNotReaped => {
                    // Operation already completed and is sitting in `ready`;
                    // do not overwrite its result or emit a duplicate event.
                    (CompletionCancelOutcome::AlreadyCompleted, None)
                }
                HostSlotState::InFlight { .. } => {
                    let prev = std::mem::replace(&mut slot.state, HostSlotState::ReadyNotReaped);
                    let HostSlotState::InFlight { buffer, .. } = prev else {
                        unreachable!("matched InFlight");
                    };
                    inner.cancelled_total = inner.cancelled_total.saturating_add(1);
                    inner.ready.push_back(CompletionEvent {
                        id,
                        outcome: CompletionOutcome::Cancelled,
                        buffer,
                    });
                    (
                        CompletionCancelOutcome::CancelRequested,
                        inner.notify_pump(),
                    )
                }
            }
        };
        if let Some(wake) = waker {
            wake();
        }
        outcome
    }

    fn reap(
        &self,
        out: &mut Vec<CompletionEvent>,
        max_events: usize,
        _timeout: Option<Duration>,
    ) -> io::Result<usize> {
        if max_events == 0 {
            return Ok(0);
        }
        let mut inner = self.inner.lock();
        let mut reaped = 0;
        while reaped < max_events {
            let Some(event) = inner.ready.pop_front() else {
                break;
            };
            let slot_idx = event.id.slot();
            if let Some(slot) = inner.slots.get_mut(slot_idx as usize)
                && slot.generation == event.id.generation()
                && matches!(slot.state, HostSlotState::ReadyNotReaped)
            {
                slot.state = HostSlotState::Vacant;
                slot.generation = next_generation(slot.generation);
                inner.free_slots.push_back(slot_idx);
            }
            out.push(event);
            reaped += 1;
        }
        Ok(reaped)
    }

    fn accounting(&self) -> CompletionAccountingSnapshot {
        let inner = self.inner.lock();
        CompletionAccountingSnapshot {
            capacity: inner.capacity,
            in_flight_operations: inner.count_in_flight(),
            ready_completions: inner.ready.len(),
            held_buffers: inner.count_held_buffers(),
            submitted_total: inner.submitted_total,
            completed_total: inner.completed_total,
            cancelled_total: inner.cancelled_total,
            late_completions_ignored: inner.late_completions_ignored,
            queue_full_rejections: inner.queue_full_rejections,
            wake_notifications: inner.wake_notifications,
        }
    }

    fn shutdown(&self) -> io::Result<CompletionShutdownReport> {
        let mut inner = self.inner.lock();
        inner.shutting_down = true;
        let mut drained_events = Vec::new();

        // First drain already-ready completions and retire their slots.
        while let Some(event) = inner.ready.pop_front() {
            let slot_idx = event.id.slot();
            if let Some(slot) = inner.slots.get_mut(slot_idx as usize)
                && slot.generation == event.id.generation()
                && matches!(slot.state, HostSlotState::ReadyNotReaped)
            {
                slot.state = HostSlotState::Vacant;
                slot.generation = next_generation(slot.generation);
                inner.free_slots.push_back(slot_idx);
            }
            drained_events.push(event);
        }

        // Cancel every remaining in-flight operation and return its buffer.
        for idx in 0..inner.slots.len() {
            if matches!(inner.slots[idx].state, HostSlotState::InFlight { .. }) {
                let id = CompletionOpId::new(idx as u32, inner.slots[idx].generation);
                let prev = std::mem::replace(&mut inner.slots[idx].state, HostSlotState::Vacant);
                let HostSlotState::InFlight { buffer, .. } = prev else {
                    unreachable!("checked InFlight");
                };
                inner.slots[idx].generation = next_generation(inner.slots[idx].generation);
                inner.free_slots.push_back(idx as u32);
                inner.cancelled_total = inner.cancelled_total.saturating_add(1);
                drained_events.push(CompletionEvent {
                    id,
                    outcome: CompletionOutcome::Cancelled,
                    buffer,
                });
            }
        }

        let outstanding_operations = inner.count_in_flight() + inner.ready.len();
        let outstanding_buffers = inner.count_held_buffers();
        let late_completions_ignored = inner.late_completions_ignored;
        Ok(CompletionShutdownReport {
            outstanding_operations,
            outstanding_buffers,
            drained_events,
            late_completions_ignored,
        })
    }
}

/// Real Linux `io_uring` completion-driven reactor backend (zero blocking file threads).
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "io-uring"))]
mod io_uring_completion {
    #![allow(unsafe_code)]

    use super::{
        CompletionAccountingSnapshot, CompletionBuffer, CompletionCancelOutcome, CompletionEvent,
        CompletionOp, CompletionOpId, CompletionOutcome, CompletionPumpWaker, CompletionReactor,
        CompletionShutdownReport, CompletionSubmitError, CompletionSubmitErrorKind, Interest,
        LEAKED_COMPLETION_BUFFERS, next_generation,
    };
    use crate::sync::pl::Mutex;
    use io_uring::{IoUring, opcode, squeue, types};
    use std::collections::VecDeque;
    use std::fmt;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// Distinguishes internal `AsyncCancel` CQEs (`user_data == 0`) from live operation CQEs
    /// (which always have non-zero generation in the upper 32 bits).
    const INTERNAL_CANCEL_USER_DATA: u64 = 0;

    fn create_eventfd() -> io::Result<OwnedFd> {
        // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates a fresh kernel
        // file descriptor with no borrowed pointers; negative return is checked
        // immediately before transferring ownership to `OwnedFd`.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd >= 0` is a newly created, uniquely owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn signal_eventfd(fd: RawFd) {
        let val: u64 = 1;
        // SAFETY: `val` is a valid 8-byte aligned stack object for the duration
        // of the nonblocking `write(2)` syscall on an owned eventfd.
        let _ = unsafe {
            libc::write(
                fd,
                (&raw const val).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
    }

    fn drain_eventfd(fd: RawFd) {
        let mut val: u64 = 0;
        // SAFETY: `val` is a valid 8-byte writable stack object for the duration
        // of the nonblocking `read(2)` syscall on an owned eventfd.
        let _ = unsafe {
            libc::read(
                fd,
                (&raw mut val).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
    }

    fn dup_fd_cloexec(raw_fd: RawFd) -> Option<OwnedFd> {
        if raw_fd < 0 {
            return None;
        }
        // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` inspects only the integer descriptor
        // number and either returns a fresh unique fd (`>= 0`) or `-1` (e.g.
        // `EBADF`, in which case we fall back to passing `raw_fd` to the SQE so
        // the kernel reports `EBADF` via CQE).
        let dup = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return None;
        }
        // SAFETY: `dup >= 0` is a freshly duplicated, uniquely owned descriptor.
        Some(unsafe { OwnedFd::from_raw_fd(dup) })
    }

    struct UringEventFds {
        cqe_fd: OwnedFd,
        wake_fd: OwnedFd,
        stop_fd: OwnedFd,
    }

    enum UringSlotState {
        Vacant,
        /// SQE has been pushed into the submission ring, but `ring.submit()` has
        /// not yet succeeded. Buffer and duplicated descriptor remain owned by
        /// this slot until the SQE is submitted and its terminal CQE is reaped
        /// (or intentionally leaked on drop timeout).
        Queued {
            buffer: Option<CompletionBuffer>,
            dup_fd: Option<OwnedFd>,
            is_read: bool,
            cancel_requested: bool,
            cancel_sqe_pushed: bool,
        },
        /// SQE has been submitted to the kernel and awaits a terminal CQE.
        InFlight {
            buffer: Option<CompletionBuffer>,
            dup_fd: Option<OwnedFd>,
            is_read: bool,
            cancel_requested: bool,
            cancel_sqe_pushed: bool,
        },
        /// Terminal CQE has been drained into `ready`; waiting for `reap()`.
        ReadyNotReaped,
    }

    struct UringSlot {
        generation: u32,
        state: UringSlotState,
    }

    struct UringCompletionInner {
        ring: IoUring,
        capacity: usize,
        slots: Vec<UringSlot>,
        free_slots: VecDeque<u32>,
        ready: VecDeque<CompletionEvent>,
        shutting_down: bool,
        submitted_total: u64,
        completed_total: u64,
        cancelled_total: u64,
        late_completions_ignored: u64,
        queue_full_rejections: u64,
        wake_notifications: u64,
        cq_overflow_observations: u64,
        pump_waker: Option<CompletionPumpWaker>,
        #[cfg(any(test, feature = "test-internals"))]
        inject_next_submit_errno: Option<i32>,
        #[cfg(any(test, feature = "test-internals"))]
        withhold_teardown_cancel: bool,
    }

    impl UringCompletionInner {
        fn count_active(&self) -> usize {
            self.slots
                .iter()
                .filter(|slot| {
                    matches!(
                        slot.state,
                        UringSlotState::Queued { .. } | UringSlotState::InFlight { .. }
                    )
                })
                .count()
        }

        fn count_held_buffers(&self) -> usize {
            let active_bufs = self
                .slots
                .iter()
                .filter(|slot| {
                    matches!(
                        slot.state,
                        UringSlotState::Queued {
                            buffer: Some(_),
                            ..
                        } | UringSlotState::InFlight {
                            buffer: Some(_),
                            ..
                        }
                    )
                })
                .count();
            let ready_bufs = self.ready.iter().filter(|ev| ev.buffer.is_some()).count();
            active_bufs + ready_bufs
        }

        fn interest_to_poll_mask(interest: Interest) -> u32 {
            let mut mask = 0u32;
            if interest.is_readable() {
                mask |= libc::POLLIN as u32;
            }
            if interest.is_writable() {
                mask |= libc::POLLOUT as u32;
            }
            if interest.is_priority() {
                mask |= libc::POLLPRI as u32;
            }
            if interest.is_hup() {
                mask |= libc::POLLHUP as u32;
            }
            if interest.is_error() {
                mask |= libc::POLLERR as u32;
            }
            mask
        }

        fn push_pending_cancel_sqes(&mut self) -> usize {
            let mut pushed = 0usize;
            for (idx, slot) in self.slots.iter_mut().enumerate() {
                let id = CompletionOpId::new(idx as u32, slot.generation);
                let needs_cancel = match &slot.state {
                    UringSlotState::Queued {
                        cancel_requested: true,
                        cancel_sqe_pushed: false,
                        ..
                    }
                    | UringSlotState::InFlight {
                        cancel_requested: true,
                        cancel_sqe_pushed: false,
                        ..
                    } => true,
                    _ => false,
                };
                if !needs_cancel {
                    continue;
                }
                let entry = opcode::AsyncCancel::new(id.to_user_data())
                    .build()
                    .user_data(INTERNAL_CANCEL_USER_DATA);
                // SAFETY: `AsyncCancel` carries no user buffer pointers.
                if unsafe { self.ring.submission().push(&entry) }.is_err() {
                    break;
                }
                match &mut slot.state {
                    UringSlotState::Queued {
                        cancel_sqe_pushed, ..
                    }
                    | UringSlotState::InFlight {
                        cancel_sqe_pushed, ..
                    } => *cancel_sqe_pushed = true,
                    _ => {}
                }
                pushed += 1;
            }
            pushed
        }

        fn promote_queued_to_in_flight(&mut self) {
            for slot in &mut self.slots {
                if matches!(slot.state, UringSlotState::Queued { .. }) {
                    let prev = std::mem::replace(&mut slot.state, UringSlotState::Vacant);
                    if let UringSlotState::Queued {
                        buffer,
                        dup_fd,
                        is_read,
                        cancel_requested,
                        cancel_sqe_pushed,
                    } = prev
                    {
                        slot.state = UringSlotState::InFlight {
                            buffer,
                            dup_fd,
                            is_read,
                            cancel_requested,
                            cancel_sqe_pushed,
                        };
                    }
                }
            }
        }

        fn call_ring_submit(&mut self) -> io::Result<usize> {
            #[cfg(any(test, feature = "test-internals"))]
            if let Some(errno) = self.inject_next_submit_errno.take() {
                return Err(io::Error::from_raw_os_error(errno));
            }
            self.ring.submit()
        }

        /// Push any pending cancel SQEs and submit queued SQEs to the kernel.
        ///
        /// If `ring.submit()` fails, all `Queued` slots remain `Queued` (their
        /// buffers and duplicated descriptors stay owned by the reactor) and a
        /// subsequent submit/cancel/reap/shutdown flushes them safely.
        fn flush_submissions(&mut self) -> io::Result<()> {
            let _ = self.push_pending_cancel_sqes();
            let has_sqes = !self.ring.submission().is_empty();
            let has_queued = self
                .slots
                .iter()
                .any(|s| matches!(s.state, UringSlotState::Queued { .. }));
            if !has_sqes && !has_queued {
                return Ok(());
            }
            match self.call_ring_submit() {
                Ok(_) => {
                    self.promote_queued_to_in_flight();
                    // If the SQ was previously full and deferred some AsyncCancel
                    // SQEs, push and submit them now that SQ space freed up.
                    if self.push_pending_cancel_sqes() > 0 {
                        let _ = self.ring.submit();
                    }
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }

        fn drain_cqes(&mut self) -> Option<CompletionPumpWaker> {
            let overflow = u64::from(self.ring.completion().overflow());
            if overflow > 0 {
                self.cq_overflow_observations =
                    self.cq_overflow_observations.saturating_add(overflow);
                // Flush overflowed kernel CQEs via zero-wait `submit_with_args`
                // so the kernel drains its overflow list into the CQ ring.
                let ts = types::Timespec::new().sec(0).nsec(0);
                let args = types::SubmitArgs::new().timespec(&ts);
                let _ = self.ring.submitter().submit_with_args(0, &args);
            }

            let mut newly_ready = 0usize;
            let cqes: Vec<(u64, i32)> = self
                .ring
                .completion()
                .map(|cqe| (cqe.user_data(), cqe.result()))
                .collect();

            for (user_data, res) in cqes {
                if user_data == INTERNAL_CANCEL_USER_DATA {
                    continue;
                }
                let Some(id) = CompletionOpId::from_user_data(user_data) else {
                    self.late_completions_ignored = self.late_completions_ignored.saturating_add(1);
                    continue;
                };
                let Some(slot) = self.slots.get_mut(id.slot() as usize) else {
                    self.late_completions_ignored = self.late_completions_ignored.saturating_add(1);
                    continue;
                };
                if slot.generation != id.generation() {
                    self.late_completions_ignored = self.late_completions_ignored.saturating_add(1);
                    continue;
                }
                let prev = std::mem::replace(&mut slot.state, UringSlotState::ReadyNotReaped);
                let (mut buffer, dup_fd, is_read) = match prev {
                    UringSlotState::Queued {
                        buffer,
                        dup_fd,
                        is_read,
                        ..
                    }
                    | UringSlotState::InFlight {
                        buffer,
                        dup_fd,
                        is_read,
                        ..
                    } => (buffer, dup_fd, is_read),
                    other => {
                        slot.state = other;
                        self.late_completions_ignored =
                            self.late_completions_ignored.saturating_add(1);
                        continue;
                    }
                };
                drop(dup_fd);

                let outcome = if res == -libc::ECANCELED {
                    self.cancelled_total = self.cancelled_total.saturating_add(1);
                    CompletionOutcome::Cancelled
                } else if res < 0 {
                    let errno = res.saturating_neg();
                    let err = io::Error::from_raw_os_error(errno);
                    CompletionOutcome::Failed {
                        kind: err.kind(),
                        raw_os_error: Some(errno),
                    }
                } else {
                    let n = usize::try_from(res).unwrap_or(0);
                    if is_read && let Some(buf) = buffer.as_mut() {
                        buf.set_len(n);
                    }
                    self.completed_total = self.completed_total.saturating_add(1);
                    CompletionOutcome::Completed {
                        bytes_transferred: n,
                    }
                };

                self.ready.push_back(CompletionEvent {
                    id,
                    outcome,
                    buffer,
                });
                newly_ready += 1;
            }

            if newly_ready > 0 {
                self.wake_notifications = self.wake_notifications.saturating_add(1);
                self.pump_waker.clone()
            } else {
                None
            }
        }
    }

    impl Drop for UringCompletionInner {
        fn drop(&mut self) {
            // Ensure no kernel SQE retains a pointer into a freed CompletionBuffer.
            self.shutting_down = true;
            let _ = self.drain_cqes();

            #[cfg(any(test, feature = "test-internals"))]
            let withhold_cancel = self.withhold_teardown_cancel;
            #[cfg(not(any(test, feature = "test-internals")))]
            let withhold_cancel = false;

            if !withhold_cancel {
                for slot in &mut self.slots {
                    match &mut slot.state {
                        UringSlotState::Queued {
                            cancel_requested, ..
                        }
                        | UringSlotState::InFlight {
                            cancel_requested, ..
                        } => *cancel_requested = true,
                        _ => {}
                    }
                }
                let _ = self.flush_submissions();
            }

            let deadline = Instant::now() + Duration::from_secs(2);
            while self.count_active() > 0 && Instant::now() < deadline {
                if !withhold_cancel {
                    let _ = self.push_pending_cancel_sqes();
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                let slice = remaining.min(Duration::from_millis(50));
                let ts = types::Timespec::new()
                    .sec(slice.as_secs())
                    .nsec(slice.subsec_nanos());
                let args = types::SubmitArgs::new().timespec(&ts);
                let _ = self.ring.submitter().submit_with_args(1, &args);
                let _ = self.drain_cqes();
            }

            // If any operations are still active past the bounded drop deadline,
            // intentionally leak their buffers and duplicated descriptors so the
            // kernel never writes to or reads from freed/reused memory.
            let mut leaked_buffers = 0u64;
            for slot in &mut self.slots {
                if matches!(
                    slot.state,
                    UringSlotState::Queued { .. } | UringSlotState::InFlight { .. }
                ) {
                    let prev = std::mem::replace(&mut slot.state, UringSlotState::Vacant);
                    let (buffer, dup_fd) = match prev {
                        UringSlotState::Queued { buffer, dup_fd, .. }
                        | UringSlotState::InFlight { buffer, dup_fd, .. } => (buffer, dup_fd),
                        _ => (None, None),
                    };
                    if let Some(buf) = buffer {
                        std::mem::forget(buf);
                        leaked_buffers = leaked_buffers.saturating_add(1);
                    }
                    if let Some(fd) = dup_fd {
                        std::mem::forget(fd);
                    }
                }
            }
            if leaked_buffers > 0 {
                LEAKED_COMPLETION_BUFFERS.fetch_add(leaked_buffers, Ordering::AcqRel);
                crate::tracing_compat::warn!(
                    leaked_buffers,
                    "IoUringCompletionReactor dropped with in-flight kernel operations past teardown deadline; leaked buffers to prevent use-after-free"
                );
            }
        }
    }

    /// Linux `io_uring` completion reactor executing file and event operations
    /// directly in the kernel without blocking file threads.
    ///
    /// **Experimental:** not used by the runtime. See the [module](crate::runtime::reactor::completion).
    pub struct IoUringCompletionReactor {
        watcher: Mutex<Option<std::thread::JoinHandle<()>>>,
        watcher_active: AtomicBool,
        inner: Mutex<UringCompletionInner>,
        eventfds: Arc<UringEventFds>,
        pump_waker_slot: Arc<Mutex<Option<CompletionPumpWaker>>>,
    }

    impl Drop for IoUringCompletionReactor {
        fn drop(&mut self) {
            // Stop and join the autonomous CQE eventfd watcher before tearing
            // down the ring so it never races Drop or fires callbacks after Drop.
            signal_eventfd(self.eventfds.stop_fd.as_raw_fd());
            if let Some(handle) = self.watcher.lock().take() {
                let _ = handle.join();
            }
            // Also wake any concurrent reap waiter (cannot exist during &mut self
            // Drop, but keeping wake_fd signaled is harmless and explicit).
            signal_eventfd(self.eventfds.wake_fd.as_raw_fd());
        }
    }

    impl fmt::Debug for IoUringCompletionReactor {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let snap = self.accounting();
            f.debug_struct("IoUringCompletionReactor")
                .field("capacity", &snap.capacity)
                .field("in_flight", &snap.in_flight_operations)
                .field("ready", &snap.ready_completions)
                .field("held_buffers", &snap.held_buffers)
                .finish()
        }
    }

    impl IoUringCompletionReactor {
        /// Create a bounded Linux `io_uring` completion reactor.
        ///
        /// Requires kernel support for `IORING_FEAT_EXT_ARG` (Linux 5.11+) so
        /// bounded teardown waits and timed reaps never hang or busy-spin.
        ///
        /// # Errors
        ///
        /// Returns an I/O error if `capacity == 0`, exceeds `u16::MAX`, the
        /// kernel lacks `IORING_FEAT_EXT_ARG`, `eventfd` registration fails,
        /// or `io_uring_setup` is rejected.
        pub fn new(capacity: usize) -> io::Result<Self> {
            if capacity == 0 || capacity > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "io_uring completion reactor capacity must be in 1..=65535",
                ));
            }
            // Ring entries need power-of-two size and headroom for AsyncCancel SQEs.
            let ring_entries = (capacity as u32)
                .saturating_mul(2)
                .next_power_of_two()
                .max(8);
            let ring = IoUring::new(ring_entries)?;
            if !ring.params().is_feature_ext_arg() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "io_uring completion reactor requires IORING_FEAT_EXT_ARG (Linux 5.11+)",
                ));
            }

            let cqe_fd = create_eventfd()?;
            let wake_fd = create_eventfd()?;
            let stop_fd = create_eventfd()?;
            ring.submitter().register_eventfd(cqe_fd.as_raw_fd())?;

            let mut slots = Vec::with_capacity(capacity);
            let mut free_slots = VecDeque::with_capacity(capacity);
            for idx in 0..capacity {
                slots.push(UringSlot {
                    generation: 1,
                    state: UringSlotState::Vacant,
                });
                free_slots.push_back(idx as u32);
            }
            Ok(Self {
                watcher: Mutex::new(None),
                watcher_active: AtomicBool::new(false),
                inner: Mutex::new(UringCompletionInner {
                    ring,
                    capacity,
                    slots,
                    free_slots,
                    ready: VecDeque::new(),
                    shutting_down: false,
                    submitted_total: 0,
                    completed_total: 0,
                    cancelled_total: 0,
                    late_completions_ignored: 0,
                    queue_full_rejections: 0,
                    wake_notifications: 0,
                    cq_overflow_observations: 0,
                    pump_waker: None,
                    #[cfg(any(test, feature = "test-internals"))]
                    inject_next_submit_errno: None,
                    #[cfg(any(test, feature = "test-internals"))]
                    withhold_teardown_cancel: false,
                }),
                eventfds: Arc::new(UringEventFds {
                    cqe_fd,
                    wake_fd,
                    stop_fd,
                }),
                pump_waker_slot: Arc::new(Mutex::new(None)),
            })
        }

        /// Kernel `io_uring` parameter/feature summary (`io_uring_params`) for diagnostics.
        #[must_use]
        pub fn ring_features(&self) -> String {
            format!("{:?}", self.inner.lock().ring.params())
        }

        /// Attach or replace a pump wake callback invoked when CQEs become ready,
        /// including autonomously via the registered `eventfd` when no caller is
        /// inside the reactor.
        pub fn attach_pump_waker(&self, waker: CompletionPumpWaker) {
            *self.pump_waker_slot.lock() = Some(Arc::clone(&waker));
            self.inner.lock().pump_waker = Some(waker);

            let mut watcher_guard = self.watcher.lock();
            if watcher_guard.is_none() {
                let eventfds = Arc::clone(&self.eventfds);
                let waker_slot = Arc::clone(&self.pump_waker_slot);
                let spawned = std::thread::Builder::new()
                    .name("asupersync-uring-cqe-wake".to_owned())
                    .spawn(move || {
                        let cqe_raw = eventfds.cqe_fd.as_raw_fd();
                        let wake_raw = eventfds.wake_fd.as_raw_fd();
                        let stop_raw = eventfds.stop_fd.as_raw_fd();
                        loop {
                            let mut pfds = [
                                libc::pollfd {
                                    fd: cqe_raw,
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                                libc::pollfd {
                                    fd: stop_raw,
                                    events: libc::POLLIN,
                                    revents: 0,
                                },
                            ];
                            // SAFETY: `pfds` is a valid 2-element array of `pollfd`
                            // pointing to descriptors kept alive by `eventfds: Arc<_>`.
                            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                            if rc < 0 {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                break;
                            }
                            if (pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP))
                                != 0
                            {
                                break;
                            }
                            if (pfds[0].revents & libc::POLLIN) != 0 {
                                drain_eventfd(cqe_raw);
                                // Forward wakeup to any thread blocked in `reap()`.
                                signal_eventfd(wake_raw);
                                // Invoke callback strictly without holding any lock.
                                let cb = waker_slot.lock().clone();
                                if let Some(wake) = cb {
                                    wake();
                                }
                            }
                        }
                    });
                if let Ok(handle) = spawned {
                    *watcher_guard = Some(handle);
                    self.watcher_active.store(true, Ordering::Release);
                    // Wake any thread currently polling `[cqe_fd, wake_fd]` so it
                    // observes `watcher_active == true`.
                    signal_eventfd(self.eventfds.wake_fd.as_raw_fd());
                }
            }
        }

        /// Test-only hook: inject an OS error on the next `ring.submit()` call
        /// after the SQE has already been pushed into the submission ring.
        #[cfg(any(test, feature = "test-internals"))]
        pub fn set_inject_next_submit_error_for_test(&self, errno: Option<i32>) {
            self.inner.lock().inject_next_submit_errno = errno;
        }

        /// Test-only hook: withhold `AsyncCancel` SQEs during `Drop` and
        /// `shutdown()` so an uncompleted pipe read exercises teardown timeout
        /// and buffer-leak safety on a real kernel ring.
        #[cfg(any(test, feature = "test-internals"))]
        pub fn set_withhold_teardown_cancel_for_test(&self, withhold: bool) {
            self.inner.lock().withhold_teardown_cancel = withhold;
        }
    }

    impl CompletionReactor for IoUringCompletionReactor {
        fn capacity(&self) -> usize {
            self.inner.lock().capacity
        }

        fn submit(&self, op: CompletionOp) -> Result<CompletionOpId, CompletionSubmitError> {
            let (result, waker) = {
                let mut inner = self.inner.lock();
                if inner.shutting_down {
                    return Err(CompletionSubmitError {
                        kind: CompletionSubmitErrorKind::ShuttingDown,
                        buffer: op.into_buffer(),
                    });
                }

                // Flush previously queued SQEs and drain ready CQEs before checking
                // capacity so backpressure reflects current ring space accurately.
                let _ = inner.flush_submissions();
                let waker = inner.drain_cqes();

                if inner.ring.submission().is_full() {
                    inner.queue_full_rejections = inner.queue_full_rejections.saturating_add(1);
                    return Err(CompletionSubmitError {
                        kind: CompletionSubmitErrorKind::QueueFull {
                            capacity: inner.capacity,
                        },
                        buffer: op.into_buffer(),
                    });
                }

                let Some(slot_idx) = inner.free_slots.pop_front() else {
                    inner.queue_full_rejections = inner.queue_full_rejections.saturating_add(1);
                    return Err(CompletionSubmitError {
                        kind: CompletionSubmitErrorKind::QueueFull {
                            capacity: inner.capacity,
                        },
                        buffer: op.into_buffer(),
                    });
                };

                let id = CompletionOpId::new(slot_idx, inner.slots[slot_idx as usize].generation);
                let user_data = id.to_user_data();

                // Store the owned buffer and duplicated fd in the slot BEFORE
                // building the SQE so the heap address inside `Box<[u8]>` stays
                // pinned for the kernel's lifetime.
                let sqe: squeue::Entry = match op {
                    CompletionOp::FileReadAt { fd, offset, buffer } => {
                        let Ok(raw_fd) = i32::try_from(fd) else {
                            inner.free_slots.push_front(slot_idx);
                            return Err(CompletionSubmitError {
                                kind: CompletionSubmitErrorKind::InvalidOperation {
                                    reason: "file descriptor out of i32 range",
                                },
                                buffer: Some(buffer),
                            });
                        };
                        let Ok(len_u32) = u32::try_from(buffer.capacity()) else {
                            inner.free_slots.push_front(slot_idx);
                            return Err(CompletionSubmitError {
                                kind: CompletionSubmitErrorKind::InvalidOperation {
                                    reason: "read buffer length exceeds u32::MAX",
                                },
                                buffer: Some(buffer),
                            });
                        };
                        let dup_fd = dup_fd_cloexec(raw_fd);
                        let sqe_fd = dup_fd.as_ref().map_or(raw_fd, AsRawFd::as_raw_fd);
                        inner.slots[slot_idx as usize].state = UringSlotState::Queued {
                            buffer: Some(buffer),
                            dup_fd,
                            is_read: true,
                            cancel_requested: false,
                            cancel_sqe_pushed: false,
                        };
                        let ptr = match &mut inner.slots[slot_idx as usize].state {
                            UringSlotState::Queued {
                                buffer: Some(buf), ..
                            } => buf.as_mut_capacity_slice().as_mut_ptr(),
                            _ => unreachable!("just installed buffer"),
                        };
                        opcode::Read::new(types::Fd(sqe_fd), ptr, len_u32)
                            .offset(offset)
                            .build()
                            .user_data(user_data)
                    }
                    CompletionOp::FileWriteAt { fd, offset, buffer } => {
                        let Ok(raw_fd) = i32::try_from(fd) else {
                            inner.free_slots.push_front(slot_idx);
                            return Err(CompletionSubmitError {
                                kind: CompletionSubmitErrorKind::InvalidOperation {
                                    reason: "file descriptor out of i32 range",
                                },
                                buffer: Some(buffer),
                            });
                        };
                        let Ok(len_u32) = u32::try_from(buffer.len()) else {
                            inner.free_slots.push_front(slot_idx);
                            return Err(CompletionSubmitError {
                                kind: CompletionSubmitErrorKind::InvalidOperation {
                                    reason: "write buffer length exceeds u32::MAX",
                                },
                                buffer: Some(buffer),
                            });
                        };
                        let dup_fd = dup_fd_cloexec(raw_fd);
                        let sqe_fd = dup_fd.as_ref().map_or(raw_fd, AsRawFd::as_raw_fd);
                        inner.slots[slot_idx as usize].state = UringSlotState::Queued {
                            buffer: Some(buffer),
                            dup_fd,
                            is_read: false,
                            cancel_requested: false,
                            cancel_sqe_pushed: false,
                        };
                        let ptr = match &inner.slots[slot_idx as usize].state {
                            UringSlotState::Queued {
                                buffer: Some(buf), ..
                            } => buf.as_slice().as_ptr(),
                            _ => unreachable!("just installed buffer"),
                        };
                        opcode::Write::new(types::Fd(sqe_fd), ptr, len_u32)
                            .offset(offset)
                            .build()
                            .user_data(user_data)
                    }
                    CompletionOp::FileSync { fd, datasync } => {
                        let Ok(raw_fd) = i32::try_from(fd) else {
                            inner.free_slots.push_front(slot_idx);
                            return Err(CompletionSubmitError {
                                kind: CompletionSubmitErrorKind::InvalidOperation {
                                    reason: "file descriptor out of i32 range",
                                },
                                buffer: None,
                            });
                        };
                        let dup_fd = dup_fd_cloexec(raw_fd);
                        let sqe_fd = dup_fd.as_ref().map_or(raw_fd, AsRawFd::as_raw_fd);
                        inner.slots[slot_idx as usize].state = UringSlotState::Queued {
                            buffer: None,
                            dup_fd,
                            is_read: false,
                            cancel_requested: false,
                            cancel_sqe_pushed: false,
                        };
                        let mut fsync = opcode::Fsync::new(types::Fd(sqe_fd));
                        if datasync {
                            fsync = fsync.flags(types::FsyncFlags::DATASYNC);
                        }
                        fsync.build().user_data(user_data)
                    }
                    CompletionOp::EventWait { fd, interest } => {
                        let Ok(raw_fd) = i32::try_from(fd) else {
                            inner.free_slots.push_front(slot_idx);
                            return Err(CompletionSubmitError {
                                kind: CompletionSubmitErrorKind::InvalidOperation {
                                    reason: "event descriptor out of i32 range",
                                },
                                buffer: None,
                            });
                        };
                        let dup_fd = dup_fd_cloexec(raw_fd);
                        let sqe_fd = dup_fd.as_ref().map_or(raw_fd, AsRawFd::as_raw_fd);
                        inner.slots[slot_idx as usize].state = UringSlotState::Queued {
                            buffer: None,
                            dup_fd,
                            is_read: false,
                            cancel_requested: false,
                            cancel_sqe_pushed: false,
                        };
                        let mask = UringCompletionInner::interest_to_poll_mask(interest);
                        opcode::PollAdd::new(types::Fd(sqe_fd), mask)
                            .build()
                            .user_data(user_data)
                    }
                    CompletionOp::Nop => {
                        inner.slots[slot_idx as usize].state = UringSlotState::Queued {
                            buffer: None,
                            dup_fd: None,
                            is_read: false,
                            cancel_requested: false,
                            cancel_sqe_pushed: false,
                        };
                        opcode::Nop::new().build().user_data(user_data)
                    }
                };

                // SAFETY: Any buffer pointer embedded in `sqe` points into the
                // heap allocation of a `Box<[u8]>` owned by
                // `inner.slots[slot_idx]`, which is retained until its terminal
                // CQE is reaped or intentionally leaked on drop timeout.
                let push_res = unsafe { inner.ring.submission().push(&sqe) };
                if push_res.is_err() {
                    let prev = std::mem::replace(
                        &mut inner.slots[slot_idx as usize].state,
                        UringSlotState::Vacant,
                    );
                    inner.free_slots.push_front(slot_idx);
                    let buffer = match prev {
                        UringSlotState::Queued { buffer, .. } => buffer,
                        _ => None,
                    };
                    inner.queue_full_rejections = inner.queue_full_rejections.saturating_add(1);
                    return Err(CompletionSubmitError {
                        kind: CompletionSubmitErrorKind::QueueFull {
                            capacity: inner.capacity,
                        },
                        buffer,
                    });
                }

                // Once the SQE is in the submission ring, the slot owns the
                // buffer regardless of whether `ring.submit()` succeeds now or
                // is retried on the next submit/cancel/reap/shutdown. Never
                // recycle the slot or return the buffer before a terminal CQE.
                inner.submitted_total = inner.submitted_total.saturating_add(1);
                let _ = inner.flush_submissions();
                (Ok(id), waker)
            };

            signal_eventfd(self.eventfds.wake_fd.as_raw_fd());
            if let Some(wake) = waker {
                wake();
            }
            result
        }

        fn cancel(&self, id: CompletionOpId) -> CompletionCancelOutcome {
            let (outcome, waker, should_wake_reaper) = {
                let mut inner = self.inner.lock();
                // First harvest any already-posted kernel CQEs so cancel-after-completion
                // observes the true completed state accurately.
                let mut waker = inner.drain_cqes();

                let Some(slot) = inner.slots.get_mut(id.slot() as usize) else {
                    return CompletionCancelOutcome::NotFoundOrStale;
                };
                if slot.generation != id.generation() {
                    return CompletionCancelOutcome::NotFoundOrStale;
                }
                let (outcome, wake_reaper) = match &mut slot.state {
                    UringSlotState::Vacant => (CompletionCancelOutcome::NotFoundOrStale, false),
                    UringSlotState::ReadyNotReaped => {
                        (CompletionCancelOutcome::AlreadyCompleted, false)
                    }
                    UringSlotState::Queued {
                        cancel_requested, ..
                    }
                    | UringSlotState::InFlight {
                        cancel_requested, ..
                    } => {
                        *cancel_requested = true;
                        let _ = inner.flush_submissions();
                        if let Some(w) = inner.drain_cqes() {
                            waker = Some(w);
                        }
                        (CompletionCancelOutcome::CancelRequested, true)
                    }
                };
                (outcome, waker, wake_reaper)
            };
            if should_wake_reaper {
                signal_eventfd(self.eventfds.wake_fd.as_raw_fd());
            }
            if let Some(wake) = waker {
                wake();
            }
            outcome
        }

        fn reap(
            &self,
            out: &mut Vec<CompletionEvent>,
            max_events: usize,
            timeout: Option<Duration>,
        ) -> io::Result<usize> {
            if max_events == 0 {
                return Ok(0);
            }
            let deadline = timeout.map(|dur| Instant::now() + dur);
            let mut total_reaped = 0usize;
            let mut waker_to_fire: Option<CompletionPumpWaker> = None;

            loop {
                let (reaped_now, has_active, more_ready) = {
                    let mut inner = self.inner.lock();
                    let _ = inner.flush_submissions();
                    if let Some(w) = inner.drain_cqes() {
                        waker_to_fire = Some(w);
                    }
                    let mut reaped = 0usize;
                    while total_reaped + reaped < max_events {
                        let Some(event) = inner.ready.pop_front() else {
                            break;
                        };
                        let slot_idx = event.id.slot();
                        if let Some(slot) = inner.slots.get_mut(slot_idx as usize)
                            && slot.generation == event.id.generation()
                            && matches!(slot.state, UringSlotState::ReadyNotReaped)
                        {
                            slot.state = UringSlotState::Vacant;
                            slot.generation = next_generation(slot.generation);
                            inner.free_slots.push_back(slot_idx);
                        }
                        out.push(event);
                        reaped += 1;
                    }
                    (reaped, inner.count_active() > 0, !inner.ready.is_empty())
                };
                total_reaped += reaped_now;

                if total_reaped > 0 || !has_active {
                    if more_ready {
                        signal_eventfd(self.eventfds.wake_fd.as_raw_fd());
                    }
                    break;
                }

                let poll_timeout_ms: libc::c_int = match deadline {
                    Some(dl) => {
                        let now = Instant::now();
                        if now >= dl {
                            break;
                        }
                        let rem_ms = dl.saturating_duration_since(now).as_millis();
                        let clamped = rem_ms.clamp(1, u128::from(libc::c_int::MAX as u32));
                        clamped as libc::c_int
                    }
                    None => -1,
                };

                // Wait strictly OUTSIDE `self.inner` mutex so other threads can
                // concurrently call `submit()`, `cancel()`, `accounting()`, or
                // `shutdown()` without deadlocking.
                let watcher_on = self.watcher_active.load(Ordering::Acquire);
                let wake_raw = self.eventfds.wake_fd.as_raw_fd();
                if watcher_on {
                    let mut pfd = [libc::pollfd {
                        fd: wake_raw,
                        events: libc::POLLIN,
                        revents: 0,
                    }];
                    // SAFETY: `pfd` points to a valid 1-element `pollfd` array
                    // referencing `wake_fd` owned by `self.eventfds`.
                    let rc = unsafe { libc::poll(pfd.as_mut_ptr(), 1, poll_timeout_ms) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    if rc == 0 {
                        break;
                    }
                    if (pfd[0].revents & libc::POLLIN) != 0 {
                        drain_eventfd(wake_raw);
                    }
                } else {
                    let cqe_raw = self.eventfds.cqe_fd.as_raw_fd();
                    let mut pfds = [
                        libc::pollfd {
                            fd: cqe_raw,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_raw,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    // SAFETY: `pfds` points to a valid 2-element `pollfd` array
                    // referencing `cqe_fd` and `wake_fd` owned by `self.eventfds`.
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, poll_timeout_ms) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    if rc == 0 {
                        break;
                    }
                    if (pfds[0].revents & libc::POLLIN) != 0 {
                        drain_eventfd(cqe_raw);
                    }
                    if (pfds[1].revents & libc::POLLIN) != 0 {
                        drain_eventfd(wake_raw);
                    }
                }
            }

            if let Some(wake) = waker_to_fire {
                wake();
            }
            Ok(total_reaped)
        }

        fn accounting(&self) -> CompletionAccountingSnapshot {
            let (snapshot, waker) = {
                let mut inner = self.inner.lock();
                let waker = inner.drain_cqes();
                let snapshot = CompletionAccountingSnapshot {
                    capacity: inner.capacity,
                    in_flight_operations: inner.count_active(),
                    ready_completions: inner.ready.len(),
                    held_buffers: inner.count_held_buffers(),
                    submitted_total: inner.submitted_total,
                    completed_total: inner.completed_total,
                    cancelled_total: inner.cancelled_total,
                    late_completions_ignored: inner.late_completions_ignored,
                    queue_full_rejections: inner.queue_full_rejections,
                    wake_notifications: inner.wake_notifications,
                };
                (snapshot, waker)
            };
            if let Some(wake) = waker {
                wake();
            }
            snapshot
        }

        fn shutdown(&self) -> io::Result<CompletionShutdownReport> {
            let (report, waker) = {
                let mut inner = self.inner.lock();
                inner.shutting_down = true;
                let mut waker = inner.drain_cqes();

                #[cfg(any(test, feature = "test-internals"))]
                let withhold_cancel = inner.withhold_teardown_cancel;
                #[cfg(not(any(test, feature = "test-internals")))]
                let withhold_cancel = false;

                if !withhold_cancel {
                    for slot in &mut inner.slots {
                        match &mut slot.state {
                            UringSlotState::Queued {
                                cancel_requested, ..
                            }
                            | UringSlotState::InFlight {
                                cancel_requested, ..
                            } => *cancel_requested = true,
                            _ => {}
                        }
                    }
                    let _ = inner.flush_submissions();
                }

                let deadline = Instant::now() + Duration::from_secs(5);
                while inner.count_active() > 0 && Instant::now() < deadline {
                    if !withhold_cancel {
                        let _ = inner.push_pending_cancel_sqes();
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let slice = remaining.min(Duration::from_millis(50));
                    let ts = types::Timespec::new()
                        .sec(slice.as_secs())
                        .nsec(slice.subsec_nanos());
                    let args = types::SubmitArgs::new().timespec(&ts);
                    let _ = inner.ring.submitter().submit_with_args(1, &args);
                    if let Some(w) = inner.drain_cqes() {
                        waker = Some(w);
                    }
                }

                let mut drained_events = Vec::new();
                while let Some(event) = inner.ready.pop_front() {
                    let slot_idx = event.id.slot();
                    if let Some(slot) = inner.slots.get_mut(slot_idx as usize)
                        && slot.generation == event.id.generation()
                        && matches!(slot.state, UringSlotState::ReadyNotReaped)
                    {
                        slot.state = UringSlotState::Vacant;
                        slot.generation = next_generation(slot.generation);
                        inner.free_slots.push_back(slot_idx);
                    }
                    drained_events.push(event);
                }

                let report = CompletionShutdownReport {
                    outstanding_operations: inner.count_active() + inner.ready.len(),
                    outstanding_buffers: inner.count_held_buffers(),
                    drained_events,
                    late_completions_ignored: inner.late_completions_ignored,
                };
                (report, waker)
            };

            signal_eventfd(self.eventfds.wake_fd.as_raw_fd());
            if let Some(wake) = waker {
                wake();
            }
            Ok(report)
        }
    }
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "io-uring"))]
pub use io_uring_completion::IoUringCompletionReactor;

/// Stub `IoUringCompletionReactor` on Linux/Android builds without the `io-uring` feature.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(feature = "io-uring")
))]
mod io_uring_completion_stub {
    use super::{
        CompletionAccountingSnapshot, CompletionCancelOutcome, CompletionEvent, CompletionOp,
        CompletionOpId, CompletionPumpWaker, CompletionReactor, CompletionShutdownReport,
        CompletionSubmitError, CompletionSubmitErrorKind,
    };
    use std::io;
    use std::time::Duration;

    /// Placeholder Linux `io_uring` completion reactor exported when the `io-uring` feature is off.
    #[derive(Debug)]
    pub struct IoUringCompletionReactor;

    impl IoUringCompletionReactor {
        /// Always returns [`io::ErrorKind::Unsupported`] unless the `io-uring` feature is enabled.
        ///
        /// # Errors
        ///
        /// Always returns `Unsupported`.
        pub fn new(_capacity: usize) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IoUringCompletionReactor requires the `io-uring` feature on Linux/Android",
            ))
        }

        /// No-op placeholder when `io-uring` is disabled.
        pub fn attach_pump_waker(&self, _waker: CompletionPumpWaker) {}
    }

    impl CompletionReactor for IoUringCompletionReactor {
        fn capacity(&self) -> usize {
            0
        }

        fn submit(&self, op: CompletionOp) -> Result<CompletionOpId, CompletionSubmitError> {
            Err(CompletionSubmitError {
                kind: CompletionSubmitErrorKind::Backend(io::ErrorKind::Unsupported),
                buffer: op.into_buffer(),
            })
        }

        fn cancel(&self, _id: CompletionOpId) -> CompletionCancelOutcome {
            CompletionCancelOutcome::NotFoundOrStale
        }

        fn reap(
            &self,
            _out: &mut Vec<CompletionEvent>,
            _max_events: usize,
            _timeout: Option<Duration>,
        ) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IoUringCompletionReactor requires the `io-uring` feature on Linux/Android",
            ))
        }

        fn accounting(&self) -> CompletionAccountingSnapshot {
            CompletionAccountingSnapshot {
                capacity: 0,
                in_flight_operations: 0,
                ready_completions: 0,
                held_buffers: 0,
                submitted_total: 0,
                completed_total: 0,
                cancelled_total: 0,
                late_completions_ignored: 0,
                queue_full_rejections: 0,
                wake_notifications: 0,
            }
        }

        fn shutdown(&self) -> io::Result<CompletionShutdownReport> {
            Ok(CompletionShutdownReport {
                outstanding_operations: 0,
                outstanding_buffers: 0,
                drained_events: Vec::new(),
                late_completions_ignored: 0,
            })
        }
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(feature = "io-uring")
))]
pub use io_uring_completion_stub::IoUringCompletionReactor;
