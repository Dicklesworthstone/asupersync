//! GenServer: typed request-response and actor-adjacent message loop.
//!
//! GenServer extends the actor model with three message types:
//!
//! - **Call**: synchronous request-response. The caller blocks until the server
//!   replies. A reply obligation is created: the server *must* reply or the
//!   obligation is detected as leaked.
//! - **Cast**: asynchronous fire-and-forget. The sender does not wait for a reply.
//! - **Info**: system/out-of-band notifications (Down/Exit/Timeout), delivered
//!   via [`GenServer::handle_info`].
//!
//! GenServers are region-owned, cancel-safe, and deterministic under the lab
//! runtime. They build on the same two-phase mailbox and supervision infrastructure
//! as plain actors.
//!
//! [`GenServerHandle::begin_call`] and [`GenServerRef::begin_call`] separate
//! request admission from reply observation. They return an owned
//! [`CallReceipt`]: dropping or cancelling its borrowing wait keeps the reply
//! available for a later wait, without submitting the request again. Dropping
//! the receipt abandons the reply but does not cancel accepted server work.
//!
//! [`GenServerHandle::wait_ready`] and [`GenServerRef::wait_ready`] observe
//! completed initialization without sending a request or consuming the join.
//! Admission alone is not readiness. Cancelling or dropping a readiness wait
//! affects only that observation; the server and its terminal result remain
//! owned by their existing handles and region.
//!
//! [`Cx::spawn_managed_gen_server`] retains a stable mailbox across supervised
//! replacements. Each instance owns a separate region: descendants and
//! finalizers must retire before a replacement starts. Queued calls, casts and
//! info survive a handler panic, but a consumed request is never replayed.
//! [`ManagedGenServerHandle::wait_ready_after`] observes a later initialized
//! generation, and its join returns independent server and cleanup outcomes.
//! [`Cx::spawn_managed_gen_server_with_registry`] additionally binds the
//! supervisor to a shared registry, keeping each generation's name lease
//! through its descendant and finalizer cleanup before replacement.
//!
//! # Callers must run in a non-root region
//!
//! A call reserves its reply permit as an obligation token scoped to the
//! caller's region, and obligations cannot live in the root region
//! (`[ASUP-E103]`: they would hide leaks and break quiescence). `block_on`'s
//! root task and every `RuntimeHandle::spawn` task run in the root region, as
//! does a `LabRuntime` task created directly under `create_root_region`.
//! `call` and `begin_call` on both handles and references therefore refuse such
//! callers with [`CallError::Cancelled`] whose reason message starts with
//! `[ASUP-E103]`, instead of panicking inside the token layer
//! (asupersync-0ex6x0); issue calls from a child region (a `Scope` region or
//! a task spawned inside one). Casts carry no reply obligation and are
//! unaffected.
//!
//! # Example
//!
//! ```ignore
//! struct Counter {
//!     count: u64,
//! }
//!
//! enum Request {
//!     Get,
//!     Add(u64),
//! }
//!
//! enum Cast {
//!     Reset,
//! }
//!
//! impl GenServer for Counter {
//!     type Call = Request;
//!     type Reply = u64;
//!     type Cast = Cast;
//!
//!     fn handle_call(&mut self, _cx: &Cx, msg: Request, reply: Reply<u64>)
//!         -> Pin<Box<dyn Future<Output = ()> + Send + '_>>
//!     {
//!         match msg {
//!             Request::Get => { let _ = reply.send(self.count); }
//!             Request::Add(n) => { self.count += n; let _ = reply.send(self.count); }
//!         }
//!         Box::pin(async {})
//!     }
//!
//!     fn handle_cast(&mut self, _cx: &Cx, msg: Cast)
//!         -> Pin<Box<dyn Future<Output = ()> + Send + '_>>
//!     {
//!         match msg {
//!             Cast::Reset => { self.count = 0; }
//!         }
//!         Box::pin(async {})
//!     }
//! }
//! ```

use crate::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::actor::{
    ActorId, ActorState, contain_disposal, dispatch_actor_shutdown_wakes, prepare_actor_abort,
};
use crate::channel::mpsc;
use crate::channel::oneshot;
use crate::channel::session::{self, TrackedOneshotPermit};
use crate::cx::Cx;
use crate::monitor::{DownNotification, DownReason};
use crate::obligation::graded::{AbortedProof, CommittedProof, SendPermit};
use crate::runtime::{JoinError, SpawnError};
use crate::types::task_context::{CancelWakeEffects, CancelWaker};
use crate::types::{Budget, CancelReason, CxInner, Outcome, TaskId, Time};

// ============================================================================
// Lifecycle helpers (init/terminate budgets + masking) (bd-3ejoi)
// ============================================================================

/// Temporarily tightens the current task budget for an async phase.
///
/// Budgets in `CxInner` represent remaining budget; to avoid "refunding" budget,
/// we restore the original budget minus any consumption that occurred while the
/// phase budget was active.
struct PhaseBudgetGuard {
    inner: Arc<parking_lot::RwLock<CxInner>>,
    original_budget: Budget,
    original_baseline: Budget,
    phase_baseline: Budget,
    restore_original: bool,
}

impl PhaseBudgetGuard {
    fn enter(cx: &Cx, phase_budget: Budget, restore_original: bool) -> Self {
        let inner = Arc::clone(&cx.inner);
        let (original_budget, original_baseline, phase_baseline) = {
            let mut guard = inner.write();
            let original_budget = guard.budget;
            let original_baseline = guard.budget_baseline;
            let mut phase_baseline = original_budget.meet(phase_budget);
            phase_baseline.priority = original_budget.priority.max(phase_budget.priority);
            guard.budget = phase_baseline;
            guard.budget_baseline = phase_baseline;
            if !restore_original {
                // Drain + on_stop is terminal cleanup even after graceful
                // stop. Its native poll quota remains advisory, as for
                // cancellation cleanup; masking is not the exemption.
                guard.cleanup_phase = true;
            }
            drop(guard);
            (original_budget, original_baseline, phase_baseline)
        };
        Self {
            inner,
            original_budget,
            original_baseline,
            phase_baseline,
            restore_original,
        }
    }
}

impl Drop for PhaseBudgetGuard {
    fn drop(&mut self) {
        if !self.restore_original {
            return;
        }

        let mut guard = self.inner.write();

        // A checkpoint can install (or leave a receipt to install) the
        // cancellation cleanup budget while on_start is still draining.
        // Restoring the running budget here would overwrite that envelope.
        if guard.cleanup_phase || guard.cancel_acknowledged {
            return;
        }

        let phase_remaining = guard.budget;
        let polls_used = self
            .phase_baseline
            .poll_quota
            .saturating_sub(phase_remaining.poll_quota);

        let cost_used = match (self.phase_baseline.cost_quota, phase_remaining.cost_quota) {
            (Some(base), Some(rem)) => base.saturating_sub(rem),
            _ => 0,
        };

        let restored_cost_quota = self
            .original_budget
            .cost_quota
            .map(|orig| orig.saturating_sub(cost_used));

        guard.budget = Budget {
            deadline: self.original_budget.deadline,
            poll_quota: if self.original_budget.poll_quota == u32::MAX {
                u32::MAX
            } else {
                self.original_budget.poll_quota.saturating_sub(polls_used)
            },
            cost_quota: restored_cost_quota,
            priority: self.original_budget.priority,
        };
        guard.budget_baseline = self.original_baseline;
    }
}

/// Runs initialization under its phase budget without abandoning the hook.
///
/// The task-wide deadline was armed before this phase could tighten the
/// budget. Own a separate sleep so a parked hook is woken at the effective
/// initialization deadline. Its lifetime ends before the phase budget is
/// restored, and the original task timer remains independently owned.
async fn run_initialization<S: GenServer>(cx: &Cx, server: &mut S) {
    let _budget = PhaseBudgetGuard::enter(cx, server.on_start_budget(), true);
    let mut deadline = cx
        .budget()
        .deadline
        .filter(|deadline| *deadline < Time::MAX)
        .map(|deadline| (deadline, Box::pin(cx.sleep_until_on_clock(deadline))));
    let mut initializing = server.on_start(cx);
    std::future::poll_fn(|task| {
        if cx.is_cancel_requested() {
            // A prior request owns its attribution. Cleanup may continue
            // across Pending; no expired phase timer should keep waking it.
            deadline = None;
        } else {
            let expired = deadline.as_mut().and_then(|(at, timer)| {
                timer.as_mut().poll_deadline(task).is_ready().then_some(*at)
            });
            if let Some(at) = expired {
                deadline = None;
                cx.expire_budget_deadline(at);
            }
        }
        // Expiry requests cancellation but does not acknowledge it on behalf
        // of the hook, bypass its mask, or drop pending asynchronous cleanup.
        let result = initializing.as_mut().poll(task);
        if result.is_ready()
            && let Some((at, timer)) = deadline.take()
        {
            // A hook can spend time and finish within a single poll. Check
            // before restoring the outer budget so that completing after the
            // phase deadline cannot make an expired initialization ready.
            drop(timer);
            cx.expire_budget_deadline(at);
        }
        result
    })
    .await;
}

/// Async-friendly cancellation mask guard.
///
/// `Cx::masked(..)` is synchronous-only; GenServer lifecycle hooks are async.
struct AsyncMaskGuard {
    inner: Arc<parking_lot::RwLock<CxInner>>,
}

impl AsyncMaskGuard {
    fn enter(cx: &Cx) -> Self {
        let inner = Arc::clone(&cx.inner);
        {
            let mut guard = inner.write();
            // Enforce mask depth cap to prevent overflow and infinite recursion
            // This maintains INV-MASK-BOUNDED invariant in both debug and release builds
            assert!(
                guard.mask_depth < crate::types::task_context::MAX_MASK_DEPTH,
                "mask depth exceeded MAX_MASK_DEPTH ({}) in AsyncMaskGuard::enter: \
                 this violates INV-MASK-BOUNDED and prevents cancellation from ever \
                 being observed. Reduce nesting of masked sections.",
                crate::types::task_context::MAX_MASK_DEPTH
            );
            guard.mask_depth += 1;
        }
        Self { inner }
    }
}

impl Drop for AsyncMaskGuard {
    fn drop(&mut self) {
        let mut guard = self.inner.write();
        guard.mask_depth = guard.mask_depth.saturating_sub(1);
    }
}

// ============================================================================
// Cast overflow policy
// ============================================================================

/// Policy for handling cast sends when the GenServer mailbox is full.
///
/// When a bounded mailbox reaches capacity, the overflow policy determines
/// what happens to new cast messages. Lossy policies (`DropOldest`) are
/// trace-visible: every dropped message emits a trace event.
///
/// # Default
///
/// The default policy is `Reject`, which returns `CastError::Full` to the
/// sender. This is the safest option and forces callers to handle backpressure
/// explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CastOverflowPolicy {
    /// Reject the new cast when the mailbox is full.
    ///
    /// The sender receives `CastError::Full` and can decide what to do
    /// (retry, drop, log, etc.). No messages are lost silently.
    #[default]
    Reject,

    /// Drop the oldest queued cast to make room for the new cast.
    ///
    /// The dropped message is traced for observability. This is useful for
    /// "latest-value-wins" patterns (e.g., sensor readings, UI state updates)
    /// where stale casts are less valuable than fresh data. Calls and info
    /// messages are never evicted by cast backpressure.
    DropOldest,
}

impl std::fmt::Display for CastOverflowPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reject => write!(f, "Reject"),
            Self::DropOldest => write!(f, "DropOldest"),
        }
    }
}

// ============================================================================
// System messages (bd-188ey)
// ============================================================================

/// Typed system messages delivered to a GenServer via [`GenServer::handle_info`].
///
/// These messages are intended to model OTP-style "out-of-band" notifications
/// (Down/Exit/Timeout) in a cancel-correct, deterministic way.
#[derive(Debug, Clone)]
pub struct DownMsg {
    /// Virtual time at which the monitored task completed (for deterministic ordering).
    pub completion_vt: Time,
    /// The monitor notification payload.
    pub notification: DownNotification,
}

impl DownMsg {
    /// Create a new down system message payload.
    #[must_use]
    pub const fn new(completion_vt: Time, notification: DownNotification) -> Self {
        Self {
            completion_vt,
            notification,
        }
    }
}

/// Payload for an OTP-style `Exit` system message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitMsg {
    /// Virtual time at which the exit was observed/emitted.
    pub exit_vt: Time,
    /// The task that triggered the exit.
    pub from: TaskId,
    /// Why it exited.
    pub reason: DownReason,
}

impl ExitMsg {
    /// Create a new exit system message payload.
    #[must_use]
    pub const fn new(exit_vt: Time, from: TaskId, reason: DownReason) -> Self {
        Self {
            exit_vt,
            from,
            reason,
        }
    }
}

/// Payload for a deterministic timeout tick system message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutMsg {
    /// Virtual time of the tick.
    pub tick_vt: Time,
    /// Timeout identifier (user-defined semantics).
    pub id: u64,
}

impl TimeoutMsg {
    /// Create a new timeout system message payload.
    #[must_use]
    pub const fn new(tick_vt: Time, id: u64) -> Self {
        Self { tick_vt, id }
    }
}

/// Typed system messages delivered to a GenServer via [`GenServer::handle_info`].
#[derive(Debug, Clone)]
pub enum SystemMsg {
    /// OTP-style `Down` notification (monitor fired).
    Down {
        /// Virtual time at which the monitored task completed (for deterministic ordering).
        completion_vt: Time,
        /// The notification payload.
        notification: DownNotification,
    },

    /// OTP-style exit signal (link propagation).
    Exit {
        /// Virtual time at which the exit was observed/emitted.
        exit_vt: Time,
        /// The task that triggered the exit.
        from: TaskId,
        /// Why it exited.
        reason: DownReason,
    },

    /// A deterministic timeout tick.
    Timeout {
        /// Virtual time of the tick.
        tick_vt: Time,
        /// Timeout identifier (user-defined semantics).
        id: u64,
    },
}

impl SystemMsg {
    /// Construct a down-system message.
    #[must_use]
    pub fn down(msg: DownMsg) -> Self {
        msg.into()
    }

    /// Construct an exit-system message.
    #[must_use]
    pub fn exit(msg: ExitMsg) -> Self {
        msg.into()
    }

    /// Construct a timeout-system message.
    #[must_use]
    pub fn timeout(msg: TimeoutMsg) -> Self {
        msg.into()
    }

    const fn vt(&self) -> Time {
        match self {
            Self::Down { completion_vt, .. } => *completion_vt,
            Self::Exit { exit_vt, .. } => *exit_vt,
            Self::Timeout { tick_vt, .. } => *tick_vt,
        }
    }

    const fn kind_rank(&self) -> u8 {
        match self {
            Self::Down { .. } => 0,
            Self::Exit { .. } => 1,
            Self::Timeout { .. } => 2,
        }
    }

    const fn subject_key(&self) -> SystemMsgSubjectKey {
        match self {
            Self::Down { notification, .. } => SystemMsgSubjectKey::Task(notification.monitored),
            Self::Exit { from, .. } => SystemMsgSubjectKey::Task(*from),
            Self::Timeout { id, .. } => SystemMsgSubjectKey::TimeoutId(*id),
        }
    }

    /// Deterministic ordering key for batched system-message delivery.
    ///
    /// Order is:
    /// 1. virtual time (`vt`)
    /// 2. message kind rank (`Down < Exit < Timeout`)
    /// 3. stable subject key (`TaskId` or timeout id)
    ///
    /// This key underpins the app shutdown ordering contract in
    /// `docs/spork_deterministic_ordering.md`.
    #[must_use]
    pub const fn sort_key(&self) -> (Time, u8, SystemMsgSubjectKey) {
        (self.vt(), self.kind_rank(), self.subject_key())
    }
}

impl From<DownMsg> for SystemMsg {
    fn from(value: DownMsg) -> Self {
        Self::Down {
            completion_vt: value.completion_vt,
            notification: value.notification,
        }
    }
}

impl From<ExitMsg> for SystemMsg {
    fn from(value: ExitMsg) -> Self {
        Self::Exit {
            exit_vt: value.exit_vt,
            from: value.from,
            reason: value.reason,
        }
    }
}

impl From<TimeoutMsg> for SystemMsg {
    fn from(value: TimeoutMsg) -> Self {
        Self::Timeout {
            tick_vt: value.tick_vt,
            id: value.id,
        }
    }
}

impl TryFrom<SystemMsg> for DownMsg {
    type Error = SystemMsg;

    fn try_from(value: SystemMsg) -> Result<Self, Self::Error> {
        match value {
            SystemMsg::Down {
                completion_vt,
                notification,
            } => Ok(Self {
                completion_vt,
                notification,
            }),
            other => Err(other),
        }
    }
}

impl TryFrom<SystemMsg> for ExitMsg {
    type Error = SystemMsg;

    fn try_from(value: SystemMsg) -> Result<Self, Self::Error> {
        match value {
            SystemMsg::Exit {
                exit_vt,
                from,
                reason,
            } => Ok(Self {
                exit_vt,
                from,
                reason,
            }),
            other => Err(other),
        }
    }
}

impl TryFrom<SystemMsg> for TimeoutMsg {
    type Error = SystemMsg;

    fn try_from(value: SystemMsg) -> Result<Self, Self::Error> {
        match value {
            SystemMsg::Timeout { tick_vt, id } => Ok(Self { tick_vt, id }),
            other => Err(other),
        }
    }
}

/// Stable subject key used by [`SystemMsg::sort_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SystemMsgSubjectKey {
    /// Messages keyed by task identity (`Down`, `Exit`).
    Task(TaskId),
    /// Timeout tick keyed by timeout id.
    TimeoutId(u64),
}

/// Batched system messages with deterministic sort for shutdown drain paths.
///
/// This is used when a runtime layer accumulates multiple `Down` / `Exit` /
/// `Timeout` messages in one scheduler step and needs replay-stable delivery.
#[derive(Debug, Default)]
pub struct SystemMsgBatch {
    entries: Vec<SystemMsg>,
}

impl SystemMsgBatch {
    /// Creates an empty batch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a message to the batch.
    pub fn push(&mut self, msg: SystemMsg) {
        self.entries.push(msg);
    }

    /// Consumes the batch and returns deterministically ordered messages.
    #[must_use]
    pub fn into_sorted(mut self) -> Vec<SystemMsg> {
        self.entries.sort_by_key(SystemMsg::sort_key);
        self.entries
    }
}

/// A GenServer processes calls (request-response) and casts (fire-and-forget).
///
/// # Cancel Safety
///
/// When a GenServer stops or is cancelled:
/// 1. The mailbox closes (no new messages accepted)
/// 2. Buffered messages are drained: calls receive errors; casts and info
///    messages are processed after a graceful `stop()`, but dropped unhandled
///    when the server was cancelled or aborted
/// 3. `on_stop` runs for cleanup
/// 4. The server state is returned via `GenServerHandle::join`
pub trait GenServer: Send + 'static {
    /// Request type for calls (synchronous request-response).
    type Call: Send + 'static;

    /// Reply type returned to callers.
    type Reply: Send + 'static;

    /// Message type for casts (asynchronous fire-and-forget).
    type Cast: Send + 'static;

    /// Message type for `info` (system/out-of-band notifications).
    ///
    /// Recommended default is [`SystemMsg`]. Servers that want their own info messages
    /// can define an enum that contains `SystemMsg` plus app-specific variants.
    ///
    /// Note: associated type defaults are unstable on Rust stable; implementors
    /// should write `type Info = SystemMsg;` if they only need system messages.
    type Info: Send + 'static;

    /// Handle a call (request-response).
    ///
    /// The `reply` handle **must** be consumed by calling `reply.send(value)`.
    /// Dropping it without sending panics the server. A `LabRuntime` report's
    /// `reply_linearity` oracle also flags it, even when a restarting
    /// supervisor absorbs the panic.
    fn handle_call(
        &mut self,
        cx: &Cx,
        request: Self::Call,
        reply: Reply<Self::Reply>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Handle a cast (fire-and-forget).
    ///
    /// No reply is expected. The default implementation does nothing.
    fn handle_cast(
        &mut self,
        _cx: &Cx,
        _msg: Self::Cast,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// Handle an info message (system/out-of-band).
    ///
    /// Defaults to a no-op.
    fn handle_info(
        &mut self,
        _cx: &Cx,
        _msg: Self::Info,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// Called once before processing any messages. A graceful stop before
    /// the first poll skips this hook when both the mailbox and the runtime's
    /// system-message lane are empty. Already queued messages require init.
    fn on_start(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// Returns the budget used for the init (`on_start`) phase.
    ///
    /// This budget is met with the task/region budget and applied only for the
    /// duration of `on_start`. Budget consumption during `on_start` is preserved
    /// when restoring a finite original budget for the message loop. An
    /// unlimited original poll quota stays unlimited. Native workers and the
    /// lab charge finite quotas on subsequent task polls while init is pending;
    /// the first poll enters the phase after its task dispatch was admitted.
    /// The effective deadline owns a timer on this context's clock, so a hook
    /// parked in a cancellation-aware wait is woken even when its original task
    /// budget was unlimited or had a later deadline. Finishing initialization
    /// retires that phase timer before the original budget is restored.
    ///
    /// Exhaustion requests cooperative cancellation, so the hook must observe
    /// a checkpoint or cancellation-aware operation to finish its cleanup.
    /// Cancellation masking still applies, and a hook that ignores cancellation
    /// is not forcibly dropped or declared ready.
    fn on_start_budget(&self) -> Budget {
        Budget::INFINITE
    }

    /// Called once when the server stops, after the mailbox is drained.
    fn on_stop(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// Returns the budget used for drain + stop (`on_stop`).
    ///
    /// The default cleanup envelope is [`Budget::MINIMAL`]. Native terminal
    /// cleanup poll quotas stay advisory, including graceful stops; the lab
    /// retains its stricter poll accounting.
    fn on_stop_budget(&self) -> Budget {
        Budget::MINIMAL
    }

    /// Returns the overflow policy for cast messages when the mailbox is full.
    ///
    /// The default is [`CastOverflowPolicy::Reject`], which returns
    /// `CastError::Full` to the sender.
    ///
    /// Override this to use `DropOldest` for "latest-value-wins" patterns.
    fn cast_overflow_policy(&self) -> CastOverflowPolicy {
        CastOverflowPolicy::Reject
    }
}

/// Handle for sending a reply to a call.
///
/// This is a **linear obligation token**: it **must** be consumed by calling
/// [`send()`](Self::send) or [`abort()`](Self::abort). Dropping without
/// consuming triggers a panic via `ObligationToken<SendPermit>`.
///
/// Backed by [`TrackedOneshotPermit`] from
/// `channel::session`,
/// making "silent reply drop" structurally impossible.
pub struct Reply<R> {
    cx: Cx,
    permit: Option<TrackedOneshotPermit<R>>,
    /// Where this reply's resolution is recorded for the lab's
    /// reply-linearity oracle, and its key there (br-asupersync-52hxjz).
    history: Option<(crate::runtime::state::ReplyHistoryHandle, u64)>,
}

impl<R> Reply<R> {
    fn record(&self, event: fn(u64) -> crate::runtime::state::ReplyHistoryEvent) {
        if let Some((history, call)) = &self.history {
            history.record(event(*call));
        }
    }
}

impl<R: Send + 'static> Reply<R> {
    fn new(cx: &Cx, permit: TrackedOneshotPermit<R>) -> Self {
        // Borrowed: a native runtime has no reply history, so a call costs
        // only these Option checks, not a refcount on the shared gateway.
        let history = cx
            .spawn_gateway_ref()
            .and_then(|gateway| gateway.reply_history().cloned())
            .map(|history| {
                let call = history.next_call();
                history.record(crate::runtime::state::ReplyHistoryEvent::Created {
                    call,
                    server: cx.task_id(),
                    time: cx.now_for_observability(),
                });
                (history, call)
            });
        Self {
            cx: cx.clone(),
            permit: Some(permit),
            history,
        }
    }

    /// Send the reply value to the caller, returning a [`CommittedProof`].
    ///
    /// Consumes the reply handle. If the caller has dropped (e.g., timed out),
    /// the obligation is aborted cleanly (no panic).
    pub fn send(mut self, value: R) -> ReplyOutcome {
        let permit = self
            .permit
            .take()
            .expect("Reply::send called after reply was already consumed");
        self.record(|call| crate::runtime::state::ReplyHistoryEvent::Sent { call });
        match permit.send(value) {
            Ok(proof) => {
                self.cx.trace("gen_server::reply_committed");
                ReplyOutcome::Committed(proof)
            }
            Err(_send_err) => {
                // Receiver (caller) dropped — e.g., timed out. The tracked
                // permit aborts the obligation cleanly in this case.
                self.cx.trace("gen_server::reply_caller_gone");
                ReplyOutcome::CallerGone
            }
        }
    }

    /// Explicitly abort the reply obligation without sending a value.
    ///
    /// Use this when the server intentionally chooses not to reply (e.g.,
    /// delegating to another process). Returns an [`AbortedProof`].
    #[must_use]
    pub fn abort(mut self) -> AbortedProof<SendPermit> {
        self.cx.trace("gen_server::reply_aborted");
        self.record(|call| crate::runtime::state::ReplyHistoryEvent::Aborted { call });
        self.permit
            .take()
            .expect("Reply::abort called after reply was already consumed")
            .abort()
    }

    /// Check if the caller is still waiting for a reply.
    #[inline]
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.permit
            .as_ref()
            .is_some_and(TrackedOneshotPermit::is_closed)
    }
}

impl<R> Drop for Reply<R> {
    fn drop(&mut self) {
        let Some(permit) = self.permit.take() else {
            return;
        };

        if std::thread::panicking() {
            // Preserve the original panic instead of detonating the reply
            // drop-bomb during unwind.
            self.record(|call| crate::runtime::state::ReplyHistoryEvent::Aborted { call });
            let _ = permit.abort();
        } else if self.cx.is_cancel_requested() {
            // Async cancellation: the handler future is being dropped
            // because cx was cancelled mid-handler (e.g. parent region
            // closing). Abort the obligation explicitly so the linearity
            // invariant is satisfied — letting the permit drop here would
            // panic via TrackedOneshotPermit's drop-bomb, the panic would
            // be caught by the run-loop's CatchUnwind, and the supervisor
            // would see JoinError::Panicked for what is actually a clean
            // cancellation. The caller's recv future observes the same
            // RecvError::Closed it would have seen on Reply::abort().
            self.cx.trace("gen_server::reply_aborted_on_cancel");
            self.record(|call| crate::runtime::state::ReplyHistoryEvent::Aborted { call });
            let _ = permit.abort();
        } else {
            // Genuine programmer bug: handler returned without send/abort
            // while the cx was healthy. Let the linearity drop-bomb fire
            // so the supervisor surfaces the leak. The drop is recorded, so
            // the lab's reply-linearity oracle reports it at once, even when
            // a restarting supervisor absorbs the panic.
            self.record(|call| crate::runtime::state::ReplyHistoryEvent::Dropped { call });
            drop(permit);
        }
    }
}

impl<R> std::fmt::Debug for Reply<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("pending", &self.permit.is_some())
            .finish_non_exhaustive()
    }
}

/// Outcome of sending a reply.
pub enum ReplyOutcome {
    /// Reply was successfully delivered, obligation committed.
    Committed(CommittedProof<SendPermit>),
    /// Caller has already gone (e.g., timed out). Obligation was aborted.
    CallerGone,
}

impl std::fmt::Debug for ReplyOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Committed(_) => f.debug_tuple("Committed").finish(),
            Self::CallerGone => write!(f, "CallerGone"),
        }
    }
}

// ============================================================================
// Internal message envelope
// ============================================================================

/// Internal message type wrapping calls/casts/info.
enum Envelope<S: GenServer> {
    Call {
        request: S::Call,
        reply_permit: TrackedOneshotPermit<S::Reply>,
    },
    Cast {
        msg: S::Cast,
    },
    Info {
        msg: S::Info,
    },
}

impl<S: GenServer> Envelope<S> {
    fn discard(self) {
        if let Self::Call {
            request,
            reply_permit,
        } = self
        {
            // Release the caller before running the request's destructor.
            contain_disposal(|| {
                let _ = reply_permit.abort();
            });
            contain_disposal(|| drop(request));
        } else {
            contain_disposal(|| drop(self));
        }
    }
}

impl<S: GenServer> std::fmt::Debug for Envelope<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Call { .. } => f.debug_struct("Envelope::Call").finish_non_exhaustive(),
            Self::Cast { .. } => f.debug_struct("Envelope::Cast").finish_non_exhaustive(),
            Self::Info { .. } => f.debug_struct("Envelope::Info").finish_non_exhaustive(),
        }
    }
}

// ============================================================================
// GenServer cell (internal runtime state)
// ============================================================================

struct GenServerCell<S: GenServer> {
    mailbox: mpsc::Receiver<Envelope<S>>,
    state: Arc<GenServerStateCell>,
    _keep_alive: mpsc::Sender<Envelope<S>>,
    /// DOWN notifications and trapped exit signals from the runtime.
    system: Arc<SystemLane<S>>,
}

impl<S: GenServer> GenServerCell<S> {
    fn close_inputs(&mut self) {
        let _notify = GenServerReadinessNotification(&self.state);
        // A rejected sender's waker can panic after the channel has closed.
        contain_disposal(|| self.mailbox.close());
        contain_disposal(|| self.mailbox.clear_recv_waker());
        self.system.close();
    }

    fn next_for_drain(&mut self) -> Option<Envelope<S>> {
        let notification = self.system.inner.lock().queue.pop_front();
        notification
            .map(|msg| Envelope::Info { msg })
            .or_else(|| self.mailbox.try_recv().ok())
    }

    fn discard_pending(&mut self) {
        self.close_inputs();
        while let Some(envelope) = self.next_for_drain() {
            envelope.discard();
        }
    }

    fn needs_initialization(&mut self) -> bool {
        if self.state.load() != ActorState::Stopping {
            return true;
        }

        // A sender may have checked the state before stop(). Revoke open
        // reservations before deciding the mailbox has no work to drain.
        self.mailbox.close();
        self.system.seal_has_pending() || !self.mailbox.is_empty()
    }
}

impl<S: GenServer> Drop for GenServerCell<S> {
    /// A cell dropped before its loop resolved the mailbox (the server's task
    /// was denied admission, or torn down before its first poll) still holds
    /// queued calls whose reply permits are armed obligations. Dropping them
    /// would trip the `[ASUP-E101]` drop bomb on whichever thread drops the
    /// cell, a scheduler worker included. Abort them instead, so their callers
    /// get an error (br-asupersync-c9b5nb). After the loop's own drain
    /// this finds nothing.
    ///
    /// The server can no longer run, so it is `Stopped`: an unrun server
    /// stayed `Created` and reported itself alive forever.
    fn drop(&mut self) {
        self.state.store(ActorState::Stopped);
        self.discard_pending();
    }
}

/// System messages the runtime delivers to a server outside its bounded
/// mailbox: DOWN notifications of its monitors and exit signals of its
/// trapping links (br-asupersync-issue65-criticisms-kpmoy5.6.1). A full
/// mailbox never loses one. The server loop takes them ahead of the mailbox
/// and drains what is left when it stops.
///
/// Parameterized by the server, not by `S::Info`: a field type naming
/// `S::Info` would make `#[derive(Debug)]` on [`GenServerHandle`] require
/// `S::Info: Debug`, narrowing its public `Debug` impl.
struct SystemLane<S: GenServer> {
    inner: parking_lot::Mutex<SystemLaneInner<S::Info>>,
}

struct SystemLaneInner<I> {
    queue: std::collections::VecDeque<I>,
    waker: Option<std::task::Waker>,
    closed: bool,
}

impl<S: GenServer> std::fmt::Debug for SystemLane<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock();
        f.debug_struct("SystemLane")
            .field("queued", &inner.queue.len())
            .field("closed", &inner.closed)
            .finish()
    }
}

impl<S: GenServer> SystemLane<S> {
    fn new() -> Self {
        Self {
            inner: parking_lot::Mutex::new(SystemLaneInner {
                queue: std::collections::VecDeque::new(),
                waker: None,
                closed: false,
            }),
        }
    }

    /// Queues `msg` for the server and wakes it. Dropped once the server
    /// has stopped.
    fn push(&self, msg: S::Info) {
        let waker = {
            let mut inner = self.inner.lock();
            if inner.closed {
                drop(inner);
                contain_disposal(|| drop(msg));
                return;
            }
            inner.queue.push_back(msg);
            inner.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Takes the next message, or registers `waker` to hear about one.
    fn poll_next(&self, waker: &std::task::Waker) -> Option<S::Info> {
        let current = {
            let mut inner = self.inner.lock();
            if let Some(msg) = inner.queue.pop_front() {
                return Some(msg);
            }
            inner
                .waker
                .as_ref()
                .is_some_and(|stored| stored.will_wake(waker))
        };
        if current {
            return None;
        }
        // Clone outside the lock (a Waker clone may run arbitrary code), then
        // re-check: a push may have landed in between.
        let incoming = waker.clone();
        let mut inner = self.inner.lock();
        if let Some(msg) = inner.queue.pop_front() {
            drop(inner);
            drop(incoming);
            return Some(msg);
        }
        let retired = inner.waker.replace(incoming);
        drop(inner);
        drop(retired);
        None
    }

    /// Stops system publishers without removing notifications accepted for dispatch.
    fn seal_has_pending(&self) -> bool {
        let mut inner = self.inner.lock();
        inner.closed = true;
        !inner.queue.is_empty()
    }

    /// Keeps pending notifications in the cell so a failed handler or a
    /// dropped drain future can still dispose of each one independently.
    fn close(&self) {
        let waker = {
            let mut inner = self.inner.lock();
            inner.closed = true;
            inner.waker.take()
        };
        contain_disposal(|| drop(waker));
    }
}

#[derive(Debug)]
struct GenServerStateCell {
    state: AtomicU8,
    initialization: parking_lot::Mutex<GenServerInitialization>,
    readiness_changed: crate::sync::Notify,
}

#[derive(Debug, Default)]
struct GenServerInitialization {
    finished: bool,
    ready: bool,
    panic: Option<crate::types::PanicPayload>,
    managed_generation: u64,
}

impl GenServerStateCell {
    fn new(state: ActorState) -> Self {
        Self {
            state: AtomicU8::new(encode_actor_state(state)),
            initialization: parking_lot::Mutex::new(GenServerInitialization::default()),
            readiness_changed: crate::sync::Notify::new(),
        }
    }

    fn readiness(&self) -> GenServerReadiness {
        let initialization = self.initialization.lock();
        if initialization.panic.is_some() {
            GenServerReadiness::Failed
        } else {
            match self.load() {
                ActorState::Stopping | ActorState::Stopped => GenServerReadiness::Stopped,
                ActorState::Running if initialization.ready => GenServerReadiness::Ready,
                ActorState::Created | ActorState::Running => GenServerReadiness::Starting,
            }
        }
    }

    fn notify_readiness(&self) {
        // An observer's wake callback is not server work. Isolate its panic
        // after Notify has woken the other observers, as the actor path does.
        contain_disposal(|| self.readiness_changed.notify_waiters());
    }

    fn finish_initialization(&self) {
        self.initialization.lock().finished = true;
    }

    fn mark_ready(&self) {
        self.initialization.lock().ready = true;
        self.notify_readiness();
    }

    fn record_startup_panic(&self, panic: &crate::types::PanicPayload) {
        let mut initialization = self.initialization.lock();
        if !initialization.finished && initialization.panic.is_none() {
            initialization.panic = Some(panic.clone());
        }
    }

    fn begin_managed_initialization(&self, generation: u64) {
        {
            let mut initialization = self.initialization.lock();
            initialization.finished = false;
            initialization.ready = false;
            initialization.panic = None;
            initialization.managed_generation = generation;
        }
        self.notify_readiness();
    }

    fn clear_managed_readiness(&self) {
        self.initialization.lock().ready = false;
        self.notify_readiness();
    }

    fn managed_readiness(&self) -> ManagedGenServerReadiness {
        let initialization = self.initialization.lock();
        let phase = match self.load() {
            ActorState::Stopping | ActorState::Stopped => GenServerReadiness::Stopped,
            ActorState::Running if initialization.ready => GenServerReadiness::Ready,
            ActorState::Created | ActorState::Running => GenServerReadiness::Starting,
        };
        ManagedGenServerReadiness {
            generation: initialization.managed_generation,
            phase,
        }
    }

    async fn wait_managed_ready(
        &self,
        cx: &Cx,
        after: Option<u64>,
    ) -> Result<ManagedGenServerReadiness, GenServerReadyError> {
        use std::task::Poll;

        let mut cancellation = crate::channel::OwnedCancelRegistration::new(cx.clone());
        loop {
            let mut changed = std::pin::pin!(self.readiness_changed.notified());
            let mut timer = cx
                .budget()
                .deadline
                .filter(|deadline| *deadline > cx.now())
                .map(|deadline| Box::pin(cx.sleep_until_on_clock(deadline)));
            let result = std::future::poll_fn(|task| {
                cancellation.refresh(task.waker());
                let notified = changed.as_mut().poll(task).is_ready();
                let readiness = self.managed_readiness();
                if readiness.phase == GenServerReadiness::Stopped {
                    return Poll::Ready(Some(Err(GenServerReadyError::Stopped)));
                }
                if readiness.phase == GenServerReadiness::Ready
                    && after.is_none_or(|generation| readiness.generation > generation)
                {
                    return Poll::Ready(Some(Ok(readiness)));
                }
                if cx.checkpoint().is_err() {
                    let reason = cx
                        .cancel_reason()
                        .unwrap_or_else(CancelReason::parent_cancelled);
                    return Poll::Ready(Some(Err(GenServerReadyError::Cancelled(reason))));
                }
                if notified
                    || timer
                        .as_mut()
                        .is_some_and(|timer| timer.as_mut().poll_deadline(task).is_ready())
                {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await;
            if let Some(result) = result {
                return result;
            }
        }
    }

    async fn wait_ready(&self, cx: &Cx) -> Result<(), GenServerReadyError> {
        use std::task::Poll;

        let mut cancellation = crate::channel::OwnedCancelRegistration::new(cx.clone());
        loop {
            let mut changed = std::pin::pin!(self.readiness_changed.notified());
            // Do not spin on an expired timer while cancellation is masked.
            // The cancel registration wakes us when the observer unmasks.
            let mut timer = cx
                .budget()
                .deadline
                .filter(|deadline| *deadline > cx.now())
                .map(|deadline| Box::pin(cx.sleep_until_on_clock(deadline)));
            let result = std::future::poll_fn(|task| {
                cancellation.refresh(task.waker());
                // Register before sampling state so neither successful init
                // nor a terminal transition can fall between check and park.
                let notified = changed.as_mut().poll(task).is_ready();
                {
                    let initialization = self.initialization.lock();
                    if let Some(panic) = &initialization.panic {
                        return Poll::Ready(Some(Err(GenServerReadyError::Panicked(panic.clone()))));
                    }
                    match self.load() {
                        ActorState::Stopping | ActorState::Stopped => {
                            return Poll::Ready(Some(Err(GenServerReadyError::Stopped)));
                        }
                        ActorState::Running if initialization.ready => {
                            return Poll::Ready(Some(Ok(())));
                        }
                        ActorState::Created | ActorState::Running => {}
                    }
                }
                if cx.checkpoint().is_err() {
                    let reason = cx
                        .cancel_reason()
                        .unwrap_or_else(CancelReason::parent_cancelled);
                    return Poll::Ready(Some(Err(GenServerReadyError::Cancelled(reason))));
                }
                if notified
                    || timer
                        .as_mut()
                        .is_some_and(|timer| timer.as_mut().poll_deadline(task).is_ready())
                {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await;
            if let Some(result) = result {
                return result;
            }
        }
    }

    fn load(&self) -> ActorState {
        decode_actor_state(self.state.load(Ordering::Acquire))
    }

    fn store(&self, state: ActorState) {
        self.state
            .store(encode_actor_state(state), Ordering::Release);
    }

    /// Moves to `Running` unless `stop()` already asked for `Stopping`, in one
    /// atomic step: a load-then-store let a `stop()` landing in between be
    /// overwritten, leaving the server running and its join pending forever
    /// (br-asupersync-c9b5nb).
    fn start_running(&self) {
        let stopping = encode_actor_state(ActorState::Stopping);
        let running = encode_actor_state(ActorState::Running);
        let mut current = self.state.load(Ordering::Acquire);
        while current != stopping {
            match self.state.compare_exchange_weak(
                current,
                running,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    /// Moves to `Stopping` unless the server already `Stopped`: a stop or
    /// abort after the server finished must not make it look alive again
    /// (br-asupersync-c9b5nb).
    fn request_stop(&self) {
        let stopped = encode_actor_state(ActorState::Stopped);
        let stopping = encode_actor_state(ActorState::Stopping);
        let mut current = self.state.load(Ordering::Acquire);
        while current != stopped {
            match self.state.compare_exchange_weak(
                current,
                stopping,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }
}

/// Notify after the mailbox is sealed, including when its wake callback panics.
struct GenServerReadinessNotification<'a>(&'a GenServerStateCell);

impl Drop for GenServerReadinessNotification<'_> {
    fn drop(&mut self) {
        self.0.notify_readiness();
    }
}

const fn encode_actor_state(state: ActorState) -> u8 {
    match state {
        ActorState::Created => 0,
        ActorState::Running => 1,
        ActorState::Stopping => 2,
        ActorState::Stopped => 3,
    }
}

const fn decode_actor_state(value: u8) -> ActorState {
    match value {
        0 => ActorState::Created,
        1 => ActorState::Running,
        2 => ActorState::Stopping,
        _ => ActorState::Stopped,
    }
}

// ============================================================================
// GenServerHandle: external handle for calls and casts
// ============================================================================

/// Current initialization availability of a GenServer instance.
///
/// This is a snapshot, not a lifetime lease or a shutdown receipt. A ready
/// instance can stop immediately afterwards; [`GenServerHandle::join`] retains
/// the actual final state or error and remains the retirement barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenServerReadiness {
    /// Admission or [`GenServer::on_start`] has not completed.
    Starting,
    /// Initialization completed and the server has not begun stopping.
    Ready,
    /// Startup panicked before initialization completed. The panic is available
    /// from [`GenServerHandle::wait_ready`] as well as the unchanged join.
    Failed,
    /// Readiness is unavailable, including during stop or cancellation cleanup.
    /// This also covers admission refusal and teardown before the first poll.
    Stopped,
}

/// Failure while observing GenServer initialization.
#[derive(Debug)]
#[non_exhaustive]
pub enum GenServerReadyError {
    /// The server is stopping or stopped. Its join retains the actual outcome.
    Stopped,
    /// Startup panicked before initialization completed. Observing this copy
    /// does not consume the panic retained by the join.
    Panicked(crate::types::PanicPayload),
    /// Only this observer was cancelled; the server and other observers continue.
    Cancelled(CancelReason),
}

impl std::fmt::Display for GenServerReadyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => f.write_str("GenServer readiness is permanently unavailable"),
            Self::Panicked(panic) => write!(f, "GenServer initialization panicked: {panic}"),
            Self::Cancelled(reason) => write!(f, "GenServer readiness observation cancelled: {reason}"),
        }
    }
}

impl std::error::Error for GenServerReadyError {}

/// Handle to a running GenServer.
///
/// Provides typed `call()` and `cast()` methods. The handle owns a sender to
/// the server's mailbox and a oneshot receiver for join.
#[derive(Debug)]
pub struct GenServerHandle<S: GenServer> {
    actor_id: ActorId,
    sender: mpsc::Sender<Envelope<S>>,
    state: Arc<GenServerStateCell>,
    task_id: TaskId,
    receiver: oneshot::Receiver<Result<S, JoinError>>,
    inner: std::sync::Weak<parking_lot::RwLock<CxInner>>,
    completed: bool,
    overflow_policy: CastOverflowPolicy,
    /// Monotonic count of cast envelopes evicted by `try_cast` under
    /// [`CastOverflowPolicy::DropOldest`] (br-asupersync-dqdgcq). Bumped
    /// on every successful eviction regardless of whether `Cx::current()`
    /// is available — the previous Cx-only `cx.trace(...)` route was
    /// invisible to sync callers, masking SLO-relevant lossiness.
    evicted_count: Arc<AtomicU64>,
    /// The server's region; a monitor or link set up through this handle is
    /// held by the server task in it.
    region_id: crate::types::RegionId,
    /// Where the runtime delivers the server's DOWN notifications and
    /// trapped exit signals.
    system: Arc<SystemLane<S>>,
    /// The server task's runtime handle when it was spawned with
    /// [`Cx::spawn_gen_server`]. Admission assigns the task's id and context
    /// after the spawn returns, so the task id, abort and join resolve
    /// through it.
    task: Option<crate::runtime::TaskHandle<()>>,
    /// Retains native retirement across interrupted terminal observations.
    task_exit: Option<Option<JoinError>>,
}

/// Error returned when a call fails.
#[derive(Debug)]
pub enum CallError {
    /// The server has stopped (mailbox disconnected).
    ServerStopped,
    /// The server did not reply (oneshot dropped).
    NoReply,
    /// The call was cancelled, or refused before it was enqueued: a caller
    /// running in the root region receives this variant with a
    /// [`CancelReason::user`] message starting with `[ASUP-E103]`, because
    /// its reply obligation cannot be scoped to the root region (see the
    /// module docs). The enum is exhaustively matchable, so the rejection
    /// rides on this variant rather than a new one.
    Cancelled(CancelReason),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServerStopped => write!(f, "GenServer has stopped"),
            Self::NoReply => write!(f, "GenServer did not reply"),
            Self::Cancelled(reason) => write!(f, "GenServer call cancelled: {reason}"),
        }
    }
}

impl std::error::Error for CallError {}

/// Failure while observing an already admitted GenServer call.
///
/// Unlike [`CallError`], this describes only reply observation. A cancelled
/// wait leaves its [`CallReceipt`] usable and does not cancel the server's work.
#[derive(Debug)]
#[non_exhaustive]
pub enum CallReceiptError {
    /// The server resolved or dropped its reply obligation without a reply.
    NoReply,
    /// This observation was cancelled before a terminal reply was available.
    /// The receipt retains its receiver and may be awaited again.
    Cancelled(CancelReason),
    /// A prior observation already consumed the reply or terminal no-reply result.
    Consumed,
}

impl std::fmt::Display for CallReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReply => write!(f, "GenServer did not reply"),
            Self::Cancelled(reason) => write!(f, "GenServer reply wait cancelled: {reason}"),
            Self::Consumed => write!(f, "GenServer call receipt already consumed"),
        }
    }
}

impl std::error::Error for CallReceiptError {}

/// Owns the single reply to an admitted GenServer request.
///
/// Created by [`GenServerHandle::begin_call`] or [`GenServerRef::begin_call`].
/// The request has entered the server's mailbox before this receipt is returned.
/// Observing it never sends another request. A borrowing [`wait`](Self::wait)
/// can be dropped or cancelled without losing the receiver, including when a
/// selection or timeout drops only that wait.
///
/// Dropping the receipt closes the reply receiver. Accepted server work remains
/// under the server's own context; a later [`Reply::send`] observes
/// [`ReplyOutcome::CallerGone`] and aborts the tracked reply obligation cleanly.
/// The server must still send or explicitly abort its reply. The receipt does
/// not own the server's task and does not replace its join or region close.
///
/// A buffered reply remains allocated until observed or this receipt is dropped.
/// Limit retained receipts when issuing concurrent calls: mailbox capacity
/// bounds queued requests, not replies retained by callers.
#[must_use = "retain the call receipt to observe its reply without resubmitting the request"]
pub struct CallReceipt<R> {
    receiver: oneshot::Receiver<R>,
    consumed: bool,
}

impl<R> std::fmt::Debug for CallReceipt<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallReceipt")
            .field("finished", &self.is_finished())
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl<R> CallReceipt<R> {
    /// Whether a reply or terminal no-reply result is available, or has already
    /// been consumed. This does not imply the server has stopped.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.consumed || self.receiver.is_ready() || self.receiver.is_closed()
    }

    /// Observes a terminal reply without waiting or consulting cancellation.
    ///
    /// `Ok(None)` retains a pending receipt. A reply or [`CallReceiptError::NoReply`]
    /// consumes its terminal result exactly once.
    ///
    /// # Errors
    /// Returns [`CallReceiptError::NoReply`] if the reply channel closed without
    /// a value, or [`CallReceiptError::Consumed`] after terminal observation.
    pub fn try_recv(&mut self) -> Result<Option<R>, CallReceiptError> {
        if self.consumed {
            return Err(CallReceiptError::Consumed);
        }
        match self.receiver.try_recv() {
            Ok(value) => {
                self.consumed = true;
                Ok(Some(value))
            }
            Err(oneshot::TryRecvError::Empty) => Ok(None),
            Err(oneshot::TryRecvError::Closed) => {
                self.consumed = true;
                Err(CallReceiptError::NoReply)
            }
        }
    }

    /// Waits for this call's reply while borrowing its observation ownership.
    ///
    /// Dropping the wait or returning [`CallReceiptError::Cancelled`] retains
    /// the receiver for a later observation. No request is resent and the
    /// server's context is never cancelled. As with [`oneshot::Receiver::recv`],
    /// an available reply or terminal channel closure takes precedence over
    /// observation cancellation. Only a returned terminal result is consumed.
    ///
    /// # Errors
    /// Returns [`CallReceiptError::Cancelled`] for a cancelled observation,
    /// [`CallReceiptError::NoReply`] for a closed reply channel, or
    /// [`CallReceiptError::Consumed`] after terminal observation.
    pub async fn wait(&mut self, cx: &Cx) -> Result<R, CallReceiptError> {
        if self.consumed {
            return Err(CallReceiptError::Consumed);
        }
        match self.receiver.recv(cx).await {
            Ok(value) => {
                self.consumed = true;
                Ok(value)
            }
            Err(oneshot::RecvError::Closed) => {
                self.consumed = true;
                cx.trace("gen_server::call_no_reply");
                Err(CallReceiptError::NoReply)
            }
            Err(oneshot::RecvError::Cancelled) => {
                cx.trace("gen_server::call_reply_cancelled");
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                Err(CallReceiptError::Cancelled(reason))
            }
            Err(oneshot::RecvError::PolledAfterCompletion) => {
                unreachable!("a call receipt wait creates a fresh reply receive future")
            }
        }
    }

    /// Keeps the established call API's errors and abandonment behavior.
    async fn wait_once(mut self, cx: &Cx) -> Result<R, CallError> {
        self.wait(cx).await.map_err(|error| match error {
            CallReceiptError::NoReply => CallError::NoReply,
            CallReceiptError::Cancelled(reason) => CallError::Cancelled(reason),
            CallReceiptError::Consumed => {
                unreachable!("a fresh admitted call receipt has not been observed")
            }
        })
    }
}

/// asupersync-0ex6x0: reason message carried by the [`CallError::Cancelled`]
/// a root-region caller receives.
const ROOT_REGION_CALL_REJECTED: &str = "[ASUP-E103] GenServer call issued from a root-region task: the reply obligation must be \
     scoped to a non-root region; call from a child region (a Scope region or a task spawned \
     inside one) instead";

/// Refuses a call whose caller runs in the root region (asupersync-0ex6x0).
///
/// The reply permit is an obligation token minted from the caller's region,
/// and [`ObligationToken::reserve`](crate::obligation::graded::ObligationToken::reserve)
/// panics with `[ASUP-E103]` for the root region. `block_on` and
/// `RuntimeHandle::spawn` tasks live there, so without this check such a
/// caller would panic instead of seeing a typed error. It runs before the
/// mailbox slot is reserved, so a refused call takes nothing from the server.
fn reject_root_region_caller(cx: &Cx) -> Option<CallError> {
    if cx.region_id().as_u64() != 0 {
        return None;
    }
    cx.trace("gen_server::call_rejected_root_region");
    Some(CallError::Cancelled(CancelReason::user(
        ROOT_REGION_CALL_REJECTED,
    )))
}

/// Performs the one admission shared by retained and one-shot call observation.
/// Every suspension is before publication, so dropping a pending admission
/// cannot leave a submitted request without its returned receipt.
async fn admit_call<S: GenServer>(
    sender: &mpsc::Sender<Envelope<S>>,
    state: &GenServerStateCell,
    cx: &Cx,
    request: S::Call,
) -> Result<CallReceipt<S::Reply>, CallError> {
    if cx.checkpoint().is_err() {
        cx.trace("gen_server::call_rejected_cancelled");
        let reason = cx
            .cancel_reason()
            .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
        return Err(CallError::Cancelled(reason));
    }

    if matches!(state.load(), ActorState::Stopping | ActorState::Stopped) {
        cx.trace("gen_server::call_rejected_stopped");
        return Err(CallError::ServerStopped);
    }

    if let Some(rejected) = reject_root_region_caller(cx) {
        return Err(rejected);
    }

    let send_permit = match sender.reserve(cx).await {
        Ok(permit) => permit,
        Err(error) => {
            if matches!(error, mpsc::SendError::Cancelled(())) {
                cx.trace("gen_server::call_send_cancelled");
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                return Err(CallError::Cancelled(reason));
            }
            cx.trace("gen_server::call_send_failed");
            return Err(CallError::ServerStopped);
        }
    };

    let (reply_tx, receiver) = session::tracked_oneshot::<S::Reply>();
    // Reservation checks cancellation again after mailbox admission. A
    // refused call never publishes the request or leaves an armed reply token.
    let reply_permit = match reply_tx.reserve(cx) {
        Ok(permit) => permit,
        Err(_) => {
            cx.trace("gen_server::call_reply_reserve_cancelled");
            let reason = cx
                .cancel_reason()
                .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
            return Err(CallError::Cancelled(reason));
        }
    };
    let envelope = Envelope::Call {
        request,
        reply_permit,
    };

    // Recover the envelope on disconnection so its linear reply obligation
    // can be aborted explicitly. No await follows successful publication.
    if let Err(error) = send_permit.try_send(envelope) {
        let envelope = match error {
            mpsc::SendError::Disconnected(value)
            | mpsc::SendError::Full(value)
            | mpsc::SendError::Cancelled(value) => value,
        };
        if let Envelope::Call { reply_permit, .. } = envelope {
            let _aborted = reply_permit.abort();
        }
        cx.trace("gen_server::call_send_failed");
        return Err(CallError::ServerStopped);
    }

    cx.trace("gen_server::call_enqueued");
    Ok(CallReceipt {
        receiver,
        consumed: false,
    })
}

/// Error returned when a cast fails.
#[derive(Debug)]
pub enum CastError {
    /// The server has stopped (mailbox disconnected).
    ServerStopped,
    /// The mailbox is full.
    Full,
    /// The cast was cancelled.
    Cancelled(CancelReason),
}

impl std::fmt::Display for CastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServerStopped => write!(f, "GenServer has stopped"),
            Self::Full => write!(f, "GenServer mailbox full"),
            Self::Cancelled(reason) => write!(f, "GenServer cast cancelled: {reason}"),
        }
    }
}

impl std::error::Error for CastError {}

/// Error returned when sending an info message fails.
#[derive(Debug)]
pub enum InfoError {
    /// The server has stopped (mailbox disconnected).
    ServerStopped,
    /// The mailbox is full.
    Full,
    /// The send was cancelled.
    Cancelled(CancelReason),
}

impl std::fmt::Display for InfoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServerStopped => write!(f, "GenServer has stopped"),
            Self::Full => write!(f, "GenServer mailbox full"),
            Self::Cancelled(reason) => write!(f, "GenServer info cancelled: {reason}"),
        }
    }
}

impl std::error::Error for InfoError {}

impl<S: GenServer> GenServerHandle<S> {
    /// Returns the monotonic count of cast envelopes evicted by this handle's
    /// `try_cast` calls under [`CastOverflowPolicy::DropOldest`]
    /// (br-asupersync-dqdgcq).
    ///
    /// The counter is incremented unconditionally on every successful eviction,
    /// regardless of whether a [`Cx`] is in scope at the point of call — sync
    /// callers (hooks, drivers without an async Cx) can therefore observe
    /// drop pressure that the older `cx.trace(...)`-only path missed entirely.
    /// Suitable for SLO dashboards: poll periodically and expose as a gauge or
    /// derive a delta-rate counter against wall-clock time.
    #[must_use]
    pub fn evicted_count(&self) -> u64 {
        self.evicted_count.load(Ordering::Relaxed)
    }

    /// Send a call (request-response) to the server.
    ///
    /// Blocks until the server replies or the server stops. The reply channel
    /// uses obligation-tracked oneshot from `channel::session`, ensuring that
    /// if the server drops the reply without sending, the obligation token
    /// panics rather than silently losing the reply.
    ///
    /// Dropping this call abandons its reply. Use [`begin_call`](Self::begin_call)
    /// to retain an admitted call's reply across interrupted observation waits.
    ///
    /// # Errors
    ///
    /// [`CallError::ServerStopped`] when the server is stopping or its
    /// mailbox is gone, [`CallError::NoReply`] when the server dropped the
    /// reply, and [`CallError::Cancelled`] when `cx` is cancelled or when the
    /// caller runs in the root region (the reason message starts with
    /// `[ASUP-E103]`; see the module docs).
    pub async fn call(&self, cx: &Cx, request: S::Call) -> Result<S::Reply, CallError> {
        self.begin_call(cx, request).await?.wait_once(cx).await
    }

    /// Admits a call and returns its owned reply receipt without waiting for
    /// the server to execute it.
    ///
    /// Waits only for bounded mailbox capacity. Cancellation or dropping this
    /// admission while it is pending enqueues no request. Once admitted, the
    /// receipt retains reply observation independently of the caller's context;
    /// cancelling or dropping a borrowing [`CallReceipt::wait`] does not cancel
    /// server work or resubmit the request. The server's normal lifecycle still
    /// determines whether it handles or aborts a queued call.
    ///
    /// # Errors
    /// Returns [`CallError::ServerStopped`] if admission is closed, or
    /// [`CallError::Cancelled`] if admission is cancelled or the caller is in
    /// the root region (the same `[ASUP-E103]` refusal as [`call`](Self::call)).
    /// An error from admission means the request was not enqueued.
    pub async fn begin_call(
        &self,
        cx: &Cx,
        request: S::Call,
    ) -> Result<CallReceipt<S::Reply>, CallError> {
        admit_call(&self.sender, &self.state, cx, request).await
    }

    /// Send a cast (fire-and-forget) to the server.
    pub async fn cast(&self, cx: &Cx, msg: S::Cast) -> Result<(), CastError> {
        if cx.checkpoint().is_err() {
            cx.trace("gen_server::cast_rejected_cancelled");
            let reason = cx
                .cancel_reason()
                .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
            return Err(CastError::Cancelled(reason));
        }

        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            cx.trace("gen_server::cast_rejected_stopped");
            return Err(CastError::ServerStopped);
        }
        let envelope: Envelope<S> = Envelope::Cast { msg };
        self.sender.send(cx, envelope).await.map_err(|e| match e {
            mpsc::SendError::Cancelled(_) => {
                cx.trace("gen_server::cast_send_cancelled");
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                CastError::Cancelled(reason)
            }
            mpsc::SendError::Disconnected(_) | mpsc::SendError::Full(_) => {
                cx.trace("gen_server::cast_send_failed");
                CastError::ServerStopped
            }
        })
    }

    /// Try to send a cast without blocking.
    ///
    /// Applies the server's [`CastOverflowPolicy`] when the mailbox is full:
    /// - `Reject`: returns `CastError::Full`
    /// - `DropOldest`: evicts the oldest queued cast and enqueues the new one
    pub fn try_cast(&self, msg: S::Cast) -> Result<(), CastError> {
        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            return Err(CastError::ServerStopped);
        }
        let envelope: Envelope<S> = Envelope::Cast { msg };
        match self.overflow_policy {
            CastOverflowPolicy::Reject => self.sender.try_send(envelope).map_err(|e| match e {
                mpsc::SendError::Disconnected(_) | mpsc::SendError::Cancelled(_) => {
                    CastError::ServerStopped
                }
                mpsc::SendError::Full(_) => CastError::Full,
            }),
            CastOverflowPolicy::DropOldest => {
                match self.sender.send_evict_oldest_where(envelope, |queued| {
                    matches!(queued, Envelope::Cast { .. })
                }) {
                    Ok(Some(_evicted)) => {
                        // Visibility guarantees for lossy drops (br-asupersync-dqdgcq):
                        //
                        // 1. Bump the per-handle eviction counter unconditionally —
                        //    sync callers (no Cx in scope, e.g., hooks invoked from
                        //    a non-async runtime) previously bypassed `cx.trace(...)`
                        //    and the eviction was completely invisible. Operators
                        //    can now read `handle.evicted_count()` regardless of
                        //    caller context.
                        // 2. Emit a tracing-level log so log-aggregation pipelines
                        //    see every drop even when `Cx::current()` is None.
                        // 3. Preserve the existing `cx.trace(...)` breadcrumb when
                        //    a Cx IS available so structured-trace replay continues
                        //    to attribute the eviction to a region/task.
                        let _evicted_total = self
                            .evicted_count
                            .fetch_add(1, Ordering::Relaxed)
                            .saturating_add(1);
                        crate::tracing_compat::warn!(
                            actor_id = ?self.actor_id,
                            evicted_total = _evicted_total,
                            "gen_server::cast_evicted_oldest"
                        );
                        if let Some(cx) = Cx::current() {
                            cx.trace("gen_server::cast_evicted_oldest");
                        }
                        Ok(())
                    }
                    Ok(None) => Ok(()),
                    Err(mpsc::SendError::Disconnected(_) | mpsc::SendError::Cancelled(_)) => {
                        Err(CastError::ServerStopped)
                    }
                    Err(mpsc::SendError::Full(_)) => Err(CastError::Full),
                }
            }
        }
    }

    /// Send an info message (system/out-of-band) to the server.
    pub async fn info(&self, cx: &Cx, msg: S::Info) -> Result<(), InfoError> {
        if cx.checkpoint().is_err() {
            let reason = cx
                .cancel_reason()
                .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
            return Err(InfoError::Cancelled(reason));
        }

        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            cx.trace("gen_server::info_rejected_stopped");
            return Err(InfoError::ServerStopped);
        }

        let envelope: Envelope<S> = Envelope::Info { msg };
        self.sender.send(cx, envelope).await.map_err(|e| match e {
            mpsc::SendError::Cancelled(_) => {
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                InfoError::Cancelled(reason)
            }
            mpsc::SendError::Disconnected(_) => InfoError::ServerStopped,
            mpsc::SendError::Full(_) => InfoError::Full,
        })
    }

    /// Try to send an info message without blocking.
    pub fn try_info(&self, msg: S::Info) -> Result<(), InfoError> {
        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            return Err(InfoError::ServerStopped);
        }

        let envelope: Envelope<S> = Envelope::Info { msg };
        self.sender.try_send(envelope).map_err(|e| match e {
            mpsc::SendError::Disconnected(_) | mpsc::SendError::Cancelled(_) => {
                InfoError::ServerStopped
            }
            mpsc::SendError::Full(_) => InfoError::Full,
        })
    }

    /// Returns the server's overflow policy for cast messages.
    #[inline]
    #[must_use]
    pub fn cast_overflow_policy(&self) -> CastOverflowPolicy {
        self.overflow_policy
    }

    /// Returns the server's actor ID.
    #[inline]
    #[must_use]
    pub const fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    /// Returns the server's task ID.
    ///
    /// For a server spawned with [`Cx::spawn_gen_server`] this is the
    /// provisional spawn id until the runtime admits the task, and the
    /// task's runtime id afterwards, as for
    /// [`TaskHandle::task_id`](crate::runtime::TaskHandle::task_id).
    #[inline]
    #[must_use]
    pub fn task_id(&self) -> TaskId {
        self.task
            .as_ref()
            .map_or(self.task_id, crate::runtime::TaskHandle::task_id)
    }

    /// Returns true if the server has finished.
    #[inline]
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.completed
            || ((self.receiver.is_ready() || self.receiver.is_closed())
                && self
                    .task
                    .as_ref()
                    .is_none_or(crate::runtime::TaskHandle::is_finished))
    }

    /// Snapshot initialization progress without consuming the server's join.
    #[must_use]
    pub fn readiness(&self) -> GenServerReadiness {
        self.state.readiness()
    }

    /// Wait for completed initialization without sending a request or joining.
    ///
    /// Available readiness or a terminal startup state takes precedence over
    /// observer cancellation. While pending, the caller's cancellation and
    /// deadline are acknowledged through its own `Cx`, including masking.
    /// Cancelling or dropping this wait does not stop the server, consume its
    /// join, or affect other observers. Successful observation is not a lease:
    /// the server can stop immediately afterwards.
    ///
    /// # Errors
    ///
    /// Reports startup panic, unavailable readiness after stop or admission
    /// refusal, or cancellation of this observation. Join retains the exact
    /// terminal server outcome in all cases.
    pub async fn wait_ready(&self, cx: &Cx) -> Result<(), GenServerReadyError> {
        self.state.wait_ready(cx).await
    }

    /// Signals the server to stop gracefully.
    ///
    /// Seals both input queues and wakes senders waiting for capacity. The
    /// server processes accepted messages before it exits. Await `join` to
    /// wait for shutdown.
    pub fn stop(&self) {
        self.state.request_stop();
        let _notify = GenServerReadinessNotification(&self.state);
        self.system.seal_has_pending();
        self.sender.close_receiver();
    }

    /// Request the server to stop immediately by aborting its task.
    ///
    /// Sets `cancel_requested` on the server's context, causing the loop
    /// to exit at the next cancellation check point.
    pub fn abort(&self) {
        self.state.request_stop();
        let _notify = GenServerReadinessNotification(&self.state);
        let effects = prepare_actor_abort(&self.inner, self.task.as_ref(), "server aborted");
        dispatch_actor_shutdown_wakes(effects, || self.sender.close_receiver());
    }

    /// Observe the server's terminal state without requesting its cancellation.
    ///
    /// Dropping this borrowing wait, cancelling its context, or reaching its
    /// deadline leaves the server and its exact eventual result owned by this
    /// handle and region. Call again, or use ordinary [`Self::join`], to resume.
    /// The existing abort-on-drop behavior of ordinary `join` is unchanged.
    ///
    /// The outer result separates observation interruption from the server's
    /// own outcome: `Err(reason)` leaves the terminal unconsumed;
    /// `Ok(Ok(server))` returns final state; `Ok(Err(error))` is its actual join
    /// failure. A retired result wins over observer cancellation. Deadlines use
    /// the observer's clock and respect cancellation masking.
    ///
    /// This does not request shutdown. Use [`Self::stop`] or [`Self::abort`]
    /// separately when intended. Native task retirement still precedes result
    /// visibility; a stopped readiness snapshot alone is not that barrier.
    ///
    /// # Errors
    ///
    /// The outer error reports interruption of this observation. The inner
    /// error is the same terminal [`JoinError`] returned by [`Self::join`].
    pub fn observe_join<'a>(
        &'a mut self,
        cx: &'a Cx,
    ) -> impl Future<Output = Result<Result<S, JoinError>, CancelReason>> + 'a {
        crate::actor::RetainedJoinObservation::new(
            cx,
            &mut self.receiver,
            self.task.as_mut(),
            &mut self.task_exit,
            &mut self.completed,
            self.inner.clone(),
        )
    }

    /// Wait for the server to finish and return its final state.
    ///
    /// For a server spawned with [`Cx::spawn_gen_server`], the join also
    /// waits for the runtime to retire the server task, as
    /// [`TaskHandle::join`](crate::runtime::TaskHandle::join) does.
    pub fn join<'a>(&'a mut self, _cx: &'a Cx) -> GenServerJoinFuture<'a, S> {
        let cx_inner = self.inner.clone();
        let receiver = &mut self.receiver;
        let terminal_state = &mut self.completed;
        GenServerJoinFuture {
            inner: receiver.recv_uninterruptible(),
            cx_inner,
            sender: self.sender.clone(),
            state: Arc::clone(&self.state),
            terminal_state,
            drop_abort_defused: false,
            task: self.task.as_mut(),
            task_exit: &mut self.task_exit,
        }
    }
}

/// Future returned by [`GenServerHandle::join`].
///
/// This future aborts the server if dropped before completion, ensuring correct
/// cleanup in races and timeouts.
pub struct GenServerJoinFuture<'a, S: GenServer> {
    inner: oneshot::RecvUninterruptibleFuture<'a, Result<S, JoinError>>,
    cx_inner: std::sync::Weak<parking_lot::RwLock<CxInner>>,
    sender: mpsc::Sender<Envelope<S>>,
    state: Arc<GenServerStateCell>,
    terminal_state: &'a mut bool,
    drop_abort_defused: bool,
    /// The server task's runtime handle, for a natively spawned server.
    task: Option<&'a mut crate::runtime::TaskHandle<()>>,
    /// Retained by the handle across interrupted observations.
    task_exit: &'a mut Option<Option<JoinError>>,
}

impl<S: GenServer> GenServerJoinFuture<'_, S> {
    fn closed_reason(&self) -> crate::types::CancelReason {
        self.cx_inner
            .upgrade()
            .and_then(|inner| inner.read().cancel_reason.clone())
            .unwrap_or_else(|| crate::types::CancelReason::user("join channel closed"))
    }

    fn abort(&self) {
        self.state.request_stop();
        let _notify = GenServerReadinessNotification(&self.state);
        let effects = prepare_actor_abort(&self.cx_inner, self.task.as_deref(), "server aborted");
        dispatch_actor_shutdown_wakes(effects, || self.sender.close_receiver());
    }
}

impl<S: GenServer> std::future::Future for GenServerJoinFuture<'_, S> {
    type Output = Result<S, JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = &mut *self;
        if *this.terminal_state {
            return std::task::Poll::Ready(Err(JoinError::PolledAfterCompletion));
        }
        // A natively spawned server publishes its final state before its task
        // retires. Wait for the retirement first, so a joiner never observes
        // the server finished while the runtime still counts its task live.
        if this.task_exit.is_none()
            && let Some(task) = this.task.as_deref_mut()
        {
            match task.poll_join(cx) {
                std::task::Poll::Ready(exit) => *this.task_exit = Some(exit.err()),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }

        match std::pin::Pin::new(&mut this.inner).poll(cx) {
            std::task::Poll::Ready(Ok(res)) => {
                *this.terminal_state = true;
                this.drop_abort_defused = true;
                std::task::Poll::Ready(res)
            }
            std::task::Poll::Ready(Err(oneshot::RecvError::Closed)) => {
                *this.terminal_state = true;
                this.drop_abort_defused = true;
                // A native server task that ended without publishing (its
                // spawn was denied, or the runtime shut down) reports why.
                if let Some(Some(exit)) = this.task_exit.take() {
                    return std::task::Poll::Ready(Err(exit));
                }
                let reason = this.closed_reason();
                std::task::Poll::Ready(Err(JoinError::Cancelled(reason)))
            }
            std::task::Poll::Ready(Err(oneshot::RecvError::Cancelled)) => {
                unreachable!("RecvUninterruptibleFuture cannot return Cancelled");
            }
            std::task::Poll::Ready(Err(oneshot::RecvError::PolledAfterCompletion)) => {
                unreachable!(
                    "JoinFuture guards repolls before polling the inner oneshot recv future"
                )
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<S: GenServer> Drop for GenServerJoinFuture<'_, S> {
    fn drop(&mut self) {
        if !*self.terminal_state && !self.drop_abort_defused {
            if self.inner.receiver_finished() {
                return;
            }
            self.abort();
        }
    }
}

/// A lightweight, clonable reference for casting to a GenServer.
///
/// Supports `call()` and `cast()`; it does not support `join()` (use
/// [`GenServerHandle`] for waiting on the final server state).
#[derive(Debug)]
pub struct GenServerRef<S: GenServer> {
    actor_id: ActorId,
    sender: mpsc::Sender<Envelope<S>>,
    state: Arc<GenServerStateCell>,
    overflow_policy: CastOverflowPolicy,
    /// Shared with the handle: evictions through any reference count once.
    evicted_count: Arc<AtomicU64>,
}

impl<S: GenServer> Clone for GenServerRef<S> {
    fn clone(&self) -> Self {
        Self {
            actor_id: self.actor_id,
            sender: self.sender.clone(),
            state: Arc::clone(&self.state),
            overflow_policy: self.overflow_policy,
            evicted_count: Arc::clone(&self.evicted_count),
        }
    }
}

impl<S: GenServer> GenServerRef<S> {
    /// Returns the configured cast overflow policy for this server.
    #[must_use]
    pub const fn cast_overflow_policy(&self) -> CastOverflowPolicy {
        self.overflow_policy
    }

    /// Casts evicted under [`CastOverflowPolicy::DropOldest`] through the
    /// handle or any of its references; the same count as
    /// [`GenServerHandle::evicted_count`].
    #[must_use]
    pub fn evicted_count(&self) -> u64 {
        self.evicted_count.load(Ordering::Relaxed)
    }

    /// Send a call to the server.
    ///
    /// Dropping this call abandons its reply. Use [`begin_call`](Self::begin_call)
    /// for reply observation that can be resumed after a wait is interrupted.
    ///
    /// # Errors
    ///
    /// Same contract as [`GenServerHandle::call`]: a caller running in the
    /// root region is refused with [`CallError::Cancelled`] whose reason
    /// message starts with `[ASUP-E103]` (see the module docs).
    pub async fn call(&self, cx: &Cx, request: S::Call) -> Result<S::Reply, CallError> {
        self.begin_call(cx, request).await?.wait_once(cx).await
    }

    /// Admits a call and returns a receipt that retains its one reply across
    /// interrupted observation waits.
    ///
    /// The admission, cancellation, ownership, and root-region requirements
    /// are identical to [`GenServerHandle::begin_call`]. Dropping this pending
    /// admission enqueues nothing; dropping a returned receipt abandons reply
    /// observation without cancelling accepted server work.
    ///
    /// # Errors
    /// Returns the pre-admission failures documented by
    /// [`GenServerHandle::begin_call`]. No error from admission enqueues a request.
    pub async fn begin_call(
        &self,
        cx: &Cx,
        request: S::Call,
    ) -> Result<CallReceipt<S::Reply>, CallError> {
        admit_call(&self.sender, &self.state, cx, request).await
    }

    /// Send a cast to the server.
    pub async fn cast(&self, cx: &Cx, msg: S::Cast) -> Result<(), CastError> {
        if cx.checkpoint().is_err() {
            cx.trace("gen_server::cast_rejected_cancelled");
            let reason = cx
                .cancel_reason()
                .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
            return Err(CastError::Cancelled(reason));
        }

        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            cx.trace("gen_server::cast_rejected_stopped");
            return Err(CastError::ServerStopped);
        }
        let envelope: Envelope<S> = Envelope::Cast { msg };
        self.sender.send(cx, envelope).await.map_err(|e| match e {
            mpsc::SendError::Cancelled(_) => {
                cx.trace("gen_server::cast_send_cancelled");
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                CastError::Cancelled(reason)
            }
            mpsc::SendError::Disconnected(_) | mpsc::SendError::Full(_) => {
                cx.trace("gen_server::cast_send_failed");
                CastError::ServerStopped
            }
        })
    }

    /// Try to send a cast without blocking.
    ///
    /// Applies the server's [`CastOverflowPolicy`] when the mailbox is full.
    pub fn try_cast(&self, msg: S::Cast) -> Result<(), CastError> {
        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            return Err(CastError::ServerStopped);
        }
        let envelope: Envelope<S> = Envelope::Cast { msg };
        match self.overflow_policy {
            CastOverflowPolicy::Reject => self.sender.try_send(envelope).map_err(|e| match e {
                mpsc::SendError::Disconnected(_) | mpsc::SendError::Cancelled(_) => {
                    CastError::ServerStopped
                }
                mpsc::SendError::Full(_) => CastError::Full,
            }),
            CastOverflowPolicy::DropOldest => match self
                .sender
                .send_evict_oldest_where(envelope, |queued| matches!(queued, Envelope::Cast { .. }))
            {
                Ok(Some(evicted)) => {
                    debug_assert!(matches!(evicted, Envelope::Cast { .. }));
                    // Counted and logged as the handle's evictions are
                    // (br-asupersync-dqdgcq, br-asupersync-c9b5nb).
                    let _evicted_total = self
                        .evicted_count
                        .fetch_add(1, Ordering::Relaxed)
                        .saturating_add(1);
                    crate::tracing_compat::warn!(
                        actor_id = ?self.actor_id,
                        evicted_total = _evicted_total,
                        "gen_server::cast_evicted_oldest"
                    );
                    if let Some(cx) = Cx::current() {
                        cx.trace("gen_server::cast_evicted_oldest");
                    }
                    Ok(())
                }
                Ok(None) => Ok(()),
                Err(mpsc::SendError::Disconnected(_) | mpsc::SendError::Cancelled(_)) => {
                    Err(CastError::ServerStopped)
                }
                Err(mpsc::SendError::Full(_)) => Err(CastError::Full),
            },
        }
    }

    /// Send an info message (system/out-of-band) to the server.
    pub async fn info(&self, cx: &Cx, msg: S::Info) -> Result<(), InfoError> {
        if cx.checkpoint().is_err() {
            let reason = cx
                .cancel_reason()
                .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
            return Err(InfoError::Cancelled(reason));
        }

        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            cx.trace("gen_server::info_rejected_stopped");
            return Err(InfoError::ServerStopped);
        }

        let envelope: Envelope<S> = Envelope::Info { msg };
        self.sender.send(cx, envelope).await.map_err(|e| match e {
            mpsc::SendError::Cancelled(_) => {
                let reason = cx
                    .cancel_reason()
                    .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                InfoError::Cancelled(reason)
            }
            mpsc::SendError::Disconnected(_) => InfoError::ServerStopped,
            mpsc::SendError::Full(_) => InfoError::Full,
        })
    }

    /// Try to send an info message without blocking.
    pub fn try_info(&self, msg: S::Info) -> Result<(), InfoError> {
        if matches!(
            self.state.load(),
            ActorState::Stopping | ActorState::Stopped
        ) {
            return Err(InfoError::ServerStopped);
        }

        let envelope: Envelope<S> = Envelope::Info { msg };
        self.sender.try_send(envelope).map_err(|e| match e {
            mpsc::SendError::Disconnected(_) | mpsc::SendError::Cancelled(_) => {
                InfoError::ServerStopped
            }
            mpsc::SendError::Full(_) => InfoError::Full,
        })
    }

    /// Returns true if the server has stopped.
    #[inline]
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Returns true if the server is still alive.
    #[inline]
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.state.load() != ActorState::Stopped
    }

    /// Snapshot initialization progress for this server instance.
    #[must_use]
    pub fn readiness(&self) -> GenServerReadiness {
        self.state.readiness()
    }

    /// Observe successful initialization without acquiring or consuming a join.
    ///
    /// Cancellation, deadline, and terminal precedence match
    /// [`GenServerHandle::wait_ready`]. References may wait independently;
    /// dropping one observation cannot stop the server or cancel another.
    ///
    /// # Errors
    ///
    /// Reports startup panic, unavailable readiness, or observer cancellation.
    pub async fn wait_ready(&self, cx: &Cx) -> Result<(), GenServerReadyError> {
        self.state.wait_ready(cx).await
    }

    /// Returns the server's actor ID.
    #[inline]
    #[must_use]
    pub const fn actor_id(&self) -> ActorId {
        self.actor_id
    }
}

impl<S: GenServer> GenServerHandle<S> {
    /// Returns a lightweight, clonable reference for casting.
    #[inline]
    #[must_use]
    pub fn server_ref(&self) -> GenServerRef<S> {
        GenServerRef {
            actor_id: self.actor_id,
            sender: self.sender.clone(),
            state: Arc::clone(&self.state),
            overflow_policy: self.overflow_policy,
            evicted_count: Arc::clone(&self.evicted_count),
        }
    }
}

/// Monitors and links held by the server
/// (br-asupersync-issue65-criticisms-kpmoy5.6.1). Notifications reach the
/// server's [`GenServer::handle_info`] as [`SystemMsg`] values through a lane
/// outside the bounded mailbox, so a full mailbox never loses one. They end
/// when the server stops. `cx` supplies the runtime to send the request
/// through; the server task holds the monitor or link.
impl<S: GenServer> GenServerHandle<S>
where
    S::Info: From<SystemMsg>,
{
    /// Makes the server monitor `target` (a [`TaskId`] or a reference to a
    /// [`TaskHandle`](crate::runtime::TaskHandle)): when that task finishes,
    /// for any reason, `handle_info` receives one [`SystemMsg::Down`] whose
    /// [`DownReason`] maps its outcome.
    ///
    /// The future resolves to the monitor's reference once the runtime has
    /// registered it, or fails with
    /// [`WatchError::NotFound`](crate::monitor::WatchError::NotFound) if the
    /// task already finished.
    pub fn monitor(
        &self,
        cx: &Cx,
        target: impl Into<crate::monitor::WatchTarget>,
    ) -> crate::monitor::ServerMonitorOpening {
        let target = target.into();
        let target_id = target.id();
        let system = Arc::clone(&self.system);
        let slot = crate::monitor::MonitorSlot::with_sink(Box::new(move |at, notification| {
            system.push(S::Info::from(SystemMsg::Down {
                completion_vt: at,
                notification,
            }));
        }));
        let (watcher, watcher_region) = (self.holder(), self.region_id);
        crate::monitor::ServerWatchOpening::open(
            cx.spawn_gateway_handle(),
            target_id,
            slot,
            |slot| crate::monitor::WatchCommand::Monitor {
                watcher,
                watcher_region,
                target,
                slot,
                attempts: 0,
            },
            |monitor_ref| crate::monitor::WatchCommand::Demonitor { monitor_ref },
        )
    }

    /// Removes a monitor made with [`Self::monitor`]: no DOWN for it is
    /// delivered afterwards.
    pub fn demonitor(&self, cx: &Cx, monitor_ref: crate::monitor::MonitorRef) {
        if let Some(gateway) = cx.spawn_gateway_handle() {
            let _ = gateway.enqueue_region_command(
                crate::runtime::spawn_mailbox::RegionCommand::Watch(
                    crate::monitor::WatchCommand::Demonitor { monitor_ref },
                ),
            );
        }
    }

    /// Links the server with `peer`: when either finishes abnormally, the
    /// runtime requests cancellation of the other. A normal exit removes the
    /// link.
    pub fn link(
        &self,
        cx: &Cx,
        peer: impl Into<crate::monitor::WatchTarget>,
    ) -> crate::monitor::ServerLinkOpening {
        self.open_link(cx, peer.into(), crate::link::ExitPolicy::Propagate)
    }

    /// Links the server with `peer`, trapping the peer's exits: when `peer`
    /// finishes, for any reason, `handle_info` receives a [`SystemMsg::Exit`]
    /// and the server keeps running. When the server finishes abnormally,
    /// `peer` is still cancelled.
    pub fn link_trapping(
        &self,
        cx: &Cx,
        peer: impl Into<crate::monitor::WatchTarget>,
    ) -> crate::monitor::ServerLinkOpening {
        self.open_link(cx, peer.into(), crate::link::ExitPolicy::Trap)
    }

    /// Removes a link made with [`Self::link`] or [`Self::link_trapping`].
    pub fn unlink(&self, cx: &Cx, link_ref: crate::link::LinkRef) {
        if let Some(gateway) = cx.spawn_gateway_handle() {
            let _ = gateway.enqueue_region_command(
                crate::runtime::spawn_mailbox::RegionCommand::Watch(
                    crate::monitor::WatchCommand::Unlink { link_ref },
                ),
            );
        }
    }

    fn open_link(
        &self,
        cx: &Cx,
        peer: crate::monitor::WatchTarget,
        task_policy: crate::link::ExitPolicy,
    ) -> crate::monitor::ServerLinkOpening {
        let peer_id = peer.id();
        let system = Arc::clone(&self.system);
        let slot = crate::link::LinkSlot::with_sink(Box::new(
            move |at, signal: crate::link::ExitSignal| {
                system.push(S::Info::from(SystemMsg::Exit {
                    exit_vt: at,
                    from: signal.from,
                    reason: signal.reason,
                }));
            },
        ));
        let (task, task_region) = (self.holder(), self.region_id);
        crate::monitor::ServerWatchOpening::open(
            cx.spawn_gateway_handle(),
            peer_id,
            slot,
            |slot| crate::monitor::WatchCommand::Link {
                task,
                task_region,
                task_policy,
                peer,
                slot,
                attempts: 0,
            },
            |link_ref| crate::monitor::WatchCommand::Unlink { link_ref },
        )
    }

    /// The server task as the holder of a monitor or link. A natively spawned
    /// server is named through its spawn handle, so the runtime holds the
    /// watch under the task's admitted id.
    fn holder(&self) -> crate::monitor::WatchTarget {
        self.task
            .as_ref()
            .map_or_else(|| self.task_id.into(), crate::monitor::WatchTarget::from)
    }
}

// ============================================================================
// GenServer runtime loop
// ============================================================================

/// Default mailbox capacity for GenServers.
pub const DEFAULT_GENSERVER_MAILBOX_CAPACITY: usize = 64;

/// Runs the GenServer message loop.
async fn run_gen_server_loop<S: GenServer>(
    mut server: S,
    cx: Cx,
    cell: &mut GenServerCell<S>,
) -> S {
    use crate::tracing_compat::debug;

    // Only transition to Running if stop() wasn't called before the server started.
    // stop() sets Stopping before scheduling; we must honour that signal so the
    // poll_fn guard in the message loop can detect the pre-stop and break.
    cell.state.start_running();

    // Phase 1: Initialization
    let mut initialized = if cx.checkpoint().is_err() || !cell.needs_initialization() {
        cx.trace("gen_server::init_skipped_cancelled");
        false
    } else {
        cx.trace("gen_server::init");
        run_initialization(&cx, &mut server).await;
        true
    };
    // Once this phase ends, later handler or cleanup panics are not startup
    // failures, including when initialization was skipped during shutdown.
    cell.state.finish_initialization();

    // Phase 2: Message loop with fairness yielding
    // br-asupersync-foa8ir: Add periodic yielding to prevent mailbox starvation
    let mut messages_processed = 0u32;
    const YIELD_INTERVAL: u32 = 8; // Yield every 8 messages for fairness

    loop {
        if cx.checkpoint().is_err() {
            cx.trace("gen_server::cancel_requested");
            break;
        }

        if initialized {
            initialized = false;
            // Use the existing post-init checkpoint after the phase budget has
            // been restored. A hook completing under pending cancellation does
            // not make this instance ready, even when cancellation is masked.
            if !cx.is_cancel_requested() {
                cell.state.mark_ready();
            }
        }

        let recv_result = std::future::poll_fn(|task_cx| {
            // DOWN notifications and trapped exit signals go first.
            if let Some(msg) = cell.system.poll_next(task_cx.waker()) {
                return std::task::Poll::Ready(Ok(Envelope::Info { msg }));
            }
            match cell.mailbox.poll_recv(&cx, task_cx) {
                std::task::Poll::Pending if cell.state.load() == ActorState::Stopping => {
                    // Graceful stop requested and mailbox is empty. Break the loop.
                    std::task::Poll::Ready(Err(crate::channel::mpsc::RecvError::Disconnected))
                }
                other => other,
            }
        })
        .await;

        match recv_result {
            Ok(envelope) => {
                dispatch_envelope(&mut server, &cx, envelope).await;

                // Yield periodically to maintain fairness with other tasks.
                // Merely checking the budget is not a scheduling point: a
                // continuously ready mailbox can otherwise monopolize its
                // worker indefinitely.
                messages_processed += 1;
                if messages_processed >= YIELD_INTERVAL {
                    messages_processed = 0;
                    cx.trace("gen_server::yield_after_ready_batch");
                    crate::runtime::yield_now().await;
                }
            }
            Err(crate::channel::mpsc::RecvError::Disconnected) => {
                cx.trace("gen_server::mailbox_disconnected");
                break;
            }
            Err(crate::channel::mpsc::RecvError::Cancelled) => {
                cx.trace("gen_server::recv_cancelled");
                break;
            }
            Err(crate::channel::mpsc::RecvError::Empty) => {
                break;
            }
        }
    }

    cell.state.store(ActorState::Stopping);

    // Determine abort status BEFORE masking. The mask below defers
    // cancellation so on_stop can run deterministically, but that means
    // `cx.checkpoint()` inside the mask always returns Ok — reading abort
    // status after entering the mask would make `is_aborted` permanently
    // false and run user `handle_cast`/`handle_info` for every queued message
    // even on an aborted server. `actor.rs` computes this before masking for
    // exactly this reason; keep the two in sync.
    let is_aborted = cx.checkpoint().is_err();

    // Phase 3+4: Drain + stop hook.
    //
    // Drain+on_stop are cleanup phases. We:
    // - tighten budget to a bounded stop budget
    // - mask cancellation so cleanup can run deterministically
    let _budget = PhaseBudgetGuard::enter(&cx, server.on_stop_budget(), false);
    let _mask = AsyncMaskGuard::enter(&cx);

    // Phase 3: Drain remaining messages.
    // Calls during drain: reply with error (caller should not depend on drain).
    // Casts during drain: process normally if gracefully stopped, skip if aborted.
    // System messages still queued are info messages, drained first.
    cell.close_inputs();

    let mut drained: u64 = 0;
    let mut drain_yield_counter = 0u32;
    while let Some(envelope) = cell.next_for_drain() {
        match envelope {
            call @ Envelope::Call { .. } => {
                call.discard();
                cx.trace("gen_server::drain_abort_call");
            }
            message @ (Envelope::Cast { .. } | Envelope::Info { .. }) if is_aborted => {
                message.discard();
            }
            Envelope::Cast { msg } => server.handle_cast(&cx, msg).await,
            Envelope::Info { msg } => server.handle_info(&cx, msg).await,
        }
        drained += 1;

        // br-asupersync-foa8ir: Yield during drain to prevent starvation.
        drain_yield_counter += 1;
        if drain_yield_counter >= YIELD_INTERVAL {
            drain_yield_counter = 0;
            cx.trace("gen_server::yield_during_drain");
            crate::runtime::yield_now().await;
        }
    }
    if drained > 0 {
        debug!(drained = drained, "gen_server::mailbox_drained");
        cx.trace("gen_server::mailbox_drained");
    }

    // Phase 4: Cleanup
    cx.trace("gen_server::terminate");
    server.on_stop(&cx).await;

    server
}

/// Dispatch a single envelope to the appropriate handler.
async fn dispatch_envelope<S: GenServer>(server: &mut S, cx: &Cx, envelope: Envelope<S>) {
    match envelope {
        Envelope::Call {
            request,
            reply_permit,
        } => {
            let reply = Reply::<S::Reply>::new(cx, reply_permit);
            server.handle_call(cx, request, reply).await;
        }
        Envelope::Cast { msg } => {
            server.handle_cast(cx, msg).await;
        }
        Envelope::Info { msg } => {
            server.handle_info(cx, msg).await;
        }
    }
}

// ============================================================================
// Spawn integration
// ============================================================================

impl<P: crate::types::Policy> crate::cx::Scope<'_, P> {
    /// Spawns a new GenServer in this scope.
    ///
    /// The server runs as a region-owned task. Calls and casts are delivered
    /// through a bounded MPSC channel with two-phase send semantics.
    pub fn spawn_gen_server<S: GenServer>(
        &self,
        state: &mut crate::runtime::state::RuntimeState,
        cx: &Cx,
        server: S,
        mailbox_capacity: usize,
    ) -> Result<(GenServerHandle<S>, crate::runtime::stored_task::StoredTask), SpawnError> {
        use crate::cx::scope::CatchUnwind;
        use crate::runtime::stored_task::StoredTask;
        use crate::tracing_compat::{debug, debug_span};

        self.verify_spawn_access(state, cx)?;

        let overflow_policy = server.cast_overflow_policy();
        let (msg_tx, msg_rx) = mpsc::channel::<Envelope<S>>(mailbox_capacity);
        let (result_tx, result_rx) = oneshot::channel::<Result<S, JoinError>>();
        let task_id = self.create_task_record(state)?;
        let actor_id = ActorId::from_task(task_id);
        let server_state = Arc::new(GenServerStateCell::new(ActorState::Created));
        let region_id = self.region_id();

        let (child_cx, child_cx_full) = self.build_child_task_cx(state, cx, task_id);

        if let Some(record) = state.task_mut(task_id) {
            record.set_cx_inner(child_cx.inner.clone());
            record.set_cx(child_cx_full.clone());
        }
        let spawned_at = state
            .timer_driver()
            .map_or(state.now, crate::time::TimerDriverHandle::now);
        let spawn_effects = state.prepare_task_spawn_effects(
            task_id,
            region_id,
            self.budget(),
            crate::runtime::state::TaskSpawnSource::Scope,
            spawned_at,
        );

        let inner_weak = Arc::downgrade(&child_cx.inner);
        let state_for_task = Arc::clone(&server_state);
        let system = Arc::new(SystemLane::new());

        let mut cell = GenServerCell {
            mailbox: msg_rx,
            state: Arc::clone(&server_state),
            _keep_alive: msg_tx.clone(),
            system: Arc::clone(&system),
        };

        let wrapped = async move {
            spawn_effects.dispatch();
            let trace_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _span = debug_span!(
                    "gen_server_spawn",
                    task_id = ?task_id,
                    region_id = ?region_id,
                    mailbox_capacity = mailbox_capacity,
                )
                .entered();
                debug!(
                    task_id = ?task_id,
                    region_id = ?region_id,
                    mailbox_capacity = mailbox_capacity,
                    "gen_server spawned"
                );
            }));
            let result = match trace_result {
                Ok(()) => {
                    CatchUnwind {
                        inner: Box::pin(run_gen_server_loop(server, child_cx, &mut cell)),
                    }
                    .await
                }
                Err(payload) => Err(payload),
            };
            match result {
                Ok(server_final) => {
                    publish_server_final(&state_for_task, result_tx, server_final);
                    Outcome::Ok(())
                }
                Err(payload) => {
                    let panic_payload =
                        publish_server_panic(&mut cell, &state_for_task, result_tx, &payload);
                    std::mem::forget(payload);
                    Outcome::Panicked(panic_payload)
                }
            }
        };

        let stored = StoredTask::new_with_id(wrapped, task_id);

        let handle = GenServerHandle {
            actor_id,
            sender: msg_tx,
            state: server_state,
            task_id,
            receiver: result_rx,
            inner: inner_weak,
            completed: false,
            overflow_policy,
            evicted_count: Arc::new(AtomicU64::new(0)),
            region_id,
            system,
            task: None,
            task_exit: None,
        };

        Ok((handle, stored))
    }

    /// Spawns a named GenServer in this scope, registering it in the given
    /// [`NameRegistry`](crate::cx::NameRegistry).
    ///
    /// This combines [`spawn_gen_server`](Self::spawn_gen_server) with
    /// [`NameRegistry::register`](crate::cx::NameRegistry::register) into a
    /// single atomic operation: the name is
    /// acquired *after* the server task is created but *before* it starts
    /// processing messages.
    ///
    /// On success, the returned [`NamedGenServerHandle`] holds both the server
    /// handle and the name lease. The lease is resolved when the handle is
    /// released via [`NamedGenServerHandle::release_name`] or aborted via
    /// [`NamedGenServerHandle::abort_lease`].
    ///
    /// # Errors
    ///
    /// Returns [`NamedSpawnError::Spawn`] if the underlying task spawn fails,
    /// or [`NamedSpawnError::NameTaken`] if the name is already registered.
    /// In the name-taken case, the server task is *not* spawned (it is
    /// abandoned before being stored).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_named_gen_server<S: GenServer>(
        &self,
        state: &mut crate::runtime::state::RuntimeState,
        cx: &Cx,
        registry: &mut crate::cx::NameRegistry,
        name: impl Into<String>,
        server: S,
        mailbox_capacity: usize,
        now: crate::types::Time,
    ) -> Result<
        (
            NamedGenServerHandle<S>,
            crate::runtime::stored_task::StoredTask,
        ),
        NamedSpawnError,
    > {
        let name = name.into();

        // Phase 1: Spawn the server (creates task record + handle).
        let (handle, stored) = self
            .spawn_gen_server(state, cx, server, mailbox_capacity)
            .map_err(NamedSpawnError::Spawn)?;

        // Phase 2: Register the name under the new task's ID.
        let task_id = handle.task_id();
        let region = self.region_id();

        match registry.register(name, task_id, region, now) {
            Ok(lease) => {
                let named = NamedGenServerHandle {
                    handle,
                    lease: Some(lease),
                };
                Ok((named, stored))
            }
            Err(e) => {
                // Registration failed: clean up the task record that was created
                // by spawn_gen_server to prevent a region quiescence leak.
                // Without this cleanup, the region would have a child task that
                // is never scheduled and can never complete, blocking region close.
                let task_id = handle.task_id();
                if let Some(region_record) = state.region(self.region_id()) {
                    region_record.remove_task(task_id);
                }
                state.remove_task(task_id);
                Err(NamedSpawnError::NameTaken(e))
            }
        }
    }
}

// Teardown result publication must not consult the server's Cx: aborting the
// server cancels that context before the final state is returned. Stopped is
// published before send_blocking wakes a waiting joiner.

/// Publishes the final state of a server whose loop returned.
fn publish_server_final<S: GenServer>(
    state: &GenServerStateCell,
    result_tx: oneshot::Sender<Result<S, JoinError>>,
    server_final: S,
) {
    state.store(ActorState::Stopped);
    state.notify_readiness();
    let _ = result_tx.send_blocking(Ok(server_final));
}

/// Publishes the panic of a server whose loop panicked, after resolving what
/// it left queued, and returns the panic for the task's outcome.
fn publish_server_panic<S: GenServer>(
    cell: &mut GenServerCell<S>,
    state: &GenServerStateCell,
    result_tx: oneshot::Sender<Result<S, JoinError>>,
    payload: &Box<dyn std::any::Any + Send>,
) -> crate::types::PanicPayload {
    // Preserve the handler panic and resolve queued callers even when
    // another buffered payload panics from its destructor.
    let panic_payload =
        crate::types::PanicPayload::new(crate::cx::scope::payload_to_string(payload));
    state.record_startup_panic(&panic_payload);
    state.store(ActorState::Stopped);
    cell.discard_pending();
    let _ = result_tx.send_blocking(Err(JoinError::Panicked(panic_payload.clone())));
    panic_payload
}

impl Cx {
    /// Spawns a GenServer as a task in this context's region, on the native
    /// runtime or the lab runtime alike.
    ///
    /// The server runs the same lifecycle as one spawned with
    /// [`Scope::spawn_gen_server`](crate::cx::Scope::spawn_gen_server):
    /// [`GenServer::on_start`], then calls, casts and info messages from a
    /// bounded mailbox of `mailbox_capacity`, then a drain and
    /// [`GenServer::on_stop`]. The region's close cancels the server.
    ///
    /// The runtime admits the task after this returns, as for
    /// [`Cx::spawn`]: until then the handle's
    /// [`task_id`](GenServerHandle::task_id) is the provisional spawn id.
    /// [`actor_id`](GenServerHandle::actor_id) is fixed here and derives from
    /// that provisional id. Monitors and links set up through the handle are
    /// held by the admitted task. A denied spawn joins as
    /// [`JoinError::Cancelled`].
    ///
    /// Calls must come from a task outside the root region (see
    /// [`CallError::Cancelled`]), so spawn the server where its callers run,
    /// for example in a child region.
    ///
    /// ```ignore
    /// let mut counter = cx.spawn_gen_server(Counter::default(), 32)?;
    /// counter.cast(&cx, Add(2)).await?;
    /// let total = counter.call(&cx, Get).await?;
    /// counter.stop();
    /// let final_state = counter.join(&cx).await?;
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] when this context is not
    /// attached to a running runtime or may not spawn.
    pub fn spawn_gen_server<S: GenServer>(
        &self,
        server: S,
        mailbox_capacity: usize,
    ) -> Result<GenServerHandle<S>, SpawnError> {
        self.preflight_spawn()?;

        let overflow_policy = server.cast_overflow_policy();
        let (msg_tx, msg_rx) = mpsc::channel::<Envelope<S>>(mailbox_capacity);
        let (result_tx, result_rx) = oneshot::channel::<Result<S, JoinError>>();
        let server_state = Arc::new(GenServerStateCell::new(ActorState::Created));
        let system = Arc::new(SystemLane::new());
        let mut cell = GenServerCell {
            mailbox: msg_rx,
            state: Arc::clone(&server_state),
            _keep_alive: msg_tx.clone(),
            system: Arc::clone(&system),
        };
        let state_for_task = Arc::clone(&server_state);

        let task = self.spawn(move |child_cx| async move {
            let result = crate::cx::scope::CatchUnwind {
                inner: Box::pin(run_gen_server_loop(server, child_cx, &mut cell)),
            }
            .await;
            match result {
                Ok(server_final) => publish_server_final(&state_for_task, result_tx, server_final),
                Err(payload) => {
                    publish_server_panic(&mut cell, &state_for_task, result_tx, &payload);
                    // Re-raise, so the runtime records the task as panicked:
                    // its monitors see a panic and its links propagate it.
                    std::panic::resume_unwind(payload);
                }
            }
        })?;

        let task_id = task.task_id();
        Ok(GenServerHandle {
            actor_id: ActorId::from_task(task_id),
            sender: msg_tx,
            state: server_state,
            task_id,
            receiver: result_rx,
            inner: std::sync::Weak::new(),
            completed: false,
            overflow_policy,
            evicted_count: Arc::new(AtomicU64::new(0)),
            region_id: self.region_id(),
            system,
            task: Some(task),
            task_exit: None,
        })
    }
}

// ============================================================================
// Managed GenServers: one owned region per restart generation
// ============================================================================

/// Explicit mailbox and lifecycle limits for [`Cx::spawn_managed_gen_server`].
#[derive(Debug, Clone)]
pub struct ManagedGenServerConfig {
    /// The bounded mailbox retained across successive server instances.
    pub mailbox_capacity: usize,
    /// Existing restart intensity, backoff, escalation and storm policy.
    /// There is one child, so sibling restart strategies select only this server.
    pub supervision: crate::supervision::SupervisionConfig,
    /// Generation drain budget; arbitrary futures are not forcibly dropped.
    pub shutdown_budget: Budget,
    /// Optional controller-region budget, met with the parent's envelope.
    pub budget: Option<Budget>,
    /// Stable policy for every reference and generation.
    ///
    /// This explicit setting overrides [`GenServer::cast_overflow_policy`],
    /// which the managed adapter does not call. A factory is invoked only
    /// inside its generation task, after the reference is already available.
    pub cast_overflow_policy: CastOverflowPolicy,
}

impl ManagedGenServerConfig {
    /// Select a mailbox, restart policy and explicit generation cleanup budget.
    /// Cast overflow defaults to [`CastOverflowPolicy::Reject`].
    #[must_use]
    pub fn new(
        mailbox_capacity: usize,
        supervision: crate::supervision::SupervisionConfig,
        shutdown_budget: Budget,
    ) -> Self {
        Self {
            mailbox_capacity,
            supervision,
            shutdown_budget,
            budget: None,
            cast_overflow_policy: CastOverflowPolicy::Reject,
        }
    }

    /// Tighten the managed supervisor's region budget.
    #[must_use]
    pub const fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Set the reference's cast overflow policy for the entire managed service.
    #[must_use]
    pub const fn with_cast_overflow_policy(mut self, policy: CastOverflowPolicy) -> Self {
        self.cast_overflow_policy = policy;
        self
    }
}

/// Immediate refusal before a managed GenServer controller is submitted.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedGenServerSpawnError {
    /// A stable mailbox must contain at least one slot.
    InvalidMailboxCapacity,
    /// The existing managed supervisor rejected its configuration.
    Configuration(crate::supervision::ManagedSupervisorBindError),
    /// The caller could not submit the controller task.
    Spawn(SpawnError),
}

impl std::fmt::Display for ManagedGenServerSpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMailboxCapacity => {
                f.write_str("managed GenServer mailbox capacity is zero")
            }
            Self::Configuration(error) => write!(f, "managed GenServer configuration: {error:?}"),
            Self::Spawn(error) => write!(f, "managed GenServer controller submission: {error:?}"),
        }
    }
}

impl std::error::Error for ManagedGenServerSpawnError {}

/// Initialization snapshot for one managed GenServer, not a lifetime lease.
///
/// A ready instance may stop or panic immediately after this observation.
/// During restart cleanup and backoff, the last attempt's number remains
/// visible with phase [`GenServerReadiness::Starting`]. A transient startup
/// panic does not make readiness permanently failed; the join report retains
/// the terminal server and supervisor outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManagedGenServerReadiness {
    /// Admitted generation number; zero means no generation has entered yet.
    pub generation: u64,
    /// Current availability: Starting, Ready, or permanently Stopped.
    /// The managed adapter does not publish the single-instance Failed phase.
    pub phase: GenServerReadiness,
}

/// Server state and independent controller/region outcomes after terminal join.
///
/// A returned server is not evidence of successful cleanup. Inspect the
/// supervisor report's generation-region and cleanup outcomes together with
/// `task_outcome`. Failed close never establishes subtree quiescence.
#[derive(Debug)]
#[must_use = "inspect server, supervisor and controller outcomes separately"]
pub struct ManagedGenServerReport<S: GenServer> {
    /// Latest server-loop or factory result; None means neither completed.
    /// A panic remains available if stop suppresses a replacement factory.
    /// Earlier generation results are not retained as an unbounded history.
    pub server: Option<Result<S, JoinError>>,
    /// Full bounded managed report, including actual generation identities.
    pub supervision: crate::supervision::ManagedSupervisorReport<()>,
    /// The controller task's own terminal classification and retirement.
    pub task_outcome: Result<(), JoinError>,
}

struct ManagedGenServerShared<S: GenServer> {
    sender: mpsc::Sender<Envelope<S>>,
    state: Arc<GenServerStateCell>,
    system: Arc<SystemLane<S>>,
    overflow_policy: CastOverflowPolicy,
    evicted_count: Arc<AtomicU64>,
    latest: parking_lot::Mutex<Option<Result<S, JoinError>>>,
    active: AtomicBool,
    stop_requested: AtomicBool,
    stop_waker: parking_lot::Mutex<Option<Arc<CancelWaker>>>,
}

impl<S: GenServer> ManagedGenServerShared<S> {
    fn register_stop_waker(&self, waker: &std::task::Waker) {
        if self
            .stop_waker
            .lock()
            .as_ref()
            .is_some_and(|current| current.will_wake(waker))
        {
            return;
        }
        // RawWaker clone and final-drop callbacks run outside the slot lock.
        let incoming = Arc::new(CancelWaker::new(waker.clone()));
        let retired = {
            let mut slot = self.stop_waker.lock();
            if slot
                .as_ref()
                .is_some_and(|current| current.will_wake(waker))
            {
                Some(incoming)
            } else {
                slot.replace(incoming)
            }
        };
        CancelWakeEffects::new(retired.into_iter().collect()).retire_without_dispatch();
    }

    fn controller_wake(&self) -> CancelWakeEffects {
        let waiter = self.stop_waker.lock().take();
        CancelWakeEffects::new(waiter.into_iter().collect())
    }

    fn stop_needs_controller_cancel(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
            && !self.active.load(Ordering::Acquire)
            && !self.latest.lock().as_ref().is_some_and(Result::is_ok)
    }

    fn seal_inputs(&self) {
        let _notify = GenServerReadinessNotification(&self.state);
        self.system.seal_has_pending();
        self.sender.close_receiver();
    }

    fn publish(&self, result: Result<S, JoinError>) {
        let previous = self.latest.lock().replace(result);
        // A server or user capture must never be destroyed under this lock.
        drop(previous);
    }
}

impl<S: GenServer> Drop for ManagedGenServerShared<S> {
    fn drop(&mut self) {
        let waiter = self.stop_waker.get_mut().take();
        CancelWakeEffects::new(waiter.into_iter().collect()).retire_without_dispatch();
    }
}

struct ManagedGenServerSlot<S: GenServer, F> {
    factory: Option<F>,
    cell: Option<GenServerCell<S>>,
    generation: Option<crate::supervision::ManagedGeneration>,
    retired: bool,
}

struct ManagedGenServerOwner<S: GenServer, F> {
    shared: Arc<ManagedGenServerShared<S>>,
    slot: parking_lot::Mutex<ManagedGenServerSlot<S, F>>,
}

impl<S: GenServer, F> ManagedGenServerOwner<S, F> {
    fn retire(&self) {
        let (cell, factory) = {
            let mut slot = self.slot.lock();
            slot.retired = true;
            (slot.cell.take(), slot.factory.take())
        };
        self.shared.state.request_stop();
        let effects = self.shared.controller_wake();
        contain_disposal(|| {
            dispatch_actor_shutdown_wakes(effects, || self.shared.seal_inputs());
        });
        self.shared.state.store(ActorState::Stopped);
        self.shared.state.notify_readiness();
        // Cell drop explicitly aborts queued reply permits, independently of
        // panicking request destructors. No caller is stranded by retirement.
        contain_disposal(|| drop(cell));
        // The managed retired-hook boundary classifies a factory-drop panic.
        // The factory Drop fallback contains it if no controller can report it.
        drop(factory);
    }

    fn begin(
        self: &Arc<Self>,
        cx: &Cx,
        generation: crate::supervision::ManagedGeneration,
    ) -> Result<ManagedGenServerGeneration<S, F>, crate::types::PanicPayload> {
        let (factory, cell) = {
            let mut slot = self.slot.lock();
            if slot.retired
                || slot.factory.is_none()
                || slot.cell.is_none()
                || generation.task != cx.task_id()
                || generation.region != cx.region_id()
                || slot
                    .generation
                    .is_some_and(|previous| generation.number <= previous.number)
            {
                return Err(crate::types::PanicPayload::new(
                    "invalid or overlapping managed GenServer generation",
                ));
            }
            slot.generation = Some(generation);
            self.shared.active.store(true, Ordering::Release);
            (slot.factory.take(), slot.cell.take())
        };
        Ok(ManagedGenServerGeneration {
            owner: Arc::clone(self),
            factory,
            cell,
        })
    }
}

// Returning the receiver is synchronous ownership bookkeeping. Only the
// existing supervisor decides when the prior task, descendants and finalizers
// have actually retired and another generation may acquire it.
struct ManagedGenServerGeneration<S: GenServer, F> {
    owner: Arc<ManagedGenServerOwner<S, F>>,
    factory: Option<F>,
    cell: Option<GenServerCell<S>>,
}

impl<S: GenServer, F> Drop for ManagedGenServerGeneration<S, F> {
    fn drop(&mut self) {
        self.owner.shared.state.clear_managed_readiness();
        let retired = {
            let mut slot = self.owner.slot.lock();
            if slot.retired {
                true
            } else {
                slot.factory = self.factory.take();
                slot.cell = self.cell.take();
                false
            }
        };
        self.owner.shared.active.store(false, Ordering::Release);
        self.owner.shared.controller_wake().dispatch();
        if retired {
            contain_disposal(|| drop(self.cell.take()));
            contain_disposal(|| drop(self.factory.take()));
        }
    }
}

struct ManagedGenServerFactory<S: GenServer, F>(Arc<ManagedGenServerOwner<S, F>>);

impl<S: GenServer, F> Drop for ManagedGenServerFactory<S, F> {
    fn drop(&mut self) {
        // Also withdraw admission if submission is refused or the controller
        // is abandoned before its asynchronous retirement hook can run.
        contain_disposal(|| self.0.retire());
    }
}

impl<S, F> crate::supervision::ManagedChildFactory<()> for ManagedGenServerFactory<S, F>
where
    S: GenServer,
    F: FnMut() -> S + Send + 'static,
{
    fn start(
        &self,
        cx: Cx,
        identity: crate::supervision::ManagedGeneration,
    ) -> crate::supervision::ManagedChildFuture<()> {
        let owner = Arc::clone(&self.0);
        Box::pin(async move {
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(
                    cx.cancel_reason().unwrap_or_else(CancelReason::shutdown),
                );
            }
            if matches!(owner.shared.state.load(), ActorState::Stopping | ActorState::Stopped) {
                return Outcome::Cancelled(CancelReason::user(
                    "managed GenServer stopped before generation",
                ));
            }
            let mut generation = match owner.begin(&cx, identity) {
                Ok(generation) => generation,
                Err(panic) => return Outcome::Panicked(panic),
            };
            owner.shared.state.begin_managed_initialization(identity.number);
            // A stop racing admission must not resurrect a sealed mailbox.
            if matches!(owner.shared.state.load(), ActorState::Stopping | ActorState::Stopped) {
                return Outcome::Cancelled(CancelReason::user(
                    "managed GenServer stopped before generation",
                ));
            }
            let result = crate::cx::scope::CatchUnwind {
                inner: async {
                    let server = generation.factory.as_mut().expect("generation owns factory")();
                    run_gen_server_loop(
                        server,
                        cx,
                        generation.cell.as_mut().expect("generation owns mailbox"),
                    )
                    .await
                },
            }
            .await;
            // Retire a ready snapshot before reporting failure or entering
            // managed cleanup/backoff. Keep the receiver and unprocessed tail.
            owner.shared.state.clear_managed_readiness();
            match result {
                Ok(server) => {
                    owner.shared.publish(Ok(server));
                    Outcome::Ok(())
                }
                Err(payload) => {
                    let message = crate::cx::scope::payload_to_string(&payload);
                    // An opaque panic payload can panic again in its destructor.
                    std::mem::forget(payload);
                    let panic = crate::types::PanicPayload::new(message);
                    owner.shared.publish(Err(JoinError::Panicked(panic.clone())));
                    Outcome::Panicked(panic)
                }
            }
        })
    }

    fn retired(&self) {
        self.0.retire();
    }
}

struct ManagedGenServerStopRegistration<S: GenServer>(Arc<ManagedGenServerShared<S>>);

impl<S: GenServer> Drop for ManagedGenServerStopRegistration<S> {
    fn drop(&mut self) {
        self.0.controller_wake().retire_without_dispatch();
    }
}

/// Owns a stable GenServer mailbox and an executing managed supervisor.
///
/// A replacement starts only after the previous task, its descendants and its
/// finalizers retire. The mailbox retains the unprocessed tail across a panic.
/// A call already removed from the mailbox is never replayed: its existing
/// reply contract decides whether the caller receives a reply or `NoReply`.
/// Calls retain the non-root caller requirement of [`GenServerRef::call`].
///
/// Dropping this owner requests controller cancellation; it cannot prove
/// subtree quiescence synchronously. Stop or abort, then join for the complete
/// lifecycle report. A dropped borrowing join leaves this owner resumable.
#[must_use = "stop or abort the GenServer, then join its managed lifecycle"]
pub struct ManagedGenServerHandle<S: GenServer> {
    actor_id: ActorId,
    task: crate::runtime::TaskHandle<()>,
    shared: Arc<ManagedGenServerShared<S>>,
    report: Arc<parking_lot::Mutex<Option<crate::supervision::ManagedSupervisorReport<()>>>>,
    completed: bool,
}

impl<S: GenServer> std::fmt::Debug for ManagedGenServerHandle<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedGenServerHandle")
            .field("actor_id", &self.actor_id)
            .field("controller", &self.task.task_id())
            .field("readiness", &self.readiness())
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl<S: GenServer> ManagedGenServerHandle<S> {
    /// Stable reference for typed calls, casts, info and reply receipts.
    ///
    /// Its actor identity names the service controller; the supervisor report
    /// records actual generation task IDs. Its ordinary `wait_ready` waits
    /// through transient failures; use this owner's `wait_ready_after` to
    /// require a later initialized instance.
    #[must_use]
    pub fn server_ref(&self) -> GenServerRef<S> {
        GenServerRef {
            actor_id: self.actor_id,
            sender: self.shared.sender.clone(),
            state: Arc::clone(&self.shared.state),
            overflow_policy: self.shared.overflow_policy,
            evicted_count: Arc::clone(&self.shared.evicted_count),
        }
    }

    /// The controller's canonical task ID after admission.
    #[must_use]
    pub fn task_id(&self) -> TaskId {
        self.task.task_id()
    }

    /// Latest generation and initialization phase; not a quiescence receipt.
    #[must_use]
    pub fn readiness(&self) -> ManagedGenServerReadiness {
        self.shared.state.managed_readiness()
    }

    /// Observe a successfully initialized instance without consuming its join.
    ///
    /// Transient startup failures remain Starting while the supervisor cleans
    /// up and retries. Permanent retirement returns Stopped; the join report
    /// retains the actual failure. Cancelling this observer affects only its
    /// wait, and an available terminal or ready snapshot wins over cancellation.
    pub async fn wait_ready(
        &self,
        cx: &Cx,
    ) -> Result<ManagedGenServerReadiness, GenServerReadyError> {
        self.shared.state.wait_managed_ready(cx, None).await
    }

    /// Observe readiness in a generation strictly later than `after`.
    ///
    /// This does not request a restart. Failed or missed attempts need not
    /// produce a ready observation, so the returned number may skip generations.
    /// Dropping the wait leaves the service and other observers running.
    pub async fn wait_ready_after(
        &self,
        cx: &Cx,
        after: u64,
    ) -> Result<ManagedGenServerReadiness, GenServerReadyError> {
        self.shared.state.wait_managed_ready(cx, Some(after)).await
    }

    /// Gracefully finish the active instance and its accepted mailbox tail.
    ///
    /// During a generation gap or backoff, suppress another factory and retire
    /// pending messages; queued calls receive `NoReply`. With no active instance
    /// there is no server on which to run handlers. Join still waits for all
    /// managed descendant and finalizer cleanup.
    pub fn stop(&self) {
        self.shared.stop_requested.store(true, Ordering::Release);
        self.shared.state.request_stop();
        let effects = self.shared.controller_wake();
        dispatch_actor_shutdown_wakes(effects, || self.shared.seal_inputs());
    }

    /// Cancel the controller and its server subtree, sealing all admission.
    /// Cleanup stays owned until the actual managed drain completes.
    pub fn abort(&self) {
        self.shared.stop_requested.store(true, Ordering::Release);
        self.shared.state.request_stop();
        let mut effects = self.shared.controller_wake();
        effects.merge(prepare_actor_abort(
            &std::sync::Weak::new(),
            Some(&self.task),
            "managed GenServer aborted",
        ));
        dispatch_actor_shutdown_wakes(effects, || self.shared.seal_inputs());
    }

    /// Whether the controller has retired; inspect join for cleanup success.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.completed || self.task.is_finished()
    }

    /// Await controller retirement and return independent lifecycle outcomes.
    ///
    /// The supplied context does not cancel this wait. Dropping the borrowing
    /// future removes its task waiter without aborting the controller; a later
    /// join returns the same owned report. Use `abort` for explicit shutdown.
    pub async fn join(&mut self, cx: &Cx) -> Result<ManagedGenServerReport<S>, JoinError> {
        if self.completed {
            return Err(JoinError::PolledAfterCompletion);
        }
        let task_outcome = {
            let mut join = self.task.join(cx);
            join.defuse_drop_abort();
            join.await
        };
        self.completed = true;
        let report = self.report.lock().take();
        if let Some(supervision) = report {
            let server = self.shared.latest.lock().take();
            return Ok(ManagedGenServerReport {
                server,
                supervision,
                task_outcome,
            });
        }
        Err(task_outcome.err().unwrap_or_else(|| {
            JoinError::Panicked(crate::types::PanicPayload::new(
                "managed GenServer controller omitted its report",
            ))
        }))
    }
}

impl<S: GenServer> Drop for ManagedGenServerHandle<S> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Cx {
    /// Spawn a GenServer with an owned region for every restart generation.
    ///
    /// The existing managed supervisor owns restart/backoff, generation
    /// cancellation, descendant drain, finalizers, cleanup refusal and
    /// escalation. The factory and server need Send, not Sync. A successful or
    /// cancelled instance stops; a panic is restartable under `config.supervision`.
    /// Failed generation cleanup always forbids replacement.
    ///
    /// The stable bounded mailbox retains unprocessed calls, casts and info
    /// across a crash. A consumed request is never replayed. The configured
    /// cast overflow policy applies to every generation and replaces the
    /// instance's `cast_overflow_policy` hook for this entry point. No factory
    /// or server hook runs on the submitting stack. Admission is not readiness.
    ///
    /// This uses the existing managed supervisor's authority rules. Under
    /// strict spawn authorization, each actual controller and generation target
    /// must be authorized; acceptance of this parent submission does not grant
    /// authority to spawn into later child regions. Later refusal is retained
    /// in the lifecycle report, without invoking an unauthorized factory.
    ///
    /// ```ignore
    /// let config = ManagedGenServerConfig::new(
    ///     32, SupervisionConfig::default(), Budget::MINIMAL,
    /// );
    /// let mut server = cx.spawn_managed_gen_server(Counter::default, config)?;
    /// let sender = server.server_ref();
    /// let ready = server.wait_ready(&cx).await?;
    /// sender.cast(&cx, Add(2)).await?;
    /// let total = sender.call(&cx, Get).await?; // cx belongs to a child region
    /// server.stop();
    /// let report = server.join(&cx).await?;
    /// // Inspect report.supervision and report.task_outcome before using server state.
    /// ```
    ///
    /// # Errors
    ///
    /// Zero mailbox capacity, invalid managed configuration, or immediate
    /// submission refusal return before any factory is invoked. Later admission
    /// and cleanup failures remain in the join report. This entry point does not
    /// register a name or attach generation-specific monitors or links.
    pub fn spawn_managed_gen_server<S, F>(
        &self,
        factory: F,
        config: ManagedGenServerConfig,
    ) -> Result<ManagedGenServerHandle<S>, ManagedGenServerSpawnError>
    where
        S: GenServer,
        F: FnMut() -> S + Send + 'static,
    {
        self.spawn_managed_gen_server_inner(
            factory,
            config,
            None,
            crate::supervision::NameRegistrationPolicy::None,
        )
    }

    /// Spawn a managed GenServer with a concrete shared registry capability.
    ///
    /// This has the mailbox, readiness, cancellation, restart and independent
    /// outcome contracts of [`Self::spawn_managed_gen_server`]. The existing
    /// registry-aware managed supervisor exclusively owns name acquisition and
    /// release; this adapter does not create a separate lease lifetime.
    ///
    /// With [`Register`](crate::supervision::NameRegistrationPolicy::Register),
    /// the name maps to the actual generation task, not the stable reference's
    /// controller identity. Acquisition precedes factory construction. The
    /// name remains owned throughout that generation's descendant and finalizer
    /// cleanup and is released before its replacement acquires the name. Name
    /// discovery is not readiness: the factory or `on_start` may still be
    /// pending; use the returned handle's readiness methods before serving work.
    ///
    /// Collision handling uses the existing
    /// [`NameCollisionPolicy`](crate::supervision::NameCollisionPolicy):
    ///
    /// - `Fail` refuses the generation without invoking its factory.
    /// - `Wait` joins the registry's FIFO waiter queue using the generation's
    ///   deadline; cancellation removes its unclaimed reservation.
    /// - `Replace` requests cancellation of the displaced task before invoking
    ///   this generation's factory. It does not establish that the displaced
    ///   service's descendants or cleanup have drained.
    ///
    /// [`NameRegistrationPolicy::None`](crate::supervision::NameRegistrationPolicy::None)
    /// is permitted: it publishes no service name while still propagating the
    /// supplied registry capability to the server and its descendants. Share
    /// this registry only among tasks in the same runtime because its task and
    /// region identities belong to that runtime's arenas. Standalone name
    /// leases outside the managed integration retain their existing contract.
    ///
    /// Strict spawn authority remains required at each actual controller and
    /// generation target. Binding a registry grants no additional spawn rights.
    /// A successful submission does not guarantee name acquisition or readiness.
    ///
    /// ```ignore
    /// let registry = Arc::new(parking_lot::Mutex::new(NameRegistry::new()));
    /// let registration = NameRegistrationPolicy::Register {
    ///     name: "counter".to_owned(),
    ///     collision: NameCollisionPolicy::Fail,
    /// };
    /// let mut server = cx.spawn_managed_gen_server_with_registry(
    ///     Counter::default,
    ///     ManagedGenServerConfig::new(32, SupervisionConfig::default(), Budget::MINIMAL),
    ///     registry.clone(),
    ///     registration,
    /// )?;
    /// server.wait_ready(&cx).await?;
    /// let reference = server.server_ref();
    /// // The same typed reference remains usable across supervised replacements.
    /// server.stop();
    /// let report = server.join(&cx).await?;
    /// // Inspect all report outcomes; successful drain also retires the name.
    /// ```
    ///
    /// # Errors
    ///
    /// Immediate errors are the same as [`Self::spawn_managed_gen_server`].
    /// Registry acquisition, cancellation, and later admission failures are
    /// retained in the supervisor report. A failed acquisition never invokes
    /// the user factory, and an acquired lease stays owned through cleanup.
    pub fn spawn_managed_gen_server_with_registry<S, F>(
        &self,
        factory: F,
        config: ManagedGenServerConfig,
        registry: Arc<parking_lot::Mutex<crate::cx::NameRegistry>>,
        registration: crate::supervision::NameRegistrationPolicy,
    ) -> Result<ManagedGenServerHandle<S>, ManagedGenServerSpawnError>
    where
        S: GenServer,
        F: FnMut() -> S + Send + 'static,
    {
        self.spawn_managed_gen_server_inner(factory, config, Some(registry), registration)
    }

    fn spawn_managed_gen_server_inner<S, F>(
        &self,
        factory: F,
        config: ManagedGenServerConfig,
        registry: Option<Arc<parking_lot::Mutex<crate::cx::NameRegistry>>>,
        registration: crate::supervision::NameRegistrationPolicy,
    ) -> Result<ManagedGenServerHandle<S>, ManagedGenServerSpawnError>
    where
        S: GenServer,
        F: FnMut() -> S + Send + 'static,
    {
        use crate::supervision::{
            ChildSpec, ManagedChildBinding, ManagedRestartMode, ManagedSupervisorBindError,
            SupervisorBuilder,
        };

        fn managed_only(
            _scope: &crate::cx::Scope<'static, crate::types::policy::FailFast>,
            _state: &mut crate::runtime::state::RuntimeState,
            _cx: &Cx,
        ) -> Result<TaskId, SpawnError> {
            Err(SpawnError::RuntimeUnavailable)
        }

        if config.mailbox_capacity == 0 {
            return Err(ManagedGenServerSpawnError::InvalidMailboxCapacity);
        }
        self.preflight_spawn()
            .map_err(ManagedGenServerSpawnError::Spawn)?;

        let mut builder = SupervisorBuilder::new("managed_gen_server")
            .with_restart_policy(config.supervision.restart_policy)
            .child(
                ChildSpec::new("server", managed_only)
                    .with_shutdown_budget(config.shutdown_budget)
                    .with_registration(registration),
            );
        if let Some(budget) = config.budget {
            builder = builder.with_budget(budget);
        }
        let compiled = builder.compile().map_err(|error| {
            ManagedGenServerSpawnError::Configuration(ManagedSupervisorBindError::Topology(error))
        })?;
        let (sender, mailbox) = mpsc::channel(config.mailbox_capacity);
        let state = Arc::new(GenServerStateCell::new(ActorState::Created));
        let system = Arc::new(SystemLane::new());
        let cell = GenServerCell {
            mailbox,
            state: Arc::clone(&state),
            _keep_alive: sender.clone(),
            system: Arc::clone(&system),
        };
        let shared = Arc::new(ManagedGenServerShared {
            sender,
            state,
            system,
            overflow_policy: config.cast_overflow_policy,
            evicted_count: Arc::new(AtomicU64::new(0)),
            latest: parking_lot::Mutex::new(None),
            active: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            stop_waker: parking_lot::Mutex::new(None),
        });
        let owner = Arc::new(ManagedGenServerOwner {
            shared: Arc::clone(&shared),
            slot: parking_lot::Mutex::new(ManagedGenServerSlot {
                factory: Some(factory),
                cell: Some(cell),
                generation: None,
                retired: false,
            }),
        });
        let bindings = vec![ManagedChildBinding::new(
            "server",
            ManagedRestartMode::Transient,
            ManagedGenServerFactory(owner),
        )];
        let managed = match registry {
            Some(registry) => {
                compiled.bind_managed_with_registry(bindings, config.supervision, registry)
            }
            None => compiled.bind_managed(bindings, config.supervision),
        }
        .map_err(ManagedGenServerSpawnError::Configuration)?;
        let report = Arc::new(parking_lot::Mutex::new(None));
        let report_for_task = Arc::clone(&report);
        let shared_for_task = Arc::clone(&shared);
        let task = self
            .spawn(move |cx| async move {
                let _registration =
                    ManagedGenServerStopRegistration(Arc::clone(&shared_for_task));
                let mut run: Pin<
                    Box<
                        dyn Future<Output = crate::supervision::ManagedSupervisorReport<()>>
                            + Send
                            + '_,
                    >,
                > = Box::pin(managed.run(&cx));
                let completed = std::future::poll_fn(|task| {
                    shared_for_task.register_stop_waker(task.waker());
                    if shared_for_task.stop_needs_controller_cancel()
                        && !cx.is_cancel_requested()
                    {
                        cx.cancel_with_reason(CancelReason::user(
                            "managed GenServer stopped between generations",
                        ));
                    }
                    run.as_mut().poll(task)
                })
                .await;
                *report_for_task.lock() = Some(completed);
            })
            .map_err(ManagedGenServerSpawnError::Spawn)?;
        Ok(ManagedGenServerHandle {
            actor_id: ActorId::from_task(task.task_id()),
            task,
            shared,
            report,
            completed: false,
        })
    }
}

// ============================================================================
// Named GenServer handle
// ============================================================================

/// Error from [`Scope::spawn_named_gen_server`](crate::cx::Scope::spawn_named_gen_server).
#[derive(Debug)]
pub enum NamedSpawnError {
    /// The underlying task spawn failed.
    Spawn(SpawnError),
    /// The name was already taken in the registry.
    NameTaken(crate::cx::NameLeaseError),
}

impl std::fmt::Display for NamedSpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "named server spawn failed: {e}"),
            Self::NameTaken(e) => write!(f, "named server registration failed: {e}"),
        }
    }
}

impl std::error::Error for NamedSpawnError {}

/// Error returned when releasing a stopped named server's registry entry fails.
#[derive(Debug)]
pub enum ReleaseNameError {
    /// The server is still running; stop + drain or join it first.
    StillRunning,
    /// Resolving the name lease failed.
    Lease(crate::cx::NameLeaseError),
}

impl std::fmt::Display for ReleaseNameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StillRunning => write!(f, "named server is still running"),
            Self::Lease(err) => write!(f, "named server lease resolution failed: {err}"),
        }
    }
}

impl std::error::Error for ReleaseNameError {}

/// Handle to a running **named** GenServer.
///
/// Wraps a [`GenServerHandle`] together with a
/// [`NameLease`](crate::cx::NameLease) from the
/// registry. The lease is an obligation (drop bomb): callers must resolve it
/// by calling [`release_name`](Self::release_name) or
/// [`abort_lease`](Self::abort_lease) before dropping.
///
/// All `call`, `cast`, `info` methods delegate to the inner handle.
#[derive(Debug)]
pub struct NamedGenServerHandle<S: GenServer> {
    handle: GenServerHandle<S>,
    lease: Option<crate::cx::NameLease>,
}

impl<S: GenServer> NamedGenServerHandle<S> {
    /// The registered name of this server.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        self.lease
            .as_ref()
            .map_or("(released)", crate::cx::NameLease::name)
    }

    /// The underlying task ID.
    #[inline]
    #[must_use]
    pub fn task_id(&self) -> TaskId {
        self.handle.task_id()
    }

    /// The actor ID of this server.
    #[inline]
    #[must_use]
    pub fn actor_id(&self) -> ActorId {
        self.handle.actor_id()
    }

    /// Whether the server has finished execution.
    #[inline]
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Create a lightweight server reference for sending messages.
    #[must_use]
    pub fn server_ref(&self) -> GenServerRef<S> {
        self.handle.server_ref()
    }

    /// Access the inner (unnamed) handle.
    #[must_use]
    pub fn inner(&self) -> &GenServerHandle<S> {
        &self.handle
    }

    /// Signal the server to stop gracefully.
    pub fn stop(&self) {
        self.handle.stop();
    }

    /// Release the name lease (commit) after the server has already stopped.
    ///
    /// Callers should first request graceful shutdown via [`stop`](Self::stop)
    /// and then drive or join the server to completion. This method only
    /// removes the registry entry and resolves the lease once the underlying
    /// server task is no longer live, preserving the invariant that a running
    /// server keeps its name.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseNameError::StillRunning`] if the underlying server
    /// task has not finished yet. Returns [`ReleaseNameError::Lease`] if
    /// the lease was already resolved or moved out via
    /// [`take_lease`](Self::take_lease), or if lease resolution fails. If
    /// the registry no longer holds this lease's entry (`NotFound`, or
    /// `PermissionDenied` after a `Replace`), the lease is aborted and that
    /// error is returned.
    pub fn release_name(
        &mut self,
        registry: &mut crate::cx::NameRegistry,
        now: Time,
    ) -> Result<(), ReleaseNameError> {
        let Some(lease) = self.lease.as_ref() else {
            return Err(ReleaseNameError::Lease(
                crate::cx::NameLeaseError::AlreadyResolved,
            ));
        };
        if !lease.is_active() {
            return Err(ReleaseNameError::Lease(
                crate::cx::NameLeaseError::AlreadyResolved,
            ));
        }

        if !self.handle.is_finished() {
            return Err(ReleaseNameError::StillRunning);
        }

        if let Err(error) = registry.unregister_owned_and_grant(lease, now) {
            // The registry entry is gone or now someone else's (a Replace,
            // a cleanup): this lease can never free it, so abort the lease
            // rather than leave it armed for its drop to panic, and report.
            if let Some(mut lease) = self.lease.take() {
                let _ = lease.abort();
            }
            return Err(ReleaseNameError::Lease(error));
        }
        self.lease
            .take()
            .ok_or(ReleaseNameError::Lease(
                crate::cx::NameLeaseError::AlreadyResolved,
            ))?
            .release()
            .map(|_proof| ())
            .map_err(ReleaseNameError::Lease)
    }

    /// Abort the name lease without stopping the server.
    ///
    /// Use this for cancellation / error paths where the name registration
    /// itself should be rolled back.
    ///
    /// # Errors
    ///
    /// Returns [`crate::cx::NameLeaseError::AlreadyResolved`] if the lease was
    /// already resolved or moved out via [`take_lease`](Self::take_lease).
    /// If the registry no longer holds this lease's entry (`NotFound`, or
    /// `PermissionDenied` after a `Replace`), that error is returned and the
    /// lease is aborted all the same.
    pub fn abort_lease(
        &mut self,
        registry: &mut crate::cx::NameRegistry,
        now: Time,
    ) -> Result<(), crate::cx::NameLeaseError> {
        let Some(lease) = self.lease.as_ref() else {
            return Err(crate::cx::NameLeaseError::AlreadyResolved);
        };
        if !lease.is_active() {
            return Err(crate::cx::NameLeaseError::AlreadyResolved);
        }
        if let Err(error) = registry.unregister_owned_and_grant(lease, now) {
            // The entry is gone or now someone else's (a Replace, a
            // cleanup): report that as before, but resolve the lease, which
            // can never free the entry, instead of leaving it armed for the
            // handle's drop to panic.
            if let Some(mut lease) = self.lease.take() {
                let _ = lease.abort();
            }
            return Err(error);
        }
        self.lease
            .take()
            .ok_or(crate::cx::NameLeaseError::AlreadyResolved)?
            .abort()
            .map(|_proof| ())
    }

    /// Take ownership of the lease (for manual lifecycle management).
    ///
    /// After this call, the handle no longer owns the lease; the caller is
    /// responsible for removing the matching registry entry (for example via
    /// [`crate::cx::NameRegistry::unregister_owned_and_grant`]) and then
    /// resolving the lease obligation.
    pub fn take_lease(&mut self) -> Option<crate::cx::NameLease> {
        self.lease.take()
    }
}

// ============================================================================
// Supervised named-start helper (bd-1hvy1)
// ============================================================================

/// Child-start helper for running a named GenServer under supervision.
///
/// This adapter wires together:
/// 1. Name lease acquisition (`spawn_named_gen_server`)
/// 2. Server task storage in runtime state
/// 3. Deterministic lease/name cleanup on region stop via a sync finalizer
///
/// Use this when building [`crate::supervision::ChildSpec`] entries for named
/// services.
pub struct NamedGenServerStart<S, F>
where
    S: GenServer,
    F: FnMut() -> S + Send + 'static,
{
    registry: Arc<parking_lot::Mutex<crate::cx::NameRegistry>>,
    name: String,
    mailbox_capacity: usize,
    make_server: F,
}

/// Construct a [`NamedGenServerStart`] helper for supervised named services.
#[must_use]
pub fn named_gen_server_start<S, F>(
    registry: Arc<parking_lot::Mutex<crate::cx::NameRegistry>>,
    name: impl Into<String>,
    mailbox_capacity: usize,
    make_server: F,
) -> NamedGenServerStart<S, F>
where
    S: GenServer,
    F: FnMut() -> S + Send + 'static,
{
    NamedGenServerStart {
        registry,
        name: name.into(),
        mailbox_capacity,
        make_server,
    }
}

impl<S, F> crate::supervision::ChildStart for NamedGenServerStart<S, F>
where
    S: GenServer,
    F: FnMut() -> S + Send + 'static,
{
    fn start(
        &mut self,
        scope: &crate::cx::Scope<'static, crate::types::policy::FailFast>,
        state: &mut crate::runtime::RuntimeState,
        cx: &crate::cx::Cx,
    ) -> Result<TaskId, SpawnError> {
        let now = state.now;
        let server = (self.make_server)();
        let (mut named_handle, stored) = scope
            .spawn_named_gen_server(
                state,
                cx,
                &mut self.registry.lock(),
                self.name.clone(),
                server,
                self.mailbox_capacity,
                now,
            )
            .map_err(|err| match err {
                NamedSpawnError::Spawn(spawn_err) => spawn_err,
                NamedSpawnError::NameTaken(name_err) => SpawnError::NameRegistrationFailed {
                    name: self.name.clone(),
                    reason: name_err.to_string(),
                },
            })?;

        let task_id = named_handle.task_id();
        state.store_spawned_task(task_id, stored);

        let lease_slot = Arc::new(parking_lot::Mutex::new(named_handle.take_lease()));
        let lease_slot_for_finalizer = Arc::clone(&lease_slot);
        let registry_for_finalizer = Arc::clone(&self.registry);
        // The finalizer runs at region close without the runtime state, so it
        // reads the runtime's clock itself: a waiter's deadline is judged at
        // the time of release. A fixed 1 s clock granted the name to waiters
        // long expired and refused ones still waiting (br-asupersync-in4gh8 L1).
        let clock = state.timer_driver().cloned();
        let finalizer_registered = scope.defer_sync(state, move || {
            let lease_to_resolve = lease_slot_for_finalizer.lock().take();
            if let Some(mut lease) = lease_to_resolve {
                let release_now = clock
                    .as_ref()
                    .map_or(now, crate::time::TimerDriverHandle::now);
                let _ = registry_for_finalizer
                    .lock()
                    .unregister_owned_and_grant(&lease, release_now);
                let _ = lease.release();
            }
        });

        if !finalizer_registered {
            let lease_to_abort = lease_slot.lock().take();
            if let Some(mut lease) = lease_to_abort {
                let _ = self.registry.lock().unregister_owned_and_grant(&lease, now);
                let _ = lease.abort();
            }
            if let Some(region_record) = state.region(scope.region_id()) {
                region_record.remove_task(task_id);
            }
            state.remove_task(task_id);
            return Err(SpawnError::RegionClosed(scope.region_id()));
        }

        Ok(task_id)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "gen_server_inline_tests.rs"]
mod tests;

// ============================================================================
// Conformance Tests
// ============================================================================

#[cfg(test)]
#[path = "gen_server_conformance_tests.rs"]
mod gen_server_conformance_tests;

#[cfg(test)]
#[path = "gen_server_conformance_integration_inline_tests.rs"]
mod conformance_integration;
