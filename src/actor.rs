//! Actor abstraction for region-owned, message-driven concurrency.
//!
//! Actors in Asupersync are region-owned tasks that process messages from a
//! bounded mailbox. They integrate with the runtime's structured concurrency
//! model:
//!
//! - **Region-owned**: Actors are spawned within a region and cannot outlive it.
//! - **Bounded mailbox**: `try_send` never waits; `send` waits for capacity,
//!   and a `send` future dropped while it waits drops its message.
//!   `ActorRef::reserve` is the two-phase reserve/commit that keeps the
//!   message in the caller's hands until a slot is secured.
//! - **Lifecycle hooks**: `on_start` and `on_stop` for initialization and cleanup.
//! - **Readiness**: `wait_ready` on a handle or reference observes completed
//!   initialization without consuming the actor's join. Supervised instances
//!   have distinct generations; `wait_ready_after` observes a later instance.
//! - **Managed generation ownership**: `Cx::spawn_managed_actor` gives each
//!   replacement its own region and drains old descendants and finalizers
//!   before invoking the next factory, while retaining a stable mailbox.
//!
//! # Example
//!
//! ```ignore
//! struct Counter {
//!     count: u64,
//! }
//!
//! impl Actor for Counter {
//!     type Message = u64;
//!
//!     async fn handle(&mut self, _cx: &Cx, msg: u64) {
//!         self.count += msg;
//!     }
//! }
//!
//! // In a scope:
//! let (handle, stored) = scope.spawn_actor(
//!     &mut state, &cx, Counter { count: 0 }, 32,
//! )?;
//! state.store_spawned_task(handle.task_id(), stored);
//!
//! // Send messages:
//! handle.send(&cx, 5).await?;
//! handle.send(&cx, 10).await?;
//!
//! // Stop the actor:
//! handle.stop();
//! let result = (&mut handle).join(&cx).await?;
//! assert_eq!(result.count, 15);
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use crate::channel::mpsc;
use crate::channel::mpsc::SendError;
use crate::cx::Cx;
use crate::runtime::{JoinError, SpawnError};
use crate::types::task_context::{CancelWakeEffects, CancelWaker};
use crate::types::{CxInner, Outcome, RegionId, TaskId, Time};

/// Unique identifier for an actor.
///
/// For now this is a thin wrapper around the actor task's `TaskId`, which already
/// provides arena + generation semantics. Keeping a distinct type avoids mixing
/// actor IDs with generic tasks at call sites.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActorId(TaskId);

impl ActorId {
    /// Create an actor ID from a task ID.
    #[must_use]
    #[inline]
    pub const fn from_task(task_id: TaskId) -> Self {
        Self(task_id)
    }

    /// Returns the underlying task ID.
    #[must_use]
    #[inline]
    pub const fn task_id(self) -> TaskId {
        self.0
    }
}

impl std::fmt::Debug for ActorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ActorId").field(&self.0).finish()
    }
}

impl std::fmt::Display for ActorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Preserve the compact, deterministic formatting of TaskId while keeping
        // a distinct type at the API level.
        write!(f, "{}", self.0)
    }
}

/// Lifecycle state for an actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorState {
    /// Actor constructed but not yet started.
    Created,
    /// Actor is running and processing messages.
    Running,
    /// Actor is stopping (cancellation requested / mailbox closed).
    Stopping,
    /// Actor has stopped and will not process further messages.
    Stopped,
}

/// Initialization availability for one actor generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActorReadinessPhase {
    /// No initialized instance is available: admission, initialization, or
    /// supervised restart/backoff is still in progress.
    Starting,
    /// The current instance completed [`Actor::on_start`].
    Ready,
    /// Readiness is permanently unavailable, including while graceful stop or
    /// cancellation cleanup is in progress. Join still witnesses retirement.
    Stopped,
}

/// A snapshot of an actor's initialization progress, not a lifetime lease.
///
/// A ready actor may stop or crash immediately after observation. Generations
/// belong to this actor only and increase at each message-loop attempt, even
/// if its initialization fails. During restart backoff the snapshot retains
/// the failed attempt's generation with phase [`ActorReadinessPhase::Starting`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActorReadiness {
    /// Attempt number; zero means no actor loop has entered yet.
    pub generation: u64,
    /// Whether this generation has completed initialization and can serve.
    pub phase: ActorReadinessPhase,
}

/// Failure while waiting for actor initialization.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActorReadyError {
    /// The actor is stopping or stopped and cannot become ready again.
    /// Its join retains the actual exit, cancellation, or panic outcome.
    Stopped,
    /// This observation was cancelled. The actor and other observers continue.
    Cancelled(crate::types::CancelReason),
}

impl std::fmt::Display for ActorReadyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => f.write_str("actor readiness is permanently unavailable"),
            Self::Cancelled(reason) => write!(f, "actor readiness observation cancelled: {reason}"),
        }
    }
}

impl std::error::Error for ActorReadyError {}

#[derive(Debug)]
struct ActorInitialization {
    generation: u64,
    ready: bool,
}

#[derive(Debug)]
struct ActorStateCell {
    state: AtomicU8,
    /// The task waiting out a supervised restart backoff, woken by a stop.
    stop_waker: parking_lot::Mutex<Option<Arc<CancelWaker>>>,
    initialization: parking_lot::Mutex<ActorInitialization>,
    readiness_changed: crate::sync::Notify,
}

impl ActorStateCell {
    #[inline]
    fn new(state: ActorState) -> Self {
        Self {
            state: AtomicU8::new(Self::encode(state)),
            stop_waker: parking_lot::Mutex::new(None),
            initialization: parking_lot::Mutex::new(ActorInitialization {
                generation: 0,
                ready: false,
            }),
            readiness_changed: crate::sync::Notify::new(),
        }
    }

    fn readiness(&self) -> ActorReadiness {
        let initialization = self.initialization.lock();
        let phase = match self.load() {
            ActorState::Stopping | ActorState::Stopped => ActorReadinessPhase::Stopped,
            ActorState::Running if initialization.ready => ActorReadinessPhase::Ready,
            ActorState::Created | ActorState::Running => ActorReadinessPhase::Starting,
        };
        ActorReadiness {
            generation: initialization.generation,
            phase,
        }
    }

    fn notify_readiness(&self) {
        // Observers are external callbacks. One panicking wake must not crash
        // the actor, interrupt cleanup, or suppress the other observers.
        contain_disposal(|| self.readiness_changed.notify_waiters());
    }

    fn begin_initialization(&self) -> u64 {
        let generation = {
            let mut initialization = self.initialization.lock();
            initialization.generation = initialization
                .generation
                .checked_add(1)
                .expect("actor initialization generation exhausted");
            initialization.ready = false;
            initialization.generation
        };
        self.notify_readiness();
        generation
    }

    fn mark_ready(&self, generation: u64) {
        let changed = {
            let mut initialization = self.initialization.lock();
            if initialization.generation == generation && self.load() == ActorState::Running {
                initialization.ready = true;
                true
            } else {
                false
            }
        };
        if changed {
            self.notify_readiness();
        }
    }

    fn clear_readiness(&self, generation: u64) {
        let changed = {
            let mut initialization = self.initialization.lock();
            if initialization.generation == generation && initialization.ready {
                initialization.ready = false;
                true
            } else {
                false
            }
        };
        if changed {
            self.notify_readiness();
        }
    }

    /// Run after publishing the terminal state, but before waking readiness
    /// observers. Even a mailbox-waker panic cannot skip their notification.
    fn close_sender<M>(&self, sender: &mpsc::Sender<M>) {
        let _notify = ActorReadinessNotification(self);
        sender.close_receiver();
    }

    async fn wait_ready(
        &self,
        cx: &Cx,
        after: Option<u64>,
    ) -> Result<ActorReadiness, ActorReadyError> {
        use std::task::Poll;

        let mut cancellation = crate::channel::OwnedCancelRegistration::new(cx.clone());
        loop {
            let mut changed = std::pin::pin!(self.readiness_changed.notified());
            // A masked expired deadline must park on unmasking or a readiness
            // change rather than spin on a permanently ready timer.
            let mut timer = cx
                .budget()
                .deadline
                .filter(|deadline| *deadline > cx.now())
                .map(|deadline| Box::pin(cx.sleep_until_on_clock(deadline)));
            let result = std::future::poll_fn(|task| {
                cancellation.refresh(task.waker());
                // Subscribe before sampling readiness: initialization or stop
                // between these steps either changes the snapshot or wakes us.
                let notified = changed.as_mut().poll(task).is_ready();
                let readiness = self.readiness();
                if readiness.phase == ActorReadinessPhase::Stopped {
                    return Poll::Ready(Some(Err(ActorReadyError::Stopped)));
                }
                if readiness.phase == ActorReadinessPhase::Ready
                    && after.is_none_or(|generation| readiness.generation > generation)
                {
                    return Poll::Ready(Some(Ok(readiness)));
                }
                if cx.checkpoint().is_err() {
                    let reason = cx
                        .cancel_reason()
                        .unwrap_or_else(crate::types::CancelReason::parent_cancelled);
                    return Poll::Ready(Some(Err(ActorReadyError::Cancelled(reason))));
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

    /// Publishes `Stopping` without reviving a stopped actor, and detaches the
    /// restart-backoff wake for dispatch after the mailbox is sealed.
    fn request_stop(&self) -> CancelWakeEffects {
        let stopped = Self::encode(ActorState::Stopped);
        let stopping = Self::encode(ActorState::Stopping);
        let mut current = self.state.load(Ordering::Acquire);
        while current != stopped {
            match self.state.compare_exchange_weak(
                current,
                stopping,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.initialization.lock().ready = false;
        let waiter = self.stop_waker.lock().take();
        CancelWakeEffects::new(waiter.into_iter().collect())
    }

    /// Registers the task that a later [`Self::request_stop`] must wake.
    fn register_stop_waker(&self, waker: &std::task::Waker) {
        if self
            .stop_waker
            .lock()
            .as_ref()
            .is_some_and(|current| current.will_wake(waker))
        {
            return;
        }

        // RawWaker clone and final-drop callbacks may re-enter this state.
        // Only Arc ownership moves occur under the registration mutex.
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

    #[inline]
    fn load(&self) -> ActorState {
        Self::decode(self.state.load(Ordering::Acquire))
    }

    #[inline]
    fn store(&self, state: ActorState) {
        self.state.store(Self::encode(state), Ordering::Release);
        if matches!(state, ActorState::Stopping | ActorState::Stopped) {
            self.initialization.lock().ready = false;
        }
    }

    /// Atomically compare and swap state from `current` to `new`.
    /// Returns true if the swap succeeded, false otherwise.
    #[inline]
    fn compare_and_swap(&self, current: ActorState, new: ActorState) -> bool {
        self.state
            .compare_exchange(
                Self::encode(current),
                Self::encode(new),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[inline]
    const fn encode(state: ActorState) -> u8 {
        match state {
            ActorState::Created => 0,
            ActorState::Running => 1,
            ActorState::Stopping => 2,
            ActorState::Stopped => 3,
        }
    }

    #[inline]
    const fn decode(value: u8) -> ActorState {
        match value {
            0 => ActorState::Created,
            1 => ActorState::Running,
            2 => ActorState::Stopping,
            _ => ActorState::Stopped,
        }
    }
}

/// Invalidates a failed, completed, or dropped attempt before a supervisor can
/// back off or replace it. Does not own or cancel the actor task.
struct ActorInitializationGuard {
    state: Arc<ActorStateCell>,
    generation: u64,
}

impl Drop for ActorInitializationGuard {
    fn drop(&mut self) {
        self.state.clear_readiness(self.generation);
    }
}

/// Dispatch readiness only after mailbox sealing, including its unwind path.
struct ActorReadinessNotification<'a>(&'a ActorStateCell);

impl Drop for ActorReadinessNotification<'_> {
    fn drop(&mut self) {
        self.0.notify_readiness();
    }
}

impl Drop for ActorStateCell {
    fn drop(&mut self) {
        let waiter = self.stop_waker.get_mut().take();
        CancelWakeEffects::new(waiter.into_iter().collect()).retire_without_dispatch();
    }
}

/// Publishes an actor or GenServer abort without running a wake callback.
/// The caller seals or interrupts the mailbox before dispatching these effects.
/// Keep actor entry points on the cancellation effect boundary established by
/// br-asupersync-runtime-cancel-waker-outer-lock-118ayd.
pub(crate) fn prepare_actor_abort(
    inner: &std::sync::Weak<parking_lot::RwLock<CxInner>>,
    task: Option<&crate::runtime::TaskHandle<()>>,
    message: &'static str,
) -> CancelWakeEffects {
    if let Some(inner) = inner.upgrade() {
        let mut guard = inner.write();
        guard.set_cancel_requested(true);
        if guard.cancel_reason.is_none() {
            guard.cancel_reason = Some(crate::types::CancelReason::user(message));
        }
        let wakers = guard.cancel_waker_snapshot();
        guard.cancel_wakers_pending = false;
        CancelWakeEffects::new(wakers)
    } else {
        if let Some(task) = task {
            // Native handles enqueue a callback-free runtime command, including
            // when admission has not yet published the actor's final Cx.
            task.abort_with_reason(crate::types::CancelReason::user(message));
        }
        CancelWakeEffects::empty()
    }
}

/// Completes every shutdown notification even if the mailbox's Waker panics.
/// Cancellation callbacks use the same isolation boundary as `Cx::cancel_with`;
/// mailbox callbacks retain their original first-panic policy after fanout.
pub(crate) fn dispatch_actor_shutdown_wakes(
    effects: CancelWakeEffects,
    notify_mailbox: impl FnOnce(),
) {
    let notified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(notify_mailbox));
    effects.dispatch();
    if let Err(payload) = notified {
        if std::thread::panicking() {
            std::mem::forget(payload);
        } else {
            std::panic::resume_unwind(payload);
        }
    }
}

/// Internal runtime state for an actor.
///
/// This is intentionally lightweight and non-opinionated; higher-level actor
/// features (mailbox policies, supervision trees, etc.) can extend this.
struct ActorCell<M> {
    mailbox: mpsc::Receiver<M>,
    state: Arc<ActorStateCell>,
}

impl<M> ActorCell<M> {
    fn close_mailbox(&mut self) {
        // Closing publishes disconnection before invoking waiting senders.
        // A callback panic must not skip the drain or the actor's stop hook.
        contain_disposal(|| self.mailbox.close());
        // try_recv can drop the old receive waker after extracting a message.
        // Retire it separately so a destructor panic cannot take that message
        // out of the protected drain.
        contain_disposal(|| self.mailbox.clear_recv_waker());
        self.state.notify_readiness();
    }
}

impl<M> Drop for ActorCell<M> {
    // The normal exits drain the mailbox. Messages still buffered when the
    // actor's task ends some other way (an abort during a restart backoff, a
    // crash the supervisor stops on, a handler panic in an unsupervised actor)
    // used to drop with the receiver: a panicking message destructor became
    // the task's panic, replacing its real outcome, and a second one aborted
    // the process. Drop them here one at a time, each panic contained.
    fn drop(&mut self) {
        // Admission can fail, or the owner can drop the task before the first
        // poll. In both cases the loop never publishes a terminal state.
        self.state.store(ActorState::Stopped);
        self.close_mailbox();
        while let Ok(msg) = self.mailbox.try_recv() {
            discard_contained(msg);
        }
    }
}

/// Drops one buffered message, containing a panicking destructor; returns
/// whether it dropped cleanly. A caught payload is leaked, because dropping
/// it can panic too.
fn discard_contained<M>(msg: M) -> bool {
    contain_disposal(move || drop(msg))
}

/// Run one teardown action without letting its panic interrupt the remaining
/// mailbox cleanup or replace the task's original outcome.
pub(crate) fn contain_disposal(dispose: impl FnOnce()) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(dispose)) {
        Ok(()) => true,
        Err(payload) => {
            forget_contained_drop_panic(payload);
            false
        }
    }
}

/// A message-driven actor that processes messages from a bounded mailbox.
///
/// Actors are the unit of stateful, message-driven concurrency. Each actor:
/// - Owns mutable state (`self`)
/// - Receives messages sequentially (no data races)
/// - Runs inside a region (structured lifetime)
///
/// # Cancel Safety
///
/// When an actor is cancelled (region close, explicit abort), the runtime:
/// 1. Closes the mailbox (no new messages accepted)
/// 2. Calls `on_stop` for cleanup
/// 3. Returns the actor state to the caller via `ActorHandle::join`
pub trait Actor: Send + 'static {
    /// The type of messages this actor can receive.
    type Message: Send + 'static;

    /// Called once when the actor starts, before processing any messages.
    ///
    /// Use this for initialization that requires the capability context.
    /// The default implementation does nothing.
    fn on_start(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// Handle a single message.
    ///
    /// This is called sequentially for each message in the mailbox.
    /// The actor has exclusive access to its state during handling.
    fn handle(
        &mut self,
        cx: &Cx,
        msg: Self::Message,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Called once when the actor is stopping, after the mailbox is drained.
    ///
    /// Use this for cleanup. The default implementation does nothing.
    fn on_stop(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

/// Handle to a running actor, used to send messages and manage its lifecycle.
///
/// The handle owns:
/// - A sender for the actor's mailbox
/// - A task handle for join/abort operations
///
/// Dropping the handle drops its mailbox sender but does not stop the actor.
/// The actor exits after its remaining messages only once every sender is
/// gone, including each [`ActorRef`] and any live join future. Until then it
/// keeps running in its region, so a `join` without [`stop`](Self::stop),
/// [`abort`](Self::abort) or cancellation does not finish.
#[derive(Debug)]
pub struct ActorHandle<A: Actor> {
    actor_id: ActorId,
    sender: mpsc::Sender<A::Message>,
    state: Arc<ActorStateCell>,
    task_id: TaskId,
    receiver: crate::channel::oneshot::Receiver<Result<A, JoinError>>,
    inner: std::sync::Weak<parking_lot::RwLock<CxInner>>,
    completed: bool,
    /// The actor task's runtime handle when it was spawned with
    /// [`Cx::spawn_actor`]. Admission assigns the task's id and context after
    /// the spawn returns, so the task id, abort and join resolve through it.
    task: Option<crate::runtime::TaskHandle<()>>,
    /// Native retirement may be observed before the actor result is available.
    /// Keep its terminal here so interrupted observers cannot lose it.
    task_exit: Option<Option<JoinError>>,
}

impl<A: Actor> ActorHandle<A> {
    /// Snapshot the current initialization attempt without waiting.
    ///
    /// Unlike [`ActorState::Running`], `Ready` is published only after
    /// [`Actor::on_start`] returns. Stopping, restart backoff, and initialization
    /// never report ready. This snapshot does not guarantee later delivery.
    #[must_use]
    pub fn readiness(&self) -> ActorReadiness {
        self.state.readiness()
    }

    /// Wait for an initialized actor instance without consuming its join.
    ///
    /// A currently ready instance returns immediately. Dropping this wait or
    /// cancelling its context only ends observation; neither stops the actor.
    /// Context deadlines use the observer's clock and cancellation masking.
    /// Available readiness or terminal shutdown takes precedence over observer
    /// cancellation. Multiple handle/reference observers may wait independently.
    ///
    /// # Errors
    /// Returns [`ActorReadyError::Stopped`] once shutdown begins, or
    /// [`ActorReadyError::Cancelled`] if this observation is cancelled first.
    /// Use [`Self::join`] for the actor's actual outcome and task retirement.
    pub async fn wait_ready(&self, cx: &Cx) -> Result<ActorReadiness, ActorReadyError> {
        self.state.wait_ready(cx, None).await
    }

    /// Wait for a ready generation strictly newer than `generation`.
    ///
    /// Pass a generation previously observed on this actor to await a
    /// supervised replacement. Failed initializations and missed generations
    /// may be skipped; a ready older instance cannot satisfy this wait.
    /// Generation zero waits for the first successfully initialized attempt.
    /// Observation cancellation and shutdown follow [`Self::wait_ready`].
    ///
    /// # Errors
    /// Returns the same observation failures as [`Self::wait_ready`].
    pub async fn wait_ready_after(
        &self,
        cx: &Cx,
        generation: u64,
    ) -> Result<ActorReadiness, ActorReadyError> {
        self.state.wait_ready(cx, Some(generation)).await
    }

    /// Send a message to the actor, waiting for mailbox capacity.
    ///
    /// Returns an error if the actor has stopped, or with the message if the
    /// caller is cancelled while waiting. If this future is dropped while it
    /// waits, the message is dropped with it; [`try_send`](Self::try_send)
    /// never waits, and [`ActorRef::reserve`] (via [`sender`](Self::sender))
    /// keeps the message until a slot is secured.
    pub async fn send(&self, cx: &Cx, msg: A::Message) -> Outcome<(), SendError<A::Message>> {
        match self.sender.send(cx, msg).await {
            Ok(()) => Outcome::ok(()),
            Err(e) => Outcome::err(e),
        }
    }

    /// Try to send a message without blocking.
    ///
    /// Returns `Err(SendError::Full(msg))` if the mailbox is full, or
    /// `Err(SendError::Disconnected(msg))` if the actor has stopped.
    pub fn try_send(&self, msg: A::Message) -> Result<(), SendError<A::Message>> {
        self.sender.try_send(msg)
    }

    /// Returns a lightweight, clonable reference for sending messages.
    #[must_use]
    pub fn sender(&self) -> ActorRef<A::Message> {
        ActorRef {
            actor_id: self.actor_id,
            sender: self.sender.clone(),
            state: Arc::clone(&self.state),
        }
    }

    /// Returns the actor's unique identifier.
    #[must_use]
    pub const fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    /// Returns the task ID of the actor's underlying task.
    ///
    /// For an actor spawned with [`Cx::spawn_actor`] this is the provisional
    /// spawn id until the runtime admits the task, and the task's runtime id
    /// afterwards, as for
    /// [`TaskHandle::task_id`](crate::runtime::TaskHandle::task_id).
    #[must_use]
    pub fn task_id(&self) -> crate::types::TaskId {
        self.task
            .as_ref()
            .map_or(self.task_id, crate::runtime::TaskHandle::task_id)
    }

    /// Signals the actor to stop gracefully.
    ///
    /// Sets the actor state to `Stopping`. The actor will continue processing
    /// any currently buffered messages in its mailbox. Once the mailbox is
    /// empty, the actor loop will exit and call `on_stop` before returning.
    ///
    /// If this actor is a supervised actor currently waiting out a restart
    /// backoff, the backoff timer is cancelled immediately, restart is
    /// suppressed, and any messages buffered in the mailbox when the stop lands
    /// are dropped with the mailbox without being processed by a new instance.
    ///
    /// Unlike [`abort`](Self::abort), this does NOT immediately request
    /// cancellation, allowing the actor to drain pending work. The mailbox is
    /// sealed immediately so new sends fail fast instead of extending shutdown.
    pub fn stop(&self) {
        let effects = self.state.request_stop();
        dispatch_actor_shutdown_wakes(effects, || self.state.close_sender(&self.sender));
    }

    /// Returns true if the actor has finished.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.completed
            || ((self.receiver.is_ready() || self.receiver.is_closed())
                && self
                    .task
                    .as_ref()
                    .is_none_or(crate::runtime::TaskHandle::is_finished))
    }

    /// Wait for the actor to finish and return its final state.
    ///
    /// Blocks until the actor loop completes (mailbox closed or cancelled),
    /// then returns the actor's final state or a join error. For an actor
    /// spawned with [`Cx::spawn_actor`], the join also waits for the runtime
    /// to retire the actor task, as
    /// [`TaskHandle::join`](crate::runtime::TaskHandle::join) does.
    pub fn join<'a>(&'a mut self, _cx: &'a Cx) -> ActorJoinFuture<'a, A> {
        let cx_inner = self.inner.clone();
        let receiver = &mut self.receiver;
        let terminal_state = &mut self.completed;
        ActorJoinFuture {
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

    /// Observe the actor's terminal state without requesting its cancellation.
    ///
    /// Unlike the abort-on-drop [`Self::join`] future, dropping this borrowing
    /// wait only removes its wake registrations. Cancellation or a deadline on
    /// the observer's own context also ends only the wait. The actor remains
    /// owned by its region and this handle retains the exact eventual result.
    /// Call again, or use ordinary `join`, to resume observation.
    ///
    /// The outer result distinguishes observer cancellation from the actor's
    /// own terminal outcome: `Err(reason)` leaves the result unconsumed;
    /// `Ok(Ok(actor))` returns final state; `Ok(Err(error))` is the actor's
    /// authoritative join failure. A retired terminal result wins over observer
    /// cancellation. Deadlines use the observer's clock and respect masking.
    ///
    /// This does not stop the actor or close its region. Use [`Self::stop`] or
    /// [`Self::abort`] separately when shutdown is intended. A native result is
    /// still gated on actual task retirement, as with ordinary `join`.
    ///
    /// # Errors
    ///
    /// The outer error reports interruption of this observation. The inner
    /// error is the same terminal [`JoinError`] returned by [`Self::join`].
    pub fn observe_join<'a>(
        &'a mut self,
        cx: &'a Cx,
    ) -> impl Future<Output = Result<Result<A, JoinError>, crate::types::CancelReason>> + 'a {
        RetainedJoinObservation::new(
            cx,
            &mut self.receiver,
            self.task.as_mut(),
            &mut self.task_exit,
            &mut self.completed,
            self.inner.clone(),
        )
    }

    /// Request the actor to stop immediately by aborting its task.
    ///
    /// Sets `cancel_requested` on the actor's context, causing the actor loop
    /// to exit at the next cancellation check point. The actor will call
    /// `on_stop` before returning.
    pub fn abort(&self) {
        let mut effects = self.state.request_stop();
        effects.merge(prepare_actor_abort(
            &self.inner,
            self.task.as_ref(),
            "actor aborted",
        ));
        dispatch_actor_shutdown_wakes(effects, || self.state.close_sender(&self.sender));
    }
}

/// Future returned by [`ActorHandle::join`].
///
/// This future aborts the actor if dropped before completion, ensuring correct
/// cleanup in races and timeouts.
pub struct ActorJoinFuture<'a, A: Actor> {
    inner: crate::channel::oneshot::RecvUninterruptibleFuture<'a, Result<A, JoinError>>,
    cx_inner: std::sync::Weak<parking_lot::RwLock<CxInner>>,
    sender: mpsc::Sender<A::Message>,
    state: Arc<ActorStateCell>,
    terminal_state: &'a mut bool,
    drop_abort_defused: bool,
    /// The actor task's runtime handle, for a natively spawned actor.
    task: Option<&'a mut crate::runtime::TaskHandle<()>>,
    /// Retained by the handle across interrupted observations.
    task_exit: &'a mut Option<Option<JoinError>>,
}

impl<A: Actor> ActorJoinFuture<'_, A> {
    fn closed_reason(&self) -> crate::types::CancelReason {
        self.cx_inner
            .upgrade()
            .and_then(|inner| inner.read().cancel_reason.clone())
            .unwrap_or_else(|| crate::types::CancelReason::user("join channel closed"))
    }

    fn abort(&self) {
        let mut effects = self.state.request_stop();
        effects.merge(prepare_actor_abort(
            &self.cx_inner,
            self.task.as_deref(),
            "actor aborted",
        ));
        dispatch_actor_shutdown_wakes(effects, || self.state.close_sender(&self.sender));
    }
}

impl<A: Actor> std::future::Future for ActorJoinFuture<'_, A> {
    type Output = Result<A, JoinError>;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = &mut *self;
        if *this.terminal_state {
            return std::task::Poll::Ready(Err(JoinError::PolledAfterCompletion));
        }
        // A natively spawned actor publishes its final state before its task
        // retires. Wait for the retirement first, so a joiner never observes
        // the actor finished while the runtime still counts its task live.
        if this.task_exit.is_none()
            && let Some(task) = this.task.as_deref_mut()
        {
            match task.poll_join(cx) {
                std::task::Poll::Ready(exit) => *this.task_exit = Some(exit.err()),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }

        match Pin::new(&mut this.inner).poll(cx) {
            std::task::Poll::Ready(Ok(res)) => {
                *this.terminal_state = true;
                this.drop_abort_defused = true;
                std::task::Poll::Ready(res)
            }
            std::task::Poll::Ready(Err(crate::channel::oneshot::RecvError::Closed)) => {
                *this.terminal_state = true;
                this.drop_abort_defused = true;
                // A native actor task that ended without publishing (its
                // spawn was denied, or the runtime shut down) reports why.
                if let Some(Some(exit)) = this.task_exit.take() {
                    return std::task::Poll::Ready(Err(exit));
                }
                let reason = this.closed_reason();
                std::task::Poll::Ready(Err(JoinError::Cancelled(reason)))
            }
            std::task::Poll::Ready(Err(crate::channel::oneshot::RecvError::Cancelled)) => {
                unreachable!(
                    "RecvUninterruptibleFuture does not consult Cx cancellation and only resolves \
                     to Ok(value), Closed, or PolledAfterCompletion"
                );
            }
            std::task::Poll::Ready(Err(
                crate::channel::oneshot::RecvError::PolledAfterCompletion,
            )) => {
                unreachable!(
                    "ActorJoinFuture sets terminal_state before returning Ready, so a repoll \
                     fails closed before the inner oneshot future can be polled again"
                )
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<A: Actor> Drop for ActorJoinFuture<'_, A> {
    fn drop(&mut self) {
        if !*self.terminal_state && !self.drop_abort_defused {
            if self.inner.receiver_finished() {
                return;
            }
            self.abort();
        }
    }
}

/// Borrowing terminal observation shared by actors and GenServers.
///
/// Each waiter owns its retirement/result registrations. The producer's native
/// exit stays in the handle, and observing cancellation never requests abort.
pub(crate) struct RetainedJoinObservation<'a, T> {
    native: Option<crate::runtime::task_handle::JoinFuture<'a, ()>>,
    inner: Option<crate::channel::oneshot::RecvUninterruptibleFuture<'a, Result<T, JoinError>>>,
    cx_inner: std::sync::Weak<parking_lot::RwLock<CxInner>>,
    terminal_state: &'a mut bool,
    task_exit: &'a mut Option<Option<JoinError>>,
    cancellation: crate::channel::OwnedCancelRegistration,
    deadline: Option<Time>,
    timer: Option<Pin<Box<crate::time::Sleep>>>,
    finished: bool,
}

impl<'a, T> RetainedJoinObservation<'a, T> {
    pub(crate) fn new(
        cx: &'a Cx,
        receiver: &'a mut crate::channel::oneshot::Receiver<Result<T, JoinError>>,
        task: Option<&'a mut crate::runtime::TaskHandle<()>>,
        task_exit: &'a mut Option<Option<JoinError>>,
        terminal_state: &'a mut bool,
        cx_inner: std::sync::Weak<parking_lot::RwLock<CxInner>>,
    ) -> Self {
        let native = if task_exit.is_none() && !*terminal_state {
            task.map(|task| {
                let mut join = task.join(cx);
                join.defuse_drop_abort();
                join
            })
        } else {
            None
        };
        Self {
            native,
            inner: Some(receiver.recv_uninterruptible()),
            cx_inner,
            terminal_state,
            task_exit,
            cancellation: crate::channel::OwnedCancelRegistration::new(cx.clone()),
            deadline: None,
            timer: None,
            finished: false,
        }
    }

    fn poll_terminal(
        &mut self,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<T, JoinError>> {
        use crate::channel::oneshot::RecvError;
        use std::task::Poll;

        if *self.terminal_state {
            return Poll::Ready(Err(JoinError::PolledAfterCompletion));
        }
        if self.task_exit.is_none()
            && let Some(native) = self.native.as_mut()
        {
            match Pin::new(native).poll(task) {
                Poll::Ready(exit) => *self.task_exit = Some(exit.err()),
                Poll::Pending => return Poll::Pending,
            }
        }
        match Pin::new(self.inner.as_mut().expect("unfinished observation")).poll(task) {
            Poll::Ready(Ok(result)) => {
                *self.terminal_state = true;
                Poll::Ready(result)
            }
            Poll::Ready(Err(RecvError::Closed)) => {
                *self.terminal_state = true;
                if let Some(Some(exit)) = self.task_exit.take() {
                    return Poll::Ready(Err(exit));
                }
                let reason = self
                    .cx_inner
                    .upgrade()
                    .and_then(|inner| inner.read().cancel_reason.clone())
                    .unwrap_or_else(|| crate::types::CancelReason::user("join channel closed"));
                Poll::Ready(Err(JoinError::Cancelled(reason)))
            }
            Poll::Ready(Err(RecvError::Cancelled | RecvError::PolledAfterCompletion)) => {
                unreachable!("retained join guards an uninterruptible result receive")
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn checkpoint(&self) -> Option<crate::types::CancelReason> {
        let cx = self.cancellation.cx();
        cx.checkpoint().err().map(|error| {
            error
                .cancel_reason()
                .cloned()
                .or_else(|| cx.cancel_reason())
                .unwrap_or_else(|| crate::types::CancelReason::user("join observation cancelled"))
        })
    }

    fn poll_cancellation(
        &mut self,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<crate::types::CancelReason> {
        use std::task::Poll;

        self.cancellation.refresh(task.waker());
        if let Some(reason) = self.checkpoint() {
            return Poll::Ready(reason);
        }
        let cx = self.cancellation.cx();
        let deadline = cx.budget().deadline.filter(|deadline| *deadline > cx.now());
        if deadline != self.deadline {
            self.deadline = deadline;
            self.timer = deadline.map(|deadline| Box::pin(cx.sleep_until_on_clock(deadline)));
        }
        if self
            .timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll_deadline(task).is_ready())
        {
            self.timer = None;
            self.deadline = None;
            // Expiry only wakes the observer. Its checkpoint owns deadline
            // classification and masking; an expired masked timer is not rearmed.
            if let Some(reason) = self.checkpoint() {
                return Poll::Ready(reason);
            }
        }
        Poll::Pending
    }

    fn finish(
        &mut self,
        result: Result<Result<T, JoinError>, crate::types::CancelReason>,
    ) -> std::task::Poll<Result<Result<T, JoinError>, crate::types::CancelReason>> {
        self.finished = true;
        // Remove only this observation's waiters. Keep its final cancellation
        // Waker owner until future Drop, after the caller has received result.
        drop(self.native.take());
        drop(self.inner.take());
        self.timer = None;
        self.cancellation.clear();
        std::task::Poll::Ready(result)
    }
}

impl<T> Future for RetainedJoinObservation<'_, T> {
    type Output = Result<Result<T, JoinError>, crate::types::CancelReason>;

    fn poll(
        self: Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        use std::task::Poll;

        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Ok(Err(JoinError::PolledAfterCompletion)));
        }
        if let Poll::Ready(result) = this.poll_terminal(task) {
            return this.finish(Ok(result));
        }
        if let Poll::Ready(reason) = this.poll_cancellation(task) {
            // Registration/checkpoint callbacks may complete the producer.
            // An actually retired result still wins on this same poll.
            let result = match this.poll_terminal(task) {
                Poll::Ready(result) => Ok(result),
                Poll::Pending => Err(reason),
            };
            return this.finish(result);
        }
        Poll::Pending
    }
}

/// A lightweight, clonable reference to an actor's mailbox.
///
/// Use this to send messages to an actor from multiple locations without
/// needing to share the `ActorHandle`.
#[derive(Debug)]
pub struct ActorRef<M> {
    actor_id: ActorId,
    sender: mpsc::Sender<M>,
    state: Arc<ActorStateCell>,
}

// Manual Clone impl without requiring M: Clone, since all fields are
// independently clonable (ActorId is Copy, Sender<M> clones without M: Clone,
// and Arc is always Clone).
impl<M> Clone for ActorRef<M> {
    fn clone(&self) -> Self {
        Self {
            actor_id: self.actor_id,
            sender: self.sender.clone(),
            state: Arc::clone(&self.state),
        }
    }
}

impl<M: Send + 'static> ActorRef<M> {
    /// Snapshot the current actor generation and initialization phase.
    #[must_use]
    pub fn readiness(&self) -> ActorReadiness {
        self.state.readiness()
    }

    /// Observe completed initialization without owning or cancelling the actor.
    ///
    /// Cancellation, deadlines, shutdown, and readiness precedence follow
    /// [`ActorHandle::wait_ready`]. Dropping this wait does not stop the actor.
    ///
    /// # Errors
    /// Returns [`ActorReadyError::Stopped`] or [`ActorReadyError::Cancelled`].
    pub async fn wait_ready(&self, cx: &Cx) -> Result<ActorReadiness, ActorReadyError> {
        self.state.wait_ready(cx, None).await
    }

    /// Observe a ready generation strictly newer than one seen on this actor.
    ///
    /// Semantics, skipped generations, and cancellation are those of
    /// [`ActorHandle::wait_ready_after`]. This does not request a restart.
    ///
    /// # Errors
    /// Returns [`ActorReadyError::Stopped`] or [`ActorReadyError::Cancelled`].
    pub async fn wait_ready_after(
        &self,
        cx: &Cx,
        generation: u64,
    ) -> Result<ActorReadiness, ActorReadyError> {
        self.state.wait_ready(cx, Some(generation)).await
    }

    /// Send a message to the actor, waiting for mailbox capacity.
    ///
    /// If this future is dropped while it waits, the message is dropped with
    /// it; [`reserve`](Self::reserve) keeps the message until a slot is
    /// secured.
    pub async fn send(&self, cx: &Cx, msg: M) -> Outcome<(), SendError<M>> {
        match self.sender.send(cx, msg).await {
            Ok(()) => Outcome::ok(()),
            Err(e) => Outcome::err(e),
        }
    }

    /// Reserve a slot in the mailbox (two-phase send: reserve -> commit).
    #[must_use]
    pub fn reserve<'a>(&'a self, cx: &'a Cx) -> mpsc::Reserve<'a, M> {
        self.sender.reserve(cx)
    }

    /// Try to send a message without blocking.
    pub fn try_send(&self, msg: M) -> Result<(), SendError<M>> {
        self.sender.try_send(msg)
    }

    /// Returns true if the actor has stopped (mailbox closed).
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Returns true if the actor is still alive (not fully stopped).
    ///
    /// Note: This is best-effort. The definitive shutdown signal is `ActorHandle::join()`.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.state.load() != ActorState::Stopped
    }

    /// Returns the actor's unique identifier.
    #[must_use]
    pub const fn actor_id(&self) -> ActorId {
        self.actor_id
    }
}

// ============================================================================
// ActorContext: Actor-Specific Capability Extension
// ============================================================================

/// Configuration for actor mailbox.
#[derive(Debug, Clone, Copy)]
pub struct MailboxConfig {
    /// Maximum number of messages the mailbox can hold.
    pub capacity: usize,
    /// Reserved: no spawn API reads it; a full actor mailbox never evicts a message.
    pub backpressure: bool,
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_MAILBOX_CAPACITY,
            backpressure: true,
        }
    }
}

impl MailboxConfig {
    /// Create a mailbox config with the specified capacity.
    #[must_use]
    pub const fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            backpressure: true,
        }
    }
}

/// Messages that can be sent to a supervisor about child lifecycle events.
#[derive(Debug, Clone)]
pub enum SupervisorMessage {
    /// A supervised child actor has failed.
    ChildFailed {
        /// The ID of the failed child.
        child_id: ActorId,
        /// Description of the failure.
        reason: String,
    },
    /// A supervised child actor has stopped normally.
    ChildStopped {
        /// The ID of the stopped child.
        child_id: ActorId,
    },
}

/// Actor-specific capability context extending [`Cx`].
///
/// No spawn API hands one to an actor yet (handlers get `&Cx`). It offers:
/// - Self-reference for tell() patterns
/// - Child management for supervision
/// - Self-termination controls
/// - Parent reference for escalation
///
/// All [`Cx`] methods are available through [`std::ops::Deref`].
///
/// # Example
///
/// ```ignore
/// async fn handle(&mut self, ctx: &ActorContext<'_, MyMessage>, msg: MyMessage) {
///     // Access Cx methods directly
///     if ctx.is_cancel_requested() {
///         return;
///     }
///
///     // Use actor-specific capabilities
///     let my_id = ctx.self_actor_id();
///     ctx.trace("handling message");
/// }
/// ```
pub struct ActorContext<'a, M: Send + 'static> {
    /// Underlying capability context.
    cx: &'a Cx,
    /// Reference to this actor's mailbox sender.
    self_ref: ActorRef<M>,
    /// This actor's unique identifier.
    actor_id: ActorId,
    /// Parent supervisor reference (None for root actors).
    parent: Option<ActorRef<SupervisorMessage>>,
    /// IDs of children currently supervised by this actor.
    children: Vec<ActorId>,
    /// Whether this actor has been requested to stop.
    stopping: bool,
}

#[allow(clippy::elidable_lifetime_names)]
impl<'a, M: Send + 'static> ActorContext<'a, M> {
    /// Create a new actor context.
    ///
    /// This is typically called internally by the actor runtime.
    #[must_use]
    pub fn new(
        cx: &'a Cx,
        self_ref: ActorRef<M>,
        actor_id: ActorId,
        parent: Option<ActorRef<SupervisorMessage>>,
    ) -> Self {
        Self {
            cx,
            self_ref,
            actor_id,
            parent,
            children: Vec::new(),
            stopping: false,
        }
    }

    /// Returns this actor's unique identifier.
    ///
    /// Unlike `self_ref()`, this avoids cloning the actor reference and is
    /// useful for logging, debugging, or identity comparisons.
    #[must_use]
    pub const fn self_actor_id(&self) -> ActorId {
        self.actor_id
    }

    /// Returns the underlying actor ID (alias for `self_actor_id`).
    #[must_use]
    pub const fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    // ========================================================================
    // Child Management Methods
    // ========================================================================

    /// Register a child actor as supervised by this actor.
    ///
    /// The runtime does not call this; code that supervises children records them.
    pub fn register_child(&mut self, child_id: ActorId) {
        self.children.push(child_id);
    }

    /// Unregister a child actor (after it has stopped).
    ///
    /// Returns true if the child was found and removed.
    pub fn unregister_child(&mut self, child_id: ActorId) -> bool {
        if let Some(pos) = self.children.iter().position(|&id| id == child_id) {
            self.children.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns the list of currently supervised child actor IDs.
    #[must_use]
    pub fn children(&self) -> &[ActorId] {
        &self.children
    }

    /// Returns true if this actor has any supervised children.
    #[must_use]
    pub fn has_children(&self) -> bool {
        !self.children.is_empty()
    }

    /// Returns the number of supervised children.
    #[must_use]
    pub fn child_count(&self) -> usize {
        self.children.len()
    }

    // ========================================================================
    // Self-Termination Methods
    // ========================================================================

    /// Request this actor to stop gracefully.
    ///
    /// Sets the flag this context's `checkpoint`, `is_stopping` and `is_cancel_requested`
    /// report. No actor loop reads it: spawned actors get `&Cx`, not a context.
    pub fn stop_self(&mut self) {
        self.stopping = true;
    }

    /// Returns true if this actor has been requested to stop.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.stopping
    }

    // ========================================================================
    // Parent Interaction Methods
    // ========================================================================

    /// Returns a reference to the parent supervisor, if any.
    ///
    /// Root actors spawned without supervision return `None`.
    #[must_use]
    pub fn parent(&self) -> Option<&ActorRef<SupervisorMessage>> {
        self.parent.as_ref()
    }

    /// Returns true if this actor has a parent supervisor.
    #[must_use]
    pub fn has_parent(&self) -> bool {
        self.parent.is_some()
    }

    /// Escalate an error to the parent supervisor.
    ///
    /// Sends a `SupervisorMessage::ChildFailed` to the parent if one exists.
    /// Does nothing if this is a root actor.
    pub async fn escalate(&self, reason: String) {
        if let Some(parent) = &self.parent {
            let msg = SupervisorMessage::ChildFailed {
                child_id: self.actor_id,
                reason,
            };
            // Best-effort: ignore send failures (parent may have stopped)
            let _ = parent.send(self.cx, msg).await;
        }
    }

    // ========================================================================
    // Cx Delegation Methods
    // ========================================================================

    /// Check for cancellation and return early if requested.
    ///
    /// This is a convenience method that checks both actor stopping
    /// and Cx cancellation.
    #[allow(clippy::result_large_err)]
    pub fn checkpoint(&self) -> Result<(), crate::error::Error> {
        if self.stopping {
            let reason = crate::types::CancelReason::user("actor stopping")
                .with_region(self.cx.region_id())
                .with_task(self.cx.task_id());
            return Err(crate::error::Error::cancelled(&reason));
        }
        self.cx.checkpoint()
    }

    /// Returns true if cancellation has been requested.
    ///
    /// Checks both actor stopping flag and Cx cancellation.
    #[must_use]
    pub fn is_cancel_requested(&self) -> bool {
        self.stopping || self.cx.checkpoint().is_err()
    }

    /// Returns the current budget.
    #[must_use]
    pub fn budget(&self) -> crate::types::Budget {
        self.cx.budget()
    }

    /// Returns the deadline from the budget, if set.
    #[must_use]
    pub fn deadline(&self) -> Option<Time> {
        self.cx.budget().deadline
    }

    /// Emit a trace event.
    pub fn trace(&self, event: &str) {
        self.cx.trace(event);
    }

    /// Returns a clonable reference to this actor's mailbox.
    ///
    /// Use this to give other actors a way to send messages to this actor.
    /// The `ActorRef<M>` type is always Clone regardless of whether M is Clone.
    #[must_use]
    pub fn self_ref(&self) -> ActorRef<M> {
        self.self_ref.clone()
    }

    /// Returns a reference to the underlying Cx.
    #[must_use]
    pub const fn cx(&self) -> &Cx {
        self.cx
    }
}

impl<M: Send + 'static> std::ops::Deref for ActorContext<'_, M> {
    type Target = Cx;

    fn deref(&self) -> &Self::Target {
        self.cx
    }
}

impl<M: Send + 'static> std::fmt::Debug for ActorContext<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorContext")
            .field("actor_id", &self.actor_id)
            .field("children", &self.children.len())
            .field("stopping", &self.stopping)
            .field("has_parent", &self.parent.is_some())
            .finish()
    }
}

/// The default mailbox capacity for actors.
pub const DEFAULT_MAILBOX_CAPACITY: usize = 64;

struct OnStopMaskGuard(Arc<parking_lot::RwLock<CxInner>>);

impl Drop for OnStopMaskGuard {
    fn drop(&mut self) {
        let mut g = self.0.write();
        g.mask_depth = g.mask_depth.saturating_sub(1);
    }
}

async fn catch_graceful_drain_handler<A: Actor>(
    actor: &mut A,
    cx: &Cx,
    msg: A::Message,
) -> Result<(), crate::types::PanicPayload> {
    use crate::cx::scope::CatchUnwind;

    // The async wrapper is intentional: `Actor::handle` may panic either while
    // constructing its future or while that future is polled.
    CatchUnwind {
        inner: async { actor.handle(cx, msg).await },
    }
    .await
    .map_err(actor_panic_payload)
}

/// Internal: runs the actor message loop.
///
/// This function is the core of the actor runtime. It:
/// 1. Calls `on_start`
/// 2. Receives and handles messages until the mailbox is closed or cancelled
/// 3. Drains remaining buffered messages (no silent drops)
/// 4. Calls `on_stop`
/// 5. Returns the actor state
async fn run_actor_loop<A: Actor>(mut actor: A, cx: Cx, cell: &mut ActorCell<A::Message>) -> A {
    use crate::tracing_compat::debug;

    let initialization = ActorInitializationGuard {
        state: Arc::clone(&cell.state),
        generation: cell.state.begin_initialization(),
    };

    // Only transition to Running if stop() wasn't called before the actor started.
    // stop() sets Stopping before scheduling; we must honour that signal so the
    // poll_fn guard in the message loop can detect the pre-stop and break.
    // Use compare_and_swap to avoid TOCTOU race between load() and store().
    cell.state
        .compare_and_swap(ActorState::Created, ActorState::Running);

    // Phase 1: Initialization
    // We always run on_start, even if cancelled or pre-stopped, because
    // it serves as the actor's initial setup and matches the expectation
    // that lifecycle hooks are symmetrically executed.
    cx.trace("actor::on_start");
    actor.on_start(&cx).await;
    if !cx.is_cancel_requested() && cx.checkpoint().is_ok() {
        cell.state.mark_ready(initialization.generation);
    }

    // Phase 2: Message loop with fairness yielding
    // br-asupersync-foa8ir: Add periodic yielding to prevent mailbox starvation
    let mut messages_processed = 0u32;
    const YIELD_INTERVAL: u32 = 8; // Yield every 8 messages for fairness
    let mut pending_drain_message = None;
    let mut graceful_drain_panic = None;

    loop {
        // Check for cancellation
        if cx.checkpoint().is_err() {
            cx.trace("actor::cancel_requested");
            break;
        }

        // Once graceful stop is visible, move all remaining delivery into the
        // explicit drain phase. That phase preserves the first handler panic
        // while continuing to invoke the buffered FIFO tail.
        if cell.state.load() == ActorState::Stopping {
            cx.trace("actor::graceful_drain_requested");
            break;
        }

        let recv_result = std::future::poll_fn(|task_cx| {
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
            Ok(msg) => {
                // stop() can race with a ready receive after the loop-top state
                // check. Retain the value for the drain instead of invoking an
                // unprotected shutdown handler on the main-loop path.
                if cell.state.load() == ActorState::Stopping {
                    pending_drain_message = Some(msg);
                    cx.trace("actor::graceful_drain_requested");
                    break;
                }
                actor.handle(&cx, msg).await;

                // Yield periodically to maintain fairness with other tasks.
                // Merely checking the budget is not a scheduling point: a
                // continuously ready mailbox can otherwise monopolize its
                // worker indefinitely.
                messages_processed += 1;
                if messages_processed >= YIELD_INTERVAL {
                    messages_processed = 0;
                    cx.trace("actor::yield_after_ready_batch");
                    crate::runtime::yield_now().await;
                }
            }
            Err(crate::channel::mpsc::RecvError::Disconnected) => {
                // All senders dropped - graceful shutdown
                cx.trace("actor::mailbox_disconnected");
                break;
            }
            Err(crate::channel::mpsc::RecvError::Cancelled) => {
                // Cancellation requested
                cx.trace("actor::recv_cancelled");
                break;
            }
            Err(crate::channel::mpsc::RecvError::Empty) => {
                // Shouldn't happen with recv() (only try_recv), but handle gracefully
                break;
            }
        }
    }

    cell.state.store(ActorState::Stopping);

    let is_aborted = cx.checkpoint().is_err();

    // Phase 3: Drain remaining buffered messages.
    // Two-phase mailbox guarantee: no message silently dropped (unless aborted).
    // We seal the mailbox to prevent any new reservations or commits, then
    // process remaining messages if gracefully stopped. If aborted, we just
    // empty the mailbox to drop the messages.
    cell.close_mailbox();

    let discard_buffered_message = |msg| {
        if !discard_contained(msg) {
            cx.trace("actor::message_drop_panicked_on_abort");
        }
    };

    if is_aborted {
        if let Some(msg) = pending_drain_message {
            discard_buffered_message(msg);
        }
        while let Ok(msg) = cell.mailbox.try_recv() {
            discard_buffered_message(msg);
        }
    } else {
        let mut drained: u64 = 0;
        let mut drain_yield_counter = 0u32;
        loop {
            // An abort or region cancel that lands during the drain ends it
            // like one that landed before it: the buffered tail is dropped.
            if cx.checkpoint().is_err() {
                cx.trace("actor::drain_cancelled");
                if let Some(msg) = pending_drain_message.take() {
                    discard_buffered_message(msg);
                }
                while let Ok(msg) = cell.mailbox.try_recv() {
                    discard_buffered_message(msg);
                }
                break;
            }
            let msg = match pending_drain_message.take() {
                Some(msg) => msg,
                None => match cell.mailbox.try_recv() {
                    Ok(msg) => msg,
                    Err(_) => break,
                },
            };

            if let Err(payload) = catch_graceful_drain_handler(&mut actor, &cx, msg).await {
                cx.trace("actor::handler_panicked_during_drain");
                if graceful_drain_panic.is_none() {
                    graceful_drain_panic = Some(payload);
                }
            }
            drained += 1;

            // br-asupersync-foa8ir: Yield during drain to prevent starvation.
            drain_yield_counter += 1;
            if drain_yield_counter >= YIELD_INTERVAL {
                drain_yield_counter = 0;
                cx.trace("actor::yield_during_drain");
                crate::runtime::yield_now().await;
            }
        }
        if drained > 0 {
            debug!(drained = drained, "actor::mailbox_drained");
            cx.trace("actor::mailbox_drained");
        }
    }

    // Phase 4: Cleanup — mask cancellation so on_stop runs to completion.
    // Without masking, an aborted actor's on_stop could observe a stale
    // cancel_requested=true and bail early via cx.checkpoint().

    cx.trace("actor::on_stop");
    let inner = cx.inner.clone();
    {
        let mut guard = inner.write();
        // Enforce mask depth cap to prevent overflow and infinite recursion
        // This maintains INV-MASK-BOUNDED invariant in both debug and release builds
        assert!(
            guard.mask_depth < crate::types::task_context::MAX_MASK_DEPTH,
            "mask depth exceeded MAX_MASK_DEPTH ({}) in actor::on_stop: \
             this violates INV-MASK-BOUNDED and prevents cancellation from ever \
             being observed. Reduce nesting of masked sections.",
            crate::types::task_context::MAX_MASK_DEPTH
        );
        guard.mask_depth += 1;
    }
    let mask_guard = OnStopMaskGuard(inner);
    if let Some(drain_panic) = graceful_drain_panic {
        use crate::cx::scope::CatchUnwind;

        let cleanup = CatchUnwind {
            inner: async { actor.on_stop(&cx).await },
        }
        .await
        .map_err(actor_panic_payload);
        drop(mask_guard);
        if cleanup.is_err() {
            cx.trace("actor::on_stop_panicked_after_drain_panic");
        }
        std::panic::resume_unwind(Box::new(drain_panic.message().to_owned()));
    } else {
        actor.on_stop(&cx).await;
        drop(mask_guard);
    }

    actor
}

fn actor_cancel_join_error(cx: &Cx) -> JoinError {
    JoinError::Cancelled(
        cx.cancel_reason()
            .unwrap_or_else(|| crate::types::CancelReason::user("actor supervision cancelled")),
    )
}

fn supervised_restart_timestamp(cx: &Cx) -> u64 {
    cx.timer_driver().map_or_else(
        || crate::time::wall_now().as_nanos(),
        |td| td.now().as_nanos(),
    )
}

#[inline]
fn try_commit_supervised_restart(state: &ActorStateCell) -> bool {
    state.compare_and_swap(ActorState::Running, ActorState::Created)
}

/// Waits out a supervised restart backoff. Cancellation fails the wait; a
/// stop requested meanwhile ends it early (`Ok`), and the caller's restart
/// commit then sees `Stopping` and suppresses the restart.
async fn wait_supervised_restart_delay(
    cx: &Cx,
    state: &ActorStateCell,
    delay: Duration,
) -> Outcome<(), JoinError> {
    if cx.checkpoint().is_err() {
        return Outcome::err(actor_cancel_join_error(cx));
    }
    if delay.is_zero() {
        return Outcome::ok(());
    }

    let mut sleeper = cx.timer_driver().map_or_else(
        || crate::time::sleep(crate::time::wall_now(), delay),
        |driver| {
            let delay_nanos = u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX);
            let deadline = driver.now().saturating_add_nanos(delay_nanos);
            crate::time::Sleep::with_timer_driver(deadline, driver)
        },
    );
    std::future::poll_fn(|task_cx| {
        if cx.checkpoint().is_err() {
            return std::task::Poll::Ready(Outcome::err(actor_cancel_join_error(cx)));
        }
        // Register before checking, so a stop that lands in between wakes us.
        state.register_stop_waker(task_cx.waker());
        if state.load() == ActorState::Stopping {
            return std::task::Poll::Ready(Outcome::ok(()));
        }
        Pin::new(&mut sleeper)
            .poll(task_cx)
            .map(|()| Outcome::ok(()))
    })
    .await
}

fn join_result_to_task_outcome<A>(result: &Result<A, JoinError>) -> Outcome<(), ()> {
    match result {
        Ok(_) => Outcome::Ok(()),
        Err(JoinError::Cancelled(reason)) => Outcome::Cancelled(reason.clone()),
        Err(JoinError::Panicked(payload)) => Outcome::Panicked(payload.clone()),
        Err(JoinError::PolledAfterCompletion) => {
            // br-supervision-fix.1 — Return error instead of panicking to preserve
            // process isolation. PolledAfterCompletion indicates a runtime bug but
            // should not crash the supervision tree.
            Outcome::Err(())
        }
    }
}

// Extension for Scope to spawn actors
impl<P: crate::types::Policy> crate::cx::Scope<'_, P> {
    /// Spawns a new actor in this scope with the given mailbox capacity.
    ///
    /// The actor runs as a region-owned task. Messages are delivered through
    /// a bounded MPSC channel with two-phase send semantics.
    ///
    /// # Arguments
    ///
    /// * `state` - Runtime state for task creation
    /// * `cx` - Capability context
    /// * `actor` - The actor instance
    /// * `mailbox_capacity` - Bounded mailbox size
    ///
    /// # Panics
    ///
    /// Panics if `mailbox_capacity == 0`. Channel capacity must be non-zero.
    ///
    /// # Returns
    ///
    /// A tuple of `(ActorHandle, StoredTask)`. The `StoredTask` must be
    /// registered with the runtime via `state.store_spawned_task()`.
    pub fn spawn_actor<A: Actor>(
        &self,
        state: &mut crate::runtime::state::RuntimeState,
        cx: &Cx,
        actor: A,
        mailbox_capacity: usize,
    ) -> Result<(ActorHandle<A>, crate::runtime::stored_task::StoredTask), SpawnError> {
        use crate::channel::oneshot;
        use crate::cx::scope::CatchUnwind;
        use crate::runtime::stored_task::StoredTask;
        use crate::tracing_compat::{debug, debug_span};

        self.verify_spawn_access(state, cx)?;

        // Create the actor's mailbox
        let (msg_tx, msg_rx) = mpsc::channel::<A::Message>(mailbox_capacity);

        // Create oneshot for returning the actor state
        let (result_tx, result_rx) = oneshot::channel::<Result<A, JoinError>>();

        // Create task record
        let task_id = self.create_task_record(state)?;
        let actor_id = ActorId::from_task(task_id);
        let actor_state = Arc::new(ActorStateCell::new(ActorState::Created));
        let region_id = self.region_id();

        // Create child context
        let (_, child_cx) = self.build_child_task_cx(state, cx, task_id);

        // Link Cx to TaskRecord
        if let Some(record) = state.task_mut(task_id) {
            record.set_cx_inner(child_cx.inner.clone());
            record.set_cx(child_cx.clone());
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
        let state_for_task = Arc::clone(&actor_state);

        let mut cell = ActorCell {
            mailbox: msg_rx,
            state: Arc::clone(&actor_state),
        };

        // Create the actor loop future
        let wrapped = async move {
            spawn_effects.dispatch();
            let result = CatchUnwind {
                inner: Box::pin(async move {
                    {
                        let _span = debug_span!(
                            "actor_spawn",
                            task_id = ?task_id,
                            region_id = ?region_id,
                            mailbox_capacity = mailbox_capacity,
                        )
                        .entered();
                        debug!(
                            task_id = ?task_id,
                            region_id = ?region_id,
                            mailbox_capacity = mailbox_capacity,
                            "actor spawned"
                        );
                    }
                    run_actor_loop(actor, child_cx, &mut cell).await
                }),
            }
            .await;
            state_for_task.store(ActorState::Stopped);
            match result {
                Ok(actor_final) => {
                    let _ = result_tx.send_blocking(Ok(actor_final));
                    Outcome::Ok(())
                }
                Err(payload) => {
                    let panic_payload = actor_panic_payload(payload);
                    let _ =
                        result_tx.send_blocking(Err(JoinError::Panicked(panic_payload.clone())));
                    Outcome::Panicked(panic_payload)
                }
            }
        };

        let stored = StoredTask::new_with_id(wrapped, task_id);

        let handle = ActorHandle {
            actor_id,
            sender: msg_tx,
            state: actor_state,
            task_id,
            receiver: result_rx,
            inner: inner_weak,
            completed: false,
            task: None,
            task_exit: None,
        };

        Ok((handle, stored))
    }

    /// Spawns a supervised actor with explicit supervision semantics.
    ///
    /// Unlike `spawn_actor`, this method takes a factory closure that can
    /// produce new actor instances for restarts. The mailbox persists across
    /// restarts, so messages sent while a restartable failure is being handled
    /// are buffered for the next instance.
    ///
    /// Because [`Actor`] has no explicit error return channel, supervised
    /// crashes are treated as restartable failures when the strategy is
    /// [`crate::supervision::SupervisionStrategy::Restart`]. If supervision
    /// ultimately stops or escalates, the original panic payload is still
    /// surfaced as `JoinError::Panicked`.
    ///
    /// # Arguments
    ///
    /// * `state` - Runtime state for task creation
    /// * `cx` - Capability context
    /// * `factory` - Closure that creates actor instances (called on each restart)
    /// * `strategy` - Supervision strategy (Stop, Restart, Escalate)
    /// * `mailbox_capacity` - Bounded mailbox size
    ///
    /// # Panics
    ///
    /// Panics if `mailbox_capacity == 0`. Channel capacity must be non-zero.
    pub fn spawn_supervised_actor<A, F>(
        &self,
        state: &mut crate::runtime::state::RuntimeState,
        cx: &Cx,
        mut factory: F,
        strategy: crate::supervision::SupervisionStrategy,
        mailbox_capacity: usize,
    ) -> Result<(ActorHandle<A>, crate::runtime::stored_task::StoredTask), SpawnError>
    where
        A: Actor,
        F: FnMut() -> A + Send + 'static,
    {
        use crate::channel::oneshot;
        use crate::runtime::stored_task::StoredTask;
        use crate::supervision::Supervisor;
        use crate::tracing_compat::{debug, debug_span};

        self.verify_spawn_access(state, cx)?;

        let (msg_tx, msg_rx) = mpsc::channel::<A::Message>(mailbox_capacity);
        let (result_tx, result_rx) = oneshot::channel::<Result<A, JoinError>>();
        let task_id = self.create_task_record(state)?;
        let actor_id = ActorId::from_task(task_id);
        let actor_state = Arc::new(ActorStateCell::new(ActorState::Created));
        let region_id = self.region_id();

        let (_, child_cx) = self.build_child_task_cx(state, cx, task_id);

        if let Some(record) = state.task_mut(task_id) {
            record.set_cx_inner(child_cx.inner.clone());
            record.set_cx(child_cx.clone());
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
        let state_for_task = Arc::clone(&actor_state);

        let mut cell = ActorCell {
            mailbox: msg_rx,
            state: Arc::clone(&actor_state),
        };

        let wrapped = async move {
            spawn_effects.dispatch();
            let result = match (crate::cx::scope::CatchUnwind {
                inner: Box::pin(async move {
                    {
                        let _span = debug_span!(
                            "supervised_actor_spawn",
                            task_id = ?task_id,
                            region_id = ?region_id,
                            mailbox_capacity = mailbox_capacity,
                        )
                        .entered();
                        debug!(
                            task_id = ?task_id,
                            region_id = ?region_id,
                            "supervised actor spawned"
                        );
                    }
                    let actor = factory();
                    run_supervised_loop(
                        actor,
                        &mut factory,
                        child_cx,
                        &mut cell,
                        Supervisor::new(strategy)
                            .with_max_evidence_entries(Supervisor::DEFAULT_ACTOR_EVIDENCE_CAPACITY),
                        task_id,
                        region_id,
                    )
                    .await
                }),
            })
            .await
            {
                Ok(result) => result,
                Err(payload) => Err(panicked_join_error(payload)),
            };
            state_for_task.store(ActorState::Stopped);
            let outcome = join_result_to_task_outcome(&result).map_err(|_| ());
            let _ = result_tx.send_blocking(result);
            outcome
        };

        let stored = StoredTask::new_with_id(wrapped, task_id);

        let handle = ActorHandle {
            actor_id,
            sender: msg_tx,
            state: actor_state,
            task_id,
            receiver: result_rx,
            inner: inner_weak,
            completed: false,
            task: None,
            task_exit: None,
        };

        Ok((handle, stored))
    }
}

impl Cx {
    /// Spawns an actor as a task in this context's region, on the native
    /// runtime or the lab runtime alike.
    ///
    /// The actor runs the same lifecycle as one spawned with
    /// [`Scope::spawn_actor`](crate::cx::Scope::spawn_actor):
    /// [`Actor::on_start`], then messages from a bounded mailbox of
    /// `mailbox_capacity`, then [`Actor::on_stop`]. The region's close
    /// cancels the actor.
    ///
    /// The runtime admits the task after this returns, as for [`Cx::spawn`]:
    /// until then the handle's [`task_id`](ActorHandle::task_id) is the
    /// provisional spawn id. [`actor_id`](ActorHandle::actor_id) is fixed
    /// here and derives from that provisional id. A denied spawn joins as
    /// [`JoinError::Cancelled`]. A panic in the actor is the task's outcome
    /// and joins as [`JoinError::Panicked`].
    ///
    /// # Panics
    ///
    /// Panics if `mailbox_capacity == 0`. Channel capacity must be non-zero.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] when this context is not
    /// attached to a running runtime or may not spawn.
    pub fn spawn_actor<A: Actor>(
        &self,
        actor: A,
        mailbox_capacity: usize,
    ) -> Result<ActorHandle<A>, SpawnError> {
        self.spawn_actor_task(mailbox_capacity, move |child_cx, mut cell| async move {
            let result = crate::cx::scope::CatchUnwind {
                inner: Box::pin(run_actor_loop(actor, child_cx, &mut cell)),
            }
            .await;
            result.map_err(panicked_join_error)
        })
    }

    /// Spawns a supervised actor as a task in this context's region, on the
    /// native runtime or the lab runtime alike.
    ///
    /// Supervision is the same as for
    /// [`Scope::spawn_supervised_actor`](crate::cx::Scope::spawn_supervised_actor):
    /// `factory` builds the first actor and every restart, the mailbox
    /// persists across restarts, and `strategy` decides what a crash does.
    /// When supervision stops or escalates, the crash is the task's outcome
    /// and joins as [`JoinError::Panicked`]. Admission is as for
    /// [`Cx::spawn_actor`].
    ///
    /// # Panics
    ///
    /// Panics if `mailbox_capacity == 0`. Channel capacity must be non-zero.
    ///
    /// # Errors
    ///
    /// Returns [`SpawnError::RuntimeUnavailable`] when this context is not
    /// attached to a running runtime or may not spawn.
    pub fn spawn_supervised_actor<A, F>(
        &self,
        mut factory: F,
        strategy: crate::supervision::SupervisionStrategy,
        mailbox_capacity: usize,
    ) -> Result<ActorHandle<A>, SpawnError>
    where
        A: Actor,
        F: FnMut() -> A + Send + 'static,
    {
        self.spawn_actor_task(mailbox_capacity, move |child_cx, mut cell| async move {
            let (task_id, region_id) = (child_cx.task_id(), child_cx.region_id());
            let result = crate::cx::scope::CatchUnwind {
                inner: Box::pin(async move {
                    let actor = factory();
                    run_supervised_loop(
                        actor,
                        &mut factory,
                        child_cx,
                        &mut cell,
                        crate::supervision::Supervisor::new(strategy).with_max_evidence_entries(
                            crate::supervision::Supervisor::DEFAULT_ACTOR_EVIDENCE_CAPACITY,
                        ),
                        task_id,
                        region_id,
                    )
                    .await
                }),
            }
            .await;
            result.unwrap_or_else(|payload| Err(panicked_join_error(payload)))
        })
    }

    /// Spawns the task behind [`Self::spawn_actor`] and
    /// [`Self::spawn_supervised_actor`]. `run` drives the actor over its
    /// mailbox and returns the join result, which is published without
    /// consulting the actor's Cx: aborting the actor cancels that context
    /// before the final state is returned.
    fn spawn_actor_task<A, R, Fut>(
        &self,
        mailbox_capacity: usize,
        run: R,
    ) -> Result<ActorHandle<A>, SpawnError>
    where
        A: Actor,
        R: FnOnce(Cx, ActorCell<A::Message>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<A, JoinError>> + Send + 'static,
    {
        self.preflight_spawn()?;

        let (msg_tx, msg_rx) = mpsc::channel::<A::Message>(mailbox_capacity);
        let (result_tx, result_rx) = crate::channel::oneshot::channel::<Result<A, JoinError>>();
        let actor_state = Arc::new(ActorStateCell::new(ActorState::Created));
        let cell = ActorCell {
            mailbox: msg_rx,
            state: Arc::clone(&actor_state),
        };
        let state_for_task = Arc::clone(&actor_state);

        let task = self.spawn(move |child_cx| async move {
            let result = run(child_cx, cell).await;
            state_for_task.store(ActorState::Stopped);
            let panic = match &result {
                Err(JoinError::Panicked(payload)) => Some(payload.message().to_owned()),
                _ => None,
            };
            let _ = result_tx.send_blocking(result);
            // Re-raise a crash, so the runtime records the task as panicked:
            // its monitors see a panic and its links propagate it.
            if let Some(message) = panic {
                std::panic::resume_unwind(Box::new(message));
            }
        })?;

        let task_id = task.task_id();
        Ok(ActorHandle {
            actor_id: ActorId::from_task(task_id),
            sender: msg_tx,
            state: actor_state,
            task_id,
            receiver: result_rx,
            inner: std::sync::Weak::new(),
            completed: false,
            task: Some(task),
            task_exit: None,
        })
    }
}

/// Retain only the closed diagnostic before any callback, await, or policy
/// decision. An opaque panic payload can panic again when it is dropped.
fn actor_panic_payload(payload: Box<dyn std::any::Any + Send>) -> crate::types::PanicPayload {
    let message = crate::cx::scope::payload_to_string(&payload);
    std::mem::forget(payload);
    crate::types::PanicPayload::new(message)
}

/// The join error for an actor whose run panicked.
fn panicked_join_error(payload: Box<dyn std::any::Any + Send>) -> JoinError {
    JoinError::Panicked(actor_panic_payload(payload))
}

/// Outcome of a supervised actor run.
#[derive(Debug)]
pub enum SupervisedOutcome {
    /// Actor stopped normally (no failure).
    Stopped,
    /// Actor stopped after restart budget exhaustion.
    RestartBudgetExhausted {
        /// Total restarts before budget was exhausted.
        total_restarts: u32,
    },
    /// Failure was escalated to parent region.
    Escalated,
}

/// Internal: runs a supervised actor loop with restart support.
///
/// The mailbox receiver is shared across restarts — messages sent while the
/// actor is restarting are buffered and processed by the new instance.
async fn run_supervised_loop<A, F>(
    initial_actor: A,
    factory: &mut F,
    cx: Cx,
    cell: &mut ActorCell<A::Message>,
    mut supervisor: crate::supervision::Supervisor,
    task_id: TaskId,
    region_id: RegionId,
) -> Result<A, JoinError>
where
    A: Actor,
    F: FnMut() -> A,
{
    use crate::cx::scope::CatchUnwind;
    use crate::supervision::SupervisionDecision;
    use crate::types::Outcome;

    let mut current_actor = initial_actor;

    loop {
        // Run the actor until it finishes (normally or via panic)
        let result = CatchUnwind {
            inner: Box::pin(run_actor_loop(current_actor, cx.clone(), cell)),
        }
        .await;

        match result {
            Ok(actor_final) => {
                // Actor completed normally — no supervision needed
                return Ok(actor_final);
            }
            Err(payload) => {
                let panic_payload = actor_panic_payload(payload);
                cx.trace("supervised_actor::failure");

                // Explicit shutdown wins over restart policy. If the owner has
                // already requested stop/abort, a panic during mailbox drain or
                // on_stop is terminal and must not resurrect the actor.
                if cell.state.load() == ActorState::Stopping || cx.checkpoint().is_err() {
                    cx.trace("supervised_actor::shutdown_panic");
                    return Err(JoinError::Panicked(panic_payload));
                }

                // Actors do not have a typed `Err` path. A crash is therefore
                // the only recoverable failure signal available to the actor
                // supervision layer, so present it to the generic supervisor as
                // a restartable failure while preserving the original payload to
                // surface if supervision ultimately stops or escalates.
                let outcome = Outcome::Err(());
                let now = supervised_restart_timestamp(&cx);
                let decision = supervisor.on_failure(task_id, region_id, None, &outcome, now);

                match decision {
                    SupervisionDecision::Restart { delay, .. } => {
                        cx.trace("supervised_actor::restart");

                        // Graceful shutdown may arrive after the crash but
                        // before the delayed restart starts running. That stop
                        // must suppress the restart rather than instantiate a
                        // fresh actor during shutdown.
                        if cell.state.load() == ActorState::Stopping {
                            cx.trace("supervised_actor::restart_suppressed");
                            return Err(JoinError::Panicked(panic_payload));
                        }

                        // Apply backoff delay if the supervisor computed one.
                        if let Some(backoff) = delay {
                            match wait_supervised_restart_delay(&cx, &cell.state, backoff).await {
                                Outcome::Ok(()) => {}
                                Outcome::Err(err) => return Err(err),
                                Outcome::Cancelled(_) => return Err(actor_cancel_join_error(&cx)),
                                Outcome::Panicked(payload) => {
                                    return Err(JoinError::Panicked(payload));
                                }
                            }
                        }

                        if cx.checkpoint().is_err() {
                            cx.trace("supervised_actor::restart_suppressed");
                            return Err(JoinError::Panicked(panic_payload));
                        }

                        // Commit the restart only while the actor is still
                        // Running. A concurrent stop transitions it to
                        // Stopping; the conditional swap must preserve that
                        // shutdown request instead of resurrecting the actor.
                        if !try_commit_supervised_restart(&cell.state) {
                            cx.trace("supervised_actor::restart_suppressed");
                            return Err(JoinError::Panicked(panic_payload));
                        }
                        current_actor = factory();
                    }
                    SupervisionDecision::Stop { .. } => {
                        cx.trace("supervised_actor::stopped");
                        return Err(JoinError::Panicked(panic_payload));
                    }
                    SupervisionDecision::Escalate { .. } => {
                        cx.trace("supervised_actor::escalated");
                        return Err(JoinError::Panicked(panic_payload));
                    }
                }
            }
        }
    }
}


// ============================================================================
// Managed actors: one owned region per restart generation
// ============================================================================

/// Explicit mailbox and lifecycle limits for [`Cx::spawn_managed_actor`].
#[derive(Debug, Clone)]
pub struct ManagedActorConfig {
    /// The stable bounded mailbox shared by successive actor instances.
    pub mailbox_capacity: usize,
    /// Existing restart intensity, backoff, escalation and storm policy.
    /// There is one child, so sibling restart strategies select only that actor.
    pub supervision: crate::supervision::SupervisionConfig,
    /// Generation drain budget; this does not force-drop arbitrary futures.
    pub shutdown_budget: crate::types::Budget,
    /// Optional controller-region budget, met with the parent's envelope.
    pub budget: Option<crate::types::Budget>,
}

impl ManagedActorConfig {
    /// Select a mailbox, restart policy and explicit generation cleanup budget.
    #[must_use]
    pub fn new(
        mailbox_capacity: usize,
        supervision: crate::supervision::SupervisionConfig,
        shutdown_budget: crate::types::Budget,
    ) -> Self {
        Self {
            mailbox_capacity,
            supervision,
            shutdown_budget,
            budget: None,
        }
    }

    /// Tighten the managed supervisor's region budget.
    #[must_use]
    pub const fn with_budget(mut self, budget: crate::types::Budget) -> Self {
        self.budget = Some(budget);
        self
    }
}

/// Immediate refusal before a managed actor controller is submitted.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManagedActorSpawnError {
    /// A stable mailbox must contain at least one slot.
    InvalidMailboxCapacity,
    /// The existing managed supervisor rejected its configuration.
    Configuration(crate::supervision::ManagedSupervisorBindError),
    /// The caller could not submit the actual controller task.
    Spawn(SpawnError),
}

impl std::fmt::Display for ManagedActorSpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMailboxCapacity => f.write_str("managed actor mailbox capacity is zero"),
            Self::Configuration(error) => write!(f, "managed actor configuration: {error:?}"),
            Self::Spawn(error) => write!(f, "managed actor controller submission: {error:?}"),
        }
    }
}

impl std::error::Error for ManagedActorSpawnError {}

/// Actor state and independent controller/region outcomes after terminal join.
///
/// A returned actor is not evidence of successful cleanup. Inspect the managed
/// report's child task, generation-region and cleanup outcomes, as well as
/// `task_outcome`. A failed close never establishes quiescence.
#[derive(Debug)]
#[must_use = "inspect actor, supervisor and controller outcomes separately"]
pub struct ManagedActorReport<A: Actor> {
    /// Latest actor-loop result. None means no actor instance completed a run.
    /// A factory panic is retained as Panicked, even if stop suppresses a later
    /// generation before its factory is invoked.
    pub actor: Option<Result<A, JoinError>>,
    /// Full bounded managed report, including actual generation identities.
    pub supervision: crate::supervision::ManagedSupervisorReport<()>,
    /// The controller task's own terminal classification and retirement.
    pub task_outcome: Result<(), JoinError>,
}

struct ManagedActorShared<A: Actor> {
    sender: mpsc::Sender<A::Message>,
    state: Arc<ActorStateCell>,
    latest: parking_lot::Mutex<Option<Result<A, JoinError>>>,
    active: crate::sync::atomic::AtomicBool,
    stop_requested: crate::sync::atomic::AtomicBool,
}

impl<A: Actor> ManagedActorShared<A> {
    fn wake_controller(&self) {
        let waiter = self.state.stop_waker.lock().take();
        CancelWakeEffects::new(waiter.into_iter().collect()).dispatch();
    }

    fn stop_needs_controller_cancel(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
            && !self.active.load(Ordering::Acquire)
            && !self.latest.lock().as_ref().is_some_and(Result::is_ok)
    }

    fn publish(&self, result: Result<A, JoinError>) {
        let previous = self.latest.lock().replace(result);
        // An actor or user capture must never be destroyed under the slot lock.
        drop(previous);
    }
}

struct ManagedActorSlot<A: Actor, F> {
    factory: Option<F>,
    cell: Option<ActorCell<A::Message>>,
    generation: Option<crate::supervision::ManagedGeneration>,
    retired: bool,
}

struct ManagedActorOwner<A: Actor, F> {
    shared: Arc<ManagedActorShared<A>>,
    slot: parking_lot::Mutex<ManagedActorSlot<A, F>>,
}

impl<A: Actor, F> ManagedActorOwner<A, F> {
    fn retire(&self) {
        let (cell, factory) = {
            let mut slot = self.slot.lock();
            slot.retired = true;
            (slot.cell.take(), slot.factory.take())
        };
        let effects = self.shared.state.request_stop();
        contain_disposal(|| {
            dispatch_actor_shutdown_wakes(effects, || {
                self.shared.state.close_sender(&self.shared.sender);
            });
        });
        self.shared.state.store(ActorState::Stopped);
        self.shared.state.notify_readiness();
        contain_disposal(|| drop(cell));
        // The managed retired-hook boundary classifies a factory-drop panic.
        // Drop's fallback below contains it when no controller can report it.
        drop(factory);
    }

    fn begin(
        self: &Arc<Self>,
        cx: &Cx,
        generation: crate::supervision::ManagedGeneration,
    ) -> Result<ManagedActorGeneration<A, F>, crate::types::PanicPayload> {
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
                    "invalid or overlapping managed actor generation",
                ));
            }
            slot.generation = Some(generation);
            self.shared.active.store(true, Ordering::Release);
            (slot.factory.take(), slot.cell.take())
        };
        Ok(ManagedActorGeneration {
            owner: Arc::clone(self),
            factory,
            cell,
        })
    }
}

// Returning the receiver is synchronous ownership bookkeeping. The existing
// managed controller still joins the actual task and closes its whole region
// before it may invoke the next factory.
struct ManagedActorGeneration<A: Actor, F> {
    owner: Arc<ManagedActorOwner<A, F>>,
    factory: Option<F>,
    cell: Option<ActorCell<A::Message>>,
}

impl<A: Actor, F> Drop for ManagedActorGeneration<A, F> {
    fn drop(&mut self) {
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
        self.owner.shared.wake_controller();
        if retired {
            contain_disposal(|| drop(self.cell.take()));
            contain_disposal(|| drop(self.factory.take()));
        }
    }
}

struct ManagedActorFactory<A: Actor, F>(Arc<ManagedActorOwner<A, F>>);

impl<A: Actor, F> Drop for ManagedActorFactory<A, F> {
    fn drop(&mut self) {
        // Also closes admission if controller submission is denied or its
        // future is abandoned before the managed retirement hook can run.
        contain_disposal(|| self.0.retire());
    }
}

impl<A, F> crate::supervision::ManagedChildFactory<()> for ManagedActorFactory<A, F>
where
    A: Actor,
    F: FnMut() -> A + Send + 'static,
{
    fn start(
        &self,
        cx: Cx,
        generation: crate::supervision::ManagedGeneration,
    ) -> crate::supervision::ManagedChildFuture<()> {
        let owner = Arc::clone(&self.0);
        Box::pin(async move {
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(
                    cx.cancel_reason()
                        .unwrap_or_else(crate::types::CancelReason::shutdown),
                );
            }
            if matches!(owner.shared.state.load(), ActorState::Stopping | ActorState::Stopped) {
                return Outcome::Cancelled(crate::types::CancelReason::user(
                    "managed actor stopped before generation",
                ));
            }
            let mut generation = match owner.begin(&cx, generation) {
                Ok(generation) => generation,
                Err(panic) => return Outcome::Panicked(panic),
            };
            owner
                .shared
                .state
                .compare_and_swap(ActorState::Running, ActorState::Created);
            // A stop racing admission must not revive the mailbox or invoke
            // another factory after the stop was observed.
            if matches!(owner.shared.state.load(), ActorState::Stopping | ActorState::Stopped) {
                return Outcome::Cancelled(crate::types::CancelReason::user(
                    "managed actor stopped before generation",
                ));
            }
            let result = crate::cx::scope::CatchUnwind {
                inner: async {
                    let actor = generation.factory.as_mut().expect("generation owns factory")();
                    run_actor_loop(
                        actor,
                        cx,
                        generation.cell.as_mut().expect("generation owns mailbox"),
                    )
                    .await
                },
            }
            .await;
            match result {
                Ok(actor) => {
                    owner.shared.publish(Ok(actor));
                    Outcome::Ok(())
                }
                Err(payload) => {
                    let panic = actor_panic_payload(payload);
                    owner
                        .shared
                        .publish(Err(JoinError::Panicked(panic.clone())));
                    Outcome::Panicked(panic)
                }
            }
        })
    }

    fn retired(&self) {
        self.0.retire();
    }
}

struct ManagedActorStopRegistration(Arc<ActorStateCell>);

impl Drop for ManagedActorStopRegistration {
    fn drop(&mut self) {
        let waiter = self.0.stop_waker.lock().take();
        CancelWakeEffects::new(waiter.into_iter().collect()).retire_without_dispatch();
    }
}

/// Owns a stable actor mailbox and an executing managed supervisor.
///
/// Each actor instance has its own task and descendant region. A replacement
/// starts only after the previous task, descendants and finalizers retire.
/// The mailbox survives a restart, but the message whose handler panicked has
/// been consumed and is never replayed.
///
/// Dropping this owner requests controller cancellation; it cannot synchronously
/// prove subtree quiescence. Retain it and join for the full cleanup report.
/// Dropping a borrowing join leaves the owner and its report resumable.
#[must_use = "stop or abort the actor, then join its managed lifecycle"]
pub struct ManagedActorHandle<A: Actor> {
    actor_id: ActorId,
    task: crate::runtime::TaskHandle<()>,
    shared: Arc<ManagedActorShared<A>>,
    report: Arc<parking_lot::Mutex<Option<crate::supervision::ManagedSupervisorReport<()>>>>,
    completed: bool,
}

impl<A: Actor> std::fmt::Debug for ManagedActorHandle<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedActorHandle")
            .field("actor_id", &self.actor_id)
            .field("controller", &self.task.task_id())
            .field("readiness", &self.shared.state.readiness())
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl<A: Actor> ManagedActorHandle<A> {
    /// Stable mailbox reference. Its actor identity names this service's
    /// controller; the report records the real task ID of each actor generation.
    #[must_use]
    pub fn sender(&self) -> ActorRef<A::Message> {
        ActorRef {
            actor_id: self.actor_id,
            sender: self.shared.sender.clone(),
            state: Arc::clone(&self.shared.state),
        }
    }

    /// The controller's canonical task ID after admission.
    #[must_use]
    pub fn task_id(&self) -> TaskId {
        self.task.task_id()
    }

    /// Latest initialization snapshot; readiness is not a quiescence receipt.
    #[must_use]
    pub fn readiness(&self) -> ActorReadiness {
        self.shared.state.readiness()
    }

    /// Gracefully finish the active instance and its accepted mailbox tail.
    ///
    /// During a gap or restart backoff, wake the controller and suppress another
    /// factory. Once the actor returns, the managed owner cancels/drains its
    /// descendants and runs finalizers before reporting or replacing it.
    pub fn stop(&self) {
        self.shared.stop_requested.store(true, Ordering::Release);
        let effects = self.shared.state.request_stop();
        dispatch_actor_shutdown_wakes(effects, || {
            self.shared.state.close_sender(&self.shared.sender);
        });
    }

    /// Cancel the controller and its complete actor subtree, sealing admission.
    /// Pending protocol cleanup remains owned until the actual managed drain.
    pub fn abort(&self) {
        self.shared.stop_requested.store(true, Ordering::Release);
        let mut effects = self.shared.state.request_stop();
        effects.merge(prepare_actor_abort(
            &std::sync::Weak::new(),
            Some(&self.task),
            "managed actor aborted",
        ));
        dispatch_actor_shutdown_wakes(effects, || {
            self.shared.state.close_sender(&self.shared.sender);
        });
    }

    /// Whether the controller has retired; inspect join for cleanup success.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.completed || self.task.is_finished()
    }

    /// Await controller retirement and return all independent lifecycle outcomes.
    ///
    /// The supplied context does not cancel this wait. Dropping the borrowing
    /// future removes its task waiter without aborting the controller; a later
    /// join returns the same owned report. Use `abort` for explicit shutdown.
    pub async fn join(&mut self, cx: &Cx) -> Result<ManagedActorReport<A>, JoinError> {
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
            let actor = self.shared.latest.lock().take();
            return Ok(ManagedActorReport {
                actor,
                supervision,
                task_outcome,
            });
        }
        Err(task_outcome.err().unwrap_or_else(|| {
            JoinError::Panicked(crate::types::PanicPayload::new(
                "managed actor controller omitted its report",
            ))
        }))
    }
}

impl<A: Actor> Drop for ManagedActorHandle<A> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Cx {
    /// Spawn an actor with a separate owned region for every restart generation.
    ///
    /// This is additive to `spawn_supervised_actor`, whose instances share one
    /// task context. Here the existing managed supervisor exclusively owns
    /// restart/backoff, generation cancellation, descendant drain, finalizers,
    /// cleanup refusal and escalation. The factory and actor need Send, not Sync.
    /// The stable bounded mailbox retains the unprocessed tail across a crash.
    ///
    /// A successful or cancelled actor instance stops; a panic is restartable
    /// under `config.supervision`. Failed generation cleanup always forbids a
    /// replacement, independently of restart-budget policy. Factories are never
    /// called on the submitting task's stack. Admission is not readiness: use the
    /// returned sender's `wait_ready` or `wait_ready_after`.
    ///
    /// ```ignore
    /// let config = ManagedActorConfig::new(
    ///     32, SupervisionConfig::default(), Budget::MINIMAL,
    /// );
    /// let mut actor = cx.spawn_managed_actor(Counter::new, config)?;
    /// let sender = actor.sender();
    /// sender.wait_ready(&cx).await?;
    /// sender.send(&cx, 5).await?;
    /// actor.stop();
    /// let report = actor.join(&cx).await?;
    /// // Inspect report.supervision and report.task_outcome before using actor state.
    /// ```
    ///
    /// # Errors
    ///
    /// Zero mailbox capacity, invalid managed configuration, or immediate task
    /// submission refusal are returned before any actor factory is invoked.
    /// Later admission and cleanup failures are retained in the join report.
    pub fn spawn_managed_actor<A, F>(
        &self,
        factory: F,
        config: ManagedActorConfig,
    ) -> Result<ManagedActorHandle<A>, ManagedActorSpawnError>
    where
        A: Actor,
        F: FnMut() -> A + Send + 'static,
    {
        use crate::supervision::{
            ChildSpec, ManagedChildBinding, ManagedRestartMode, ManagedSupervisorBindError,
            SupervisorBuilder,
        };

        // The private legacy topology slot must never invent a successful task.
        fn managed_only(
            _scope: &crate::cx::Scope<'static, crate::types::policy::FailFast>,
            _state: &mut crate::runtime::state::RuntimeState,
            _cx: &Cx,
        ) -> Result<TaskId, SpawnError> {
            Err(SpawnError::RuntimeUnavailable)
        }

        if config.mailbox_capacity == 0 {
            return Err(ManagedActorSpawnError::InvalidMailboxCapacity);
        }

        let mut builder = SupervisorBuilder::new("managed_actor")
            .with_restart_policy(config.supervision.restart_policy)
            .child(
                ChildSpec::new("actor", managed_only)
                    .with_shutdown_budget(config.shutdown_budget),
            );
        if let Some(budget) = config.budget {
            builder = builder.with_budget(budget);
        }
        let compiled = builder.compile().map_err(|error| {
            ManagedActorSpawnError::Configuration(ManagedSupervisorBindError::Topology(error))
        })?;
        let (sender, mailbox) = mpsc::channel(config.mailbox_capacity);
        let state = Arc::new(ActorStateCell::new(ActorState::Created));
        let shared = Arc::new(ManagedActorShared {
            sender,
            state: Arc::clone(&state),
            latest: parking_lot::Mutex::new(None),
            active: crate::sync::atomic::AtomicBool::new(false),
            stop_requested: crate::sync::atomic::AtomicBool::new(false),
        });
        let owner = Arc::new(ManagedActorOwner {
            shared: Arc::clone(&shared),
            slot: parking_lot::Mutex::new(ManagedActorSlot {
                factory: Some(factory),
                cell: Some(ActorCell { mailbox, state }),
                generation: None,
                retired: false,
            }),
        });
        let managed = compiled
            .bind_managed(
                vec![ManagedChildBinding::new(
                    "actor",
                    ManagedRestartMode::Transient,
                    ManagedActorFactory(owner),
                )],
                config.supervision,
            )
            .map_err(ManagedActorSpawnError::Configuration)?;
        // Last, so that a wrong configuration is named wherever it is submitted.
        self.preflight_spawn()
            .map_err(ManagedActorSpawnError::Spawn)?;
        let report = Arc::new(parking_lot::Mutex::new(None));
        let report_for_task = Arc::clone(&report);
        let shared_for_task = Arc::clone(&shared);
        let task = self
            .spawn(move |cx| async move {
                let _registration =
                    ManagedActorStopRegistration(Arc::clone(&shared_for_task.state));
                let mut run: Pin<
                    Box<
                        dyn Future<Output = crate::supervision::ManagedSupervisorReport<()>>
                            + Send
                            + '_,
                    >,
                > = Box::pin(managed.run(&cx));
                let completed = std::future::poll_fn(|task| {
                    shared_for_task.state.register_stop_waker(task.waker());
                    if shared_for_task.stop_needs_controller_cancel()
                        && !cx.is_cancel_requested()
                    {
                        cx.cancel_with_reason(crate::types::CancelReason::user(
                            "managed actor stopped between generations",
                        ));
                    }
                    run.as_mut().poll(task)
                })
                .await;
                *report_for_task.lock() = Some(completed);
            })
            .map_err(ManagedActorSpawnError::Spawn)?;
        Ok(ManagedActorHandle {
            actor_id: ActorId::from_task(task.task_id()),
            task,
            shared,
            report,
            completed: false,
        })
    }
}

/// Retires an opaque message-drop panic before attempting its diagnostic.
/// The diagnostic's own callback panic must not interrupt mailbox disposal.
/// An unresolved obligation left in an aborted actor's mailbox panics this way (ASUP-E101);
/// without this the leak would show only as an abort-path trace event
/// (br-asupersync-pk44qd S3).
fn forget_contained_drop_panic(payload: Box<dyn std::any::Any + Send>) {
    let panic_payload = actor_panic_payload(payload);
    #[cfg(not(feature = "tracing-integration"))]
    let _ = panic_payload;
    #[cfg(feature = "tracing-integration")]
    {
        let diagnostic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::tracing_compat::error!(
                panic = %panic_payload.message(),
                "a buffered actor message panicked while being dropped; the panic was contained"
            );
        }));
        if let Err(payload) = diagnostic {
            // A subscriber may itself panic with an opaque, panicking destructor.
            // Preserve per-message disposal rather than recursively logging it.
            std::mem::forget(payload);
        }
    }
}

#[cfg(test)]
#[path = "actor_inline_tests.rs"]
mod tests;

// ============================================================================
// Conformance Tests
// ============================================================================

#[cfg(test)]
#[path = "actor_conformance_tests.rs"]
mod actor_conformance_tests;

#[cfg(test)]
#[path = "actor_conformance_integration_inline_tests.rs"]
mod conformance_integration;
