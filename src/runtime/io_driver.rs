//! I/O driver that bridges reactor events to task wakers.
//!
//! The [`IoDriver`] is the core component that connects the platform-specific
//! reactor (epoll/kqueue/IOCP) with the runtime's task scheduling system.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────┐    poll()    ┌─────────────┐
//! │   Reactor    │ ──────────▶  │  IoDriver   │
//! │(epoll/kqueue)│              │(waker slab) │
//! └──────────────┘              └──────┬──────┘
//!                                      │ wake tasks
//!                                      ▼
//!                               ┌─────────────┐
//!                               │  Scheduler  │
//!                               │(task queues)│
//!                               └─────────────┘
//! ```
//!
//! # Usage
//!
//! The runtime's main loop calls [`IoDriver::turn()`] to process I/O events:
//!
//! ```ignore
//! loop {
//!     // 1. Run ready tasks
//!     while let Some(task) = scheduler.pop_ready() {
//!         task.poll();
//!     }
//!
//!     // 2. Process timers
//!     timer_wheel.advance(now);
//!
//!     // 3. Wait for I/O (or next timer deadline)
//!     let timeout = timer_wheel.next_deadline().map(|d| d - now);
//!     io_driver.turn(timeout)?;
//! }
//! ```

use crate::runtime::reactor::{
    Event, Events, Interest, IoReactorBackend, IoReactorCapabilitySnapshot, Reactor, SlabToken,
    Source, Token, TokenSlab,
};
use crate::sync::counted::{Counted, StoredWaker, before_callback};
use crate::sync::pl::{Mutex, MutexGuard};
use std::borrow::Borrow;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::Waker;
use std::time::Duration;

mod shared;

/// A captured task-local clock, never a retained creator context. This guard is
/// declared before the driver gate: a callback that unwinds after a successful
/// mutation still publishes the committed effect only after unlocking it.
#[derive(Default)]
struct IoRegistrationTraceGuard {
    context: Option<(
        crate::trace::TraceBufferHandle,
        crate::types::Time,
        crate::types::TaskId,
        crate::trace::distributed::LogicalTime,
    )>,
    committed: Option<(Token, Interest, crate::trace::event::IoRegistrationAction)>,
}

impl IoRegistrationTraceGuard {
    fn current(driver: *const Mutex<IoDriver>) -> Option<crate::Cx> {
        if std::thread::panicking() {
            return None;
        }
        crate::Cx::with_current(|current| {
            // The ordinary native and legacy lab path takes no clock or driver
            // lock, clones no handles, and allocates no lifecycle record.
            current.task_causality_runtime()?;
            let inherited = current.io_driver_handle()?;
            if !std::ptr::eq(driver, Arc::as_ptr(&inherited.inner)) {
                return None;
            }
            Some(current.clone())
        })
        .flatten()
    }

    fn from_context(current: &crate::Cx) -> Self {
        let Some(trace) = current.trace_buffer() else {
            return Self::default();
        };
        let Some((_, logical_time)) = current.task_causality_snapshot() else {
            return Self::default();
        };
        Self {
            context: Some((
                trace,
                current.now_for_observability(),
                current.task_id(),
                logical_time,
            )),
            committed: None,
        }
    }

    fn capture(driver: *const Mutex<IoDriver>) -> Self {
        Self::current(driver)
            .as_ref()
            .map_or_else(Self::default, Self::from_context)
    }

    fn capture_for_drop(driver: *const Mutex<IoDriver>) -> std::thread::Result<Self> {
        let Some(current) = Self::current(driver) else {
            return Ok(Self::default());
        };
        // A full logical clock can panic before cleanup starts. Preserve that
        // panic, but never let it keep the registration or its Waker alive.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Self::from_context(&current)))
    }

    fn commit(
        &mut self,
        token: Token,
        interest: Interest,
        action: crate::trace::event::IoRegistrationAction,
    ) {
        if self.context.is_some() {
            self.committed = Some((token, interest, action));
        }
    }

    fn publish(&mut self) {
        let Some((token, interest, action)) = self.committed.take() else {
            return;
        };
        let Some((trace, time, actor, logical_time)) = self.context.take() else {
            return;
        };
        let message = crate::trace::event::IoRegistrationTrace {
            actor,
            token: token.0 as u64,
            interest: interest.bits(),
            action,
        }
        .to_message();
        trace.record_event(|seq| {
            crate::trace::TraceEvent::user_trace(seq, time, message).with_logical_time(logical_time)
        });
    }
}

impl Drop for IoRegistrationTraceGuard {
    fn drop(&mut self) {
        self.publish();
    }
}

/// Default capacity for the events buffer.
const DEFAULT_EVENTS_CAPACITY: usize = 1024;
/// Default lower bound for the token->interest map.
const DEFAULT_INTERESTS_CAPACITY: usize = 64;

#[inline]
const fn interest_map_capacity(events_capacity: usize) -> usize {
    if events_capacity > DEFAULT_INTERESTS_CAPACITY {
        events_capacity
    } else {
        DEFAULT_INTERESTS_CAPACITY
    }
}

/// Acquire the driver gate without stranding a caller that polls through the
/// public `IoDriverHandle::lock()` guard. That direct turn holds the gate during
/// its wait, unlike `try_turn_with`, so contention needs a preliminary wake.
/// The caller must still perform its required wake AFTER acquiring the gate:
/// this preliminary wake alone cannot fence a later handle turn (8ynh18).
///
/// One wake is not enough either. Another poller, such as the scheduler
/// leader, can consume it before the locked turn starts to wait, and the
/// mutator then blocked for that turn's whole timeout. So the wake repeats
/// until the gate is taken.
#[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
fn lock_for_mutation<'a>(driver: &'a Mutex<IoDriver>, reactor: &dyn Reactor) -> DriverGuard<'a> {
    if let Some(guard) = driver.try_lock() {
        return Counted::new(guard);
    }
    loop {
        let _ = reactor.wake();
        if let Some(guard) = driver.try_lock_for(LOCK_FOR_MUTATION_REWAKE) {
            return Counted::new(guard);
        }
    }
}

/// How long [`lock_for_mutation`] waits for the gate between wakes.
const LOCK_FOR_MUTATION_REWAKE: Duration = Duration::from_millis(1);

/// The driver gate, held by this module. [`IoDriverHandle::lock`] gives a caller
/// the plain guard, and what runs under that one is the caller's choice.
type DriverGuard<'a> = Counted<MutexGuard<'a, IoDriver>>;

#[cfg_attr(any(debug_assertions, feature = "lock-metrics"), track_caller)]
fn lock_driver(driver: &Mutex<IoDriver>) -> DriverGuard<'_> {
    Counted::new(driver.lock())
}

/// The waker of one registration. It is shared, because cloning a `Waker` runs
/// user code: a turn takes its wakers under the driver lock by counting a
/// reference and wakes them after unlocking.
#[derive(Clone)]
pub(crate) struct SharedWaker(Arc<StoredWaker>);

impl SharedWaker {
    fn will_wake(&self, other: &impl Borrow<Waker>) -> bool {
        self.0.will_wake(other)
    }
}

impl From<StoredWaker> for SharedWaker {
    fn from(waker: StoredWaker) -> Self {
        Self(Arc::new(waker))
    }
}

impl From<Waker> for SharedWaker {
    fn from(waker: Waker) -> Self {
        StoredWaker::from(waker).into()
    }
}

impl Borrow<Waker> for SharedWaker {
    fn borrow(&self) -> &Waker {
        StoredWaker::borrow(&self.0)
    }
}

/// Statistics for I/O driver diagnostics.
///
/// Tracks operation counts for monitoring and debugging.
#[derive(Debug, Clone, Default)]
pub struct IoStats {
    /// Number of times poll() was called.
    pub polls: u64,
    /// Total number of events received from the reactor.
    pub events_received: u64,
    /// Number of wakers successfully dispatched.
    pub wakers_dispatched: u64,
    /// Number of events with unknown tokens (missing waker).
    pub unknown_tokens: u64,
    /// Number of waker registrations.
    pub registrations: u64,
    /// Number of waker deregistrations.
    pub deregistrations: u64,
}

/// Driver for I/O event processing.
///
/// `IoDriver` owns the reactor and a token→waker mapping. It processes I/O
/// readiness events from the reactor and wakes the corresponding task wakers.
///
/// # Thread Safety
///
/// `IoDriver` is designed for single-threaded use within a runtime worker.
/// For cross-thread wakeup, use [`wake()`](Self::wake).
///
/// A directly constructed driver requires exclusive dispatch ownership of its
/// reactor. To share one reactor allocation between runtimes, construct
/// [`IoDriverHandle`]s instead; their constructors share one dispatcher.
/// Do not also poll that reactor directly or through an independent `IoDriver`.
pub struct IoDriver {
    /// The platform-specific reactor.
    reactor: Arc<dyn Reactor>,
    /// Slab mapping tokens to wakers.
    wakers: TokenSlab<SharedWaker>,
    /// Runtime service that admitted each runtime-created registration.
    /// Manual registrations are absent. Weak identities add no ownership and
    /// let one participant stop without replacing a peer's stored waker.
    service_tokens: HashMap<Token, Weak<RuntimeIoService>>,
    /// Interest sets for registered tokens.
    interests: HashMap<Token, Interest>,
    /// Interest armed for each token since its last dispatched event. A
    /// one-shot registration stays armed for all of it until an event fires,
    /// so a single-waiter socket whose read and write both wait in one poll
    /// keeps both armed (see `IoRegistration::rearm_accumulating`).
    undispatched: HashMap<Token, Interest>,
    /// Pre-allocated events buffer to avoid allocation per turn.
    events: Events,
    /// Reusable waker buffer to avoid allocation per turn.
    waker_buf: Vec<SharedWaker>,
    /// Statistics for diagnostics.
    stats: IoStats,
    /// Reactor poll failures, kept outside the public [`IoStats`] so that
    /// struct's literal shape is unchanged.
    poll_errors: PollErrors,
}

/// Reactor poll failures seen by one driver.
#[derive(Debug, Default, Clone, Copy)]
struct PollErrors {
    total: u64,
    consecutive: u64,
}

fn trace_reactor_poll_error(error: &io::Error, errors: PollErrors) {
    #[cfg(feature = "tracing-integration")]
    {
        const ESCALATE_AFTER: u64 = 64;
        if errors.consecutive == 1 {
            crate::tracing_compat::warn!(
                error = %error,
                total = errors.total,
                "reactor poll failed"
            );
        } else if errors.consecutive >= ESCALATE_AFTER && errors.consecutive.is_power_of_two() {
            crate::tracing_compat::error!(
                error = %error,
                consecutive = errors.consecutive,
                total = errors.total,
                "reactor poll keeps failing; I/O readiness is not being delivered"
            );
        }
    }
    #[cfg(not(feature = "tracing-integration"))]
    {
        let _ = (error, errors);
    }
}

impl IoDriver {
    /// Creates a new I/O driver with the given reactor.
    ///
    /// # Arguments
    ///
    /// * `reactor` - The platform reactor to use for I/O event notification
    #[must_use]
    pub fn new(reactor: Arc<dyn Reactor>) -> Self {
        Self {
            reactor,
            wakers: TokenSlab::new(),
            service_tokens: HashMap::new(),
            interests: HashMap::with_capacity(interest_map_capacity(DEFAULT_EVENTS_CAPACITY)),
            undispatched: HashMap::new(),
            events: Events::with_capacity(DEFAULT_EVENTS_CAPACITY),
            waker_buf: Vec::with_capacity(64),
            stats: IoStats::default(),
            poll_errors: PollErrors::default(),
        }
    }

    /// Creates a new I/O driver with custom events buffer capacity.
    ///
    /// Use this when you need more or fewer events per poll cycle.
    #[must_use]
    pub fn with_capacity(reactor: Arc<dyn Reactor>, events_capacity: usize) -> Self {
        Self {
            reactor,
            wakers: TokenSlab::new(),
            service_tokens: HashMap::new(),
            interests: HashMap::with_capacity(interest_map_capacity(events_capacity)),
            undispatched: HashMap::new(),
            events: Events::with_capacity(events_capacity),
            waker_buf: Vec::with_capacity(events_capacity.min(256)),
            stats: IoStats::default(),
            poll_errors: PollErrors::default(),
        }
    }

    /// Returns a reference to the underlying reactor.
    #[must_use]
    pub fn reactor(&self) -> &Arc<dyn Reactor> {
        &self.reactor
    }

    /// Registers an I/O source with a waker.
    ///
    /// The waker will be called when the source becomes ready according to
    /// the specified interest flags.
    ///
    /// # Arguments
    ///
    /// * `source` - The I/O source to register
    /// * `interest` - Events to monitor (readable, writable, etc.)
    /// * `waker` - Waker to call when source is ready
    ///
    /// # Returns
    ///
    /// The token assigned to this registration. This token appears in events
    /// from the reactor and is used for deregistration.
    ///
    /// # Errors
    ///
    /// Returns an error if reactor registration fails.
    pub fn register(
        &mut self,
        source: &dyn Source,
        interest: Interest,
        waker: Waker,
    ) -> io::Result<Token> {
        self.register_detached(source, interest, waker.into())
            .map_err(|(error, _waker)| error)
    }

    /// [`Self::register`], except that a refused registration hands its
    /// waker back. A handle's caller holds the driver mutex here, and a waker
    /// can own this driver's last handle, whose retirement locks the driver:
    /// such callers drop the waker after unlocking (br-asupersync-9kb866).
    fn register_detached(
        &mut self,
        source: &dyn Source,
        interest: Interest,
        waker: SharedWaker,
    ) -> Result<Token, (io::Error, Option<SharedWaker>)> {
        // Allocate a slot in the waker slab
        let slab_key = self.wakers.insert(waker);
        let io_token = Token::new(slab_key.to_usize());

        // Register with the reactor
        match self.reactor.register(source, io_token, interest) {
            Ok(()) => {
                self.interests.insert(io_token, interest);
                self.undispatched.insert(io_token, interest);
                self.stats.registrations += 1;
                Ok(io_token)
            }
            // Remove waker on registration failure
            Err(e) => Err((e, self.wakers.remove(slab_key))),
        }
    }

    /// Registers a waker and returns a token.
    ///
    /// This is a lower-level method that only stores the waker without
    /// registering with the reactor. Use [`register()`](Self::register)
    /// for the full registration flow.
    pub fn register_waker(&mut self, waker: Waker) -> Token {
        let slab_key = self.wakers.insert(waker.into());
        self.stats.registrations += 1;
        Token::new(slab_key.to_usize())
    }

    /// Updates the waker for an existing registration.
    ///
    /// Call this when the task's waker has changed (e.g., between polls).
    ///
    /// # Returns
    ///
    /// `true` if the waker was updated, `false` if the token was not found.
    pub fn update_waker(&mut self, token: Token, waker: Waker) -> bool {
        self.replace_waker(token, waker.into()).0
    }

    /// [`Self::update_waker`], returning the waker it no longer stores (the
    /// replaced one, or the given one when it was not stored) for the caller
    /// to drop after unlocking; see [`Self::register_detached`].
    fn replace_waker(&mut self, token: Token, waker: SharedWaker) -> (bool, SharedWaker) {
        let slab_key = SlabToken::from_usize(token.0);
        match self.wakers.get_mut(slab_key) {
            Some(slot) if !slot.will_wake(&waker) => (true, std::mem::replace(slot, waker)),
            Some(_) => (true, waker),
            None => (false, waker),
        }
    }

    /// Modifies the interest set for an existing registration.
    ///
    /// This forwards to the underlying reactor and does not touch waker state.
    pub fn modify_interest(&mut self, token: Token, interest: Interest) -> io::Result<()> {
        self.reactor.modify(token, interest)?;
        self.interests.insert(token, interest);
        Ok(())
    }

    /// Re-arms `token` for `interest` plus every interest armed for it since
    /// its last dispatched event, and returns the armed union.
    fn modify_interest_accumulating(
        &mut self,
        token: Token,
        interest: Interest,
    ) -> io::Result<Interest> {
        let armed = self
            .undispatched
            .get(&token)
            .copied()
            .unwrap_or(Interest::empty())
            | interest;
        self.modify_interest(token, armed)?;
        self.undispatched.insert(token, armed);
        Ok(armed)
    }

    /// Deregisters an I/O source.
    ///
    /// Removes the source from the reactor and frees the waker slot.
    ///
    /// # Errors
    ///
    /// Returns an error if reactor deregistration fails. A
    /// `NotFound` error is treated as already deregistered and the
    /// local waker state is still cleaned up.
    pub fn deregister(&mut self, token: Token) -> io::Result<()> {
        self.deregister_detached(token).0
    }

    /// [`Self::deregister`], returning the removed waker for the caller to
    /// drop after unlocking; see [`Self::register_detached`].
    fn deregister_detached(&mut self, token: Token) -> (io::Result<()>, Option<SharedWaker>) {
        // Deregister from reactor first
        let result = self.reactor.deregister(token);

        // Always clean up local state to prevent memory leaks,
        // even if the reactor fails (e.g. EBADF).
        // ABA is prevented by generation counters in SlabToken.
        let slab_key = SlabToken::from_usize(token.0);
        let waker = self.wakers.remove(slab_key);
        if waker.is_some() {
            self.stats.deregistrations += 1;
        }
        self.service_tokens.remove(&token);
        self.interests.remove(&token);
        self.undispatched.remove(&token);

        let result = match result {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
        (result, waker)
    }

    /// Observe the actual local-table retirement even if the backend refuses
    /// deregistration. A retry cannot emit another retirement for the same slot.
    fn deregister_observed(
        &mut self,
        token: Token,
        trace: &mut IoRegistrationTraceGuard,
    ) -> (io::Result<()>, Option<SharedWaker>) {
        let interest = trace
            .context
            .as_ref()
            .and_then(|_| self.interests.get(&token).copied());
        let result = self.deregister_detached(token);
        if let Some(interest) = interest {
            trace.commit(
                token,
                interest,
                crate::trace::event::IoRegistrationAction::Retire,
            );
        }
        result
    }

    /// Deregisters a waker by its key.
    ///
    /// This is a lower-level method that only removes the waker without
    /// deregistering from the reactor.
    pub fn deregister_waker(&mut self, token: Token) {
        self.service_tokens.remove(&token);
        let slab_key = SlabToken::from_usize(token.0);
        if self.wakers.remove(slab_key).is_some() {
            self.stats.deregistrations += 1;
        }
    }

    /// Processes pending I/O events, waking relevant tasks.
    ///
    /// This is the main driver method, called by the runtime's event loop.
    /// It polls the reactor for ready events and dispatches wakers for each.
    ///
    /// # Arguments
    ///
    /// * `timeout` - How long to wait for events:
    ///   - `None`: Block indefinitely
    ///   - `Some(Duration::ZERO)`: Non-blocking poll
    ///   - `Some(d)`: Block up to `d`
    ///
    /// # Returns
    ///
    /// The number of events received from the reactor.
    ///
    /// # Errors
    ///
    /// Returns an error if the reactor poll fails.
    pub fn turn(&mut self, timeout: Option<Duration>) -> io::Result<usize> {
        self.turn_with(timeout, |_, _| {})
    }

    /// Processes pending I/O events, invoking a callback per event.
    ///
    /// This is useful for recording traces or metrics alongside normal
    /// waker dispatch. The callback is invoked before waking the task.
    pub fn turn_with<F>(&mut self, timeout: Option<Duration>, mut on_event: F) -> io::Result<usize>
    where
        F: FnMut(&Event, Option<Interest>),
    {
        // Clear previous events
        self.events.clear();

        // Poll the reactor
        let poll_result = self.reactor.poll(&mut self.events, timeout);
        self.note_poll_result(&poll_result);
        let n = poll_result?;
        self.stats.polls += 1;
        self.stats.events_received += n as u64;

        self.waker_buf.clear();
        let mut seen_tokens = std::collections::HashSet::<Token>::new();

        // Collect the wakers for ready events before any callback runs.
        for event in &self.events {
            // The event disarmed the one-shot registration.
            self.undispatched.remove(&event.token);
            if !seen_tokens.insert(event.token) {
                continue;
            }
            let slab_key = SlabToken::from_usize(event.token.0);
            if let Some(waker) = self.wakers.get(slab_key) {
                self.waker_buf.push(waker.clone());
                self.stats.wakers_dispatched += 1;
            } else {
                self.stats.unknown_tokens += 1;
            }
        }

        let (events, interests) = (&self.events, &self.interests);
        run_callbacks_then_wake(
            || {
                for event in events {
                    on_event(event, interests.get(&event.token).copied());
                }
            },
            self.waker_buf.drain(..),
        );

        Ok(n)
    }

    /// Takes the events buffer from the driver, replacing it with an empty one.
    pub(crate) fn take_events(&mut self) -> Events {
        std::mem::take(&mut self.events)
    }

    /// Restores the events buffer and returns wakers for the events it contains.
    #[allow(dead_code)]
    pub(crate) fn restore_and_extract_wakers<F>(
        &mut self,
        events: Events,
        mut on_event: F,
    ) -> smallvec::SmallVec<[SharedWaker; 64]>
    where
        F: FnMut(&Event, Option<Interest>),
    {
        // Extract event data and wakers while holding the lock, but don't invoke callbacks yet
        let (wakers, event_data) = self.extract_wakers_and_event_data(events);

        // Now invoke callbacks without holding any locks
        for (event, interest) in event_data {
            on_event(&event, interest);
        }

        wakers
    }

    /// Extract wakers and event data while holding the driver lock, but don't invoke callbacks.
    /// This prevents deadlocks when callbacks try to reacquire the same lock.
    /// A waker's clone is such a callback, so the batch shares the stored
    /// wakers instead of cloning them.
    pub(crate) fn extract_wakers_and_event_data(
        &mut self,
        events: Events,
    ) -> (
        smallvec::SmallVec<[SharedWaker; 64]>,
        smallvec::SmallVec<[(Event, Option<Interest>); 64]>,
    ) {
        struct Restorer<'a> {
            driver: &'a mut IoDriver,
            events: Option<Events>,
        }
        impl Drop for Restorer<'_> {
            fn drop(&mut self) {
                if let Some(mut events) = self.events.take() {
                    events.clear();
                    self.driver.events = events;
                }
            }
        }
        let restorer = Restorer {
            driver: self,
            events: Some(events),
        };

        let events_ref = restorer
            .events
            .as_ref()
            .expect("events should be Some during restore");
        let mut wakers = smallvec::SmallVec::with_capacity(events_ref.len());
        let mut event_data = smallvec::SmallVec::with_capacity(events_ref.len());
        let mut seen_tokens = smallvec::SmallVec::<[Token; 64]>::new();

        for event in events_ref {
            let interest = restorer.driver.interests.get(&event.token).copied();
            // The event disarmed the one-shot registration.
            restorer.driver.undispatched.remove(&event.token);
            // Store event data for later callback invocation
            event_data.push((*event, interest));

            if seen_tokens.contains(&event.token) {
                continue;
            }
            let slab_key = SlabToken::from_usize(event.token.0);
            if let Some(waker) = restorer.driver.wakers.get(slab_key) {
                wakers.push(waker.clone());
                seen_tokens.push(event.token);
                restorer.driver.stats.wakers_dispatched += 1;
            } else {
                restorer.driver.stats.unknown_tokens += 1;
            }
        }

        (wakers, event_data)
    }

    /// Restores the events buffer without dispatching wakers.
    ///
    /// Used when reactor polling fails: no readiness notifications should be
    /// emitted on an error path even if the backend left stale events in the
    /// scratch buffer.
    pub(crate) fn restore_events_only(&mut self, mut events: Events) {
        events.clear();
        self.events = events;
    }

    /// Wakes the driver from a blocking poll.
    ///
    /// This is safe to call from any thread. Use it when:
    /// - New tasks are spawned
    /// - Timers fire
    /// - The runtime is shutting down
    ///
    /// # Errors
    ///
    /// Returns an error if the reactor wake fails.
    pub fn wake(&self) -> io::Result<()> {
        self.reactor.wake()
    }

    /// Returns current statistics.
    #[inline]
    #[must_use]
    pub fn stats(&self) -> &IoStats {
        &self.stats
    }

    /// Returns how many reactor polls have failed.
    ///
    /// Schedulers treat a failed poll like a turn led by another worker, so a
    /// persistently failing reactor would otherwise look like an idle runtime
    /// (asupersync-bi2462.121). Failures are also traced: the first of a run
    /// at warn level, then at error level at each power-of-two run length
    /// from 64 on.
    #[inline]
    #[must_use]
    pub fn poll_error_count(&self) -> u64 {
        self.poll_errors.total
    }

    fn note_poll_result(&mut self, result: &io::Result<usize>) {
        match result {
            Ok(_) => self.poll_errors.consecutive = 0,
            Err(error) => {
                self.poll_errors.total = self.poll_errors.total.saturating_add(1);
                self.poll_errors.consecutive = self.poll_errors.consecutive.saturating_add(1);
                trace_reactor_poll_error(error, self.poll_errors);
            }
        }
    }

    /// Returns the number of registered wakers.
    #[inline]
    #[must_use]
    pub fn waker_count(&self) -> usize {
        self.wakers.len()
    }

    /// Returns `true` if no wakers are registered.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.wakers.is_empty()
    }
}

/// Shared handle to an [`IoDriver`].
///
/// This wrapper provides interior mutability for registering and updating
/// wakers from async I/O types while keeping the driver single-threaded.
/// Independently constructed handles of the same reactor `Arc` share one token
/// namespace and dispatcher; only clones share a poll-leader flag.
/// Statistics and event callbacks describe that shared physical dispatcher.
/// Distinct reactor allocations remain independent. Raw reactor polling or a
/// separately constructed [`IoDriver`] must not compete with this dispatcher.
#[derive(Clone)]
pub struct IoDriverHandle {
    inner: Arc<Mutex<IoDriver>>,
    reactor: Arc<dyn Reactor>,
    capabilities: IoReactorCapabilitySnapshot,
    is_polling: Arc<AtomicBool>,
    // Runtime service lifetime is shorter than handle ownership: retained Cx
    // values must not keep admitting waits after their workers have stopped.
    // Standalone/manual handles have no runtime service to revoke.
    service: Option<Arc<RuntimeIoService>>,
    // Last field: keep retirement ownership until the ordinary handle fields
    // have been released. Registrations remain weak and cannot form a cycle.
    _shared_owner: Arc<shared::DriverOwner>,
}

struct RuntimeIoService {
    available: AtomicBool,
    notified: AtomicBool,
}

impl RuntimeIoService {
    fn new() -> Self {
        Self {
            available: AtomicBool::new(true),
            notified: AtomicBool::new(false),
        }
    }
}

struct PollingGuard<'a> {
    handle: &'a IoDriverHandle,
    events: Option<Events>,
    clear_poll_flag: bool,
}

impl<'a> PollingGuard<'a> {
    fn new(handle: &'a IoDriverHandle, events: Events, clear_poll_flag: bool) -> Self {
        Self {
            handle,
            events: Some(events),
            clear_poll_flag,
        }
    }

    fn events_mut(&mut self) -> &mut Events {
        self.events
            .as_mut()
            .expect("polling guard events must exist while polling")
    }

    fn take_events(&mut self) -> Events {
        self.events
            .take()
            .expect("polling guard events must be present")
    }
}

impl Drop for PollingGuard<'_> {
    fn drop(&mut self) {
        // Restore events BEFORE clearing is_polling, so that a concurrent
        // thread cannot race in via the is_polling CAS and observe an empty
        // events buffer while ours is still held in the guard.
        if let Some(events) = self.events.take() {
            let mut driver = lock_driver(&self.handle.inner);
            driver.restore_events_only(events);
        }
        if self.clear_poll_flag {
            self.handle.is_polling.store(false, Ordering::Release);
        }
    }
}

impl std::fmt::Debug for IoDriverHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoDriverHandle")
            .field("inner", &self.inner)
            .field("reactor", &"<dyn Reactor>")
            .field("capabilities", &self.capabilities)
            .field("is_polling", &self.is_polling.load(Ordering::Relaxed))
            .finish()
    }
}

impl IoDriverHandle {
    /// Whether this participant still has runtime readiness service. Manual
    /// drivers remain usable independently of any runtime's lifetime.
    #[inline]
    pub(crate) fn is_service_available(&self) -> bool {
        self.service
            .as_ref()
            .is_none_or(|service| service.available.load(Ordering::Acquire))
    }

    /// Close readiness admission without locking or running user callbacks.
    /// The bounded shutdown caller uses this before its reaper can run.
    pub(crate) fn revoke_runtime_service(&self) {
        if let Some(service) = &self.service {
            service.available.store(false, Ordering::Release);
        }
    }

    /// Let already parked operations observe service revocation and rebind.
    /// Run only on the teardown path, never the bounded shutdown caller.
    ///
    /// Keep tokens, interests and the shared dispatcher intact. Only the
    /// stopped service's registrations are notified; peer and manual wakers
    /// remain in their slots, including callers that only change interests.
    /// Moving each stopped waker out avoids invoking clone/drop hooks under
    /// the driver gate. Registration and replacement check service under this
    /// same gate, so a racing operation is either refused or included here.
    pub(crate) fn notify_revoked_service(&self) {
        let Some(service) = &self.service else {
            return;
        };
        if service.available.load(Ordering::Acquire) || service.notified.load(Ordering::Acquire) {
            return;
        }
        let vacated = SharedWaker::from(StoredWaker::noop());
        let wakers = {
            let mut driver = lock_for_mutation(&self.inner, self.reactor.as_ref());
            if service.notified.swap(true, Ordering::AcqRel) {
                return;
            }
            let identity = Arc::downgrade(service);
            let tokens: Vec<_> = driver
                .service_tokens
                .iter()
                .filter_map(|(&token, owner)| owner.ptr_eq(&identity).then_some(token))
                .collect();
            let mut wakers = Vec::with_capacity(tokens.len());
            for token in tokens {
                if let Some(waker) = driver.wakers.get_mut(SlabToken::from_usize(token.0)) {
                    wakers.push(std::mem::replace(waker, vacated.clone()));
                }
            }
            wakers
        };
        wake_each(wakers);
    }

    /// Whether this handle's poll election currently has an owner.
    ///
    /// This is a readiness hint, not a reservation. Followers sample it only
    /// after publishing their Parker waiter; the paired handoff fence makes
    /// either that sample or the leader's waiter scan observe the other side.
    #[inline]
    pub(crate) fn is_polling(&self) -> bool {
        self.is_polling.load(Ordering::Acquire)
    }

    /// Creates a handle, reusing the dispatcher of this reactor allocation
    /// when another handle already exists. A fresh dispatcher uses the default
    /// events capacity; sharing never resizes an active poll buffer.
    #[must_use]
    pub fn new(reactor: Arc<dyn Reactor>) -> Self {
        shared::handle(reactor, None)
    }

    /// Creates a handle with a custom initial events capacity.
    ///
    /// The first live dispatcher for this reactor allocation chooses its
    /// capacity. Later constructors share it without resizing its active buffer.
    #[must_use]
    pub fn with_capacity(reactor: Arc<dyn Reactor>, events_capacity: usize) -> Self {
        shared::handle(reactor, Some(events_capacity))
    }

    /// Registers a source with the reactor and associates the waker.
    pub fn register(
        &self,
        source: &dyn Source,
        interest: Interest,
        waker: Waker,
    ) -> io::Result<IoRegistration> {
        let mut trace = IoRegistrationTraceGuard::capture(Arc::as_ptr(&self.inner));
        let waker = SharedWaker::from(waker);
        let registered = {
            let mut driver = lock_for_mutation(&self.inner, self.reactor.as_ref());
            // The final wake must follow acquisition of the driver gate.
            // Otherwise a poller can consume it and re-enter a blocking ring
            // wait while we are still waiting for the gate. Holding the gate
            // prevents another turn from taking its events buffer until this
            // mutation finishes. Do not sample is_polling here.
            let _ = self.reactor.wake();
            if self.is_service_available() {
                let registered = driver.register_detached(source, interest, waker);
                if let (Ok(token), Some(service)) = (&registered, &self.service) {
                    driver
                        .service_tokens
                        .insert(*token, Arc::downgrade(service));
                }
                registered
            } else {
                Err((
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "I/O runtime service has stopped",
                    ),
                    Some(waker),
                ))
            }
        };
        // A refused waker is dropped only now, outside the driver gate.
        let token = registered.map_err(|(error, _waker)| error)?;
        let registration = IoRegistration::new(
            token,
            Arc::downgrade(&self.inner),
            Arc::downgrade(&self._shared_owner),
            self.service.clone(),
            interest,
            self.reactor.clone(),
            !matches!(self.capabilities.backend(), IoReactorBackend::Epoll),
        );
        trace.commit(
            token,
            interest,
            crate::trace::event::IoRegistrationAction::Register,
        );
        trace.publish();
        // A threadless host may have observed no I/O before this publication.
        // Wake its event loop only after the registration and trace commit,
        // outside the driver gate. Reactor wake alone cannot reach that host.
        self._shared_owner.notify_registration();
        Ok(registration)
    }

    /// Updates the waker for an existing registration.
    #[must_use]
    pub fn update_waker(&self, token: Token, waker: Waker) -> bool {
        let waker = SharedWaker::from(waker);
        // The guard is released at the end of this statement: the displaced
        // waker drops outside the driver lock.
        let (updated, _displaced) = {
            let mut driver = lock_driver(&self.inner);
            if self.is_service_available() {
                driver.replace_waker(token, waker)
            } else {
                (false, waker)
            }
        };
        updated
    }

    /// Returns true if the driver has no registered wakers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let driver = lock_driver(&self.inner);
        driver.is_empty()
    }

    /// Returns the number of registered wakers.
    #[must_use]
    pub fn waker_count(&self) -> usize {
        let driver = lock_driver(&self.inner);
        driver.waker_count()
    }

    /// Wakes the underlying reactor from another thread.
    pub fn wake(&self) -> io::Result<()> {
        self.reactor.wake()
    }

    /// Returns a snapshot of the current I/O stats.
    #[must_use]
    pub fn stats(&self) -> IoStats {
        let driver = lock_driver(&self.inner);
        driver.stats().clone()
    }

    /// Returns how many reactor polls have failed; see
    /// [`IoDriver::poll_error_count`].
    #[must_use]
    pub fn poll_error_count(&self) -> u64 {
        lock_driver(&self.inner).poll_error_count()
    }

    /// Timer publication must interrupt an already-selected reactor timeout
    /// without retaining the reactor's task registrations through the timer.
    pub(crate) fn downgrade_reactor(&self) -> Weak<dyn Reactor> {
        Arc::downgrade(&self.reactor)
    }

    /// Returns the immutable reactor backend and capability snapshot.
    #[must_use]
    pub const fn capability_snapshot(&self) -> IoReactorCapabilitySnapshot {
        self.capabilities
    }

    /// Processes pending I/O events with a per-event callback.
    ///
    /// This implementation releases the driver lock during the blocking poll,
    /// allowing other threads to register I/O sources concurrently.
    ///
    /// If another thread is already polling, this call returns `Ok(0)` and
    /// does not attempt a second concurrent poll. Callers that need explicit
    /// contention signaling can use [`try_turn_with`](Self::try_turn_with).
    pub fn turn_with<F>(&self, timeout: Option<Duration>, on_event: F) -> io::Result<usize>
    where
        F: FnMut(&Event, Option<Interest>),
    {
        self.try_turn_with(timeout, on_event)
            .map(|polled| polled.unwrap_or(0))
    }

    /// Attempts to process pending I/O events exclusively.
    ///
    /// Returns `Ok(None)` immediately if another thread is already polling the reactor.
    /// This prevents multiple threads from blocking in the reactor and consuming empty
    /// event buffers, maintaining the Leader/Follower pattern efficiently.
    pub fn try_turn_with<F>(
        &self,
        timeout: Option<Duration>,
        on_event: F,
    ) -> io::Result<Option<usize>>
    where
        F: FnMut(&Event, Option<Interest>),
    {
        self.try_turn_deciding(|| timeout, on_event)
    }

    /// [`Self::try_turn_with`] whose timeout is decided once this thread is
    /// the poller.
    ///
    /// A wake ends only the turn that receives it. A thread that looks at its
    /// queues and timers before the election can lose the wake for something
    /// newer to another thread's turn, and would then block past it. `timeout`
    /// sees everything whose wake an earlier turn took, and every later wake
    /// ends this turn. It runs without the driver lock, and not at all if
    /// another thread is polling.
    pub(crate) fn try_turn_deciding<F>(
        &self,
        timeout: impl FnOnce() -> Option<Duration>,
        mut on_event: F,
    ) -> io::Result<Option<usize>>
    where
        F: FnMut(&Event, Option<Interest>),
    {
        if self
            .is_polling
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let events = {
                let mut driver = lock_driver(&self.inner);
                driver.take_events()
            };

            let mut guard = PollingGuard::new(self, events, true);

            let timeout = timeout();
            let poll_result = self.reactor.poll(guard.events_mut(), timeout);

            let (wakers, event_data) = {
                let mut driver = lock_driver(&self.inner);
                let events = guard.take_events();
                driver.note_poll_result(&poll_result);
                if let Ok(n) = &poll_result {
                    driver.stats.polls += 1;
                    driver.stats.events_received += *n as u64;
                    let res = driver.extract_wakers_and_event_data(events);
                    drop(driver);
                    res
                } else {
                    driver.restore_events_only(events);
                    drop(driver);
                    (smallvec::SmallVec::new(), smallvec::SmallVec::new())
                }
            };

            drop(guard);

            run_callbacks_then_wake(
                || {
                    for (event, interest) in event_data {
                        on_event(&event, interest);
                    }
                },
                wakers,
            );

            poll_result.map(Some)
        } else {
            Ok(None)
        }
    }

    /// Returns a lock guard for direct access to the driver.
    pub fn lock(&self) -> MutexGuard<'_, IoDriver> {
        self.inner.lock()
    }

    /// Attempts to acquire the lock for direct access to the driver.
    #[must_use]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, IoDriver>> {
        self.inner.try_lock()
    }
}

/// RAII handle for a registered I/O source.
///
/// Dropping this handle will automatically deregister the source and
/// remove its waker from the driver.
pub struct IoRegistration {
    token: Token,
    interest: Interest,
    driver: Weak<Mutex<IoDriver>>,
    // The dispatcher mutex survives while its owner's destructor runs. Its
    // strong count alone therefore cannot distinguish live I/O from retirement
    // callbacks after the token slab has already been emptied (GH#85).
    owner: Weak<shared::DriverOwner>,
    service: Option<Arc<RuntimeIoService>>,
    reactor: Arc<dyn Reactor>,
    /// Tracks whether this registration has already been successfully deregistered.
    ///
    /// Persistent explicit deregistration failures leave Drop armed for one
    /// final best-effort cleanup pass.
    deregistered: bool,
    /// Whether an interest change (`rearm`, `set_interest`) must wake a
    /// reactor blocked in `poll` for that wait to see the change. An epoll
    /// wait does without it: `epoll_ctl` on a ready fd queues the event and
    /// wakes the blocked `epoll_wait` in the kernel, and the wait holds no
    /// lock the change needs. Waking anyway cost each re-arm an eventfd write
    /// and the reactor thread a spurious return from its wait. io_uring needs
    /// the wake (the change goes through the shared ring), and backends this
    /// module cannot identify keep it (br-asupersync-issue65-criticisms-kpmoy5.1).
    interest_change_wakes_reactor: bool,
}

/// A source-error query detached from a socket's registration mutex.
///
/// Retaining the dispatcher owner during the query prevents a retired token
/// namespace from being confused with a replacement driver's registrations.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct IoErrorSource {
    token: Token,
    owner: Weak<shared::DriverOwner>,
    reactor: Arc<dyn Reactor>,
}

#[cfg(not(target_arch = "wasm32"))]
impl IoErrorSource {
    pub(crate) fn take_error(self) -> Option<io::Error> {
        let _owner = self.owner.upgrade()?;
        self.reactor.take_error(self.token)
    }
}

impl IoRegistration {
    fn new(
        token: Token,
        driver: Weak<Mutex<IoDriver>>,
        owner: Weak<shared::DriverOwner>,
        service: Option<Arc<RuntimeIoService>>,
        interest: Interest,
        reactor: Arc<dyn Reactor>,
        interest_change_wakes_reactor: bool,
    ) -> Self {
        Self {
            token,
            interest,
            driver,
            owner,
            service,
            reactor,
            deregistered: false,
            interest_change_wakes_reactor,
        }
    }

    fn is_service_available(&self) -> bool {
        self.service
            .as_ref()
            .is_none_or(|service| service.available.load(Ordering::Acquire))
    }

    fn wake_polling_reactor(&self) {
        // Call while holding the driver gate, including on every retry.
        // Waking before acquiring it lets a poller consume the wake and start
        // another ring wait before the mutation owns the gate (8ynh18).
        // A sampled is_polling check would also miss a poll about to block.
        let _ = self.reactor.wake();
    }

    /// Wakes the reactor before an interest change unless its blocked wait
    /// sees the change by itself; see `interest_change_wakes_reactor`.
    fn wake_polling_reactor_for_interest_change(&self) {
        if self.interest_change_wakes_reactor {
            self.wake_polling_reactor();
        }
    }

    /// Returns the registration token.
    #[inline]
    #[must_use]
    pub fn token(&self) -> Token {
        self.token
    }

    /// Returns the current interest set.
    #[inline]
    #[must_use]
    pub fn interest(&self) -> Interest {
        self.interest
    }

    /// Takes one pending source-specific error, without changing readiness.
    ///
    /// Ordinary reactors return `None`; opt-in reactors can report a failure
    /// to the next operation using this registration. The error is not a
    /// dispatcher-service failure, even when its kind is `NotConnected`.
    /// Re-arm and other registration-maintenance operations do not consume it.
    /// No driver lock is acquired. Call outside any lock guarding this handle.
    pub fn take_error(&self) -> Option<io::Error> {
        if self.deregistered {
            return None;
        }
        let _owner = self.owner.upgrade()?;
        self.reactor.take_error(self.token)
    }

    /// Snapshot under the socket lock; invoke the backend only after unlocking.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn error_source(&self) -> Option<IoErrorSource> {
        (!self.deregistered).then(|| IoErrorSource {
            token: self.token,
            owner: self.owner.clone(),
            reactor: Arc::clone(&self.reactor),
        })
    }

    /// Whether this registration belongs to the handle's physical dispatcher.
    /// Independently constructed participants of one shared reactor use the
    /// same dispatcher; moving between them does not require a new token.
    /// Comparing the weak allocation identity neither retains a dead driver
    /// nor locks its registration table.
    #[inline]
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn belongs_to(&self, driver: &IoDriverHandle) -> bool {
        std::ptr::eq(self.driver.as_ptr(), Arc::as_ptr(&driver.inner))
    }

    /// Returns true while a handle still owns this dispatcher.
    ///
    /// Retirement callbacks may run while the driver's allocation still
    /// exists; they must observe the registration as inactive so they can
    /// register their pending operation with another runtime.
    ///
    /// This is physical dispatcher ownership, separate from runtime service.
    /// A stopped participant must still deregister its retained tokens; its
    /// rearm and waker-update methods refuse further service.
    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.owner.strong_count() > 0
    }

    /// Updates the interest set for this registration.
    pub fn set_interest(&mut self, interest: Interest) -> io::Result<()> {
        let mut trace = IoRegistrationTraceGuard::capture(self.driver.as_ptr());
        let Some(driver) = self.driver.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "I/O driver has been dropped",
            ));
        };
        {
            let mut guard = lock_for_mutation(&driver, self.reactor.as_ref());
            if !self.is_active() || !self.is_service_available() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "I/O driver has stopped or been dropped",
                ));
            }
            self.wake_polling_reactor_for_interest_change();
            guard.modify_interest(self.token, interest)?;
        }
        self.interest = interest;
        trace.commit(
            self.token,
            interest,
            crate::trace::event::IoRegistrationAction::Rearm,
        );
        trace.publish();
        Ok(())
    }

    /// Updates the waker for this registration.
    #[must_use]
    pub fn update_waker(&self, waker: Waker) -> bool {
        let waker = SharedWaker::from(waker);
        self.driver.upgrade().is_some_and(|driver| {
            // Retirement and replacement serialize on the same gate. Drop
            // both refused and displaced wakers after releasing that gate.
            let mut guard = lock_driver(&driver);
            if !self.is_active() || !self.is_service_available() {
                drop(guard);
                return false;
            }
            let (updated, displaced) = guard.replace_waker(self.token, waker);
            drop(guard);
            drop(displaced);
            updated
        })
    }

    /// Re-arms the reactor interest and conditionally updates the waker
    /// in a single lock acquisition.
    ///
    /// This replaces separate `set_interest` + `update_waker` calls on the
    /// I/O poll hot path.  The waker update is skipped when
    /// `Waker::will_wake` shows the stored waker is still the task's,
    /// avoiding an atomic ref-count bump (clone) and a slab write.
    ///
    /// Returns `Ok(true)` if the registration remains valid, `Ok(false)`
    /// if the slab slot was removed (caller should clear the registration).
    pub fn rearm(&mut self, interest: Interest, waker: &Waker) -> io::Result<bool> {
        self.rearm_with(interest, waker, false)
    }

    /// Like [`Self::rearm`], for a single-waiter source whose read and write
    /// can both wait in one poll. It keeps every interest requested since the
    /// token's last dispatched event, so a read wait does not disarm a
    /// write wait that is still pending, or the reverse. An event resets the
    /// union, so a direction the caller stopped waiting on drops out at the
    /// next re-arm instead of waking it again and again.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn rearm_accumulating(
        &mut self,
        interest: Interest,
        waker: &Waker,
    ) -> io::Result<bool> {
        self.rearm_with(interest, waker, true)
    }

    fn rearm_with(
        &mut self,
        interest: Interest,
        waker: &Waker,
        accumulate: bool,
    ) -> io::Result<bool> {
        let mut trace = IoRegistrationTraceGuard::capture(self.driver.as_ptr());
        let Some(driver) = self.driver.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "I/O driver has been dropped",
            ));
        };
        // Cloning and dropping a waker run user code, which may use this very
        // driver, so neither happens under its lock (asupersync-bi2462.281).
        // The slab slot itself is compared: `update_waker` and
        // `IoDriver::deregister_waker` change it without this registration
        // seeing it (r13 E2 #7). Nothing is cloned when the slot already
        // holds the task's waker, which is the hot path. Otherwise the lock
        // is free for the clone, and only then does the re-arm start: an
        // event it lets through must find the new waker.
        let slab_key = SlabToken::from_usize(self.token.0);
        let mut replacement = None;
        let mut guard = self.lock_in_service(&driver)?;
        if guard
            .wakers
            .get(slab_key)
            .is_some_and(|stored| !stored.will_wake(waker))
        {
            drop(guard);
            replacement = Some(SharedWaker::from(StoredWaker::of(waker)));
            guard = self.lock_in_service(&driver)?;
        }
        self.wake_polling_reactor_for_interest_change();

        // Re-arm reactor (oneshot semantics require this on every poll).
        self.interest = if accumulate {
            guard.modify_interest_accumulating(self.token, interest)?
        } else {
            guard.modify_interest(self.token, interest)?;
            interest
        };
        trace.commit(
            self.token,
            self.interest,
            crate::trace::event::IoRegistrationAction::Rearm,
        );

        let Some(slot) = guard.wakers.get_mut(slab_key) else {
            return Ok(false);
        };
        if let Some(replacement) = &mut replacement {
            std::mem::swap(slot, replacement);
        }
        drop(guard);
        trace.publish();
        // The replaced waker drops after the lock is released: it can own
        // this driver's last handle (br-asupersync-9kb866).
        drop(replacement);

        Ok(true)
    }

    /// Locks the driver for a re-arm, unless it has stopped serving this
    /// registration.
    fn lock_in_service<'a>(&self, driver: &'a Mutex<IoDriver>) -> io::Result<DriverGuard<'a>> {
        let guard = lock_for_mutation(driver, self.reactor.as_ref());
        if self.is_active() && self.is_service_available() {
            Ok(guard)
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "I/O driver has stopped or been dropped",
            ))
        }
    }

    /// Explicitly deregisters without waiting for drop.
    pub fn deregister(mut self) -> io::Result<()> {
        if !self.is_active() {
            // The final owner is responsible for backend cleanup before it
            // publishes the next dispatcher's token namespace.
            self.deregistered = true;
            return Ok(());
        }
        let mut trace = IoRegistrationTraceGuard::capture(self.driver.as_ptr());
        if let Some(driver) = self.driver.upgrade() {
            // Each removed waker drops after its lock is released; see Drop.
            let (first, _removed) = {
                let mut guard = lock_for_mutation(&driver, self.reactor.as_ref());
                self.wake_polling_reactor();
                guard.deregister_observed(self.token, &mut trace)
            };
            trace.publish();
            match first {
                Ok(()) => {
                    self.deregistered = true;
                    Ok(())
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    self.deregistered = true;
                    Ok(())
                }
                Err(first_err) => {
                    // Best-effort retry for transient deregistration failures.
                    let (second, _removed) = {
                        let mut guard = lock_for_mutation(&driver, self.reactor.as_ref());
                        self.wake_polling_reactor();
                        guard.deregister_observed(self.token, &mut trace)
                    };
                    trace.publish();
                    match second {
                        Ok(()) => {
                            self.deregistered = true;
                            Ok(())
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            self.deregistered = true;
                            Ok(())
                        }
                        Err(_second_err) => Err(first_err),
                    }
                }
            }
        } else {
            self.deregistered = true;
            Ok(())
        }
    }

    fn retire_on_drop(&mut self, mut trace: IoRegistrationTraceGuard) {
        if let Some(driver) = self.driver.upgrade() {
            // Best-effort cleanup: retry once on non-NotFound errors to reduce
            // stale-registration risk if the first deregister attempt fails transiently.
            // The removed waker drops only after the lock is released. It can
            // own this driver's last handle (a runtime's root waker outlives
            // the runtime this way), and retiring that handle locks the
            // driver: dropped under the lock, it deadlocked this thread
            // (br-asupersync-9kb866).
            let (first, removed) = {
                let mut guard = lock_for_mutation(&driver, self.reactor.as_ref());
                self.wake_polling_reactor();
                guard.deregister_observed(self.token, &mut trace)
            };
            trace.publish();
            drop(removed);
            if first
                .as_ref()
                .is_err_and(|err| err.kind() != io::ErrorKind::NotFound)
            {
                let (_, removed) = {
                    let mut guard = lock_for_mutation(&driver, self.reactor.as_ref());
                    self.wake_polling_reactor();
                    guard.deregister_observed(self.token, &mut trace)
                };
                trace.publish();
                drop(removed);
            }
        }
    }
}

impl Drop for IoRegistration {
    fn drop(&mut self) {
        if self.deregistered || !self.is_active() {
            return;
        }
        match IoRegistrationTraceGuard::capture_for_drop(self.driver.as_ptr()) {
            Ok(trace) => self.retire_on_drop(trace),
            Err(payload) => {
                // Cleanup must not tick the exhausted clock again. Retain the
                // original failure even if a cleanup callback also panics.
                if let Err(secondary) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.retire_on_drop(IoRegistrationTraceGuard::default());
                })) {
                    std::mem::forget(secondary);
                }
                std::panic::resume_unwind(payload);
            }
        }
    }
}

impl std::fmt::Debug for IoRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoRegistration")
            .field("token", &self.token)
            .field("interest", &self.interest)
            .field("active", &self.is_active())
            .field("deregistered", &self.deregistered)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for IoDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoDriver")
            .field("waker_count", &self.wakers.len())
            .field("events_capacity", &self.events.capacity())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Wakes every waker of one dispatch batch, then re-raises the first panic.
/// The batch's one-shot registrations have already fired, so a waker left
/// unwoken because an earlier one panicked would never be woken again
/// (br-asupersync-reactor-audit-dofi11). Shared descriptor/listener waiters
/// must use this boundary too: catching only their aggregate reactor waker
/// cannot recover siblings already removed from an inner waiter list. During
/// an existing unwind, cleanup failures are contained to preserve that panic.
pub(crate) fn wake_each(wakers: impl IntoIterator<Item = impl Borrow<Waker>>) {
    dispatch_wakers(wakers, |_| true);
}

/// Retires the current poller's entries and wakes every other detached
/// waiter. Retirement happens inside the same panic boundary as waking:
/// dropping the current waker can also run user code.
pub(crate) fn wake_each_except(wakers: impl IntoIterator<Item = Waker>, current: &Waker) {
    dispatch_wakers(wakers, |waker| !waker.will_wake(current));
}

/// Retires every detached waker without notifying it. Each destructor gets
/// its own panic boundary, including when a small retired batch has several
/// custom `RawWaker` drop hooks.
#[cfg(unix)]
pub(crate) fn retire_each(wakers: impl IntoIterator<Item = Waker>) {
    dispatch_wakers(wakers, |_| false);
}

fn dispatch_wakers(
    wakers: impl IntoIterator<Item = impl Borrow<Waker>>,
    should_wake: impl Fn(&Waker) -> bool,
) {
    let already_unwinding = std::thread::panicking();
    let mut first_panic = None;
    for waker in wakers {
        // Keep the owner alive across wake_by_ref: a safe Wake callback and
        // its final-owner destructor must not panic in the same unwind.
        let notified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let waker: &Waker = waker.borrow();
            if should_wake(waker) {
                before_callback("a wake");
                waker.wake_by_ref();
            }
        }));
        let retired = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            before_callback("the drop of a waker");
            drop(waker);
        }));
        for payload in [notified, retired].into_iter().filter_map(Result::err) {
            if !already_unwinding && first_panic.is_none() {
                first_panic = Some(payload);
            } else {
                // An opaque panic payload can itself panic on drop. Match
                // OnceCell and semaphore cleanup: forget secondary failures
                // so every detached peer runs and an existing unwind wins.
                std::mem::forget(payload);
            }
        }
    }
    if let Some(payload) = first_panic {
        std::panic::resume_unwind(payload);
    }
}

/// Runs a batch's per-event callbacks, then wakes its wakers. A panicking
/// callback is re-raised only after every waker was woken: the batch's
/// one-shot registrations have already fired, so wakers dropped by the
/// unwind would never be woken again (br-asupersync-n89rul L4, the same class
/// as dofi11). When both panic, the callback's panic is the one re-raised.
/// If cleanup is already unwinding, its original panic remains authoritative.
pub(crate) fn run_callbacks_then_wake(
    callbacks: impl FnOnce(),
    wakers: impl IntoIterator<Item = impl Borrow<Waker>>,
) {
    let already_unwinding = std::thread::panicking();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        before_callback("the callbacks of an I/O event");
        callbacks();
    })) {
        Ok(()) => wake_each(wakers),
        Err(payload) => {
            if let Err(wake_panic) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake_each(wakers)))
            {
                std::mem::forget(wake_panic);
            }
            if already_unwinding {
                std::mem::forget(payload);
            } else {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runtime::reactor::{Event, Interest, LabReactor, Token};
    use crate::test_utils::init_test_logging;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Condvar, Mutex as StdMutex};
    use std::task::Wake;

    /// A simple waker that sets a flag and counts wakes.
    struct FlagWaker {
        flag: AtomicBool,
        count: AtomicUsize,
    }

    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.flag.store(true, Ordering::SeqCst);
            self.count.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.flag.store(true, Ordering::SeqCst);
            self.count.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Creates a simple waker that sets a flag when woken.
    fn create_test_waker() -> (Waker, Arc<FlagWaker>) {
        let waker_state = Arc::new(FlagWaker {
            flag: AtomicBool::new(false),
            count: AtomicUsize::new(0),
        });
        let waker = Waker::from(waker_state.clone());
        (waker, waker_state)
    }

    struct TestFdSource;
    impl std::os::fd::AsRawFd for TestFdSource {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            0
        }
    }


    #[cfg(feature = "full-runtime")]
    mod registration_causality {
        use super::*;
        use crate::Cx;
        use crate::lab::{LabConfig, LabRuntime};
        use crate::remote::NodeId;
        use crate::runtime::reactor_model::{LabReactorModel, ReactorOperation};
        use crate::trace::distributed::{CausalOrder, LogicalClockMode, LogicalTime, VectorClock};
        use crate::trace::event::{
            IoRegistrationAction, IoRegistrationTrace, decode_io_registration_trace,
        };
        use crate::trace::TraceEvent;
        use crate::types::Budget;

        fn runtime_with_model(causal: bool) -> (LabRuntime, Arc<LabReactorModel>, IoDriverHandle) {
            let config = LabConfig::new(173).max_steps(128);
            let mut lab = if causal {
                LabRuntime::new_with_task_causality(config)
            } else {
                LabRuntime::new(config)
            };
            let model = Arc::new(LabReactorModel::new());
            let driver = IoDriverHandle::new(model.clone());
            lab.state.set_io_driver(driver.clone());
            (lab, model, driver)
        }

        fn records(events: &[TraceEvent]) -> Vec<(IoRegistrationTrace, &TraceEvent)> {
            events
                .iter()
                .filter_map(|event| {
                    decode_io_registration_trace(event)
                        .expect("driver records must use the supported private envelope")
                        .map(|record| (record, event))
                })
                .collect()
        }

        #[test]
        fn lifecycle_records_actual_interest_generations_and_task_clock_only_when_enabled() {
            for causal in [false, true] {
                let _host = Cx::set_current(None);
                let (mut lab, model, driver) = runtime_with_model(causal);
                let root = lab.state.create_root_region(Budget::INFINITE);
                let completed = Arc::new(AtomicBool::new(false));
                let finished = completed.clone();
                let (task, _join) = lab
                    .state
                    .create_task(root, Budget::INFINITE, async move {
                        let cx = Cx::current().unwrap();
                        let driver = cx.io_driver_handle().unwrap();
                        let before = cx.logical_now();
                        let waker = Waker::noop();
                        let mut registration = driver
                            .register(&TestFdSource, Interest::READABLE, waker.clone())
                            .unwrap();
                        registration.set_interest(Interest::WRITABLE).unwrap();
                        assert!(registration.rearm(Interest::READABLE, waker).unwrap());
                        assert!(
                            registration
                                .rearm_accumulating(Interest::WRITABLE, waker)
                                .unwrap()
                        );
                        assert_eq!(
                            registration.interest(),
                            Interest::READABLE | Interest::WRITABLE
                        );
                        registration.deregister().unwrap();
                        drop(
                            driver
                                .register(&TestFdSource, Interest::READABLE, waker.clone())
                                .unwrap(),
                        );
                        if !causal {
                            assert_eq!(cx.logical_now(), before, "legacy I/O must not tick clocks");
                        }
                        finished.store(true, Ordering::SeqCst);
                    })
                    .unwrap();
                lab.scheduler.lock().schedule(task, 0);
                lab.run_until_quiescent();
                assert!(completed.load(Ordering::SeqCst), "task assertions must complete");
                assert!(lab.is_quiescent());
                assert!(driver.is_empty());
                assert_eq!(model.registration_count(), 0);
                let events = lab.trace().snapshot();
                let observed = records(&events);
                if !causal {
                    assert!(observed.is_empty(), "legacy traces keep their existing event stream");
                    continue;
                }
                use IoRegistrationAction::{Rearm, Register, Retire};
                let expected = [
                    (Register, Interest::READABLE),
                    (Rearm, Interest::WRITABLE),
                    (Rearm, Interest::READABLE),
                    (Rearm, Interest::READABLE | Interest::WRITABLE),
                    (Retire, Interest::READABLE | Interest::WRITABLE),
                    (Register, Interest::READABLE),
                    (Retire, Interest::READABLE),
                ];
                assert_eq!(observed.len(), expected.len());
                for ((record, event), (action, interest)) in observed.iter().zip(expected) {
                    assert_eq!(record.actor, task);
                    assert_eq!(record.action, action);
                    assert_eq!(record.interest, interest.bits());
                    assert!(matches!(event.logical_time, Some(LogicalTime::Vector(_))));
                }
                assert!(observed[..5].iter().all(|(record, _)| record.token == observed[0].0.token));
                assert_eq!(observed[5].0.token, observed[6].0.token);
                assert_ne!(observed[0].0.token, observed[5].0.token, "slot generations survive reuse");
                for pair in observed.windows(2) {
                    assert_eq!(
                        pair[0].1.logical_time.as_ref().unwrap().causal_order(
                            pair[1].1.logical_time.as_ref().unwrap()
                        ),
                        CausalOrder::Before
                    );
                }
            }
        }

        #[test]
        fn refused_mutations_emit_nothing_and_backend_error_retires_local_slot_once() {
            let _host = Cx::set_current(None);
            let (mut lab, model, driver) = runtime_with_model(true);
            let root = lab.state.create_root_region(Budget::INFINITE);
            let failures = model.clone();
            let completed = Arc::new(AtomicBool::new(false));
            let finished = completed.clone();
            let (task, _join) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    let driver = Cx::current().unwrap().io_driver_handle().unwrap();
                    failures
                        .fail_next(ReactorOperation::Register, None, io::ErrorKind::Other)
                        .unwrap();
                    assert!(
                        driver
                            .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                            .is_err()
                    );
                    let mut registration = driver
                        .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                        .unwrap();
                    let token = registration.token();
                    failures
                        .fail_next(ReactorOperation::Modify, Some(token), io::ErrorKind::Other)
                        .unwrap();
                    assert!(registration.set_interest(Interest::WRITABLE).is_err());
                    failures
                        .fail_next(ReactorOperation::Modify, Some(token), io::ErrorKind::Other)
                        .unwrap();
                    assert!(registration.rearm(Interest::WRITABLE, Waker::noop()).is_err());
                    assert_eq!(registration.interest(), Interest::READABLE);
                    for _ in 0..2 {
                        failures
                            .fail_next(
                                ReactorOperation::Deregister,
                                Some(token),
                                io::ErrorKind::Other,
                            )
                            .unwrap();
                    }
                    // Both explicit attempts fail. Drop retries the backend, but
                    // the first attempt has already retired the local table slot.
                    assert!(registration.deregister().is_err());
                    assert!(driver.is_empty());
                    assert_eq!(failures.registration_count(), 0);
                    finished.store(true, Ordering::SeqCst);
                })
                .unwrap();
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_quiescent();
            assert!(completed.load(Ordering::SeqCst));
            assert!(driver.is_empty());
            assert_eq!(model.registration_count(), 0);
            let events = lab.trace().snapshot();
            let observed = records(&events);
            assert_eq!(observed.len(), 2);
            assert_eq!(observed[0].0.action, IoRegistrationAction::Register);
            assert_eq!(observed[1].0.action, IoRegistrationAction::Retire);
            assert_eq!(observed[0].0.token, observed[1].0.token);
            assert!(observed.iter().all(|(record, _)| {
                record.actor == task && record.interest == Interest::READABLE.bits()
            }));
        }

        #[test]
        fn foreign_dispatcher_and_off_task_cleanup_do_not_borrow_a_creator_clock() {
            let _host = Cx::set_current(None);
            let (mut lab, model, driver) = runtime_with_model(true);
            let root = lab.state.create_root_region(Budget::INFINITE);
            let slot = Arc::new(Mutex::new(None));
            let published = slot.clone();
            let completed = Arc::new(AtomicBool::new(false));
            let finished = completed.clone();
            let (task, _join) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    let cx = Cx::current().unwrap();
                    let before = cx.logical_now();
                    let foreign = IoDriverHandle::new(Arc::new(LabReactor::new()));
                    let mut unrelated = foreign
                        .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                        .unwrap();
                    unrelated.set_interest(Interest::WRITABLE).unwrap();
                    assert!(unrelated.rearm(Interest::READABLE, Waker::noop()).unwrap());
                    drop(unrelated);
                    assert_eq!(cx.logical_now(), before, "foreign operations have no task evidence");
                    *published.lock() = Some(
                        cx.io_driver_handle()
                            .unwrap()
                            .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                            .unwrap(),
                    );
                    finished.store(true, Ordering::SeqCst);
                })
                .unwrap();
            let source_cx = lab.state.task(task).unwrap().cx.as_ref().unwrap().clone();
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            assert!(completed.load(Ordering::SeqCst));
            assert_eq!(driver.waker_count(), 1);
            let clock = source_cx.logical_now();
            let event_count = lab.trace().total_pushed();
            let mut registration = slot.lock().take().unwrap();
            registration.set_interest(Interest::WRITABLE).unwrap();
            drop(registration);
            assert_eq!(source_cx.logical_now(), clock, "no retained creator context");
            assert_eq!(lab.trace().total_pushed(), event_count, "no fabricated actor event");
            assert!(driver.is_empty());
            assert_eq!(model.registration_count(), 0);
            assert!(lab.is_quiescent());
            let events = lab.trace().snapshot();
            let observed = records(&events);
            assert_eq!(observed.len(), 1);
            assert_eq!(observed[0].0.action, IoRegistrationAction::Register);
            assert_eq!(observed[0].0.actor, task);
        }


        struct CallbackWitness {
            driver: Weak<Mutex<IoDriver>>,
            trace: crate::trace::TraceBufferHandle,
            action: IoRegistrationAction,
            observed: Arc<AtomicBool>,
        }

        #[allow(clippy::manual_noop_waker)] // its Drop is what the test looks at
        impl Wake for CallbackWitness {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for CallbackWitness {
            fn drop(&mut self) {
                let driver = self.driver.upgrade().unwrap();
                assert!(driver.try_lock().is_some(), "Waker drop must run outside the driver gate");
                let events = self.trace.snapshot();
                assert!(
                    records(&events).iter().any(|(record, _)| record.action == self.action),
                    "the committed operation must be visible before its Waker is destroyed"
                );
                self.observed.store(true, Ordering::SeqCst);
            }
        }

        #[test]
        fn mutation_trace_is_visible_before_out_of_lock_waker_destructors() {
            let _host = Cx::set_current(None);
            let (mut lab, model, driver) = runtime_with_model(true);
            let root = lab.state.create_root_region(Budget::INFINITE);
            let rearmed = Arc::new(AtomicBool::new(false));
            let retired = Arc::new(AtomicBool::new(false));
            let saw_rearm = rearmed.clone();
            let saw_retire = retired.clone();
            let completed = Arc::new(AtomicBool::new(false));
            let finished = completed.clone();
            let (task, _join) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    let cx = Cx::current().unwrap();
                    let driver = cx.io_driver_handle().unwrap();
                    let make_waker = |action, observed| {
                        Waker::from(Arc::new(CallbackWitness {
                            driver: Arc::downgrade(&driver.inner),
                            trace: cx.trace_buffer().unwrap(),
                            action,
                            observed,
                        }))
                    };
                    let mut registration = driver
                        .register(
                            &TestFdSource,
                            Interest::READABLE,
                            make_waker(IoRegistrationAction::Rearm, saw_rearm),
                        )
                        .unwrap();
                    let replacement = make_waker(IoRegistrationAction::Retire, saw_retire);
                    assert!(registration.rearm(Interest::WRITABLE, &replacement).unwrap());
                    drop(replacement);
                    drop(registration);
                    finished.store(true, Ordering::SeqCst);
                })
                .unwrap();
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_quiescent();
            assert!(completed.load(Ordering::SeqCst));
            assert!(rearmed.load(Ordering::SeqCst));
            assert!(retired.load(Ordering::SeqCst));
            assert!(driver.is_empty());
            assert_eq!(model.registration_count(), 0);
        }

        #[test]
        fn drop_retires_io_when_clock_overflows_or_is_already_unwinding() {
            for already_unwinding in [false, true] {
                let _host = Cx::set_current(None);
                let (mut lab, model, driver) = runtime_with_model(true);
                let root = lab.state.create_root_region(Budget::INFINITE);
                let completed = Arc::new(AtomicBool::new(false));
                let finished = completed.clone();
                let (task, _join) = lab
                    .state
                    .create_task(root, Budget::INFINITE, async move {
                        let cx = Cx::current().unwrap();
                        let driver = cx.io_driver_handle().unwrap();
                        let registration = driver
                            .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                            .unwrap();
                        let node = NodeId::new("exhausted-io-drop");
                        let exhausted = cx.clone().with_logical_clock(
                            LogicalClockMode::Vector { node: node.clone() }.build_handle(None),
                        );
                        let mut time = VectorClock::new();
                        time.set(&node, u64::MAX - 1);
                        let _ = exhausted.logical_receive(&LogicalTime::Vector(time));
                        let result = {
                            let _current = Cx::set_current(Some(exhausted));
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let registration = registration;
                                assert!(
                                    !already_unwinding,
                                    "unrelated panic while I/O is registered"
                                );
                                drop(registration);
                            }))
                        };
                        let payload = result.expect_err("the original panic must propagate");
                        if already_unwinding {
                            assert_eq!(
                                payload.downcast_ref::<&str>(),
                                Some(&"unrelated panic while I/O is registered")
                            );
                        }
                        assert!(driver.is_empty(), "unwinding must retire the local I/O slot");
                        finished.store(true, Ordering::SeqCst);
                    })
                    .unwrap();
                lab.scheduler.lock().schedule(task, 0);
                lab.run_until_quiescent();
                assert!(completed.load(Ordering::SeqCst));
                assert!(lab.is_quiescent());
                assert!(driver.is_empty());
                assert_eq!(model.registration_count(), 0);
                let events = lab.trace().snapshot();
                let observed = records(&events);
                assert_eq!(observed.len(), 1, "cleanup without a valid clock invents no evidence");
                assert_eq!(observed[0].0.action, IoRegistrationAction::Register);
                assert_eq!(observed[0].0.actor, task);
            }
        }
    }

    #[cfg(feature = "full-runtime")]
    struct SourceErrorProbe {
        model: crate::runtime::reactor_model::LabReactorModel,
        driver: Mutex<Option<Weak<Mutex<IoDriver>>>>,
        queries: AtomicUsize,
    }

    #[cfg(feature = "full-runtime")]
    impl Reactor for SourceErrorProbe {
        fn register(
            &self,
            source: &dyn Source,
            token: Token,
            interest: Interest,
        ) -> io::Result<()> {
            self.model.register(source, token, interest)
        }

        fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
            self.model.modify(token, interest)
        }

        fn take_error(&self, token: Token) -> Option<io::Error> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            if let Some(driver) = self.driver.lock().as_ref().and_then(Weak::upgrade) {
                assert!(
                    driver.try_lock().is_some(),
                    "source hook ran under driver gate"
                );
            }
            self.model.take_error(token)
        }

        fn deregister(&self, token: Token) -> io::Result<()> {
            self.model.deregister(token)
        }

        fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
            self.model.poll(events, timeout)
        }

        fn wake(&self) -> io::Result<()> {
            self.model.wake()
        }

        fn registration_count(&self) -> usize {
            self.model.registration_count()
        }
    }

    #[cfg(feature = "full-runtime")]
    fn source_error_probe() -> (Arc<SourceErrorProbe>, IoDriverHandle) {
        let reactor = Arc::new(SourceErrorProbe {
            model: crate::runtime::reactor_model::LabReactorModel::new(),
            driver: Mutex::new(None),
            queries: AtomicUsize::new(0),
        });
        let driver = IoDriverHandle::new(reactor.clone());
        *reactor.driver.lock() = Some(Arc::downgrade(&driver.inner));
        (reactor, driver)
    }

    #[cfg(feature = "full-runtime")]
    #[test]
    fn registration_maintenance_preserves_source_error_for_next_operation() {
        let (reactor, driver) = source_error_probe();
        let waker = Waker::noop();
        let mut registration = driver
            .register(&TestFdSource, Interest::READABLE, waker.clone())
            .unwrap();
        reactor
            .model
            .inject_source_error(registration.token(), io::ErrorKind::NotConnected)
            .unwrap();

        registration.set_interest(Interest::WRITABLE).unwrap();
        assert!(registration.rearm(Interest::READABLE, waker).unwrap());
        assert_eq!(reactor.queries.load(Ordering::SeqCst), 0);
        assert_eq!(
            registration.take_error().unwrap().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(registration.take_error().is_none());
        assert_eq!(reactor.queries.load(Ordering::SeqCst), 2);
        assert_eq!(driver.poll_error_count(), 0);
        drop(registration);
        assert!(driver.is_empty());
    }

    #[test]
    fn detached_source_query_runs_outside_registration_and_driver_locks() {
        let (reactor, driver) = source_error_probe();
        let registration = Mutex::new(
            driver
                .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                .unwrap(),
        );
        let token = registration.lock().token();
        reactor
            .model
            .inject_source_error(token, io::ErrorKind::ConnectionReset)
            .unwrap();

        let query = registration.lock().error_source().unwrap();
        assert!(registration.try_lock().is_some());
        assert_eq!(
            query.take_error().unwrap().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(reactor.queries.load(Ordering::SeqCst), 1);
        assert!(registration.lock().error_source().is_some());
        drop(registration);
        assert!(driver.is_empty());
    }

    #[test]
    fn retired_source_queries_cannot_consume_a_successor_error() {
        let (reactor, driver) = source_error_probe();
        let registration = driver
            .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
            .unwrap();
        let query = registration.error_source().unwrap();
        drop(driver);
        assert_eq!(reactor.model.registration_count(), 0);

        let successor = IoDriverHandle::new(reactor.clone());
        *reactor.driver.lock() = Some(Arc::downgrade(&successor.inner));
        let live = successor
            .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
            .unwrap();
        reactor
            .model
            .inject_source_error(live.token(), io::ErrorKind::ConnectionRefused)
            .unwrap();
        assert!(registration.take_error().is_none());
        assert!(query.take_error().is_none());
        assert_eq!(reactor.queries.load(Ordering::SeqCst), 0);
        assert_eq!(
            live.take_error().unwrap().kind(),
            io::ErrorKind::ConnectionRefused
        );
        drop(registration);
        assert_eq!(successor.waker_count(), 1);
        drop(live);
        assert!(successor.is_empty());
    }

    struct NotFoundReactor;

    impl Reactor for NotFoundReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::NotFound, "not registered"))
        }

        fn poll(&self, _events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            Ok(0)
        }

        fn wake(&self) -> io::Result<()> {
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    struct FlakyReactor {
        deregister_calls: AtomicUsize,
    }

    impl FlakyReactor {
        fn new() -> Self {
            Self {
                deregister_calls: AtomicUsize::new(0),
            }
        }

        fn deregister_calls(&self) -> usize {
            self.deregister_calls.load(Ordering::SeqCst)
        }
    }

    impl Reactor for FlakyReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            let call = self.deregister_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                Err(io::Error::other("injected failure"))
            } else {
                Ok(())
            }
        }

        fn poll(&self, _events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            Ok(0)
        }

        fn wake(&self) -> io::Result<()> {
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    struct AlwaysFailReactor {
        deregister_calls: AtomicUsize,
    }

    impl AlwaysFailReactor {
        fn new() -> Self {
            Self {
                deregister_calls: AtomicUsize::new(0),
            }
        }

        fn deregister_calls(&self) -> usize {
            self.deregister_calls.load(Ordering::SeqCst)
        }
    }

    impl Reactor for AlwaysFailReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            self.deregister_calls.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::other("persistent failure"))
        }

        fn poll(&self, _events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            Ok(0)
        }

        fn wake(&self) -> io::Result<()> {
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    struct ThirdTryReactor {
        deregister_calls: AtomicUsize,
        deregistered: AtomicBool,
    }

    impl ThirdTryReactor {
        fn new() -> Self {
            Self {
                deregister_calls: AtomicUsize::new(0),
                deregistered: AtomicBool::new(false),
            }
        }

        fn deregister_calls(&self) -> usize {
            self.deregister_calls.load(Ordering::SeqCst)
        }

        fn was_deregistered(&self) -> bool {
            self.deregistered.load(Ordering::SeqCst)
        }
    }

    impl Reactor for ThirdTryReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            let call = self.deregister_calls.fetch_add(1, Ordering::SeqCst);
            if call < 2 {
                Err(io::Error::other("persistent failure"))
            } else {
                self.deregistered.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        fn poll(&self, _events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            Ok(0)
        }

        fn wake(&self) -> io::Result<()> {
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    struct PollErrorWithEventReactor {
        emit_token: Mutex<Option<Token>>,
    }

    impl PollErrorWithEventReactor {
        fn new() -> Self {
            Self {
                emit_token: Mutex::new(None),
            }
        }

        fn set_emit_token(&self, token: Token) {
            let mut slot = self.emit_token.lock();
            *slot = Some(token);
        }
    }

    impl Reactor for PollErrorWithEventReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            Ok(())
        }

        fn poll(&self, events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            let emit_token = {
                let guard = self.emit_token.lock();
                *guard
            };
            if let Some(token) = emit_token {
                events.push(Event::readable(token));
            }
            Err(io::Error::other("injected poll failure"))
        }

        fn wake(&self) -> io::Result<()> {
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    struct BlockingFirstPollReactor {
        poll_calls: AtomicUsize,
        started: StdMutex<bool>,
        started_cv: Condvar,
        release_first_poll: AtomicBool,
    }

    impl BlockingFirstPollReactor {
        fn new() -> Self {
            Self {
                poll_calls: AtomicUsize::new(0),
                started: StdMutex::new(false),
                started_cv: Condvar::new(),
                release_first_poll: AtomicBool::new(false),
            }
        }

        fn wait_until_first_poll_started(&self) {
            let mut started_guard = self
                .started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*started_guard {
                started_guard = self.started_cv.wait(started_guard).expect("started wait");
            }
            drop(started_guard);
        }

        fn release_first_poll(&self) {
            self.release_first_poll.store(true, Ordering::Release);
        }

        fn poll_calls(&self) -> usize {
            self.poll_calls.load(Ordering::SeqCst)
        }
    }

    impl Reactor for BlockingFirstPollReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            Ok(())
        }

        fn poll(&self, _events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            let call = self.poll_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                {
                    let mut started = self
                        .started
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *started = true;
                }
                self.started_cv.notify_all();
                while !self.release_first_poll.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
            }
            Ok(0)
        }

        fn wake(&self) -> io::Result<()> {
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    struct WakeTrackingBlockingReactor {
        started: StdMutex<bool>,
        started_cv: Condvar,
        release_poll: AtomicBool,
        wake_calls: AtomicUsize,
    }

    impl WakeTrackingBlockingReactor {
        fn new() -> Self {
            Self {
                started: StdMutex::new(false),
                started_cv: Condvar::new(),
                release_poll: AtomicBool::new(false),
                wake_calls: AtomicUsize::new(0),
            }
        }

        fn wait_until_poll_started(&self) {
            let mut started_guard = self
                .started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*started_guard {
                started_guard = self.started_cv.wait(started_guard).expect("started wait");
            }
            drop(started_guard);
        }

        fn release_poll(&self) {
            self.release_poll.store(true, Ordering::Release);
        }

        fn wake_calls(&self) -> usize {
            self.wake_calls.load(Ordering::SeqCst)
        }
    }

    impl Reactor for WakeTrackingBlockingReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Ok(())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Ok(())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            Ok(())
        }

        fn poll(&self, _events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
            {
                let mut started = self
                    .started
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *started = true;
            }
            self.started_cv.notify_all();
            while !self.release_poll.load(Ordering::Acquire)
                && self.wake_calls.load(Ordering::Acquire) == 0
            {
                std::thread::yield_now();
            }
            Ok(0)
        }

        fn wake(&self) -> io::Result<()> {
            self.wake_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    fn init_test(name: &str) {
        init_test_logging();
        crate::test_phase!(name);
    }

    fn render_interest_snapshot(interest: Option<Interest>) -> &'static str {
        match interest {
            Some(interest) if interest.is_readable() && interest.is_writable() => {
                "readable|writable"
            }
            Some(interest) if interest.is_readable() => "readable",
            Some(interest) if interest.is_writable() => "writable",
            Some(_) => "empty",
            None => "untracked",
        }
    }

    fn render_ready_snapshot(event: &Event) -> &'static str {
        match (event.is_readable(), event.is_writable()) {
            (true, true) => "readable|writable",
            (true, false) => "readable",
            (false, true) => "writable",
            (false, false) => "empty",
        }
    }

    fn render_io_driver_metrics_snapshot(
        stats: &IoStats,
        waker_count: usize,
        captured_events: &[String],
    ) -> String {
        let mut snapshot = format!(
            "polls: {}\n\
             events_received: {}\n\
             wakers_dispatched: {}\n\
             unknown_tokens: {}\n\
             registrations: {}\n\
             deregistrations: {}\n\
             live_wakers: {}\n",
            stats.polls,
            stats.events_received,
            stats.wakers_dispatched,
            stats.unknown_tokens,
            stats.registrations,
            stats.deregistrations,
            waker_count
        );

        if !captured_events.is_empty() {
            snapshot.push_str("events:\n");
            for event in captured_events {
                snapshot.push_str("- ");
                snapshot.push_str(event);
                snapshot.push('\n');
            }
        }

        snapshot
    }

    #[test]
    fn io_driver_new() {
        init_test("io_driver_new");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriver::new(reactor);

        crate::assert_with_log!(driver.is_empty(), "driver empty", true, driver.is_empty());
        crate::assert_with_log!(
            driver.waker_count() == 0,
            "waker count",
            0usize,
            driver.waker_count()
        );
        crate::assert_with_log!(
            driver.stats().polls == 0,
            "polls",
            0usize,
            driver.stats().polls
        );
        crate::test_complete!("io_driver_new");
    }

    #[test]
    fn io_driver_with_capacity() {
        init_test("io_driver_with_capacity");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriver::with_capacity(reactor, 256);

        crate::assert_with_log!(
            driver.events.capacity() == 256,
            "events capacity",
            256usize,
            driver.events.capacity()
        );
        crate::assert_with_log!(
            driver.interests.capacity() >= 256,
            "interest map capacity",
            true,
            driver.interests.capacity() >= 256
        );
        crate::test_complete!("io_driver_with_capacity");
    }

    #[test]
    fn io_driver_register_full_flow() {
        init_test("io_driver_register_full_flow");
        let reactor = Arc::new(LabReactor::new());
        let mut driver = IoDriver::new(reactor);
        let source = TestFdSource;

        let (waker, _) = create_test_waker();
        let token = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");

        crate::assert_with_log!(
            driver.waker_count() == 1,
            "waker count",
            1usize,
            driver.waker_count()
        );
        crate::assert_with_log!(
            !driver.is_empty(),
            "driver not empty",
            false,
            driver.is_empty()
        );
        crate::assert_with_log!(
            driver.stats().registrations == 1,
            "registrations",
            1usize,
            driver.stats().registrations
        );

        // Token should be 0 (first slab entry)
        crate::assert_with_log!(token.0 == 0, "token id", 0usize, token.0);
        crate::test_complete!("io_driver_register_full_flow");
    }

    #[test]
    fn io_driver_deregister() {
        init_test("io_driver_deregister");
        let reactor = Arc::new(LabReactor::new());
        let mut driver = IoDriver::new(reactor);
        let source = TestFdSource;

        let (waker, _) = create_test_waker();
        let token = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");

        crate::assert_with_log!(
            driver.waker_count() == 1,
            "waker count",
            1usize,
            driver.waker_count()
        );

        driver.deregister(token).expect("deregister should succeed");

        crate::assert_with_log!(
            driver.waker_count() == 0,
            "waker count",
            0usize,
            driver.waker_count()
        );
        crate::assert_with_log!(driver.is_empty(), "driver empty", true, driver.is_empty());
        crate::assert_with_log!(
            driver.stats().deregistrations == 1,
            "deregistrations",
            1usize,
            driver.stats().deregistrations
        );
        crate::test_complete!("io_driver_deregister");
    }

    #[test]
    fn io_driver_deregister_not_found_cleans_waker() {
        init_test("io_driver_deregister_not_found_cleans_waker");
        let reactor = Arc::new(NotFoundReactor);
        let mut driver = IoDriver::new(reactor);

        let (waker, _) = create_test_waker();
        let token = driver.register_waker(waker);

        crate::assert_with_log!(
            driver.waker_count() == 1,
            "waker count",
            1usize,
            driver.waker_count()
        );

        let result = driver.deregister(token);
        crate::assert_with_log!(result.is_ok(), "deregister ok", true, result.is_ok());

        crate::assert_with_log!(
            driver.waker_count() == 0,
            "waker count",
            0usize,
            driver.waker_count()
        );
        crate::assert_with_log!(
            driver.stats().deregistrations == 1,
            "deregistrations",
            1usize,
            driver.stats().deregistrations
        );
        crate::test_complete!("io_driver_deregister_not_found_cleans_waker");
    }

    #[test]
    fn io_driver_update_waker() {
        init_test("io_driver_update_waker");
        let reactor = Arc::new(LabReactor::new());
        let mut driver = IoDriver::new(reactor);

        let (waker1, _) = create_test_waker();
        let (waker2, _) = create_test_waker();

        let token = driver.register_waker(waker1);

        // Update should succeed for existing token
        let updated = driver.update_waker(token, waker2.clone());
        crate::assert_with_log!(updated, "update succeeds", true, updated);

        // Update should fail for non-existent token
        let updated_missing = driver.update_waker(Token::new(999), waker2);
        crate::assert_with_log!(
            !updated_missing,
            "update missing fails",
            false,
            updated_missing
        );
        crate::test_complete!("io_driver_update_waker");
    }

    /// Cloning a waker runs user code, so a turn must not do it while it
    /// holds the driver lock (asupersync-bi2462.281).
    #[test]
    fn a_turn_takes_its_wakers_without_cloning_them() {
        let mut driver = IoDriver::new(Arc::new(LabReactor::new()));
        let (waker, state) = create_test_waker();
        let token = driver.register_waker(waker);
        let stored = Arc::strong_count(&state);
        let mut events = Events::with_capacity(1);
        events.push(Event::readable(token));

        let (wakers, _) = driver.extract_wakers_and_event_data(events);
        assert_eq!(wakers.len(), 1);
        assert_eq!(Arc::strong_count(&state), stored, "the waker was cloned");

        wake_each(wakers);
        assert_eq!(state.count.load(Ordering::SeqCst), 1);
        assert_eq!(
            Arc::strong_count(&state),
            stored,
            "the registration keeps its waker for the next event"
        );
    }

    #[test]
    fn io_registration_deregister_transient_error_returns_ok_after_retry() {
        init_test("io_registration_deregister_transient_error_returns_ok_after_retry");
        let reactor = Arc::new(FlakyReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;

        let (waker, _) = create_test_waker();
        let reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");

        let result = reg.deregister();
        crate::assert_with_log!(result.is_ok(), "deregister succeeds", true, result.is_ok());

        crate::assert_with_log!(driver.is_empty(), "driver empty", true, driver.is_empty());
        let calls = reactor.deregister_calls();
        crate::assert_with_log!(calls == 2, "deregister retried", 2usize, calls);
        crate::test_complete!("io_registration_deregister_transient_error_returns_ok_after_retry");
    }

    #[test]
    fn io_registration_drop_retries_transient_deregister_error() {
        init_test("io_registration_drop_retries_transient_deregister_error");
        let reactor = Arc::new(FlakyReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;

        let (waker, _) = create_test_waker();
        {
            let reg = driver
                .register(&source, Interest::READABLE, waker)
                .expect("register should succeed");
            drop(reg);
        }

        let calls = reactor.deregister_calls();
        crate::assert_with_log!(
            calls == 2,
            "drop path retries transient deregister failure",
            2usize,
            calls
        );
        crate::assert_with_log!(driver.is_empty(), "driver empty", true, driver.is_empty());
        crate::test_complete!("io_registration_drop_retries_transient_deregister_error");
    }

    #[test]
    fn io_registration_deregister_persistent_error_returns_err() {
        init_test("io_registration_deregister_persistent_error_returns_err");
        let reactor = Arc::new(AlwaysFailReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;

        let (waker, _) = create_test_waker();
        let reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");

        let result = reg.deregister();
        crate::assert_with_log!(
            result.is_err(),
            "persistent deregister failure surfaces error",
            true,
            result.is_err()
        );
        // deregister() performs two explicit attempts and leaves Drop armed
        // for one final best-effort cleanup pass.
        let calls = reactor.deregister_calls();
        crate::assert_with_log!(calls == 4, "four total deregister attempts", 4usize, calls);
        crate::assert_with_log!(
            driver.is_empty(),
            "driver cleans up local registration after persistent failure",
            true,
            driver.is_empty()
        );
        crate::test_complete!("io_registration_deregister_persistent_error_returns_err");
    }

    #[test]
    fn io_registration_deregister_error_still_allows_drop_cleanup_success() {
        init_test("io_registration_deregister_error_still_allows_drop_cleanup_success");
        let reactor = Arc::new(ThirdTryReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;

        let (waker, _) = create_test_waker();
        let reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");

        let result = reg.deregister();
        crate::assert_with_log!(
            result.is_err(),
            "explicit deregister still reports the two-attempt failure",
            true,
            result.is_err()
        );
        let was = reactor.was_deregistered();
        crate::assert_with_log!(
            was,
            "drop cleanup gets a final successful deregister attempt",
            true,
            was
        );
        let calls = reactor.deregister_calls();
        crate::assert_with_log!(
            calls == 3,
            "two explicit attempts plus one drop cleanup attempt",
            3usize,
            calls
        );
        crate::assert_with_log!(driver.is_empty(), "driver empty", true, driver.is_empty());
        crate::test_complete!("io_registration_deregister_error_still_allows_drop_cleanup_success");
    }

    #[test]
    fn io_driver_turn_dispatches_wakers() {
        init_test("io_driver_turn_dispatches_wakers");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;

        // Register waker first to get the token
        let (waker, waker_state) = create_test_waker();
        let mut driver = IoDriver::new(reactor.clone());
        let token = driver.register_waker(waker);

        // Now register the source with the reactor using the same token
        reactor
            .register(&source, token, Interest::READABLE)
            .expect("register should succeed");

        // Inject an event for our token
        reactor.inject_event(token, Event::readable(token), Duration::ZERO);

        // Waker should not be woken yet
        let initial = waker_state.flag.load(Ordering::SeqCst);
        crate::assert_with_log!(!initial, "waker not yet woken", false, initial);

        // Turn should dispatch the waker
        let count = driver
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");

        crate::assert_with_log!(count == 1, "event count", 1usize, count);
        let flag = waker_state.flag.load(Ordering::SeqCst);
        crate::assert_with_log!(flag, "waker fired", true, flag);
        let wake_count = waker_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(wake_count == 1, "wake count", 1usize, wake_count);

        // Check stats
        crate::assert_with_log!(
            driver.stats().polls == 1,
            "polls",
            1usize,
            driver.stats().polls
        );
        crate::assert_with_log!(
            driver.stats().events_received == 1,
            "events received",
            1usize,
            driver.stats().events_received
        );
        crate::assert_with_log!(
            driver.stats().wakers_dispatched == 1,
            "wakers dispatched",
            1usize,
            driver.stats().wakers_dispatched
        );
        crate::assert_with_log!(
            driver.stats().unknown_tokens == 0,
            "unknown tokens",
            0usize,
            driver.stats().unknown_tokens
        );
        crate::test_complete!("io_driver_turn_dispatches_wakers");
    }

    #[test]
    fn io_driver_turn_handles_unknown_tokens() {
        init_test("io_driver_turn_handles_unknown_tokens");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;

        // Register source directly with reactor (no waker in driver)
        let polling_token = Token::new(999);
        reactor
            .register(&source, polling_token, Interest::READABLE)
            .expect("register should succeed");

        // Inject event for the token
        reactor.inject_event(
            polling_token,
            Event::readable(polling_token),
            Duration::ZERO,
        );

        let mut driver = IoDriver::new(reactor);

        // Turn should handle the unknown token gracefully
        let count = driver
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");

        crate::assert_with_log!(count == 1, "event count", 1usize, count);
        crate::assert_with_log!(
            driver.stats().events_received == 1,
            "events received",
            1usize,
            driver.stats().events_received
        );
        crate::assert_with_log!(
            driver.stats().wakers_dispatched == 0,
            "wakers dispatched",
            0usize,
            driver.stats().wakers_dispatched
        );
        crate::assert_with_log!(
            driver.stats().unknown_tokens == 1,
            "unknown tokens",
            1usize,
            driver.stats().unknown_tokens
        );
        crate::test_complete!("io_driver_turn_handles_unknown_tokens");
    }

    #[test]
    fn io_driver_stale_token_does_not_wake_new_waker() {
        init_test("io_driver_stale_token_does_not_wake_new_waker");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;
        let mut driver = IoDriver::new(reactor.clone());

        let (waker1, _) = create_test_waker();
        let token1 = driver.register_waker(waker1);
        driver.deregister_waker(token1);

        let (waker2, state2) = create_test_waker();
        let token2 = driver.register_waker(waker2);

        crate::assert_with_log!(token1 != token2, "token rotates", true, token1 != token2);

        reactor
            .register(&source, token1, Interest::READABLE)
            .expect("register should succeed");
        reactor.inject_event(token1, Event::readable(token1), Duration::ZERO);

        let count = driver
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");

        crate::assert_with_log!(count == 1, "event count", 1usize, count);
        let flag2 = state2.flag.load(Ordering::SeqCst);
        crate::assert_with_log!(!flag2, "new waker not fired", false, flag2);
        crate::assert_with_log!(
            driver.stats().unknown_tokens == 1,
            "unknown tokens",
            1usize,
            driver.stats().unknown_tokens
        );
        crate::test_complete!("io_driver_stale_token_does_not_wake_new_waker");
    }

    #[test]
    fn metamorphic_cancelled_registration_handoff_releases_old_token() {
        init_test("metamorphic_cancelled_registration_handoff_releases_old_token");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;
        let mut driver = IoDriver::new(reactor.clone());

        let (stale_waker, stale_state) = create_test_waker();
        let stale_token = driver
            .register(&source, Interest::READABLE, stale_waker)
            .expect("stale register should succeed");
        driver
            .deregister(stale_token)
            .expect("cancelling stale registration should succeed");
        reactor
            .register(&source, stale_token, Interest::READABLE)
            .expect("manual stale-token registration should succeed");
        reactor.inject_event(stale_token, Event::readable(stale_token), Duration::ZERO);

        let (fresh_waker, fresh_state) = create_test_waker();
        let fresh_token = driver
            .register(&source, Interest::READABLE, fresh_waker)
            .expect("fresh register should succeed");
        reactor.inject_event(fresh_token, Event::readable(fresh_token), Duration::ZERO);

        let count = driver
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");

        crate::assert_with_log!(
            stale_token != fresh_token,
            "fresh registration must receive a distinct token after cancellation",
            true,
            stale_token != fresh_token
        );
        crate::assert_with_log!(count == 2, "event count", 2usize, count);
        let stale_wakes = stale_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(stale_wakes == 0, "stale wake count", 0usize, stale_wakes);
        let fresh_wakes = fresh_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(fresh_wakes == 1, "fresh wake count", 1usize, fresh_wakes);
        crate::assert_with_log!(
            driver.stats().unknown_tokens == 1,
            "stale event becomes unknown after cancellation",
            1usize,
            driver.stats().unknown_tokens
        );
        crate::assert_with_log!(
            driver.waker_count() == 1,
            "only the fresh registration remains live",
            1usize,
            driver.waker_count()
        );
        crate::test_complete!("metamorphic_cancelled_registration_handoff_releases_old_token");
    }

    #[test]
    fn metamorphic_recycled_tokens_preserve_live_registration_bookkeeping() {
        init_test("metamorphic_recycled_tokens_preserve_live_registration_bookkeeping");
        let source = TestFdSource;

        let control_reactor = Arc::new(LabReactor::new());
        let mut control_driver = IoDriver::new(control_reactor.clone());
        let (control_waker, control_state) = create_test_waker();
        let control_token = control_driver
            .register(&source, Interest::READABLE, control_waker)
            .expect("control register should succeed");
        control_reactor.inject_event(
            control_token,
            Event::readable(control_token),
            Duration::ZERO,
        );
        let control_count = control_driver
            .turn(Some(Duration::ZERO))
            .expect("control turn should succeed");

        let recycled_reactor = Arc::new(LabReactor::new());
        let mut recycled_driver = IoDriver::new(recycled_reactor.clone());
        let mut stale_tokens = Vec::new();
        for cycle in 0..3 {
            let (stale_waker, stale_state) = create_test_waker();
            let stale_token = recycled_driver
                .register(&source, Interest::READABLE, stale_waker)
                .expect("stale register should succeed");
            recycled_driver
                .deregister(stale_token)
                .expect("stale deregister should succeed");
            crate::assert_with_log!(
                stale_state.count.load(Ordering::SeqCst) == 0,
                "recycled registration never wakes before removal",
                0usize,
                stale_state.count.load(Ordering::SeqCst)
            );
            crate::assert_with_log!(
                recycled_driver.is_empty(),
                "recycled driver empties after each deregister",
                true,
                recycled_driver.is_empty()
            );
            crate::assert_with_log!(
                recycled_reactor.registration_count() == 0,
                "reactor registrations return to baseline after recycle",
                0usize,
                recycled_reactor.registration_count()
            );
            crate::assert_with_log!(
                !stale_tokens.contains(&stale_token),
                "recycled token generation stays unique",
                true,
                !stale_tokens.contains(&stale_token)
            );
            stale_tokens.push(stale_token);
            crate::assert_with_log!(
                stale_tokens.len() == cycle + 1,
                "recycled token tracked",
                cycle + 1,
                stale_tokens.len()
            );
        }

        let (recycled_waker, recycled_state) = create_test_waker();
        let recycled_live_token = recycled_driver
            .register(&source, Interest::READABLE, recycled_waker)
            .expect("recycled live register should succeed");
        // Simulate the kernel delivering readiness notifications for tokens that
        // the driver already forgot: re-install each stale token at the reactor
        // layer so its injected event passes the lab reactor's registration
        // filter, then deliver all events in a single `turn`. The stale
        // reactor registrations are unwound after the turn so the final
        // reactor bookkeeping matches a fresh live registration (the
        // metamorphic invariant under test).
        for stale_token in &stale_tokens {
            recycled_reactor
                .register(&source, *stale_token, Interest::READABLE)
                .expect("manual stale-token registration should succeed");
            recycled_reactor.inject_event(
                *stale_token,
                Event::readable(*stale_token),
                Duration::ZERO,
            );
        }
        recycled_reactor.inject_event(
            recycled_live_token,
            Event::readable(recycled_live_token),
            Duration::ZERO,
        );
        let recycled_count = recycled_driver
            .turn(Some(Duration::ZERO))
            .expect("recycled turn should succeed");
        for stale_token in &stale_tokens {
            recycled_reactor
                .deregister(*stale_token)
                .expect("stale-token cleanup should succeed");
        }

        let control_wakes = control_state.count.load(Ordering::SeqCst);
        let recycled_wakes = recycled_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(
            control_count == 1,
            "control event count",
            1usize,
            control_count
        );
        crate::assert_with_log!(
            recycled_count == stale_tokens.len() + 1,
            "recycled turn sees stale tokens plus the live one",
            stale_tokens.len() + 1,
            recycled_count
        );
        crate::assert_with_log!(
            recycled_live_token != control_token,
            "recycled live token differs from the fresh control token",
            true,
            recycled_live_token != control_token
        );
        crate::assert_with_log!(
            control_wakes == recycled_wakes,
            "recycled stale history preserves live wake count",
            control_wakes,
            recycled_wakes
        );
        crate::assert_with_log!(
            control_wakes == 1,
            "live registration still wakes exactly once",
            1usize,
            control_wakes
        );
        crate::assert_with_log!(
            recycled_driver.waker_count() == control_driver.waker_count(),
            "recycled bookkeeping preserves live waker count",
            control_driver.waker_count(),
            recycled_driver.waker_count()
        );
        crate::assert_with_log!(
            recycled_reactor.registration_count() == control_reactor.registration_count(),
            "reactor bookkeeping matches a fresh live registration",
            control_reactor.registration_count(),
            recycled_reactor.registration_count()
        );
        crate::assert_with_log!(
            recycled_driver.stats().wakers_dispatched == control_driver.stats().wakers_dispatched,
            "recycled bookkeeping preserves live dispatch count",
            control_driver.stats().wakers_dispatched,
            recycled_driver.stats().wakers_dispatched
        );
        crate::assert_with_log!(
            recycled_driver.stats().unknown_tokens == stale_tokens.len() as u64,
            "recycled stale tokens degrade to unknown events only",
            stale_tokens.len() as u64,
            recycled_driver.stats().unknown_tokens
        );
        crate::test_complete!("metamorphic_recycled_tokens_preserve_live_registration_bookkeeping");
    }

    #[test]
    fn io_driver_wake() {
        init_test("io_driver_wake");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriver::new(reactor.clone());

        // Wake should succeed
        driver.wake().expect("wake should succeed");

        // Verify the reactor was woken
        let woke = reactor.check_and_clear_wake();
        crate::assert_with_log!(woke, "reactor woke", true, woke);
        crate::test_complete!("io_driver_wake");
    }

    #[test]
    fn io_driver_multiple_wakers() {
        init_test("io_driver_multiple_wakers");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;
        let mut driver = IoDriver::new(reactor.clone());

        // Register multiple wakers
        let (waker1, state1) = create_test_waker();
        let (waker2, state2) = create_test_waker();
        let (waker3, state3) = create_test_waker();

        let token1 = driver.register_waker(waker1);
        let token2 = driver.register_waker(waker2);
        let token3 = driver.register_waker(waker3);

        crate::assert_with_log!(
            driver.waker_count() == 3,
            "waker count",
            3usize,
            driver.waker_count()
        );

        // Register sources with reactor
        reactor
            .register(&source, token1, Interest::READABLE)
            .unwrap();
        reactor
            .register(&source, token2, Interest::READABLE)
            .unwrap();
        reactor
            .register(&source, token3, Interest::READABLE)
            .unwrap();

        // Inject events for tokens 1 and 3 only
        reactor.inject_event(token1, Event::readable(token1), Duration::ZERO);
        reactor.inject_event(token3, Event::readable(token3), Duration::ZERO);

        // Turn should dispatch wakers 1 and 3
        let count = driver
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");

        crate::assert_with_log!(count == 2, "event count", 2usize, count);
        let flag1 = state1.flag.load(Ordering::SeqCst);
        let flag2 = state2.flag.load(Ordering::SeqCst);
        let flag3 = state3.flag.load(Ordering::SeqCst);
        crate::assert_with_log!(flag1, "waker1 fired", true, flag1);
        crate::assert_with_log!(!flag2, "waker2 not fired", false, flag2);
        crate::assert_with_log!(flag3, "waker3 fired", true, flag3);

        crate::assert_with_log!(
            driver.stats().wakers_dispatched == 2,
            "wakers dispatched",
            2usize,
            driver.stats().wakers_dispatched
        );
        crate::test_complete!("io_driver_multiple_wakers");
    }

    #[test]
    fn metamorphic_duplicate_events_wake_once_per_registration() {
        init_test("metamorphic_duplicate_events_wake_once_per_registration");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;
        let mut driver = IoDriver::new(reactor.clone());
        let (waker, state) = create_test_waker();

        let token = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");

        reactor.inject_event(token, Event::readable(token), Duration::ZERO);
        reactor.inject_event(token, Event::readable(token), Duration::ZERO);

        let count = driver
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");

        crate::assert_with_log!(count == 2, "event count", 2usize, count);
        let wake_count = state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(
            wake_count == 1,
            "duplicate events wake once per registration",
            1usize,
            wake_count
        );
        crate::assert_with_log!(
            driver.stats().wakers_dispatched == 1,
            "wakers dispatched",
            1usize,
            driver.stats().wakers_dispatched
        );
        crate::test_complete!("metamorphic_duplicate_events_wake_once_per_registration");
    }

    #[test]
    fn io_driver_reactor_metrics_snapshot() {
        init_test("io_driver_reactor_metrics_snapshot");
        let reactor = Arc::new(LabReactor::new());
        let source = TestFdSource;
        let mut driver = IoDriver::new(reactor.clone());

        let (readable_waker, readable_state) = create_test_waker();
        let readable_token = driver
            .register(&source, Interest::READABLE, readable_waker)
            .expect("readable register should succeed");

        let (writable_waker, writable_state) = create_test_waker();
        let writable_token = driver
            .register(&source, Interest::WRITABLE, writable_waker)
            .expect("writable register should succeed");

        let unknown_token = Token::new(77);
        reactor
            .register(&source, unknown_token, Interest::READABLE)
            .expect("manual unknown-token register should succeed");

        reactor.inject_event(
            readable_token,
            Event::readable(readable_token),
            Duration::ZERO,
        );
        reactor.inject_event(
            writable_token,
            Event::writable(writable_token),
            Duration::ZERO,
        );
        reactor.inject_event(
            unknown_token,
            Event::readable(unknown_token),
            Duration::ZERO,
        );

        let mut captured_events = Vec::new();
        let first_turn = driver
            .turn_with(Some(Duration::ZERO), |event, interest| {
                captured_events.push(format!(
                    "turn=1 token={} ready={} interest={}",
                    event.token.0,
                    render_ready_snapshot(event),
                    render_interest_snapshot(interest)
                ));
            })
            .expect("first turn should succeed");
        crate::assert_with_log!(first_turn == 3, "first turn count", 3usize, first_turn);

        driver
            .deregister(writable_token)
            .expect("writable deregister should succeed");

        reactor.inject_event(
            readable_token,
            Event::readable(readable_token),
            Duration::ZERO,
        );
        reactor.inject_event(
            readable_token,
            Event::readable(readable_token),
            Duration::ZERO,
        );

        let second_turn = driver
            .turn_with(Some(Duration::ZERO), |event, interest| {
                captured_events.push(format!(
                    "turn=2 token={} ready={} interest={}",
                    event.token.0,
                    render_ready_snapshot(event),
                    render_interest_snapshot(interest)
                ));
            })
            .expect("second turn should succeed");
        crate::assert_with_log!(second_turn == 2, "second turn count", 2usize, second_turn);

        let readable_wakes = readable_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(
            readable_wakes == 2,
            "readable waker fires once per turn",
            2usize,
            readable_wakes
        );
        let writable_wakes = writable_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(
            writable_wakes == 1,
            "writable waker fires once before deregister",
            1usize,
            writable_wakes
        );

        insta::assert_snapshot!(
            "io_driver_reactor_metrics_snapshot",
            render_io_driver_metrics_snapshot(
                driver.stats(),
                driver.waker_count(),
                &captured_events
            )
        );
    }

    #[test]
    fn io_driver_handle_turn_with_poll_error_does_not_dispatch() {
        init_test("io_driver_handle_turn_with_poll_error_does_not_dispatch");
        let reactor = Arc::new(PollErrorWithEventReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);

        let (waker, waker_state) = create_test_waker();
        let token = {
            let mut guard = driver.lock();
            guard.register_waker(waker)
        };
        reactor.set_emit_token(token);

        let result = driver.turn_with(Some(Duration::ZERO), |_event, _interest| {});
        crate::assert_with_log!(
            result.is_err(),
            "turn_with propagates poll error",
            true,
            result.is_err()
        );

        let fired = waker_state.flag.load(Ordering::SeqCst);
        crate::assert_with_log!(!fired, "waker not fired", false, fired);
        let wake_count = waker_state.count.load(Ordering::SeqCst);
        crate::assert_with_log!(wake_count == 0, "wake count", 0usize, wake_count);

        let stats = driver.stats();
        crate::assert_with_log!(stats.polls == 0, "polls", 0usize, stats.polls);
        crate::assert_with_log!(
            stats.events_received == 0,
            "events received",
            0usize,
            stats.events_received
        );
        crate::assert_with_log!(
            stats.wakers_dispatched == 0,
            "wakers dispatched",
            0usize,
            stats.wakers_dispatched
        );
        crate::assert_with_log!(
            stats.unknown_tokens == 0,
            "unknown tokens",
            0usize,
            stats.unknown_tokens
        );
        crate::assert_with_log!(
            driver.waker_count() == 1,
            "waker remains registered",
            1usize,
            driver.waker_count()
        );
        crate::test_complete!("io_driver_handle_turn_with_poll_error_does_not_dispatch");
    }

    /// asupersync-bi2462.121: schedulers treat a failed poll as a turn led by
    /// another worker, so the failure is counted where it happens.
    #[test]
    fn failed_reactor_polls_are_counted_on_both_turn_paths() {
        init_test("failed_reactor_polls_are_counted_on_both_turn_paths");
        let handle = IoDriverHandle::new(Arc::new(PollErrorWithEventReactor::new()));
        for attempt in 1..=3_u64 {
            let result = handle.try_turn_with(Some(Duration::ZERO), |_, _| {});
            crate::assert_with_log!(
                result.is_err(),
                "leader poll error propagates",
                true,
                result.is_err()
            );
            crate::assert_with_log!(
                handle.poll_error_count() == attempt,
                "handle poll errors",
                attempt,
                handle.poll_error_count()
            );
        }

        let mut driver = IoDriver::new(Arc::new(PollErrorWithEventReactor::new()));
        let result = driver.turn(Some(Duration::ZERO));
        crate::assert_with_log!(
            result.is_err(),
            "turn propagates poll error",
            true,
            result.is_err()
        );
        crate::assert_with_log!(
            driver.poll_error_count() == 1,
            "driver poll errors",
            1_u64,
            driver.poll_error_count()
        );
        crate::assert_with_log!(
            driver.stats().polls == 0,
            "a failed poll is not a completed poll",
            0_u64,
            driver.stats().polls
        );
        crate::test_complete!("failed_reactor_polls_are_counted_on_both_turn_paths");
    }

    #[test]
    fn io_driver_handle_turn_with_skips_concurrent_poll() {
        init_test("io_driver_handle_turn_with_skips_concurrent_poll");
        let reactor = Arc::new(BlockingFirstPollReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let driver_clone = driver.clone();

        let join = std::thread::spawn(move || {
            let result = driver_clone.try_turn_with(Some(Duration::ZERO), |_event, _interest| {});
            crate::assert_with_log!(
                matches!(result, Ok(Some(0))),
                "leader poll completes",
                true,
                matches!(result, Ok(Some(0)))
            );
        });

        reactor.wait_until_first_poll_started();

        // With an in-flight poll, turn_with must not start a second concurrent poll.
        let busy_turn = driver
            .turn_with(Some(Duration::ZERO), |_event, _interest| {})
            .expect("turn_with should return Ok when busy");
        crate::assert_with_log!(busy_turn == 0, "busy turn returns zero", 0usize, busy_turn);
        crate::assert_with_log!(
            reactor.poll_calls() == 1,
            "no second concurrent poll",
            1usize,
            reactor.poll_calls()
        );

        reactor.release_first_poll();
        join.join().expect("poll thread should join");

        crate::test_complete!("io_driver_handle_turn_with_skips_concurrent_poll");
    }

    #[test]
    fn io_driver_handle_register_wakes_inflight_poll() {
        init_test("io_driver_handle_register_wakes_inflight_poll");
        let reactor = Arc::new(WakeTrackingBlockingReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let driver_clone = driver.clone();

        let join = std::thread::spawn(move || {
            let result = driver_clone.try_turn_with(Some(Duration::ZERO), |_event, _interest| {});
            crate::assert_with_log!(
                matches!(result, Ok(Some(0))),
                "leader poll completes",
                true,
                matches!(result, Ok(Some(0)))
            );
        });

        reactor.wait_until_poll_started();

        let source = TestFdSource;
        let (waker, _) = create_test_waker();
        let reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");
        let wake_calls = reactor.wake_calls();
        crate::assert_with_log!(
            wake_calls >= 1,
            "register wakes in-flight poll",
            true,
            wake_calls >= 1
        );

        reactor.release_poll();
        join.join().expect("poll thread should join");
        drop(reg);

        crate::test_complete!("io_driver_handle_register_wakes_inflight_poll");
    }

    #[test]
    fn io_driver_handle_register_preemptively_wakes_reactor() {
        init_test("io_driver_handle_register_preemptively_wakes_reactor");
        let reactor = Arc::new(WakeTrackingBlockingReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;
        let (waker, _) = create_test_waker();

        let reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");
        let wake_calls = reactor.wake_calls();
        crate::assert_with_log!(
            wake_calls >= 1,
            "register preemptively wakes reactor",
            true,
            wake_calls >= 1
        );
        drop(reg);

        crate::test_complete!("io_driver_handle_register_preemptively_wakes_reactor");
    }

    #[test]
    fn io_registration_rearm_wakes_inflight_poll() {
        init_test("io_registration_rearm_wakes_inflight_poll");
        let reactor = Arc::new(WakeTrackingBlockingReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;
        let (waker, _) = create_test_waker();
        let mut reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");
        let driver_clone = driver.clone();

        let join = std::thread::spawn(move || {
            let result = driver_clone.try_turn_with(Some(Duration::ZERO), |_event, _interest| {});
            crate::assert_with_log!(
                matches!(result, Ok(Some(0))),
                "leader poll completes",
                true,
                matches!(result, Ok(Some(0)))
            );
        });

        reactor.wait_until_poll_started();

        let (new_waker, _) = create_test_waker();
        reg.rearm(Interest::READABLE, &new_waker)
            .expect("rearm should succeed");
        let wake_calls = reactor.wake_calls();
        crate::assert_with_log!(
            wake_calls >= 1,
            "rearm wakes in-flight poll",
            true,
            wake_calls >= 1
        );

        reactor.release_poll();
        join.join().expect("poll thread should join");
        drop(reg);
        crate::assert_with_log!(
            driver.is_empty(),
            "registration cleaned up after rearm test",
            true,
            driver.is_empty()
        );

        crate::test_complete!("io_registration_rearm_wakes_inflight_poll");
    }

    #[test]
    fn io_registration_rearm_preemptively_wakes_reactor() {
        init_test("io_registration_rearm_preemptively_wakes_reactor");
        let reactor = Arc::new(WakeTrackingBlockingReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;
        let (waker, _) = create_test_waker();
        let mut reg = driver
            .register(&source, Interest::READABLE, waker)
            .expect("register should succeed");
        let baseline = reactor.wake_calls();

        let (new_waker, _) = create_test_waker();
        reg.rearm(Interest::READABLE, &new_waker)
            .expect("rearm should succeed");

        let wake_calls = reactor.wake_calls();
        crate::assert_with_log!(
            wake_calls > baseline,
            "rearm preemptively wakes reactor",
            true,
            wake_calls > baseline
        );

        crate::test_complete!("io_registration_rearm_preemptively_wakes_reactor");
    }

    #[test]
    fn metamorphic_concurrent_registrations_preserve_token_uniqueness() {
        init_test("metamorphic_concurrent_registrations_preserve_token_uniqueness");
        let reactor = Arc::new(LabReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let driver = Arc::new(IoDriverHandle::new(reactor_handle));
        let registrations = 12usize;
        let start = Arc::new(Barrier::new(registrations + 1));
        let release = Arc::new(Barrier::new(registrations + 1));
        let (tx, rx) = std::sync::mpsc::channel();

        let handles: Vec<_> = (0..registrations)
            .map(|_| {
                let driver = Arc::clone(&driver);
                let start = Arc::clone(&start);
                let release = Arc::clone(&release);
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let source = TestFdSource;
                    let (waker, _) = create_test_waker();
                    start.wait();
                    let registration = driver
                        .register(&source, Interest::READABLE, waker)
                        .expect("register should succeed");
                    tx.send(registration.token())
                        .expect("token send should succeed");
                    release.wait();
                    drop(registration);
                })
            })
            .collect();
        drop(tx);

        start.wait();

        let tokens: Vec<_> = rx.iter().take(registrations).collect();
        let unique: HashSet<_> = tokens.iter().copied().collect();

        crate::assert_with_log!(
            tokens.len() == registrations,
            "registration count",
            registrations,
            tokens.len()
        );
        crate::assert_with_log!(
            unique.len() == registrations,
            "concurrent registrations keep tokens unique",
            registrations,
            unique.len()
        );
        crate::assert_with_log!(
            driver.waker_count() == registrations,
            "all concurrent registrations stay live until release",
            registrations,
            driver.waker_count()
        );

        release.wait();

        for handle in handles {
            handle.join().expect("registration thread should join");
        }

        crate::assert_with_log!(
            driver.is_empty(),
            "dropping concurrent registrations should clean up all tokens",
            true,
            driver.is_empty()
        );
        crate::test_complete!("metamorphic_concurrent_registrations_preserve_token_uniqueness");
    }

    #[test]
    fn metamorphic_concurrent_register_drop_returns_to_zero_bookkeeping() {
        init_test("metamorphic_concurrent_register_drop_returns_to_zero_bookkeeping");
        let registrations = 8usize;
        let source = TestFdSource;

        let control_reactor = Arc::new(LabReactor::new());
        let control_handle: Arc<dyn Reactor> = control_reactor.clone();
        let control_driver = IoDriverHandle::new(control_handle);
        for _ in 0..registrations {
            let (waker, _) = create_test_waker();
            let registration = control_driver
                .register(&source, Interest::READABLE, waker)
                .expect("sequential register should succeed");
            drop(registration);
        }
        let control_stats = control_driver.stats();

        let concurrent_reactor = Arc::new(LabReactor::new());
        let concurrent_handle: Arc<dyn Reactor> = concurrent_reactor.clone();
        let concurrent_driver = Arc::new(IoDriverHandle::new(concurrent_handle));
        let start = Arc::new(Barrier::new(registrations + 1));
        let release = Arc::new(Barrier::new(registrations + 1));

        let handles: Vec<_> = (0..registrations)
            .map(|_| {
                let driver = Arc::clone(&concurrent_driver);
                let start = Arc::clone(&start);
                let release = Arc::clone(&release);
                std::thread::spawn(move || {
                    let source = TestFdSource;
                    let (waker, _) = create_test_waker();
                    start.wait();
                    let registration = driver
                        .register(&source, Interest::READABLE, waker)
                        .expect("concurrent register should succeed");
                    release.wait();
                    drop(registration);
                })
            })
            .collect();

        start.wait();
        release.wait();

        for handle in handles {
            handle.join().expect("registration thread should join");
        }

        let concurrent_stats = concurrent_driver.stats();
        crate::assert_with_log!(
            control_driver.is_empty(),
            "sequential control returns to zero live registrations",
            true,
            control_driver.is_empty()
        );
        crate::assert_with_log!(
            concurrent_driver.is_empty(),
            "concurrent register/drop returns to zero live registrations",
            true,
            concurrent_driver.is_empty()
        );
        crate::assert_with_log!(
            control_reactor.registration_count() == 0,
            "sequential control returns reactor bookkeeping to zero",
            0usize,
            control_reactor.registration_count()
        );
        crate::assert_with_log!(
            concurrent_reactor.registration_count() == 0,
            "concurrent register/drop returns reactor bookkeeping to zero",
            0usize,
            concurrent_reactor.registration_count()
        );
        crate::assert_with_log!(
            concurrent_stats.registrations == control_stats.registrations,
            "concurrent register/drop preserves total registration count",
            control_stats.registrations,
            concurrent_stats.registrations
        );
        crate::assert_with_log!(
            concurrent_stats.deregistrations == control_stats.deregistrations,
            "concurrent register/drop preserves total deregistration count",
            control_stats.deregistrations,
            concurrent_stats.deregistrations
        );
        crate::assert_with_log!(
            concurrent_stats.registrations == registrations as u64,
            "all concurrent registrations are tracked",
            registrations as u64,
            concurrent_stats.registrations
        );
        crate::assert_with_log!(
            concurrent_stats.deregistrations == registrations as u64,
            "all concurrent drops are tracked",
            registrations as u64,
            concurrent_stats.deregistrations
        );
        crate::test_complete!("metamorphic_concurrent_register_drop_returns_to_zero_bookkeeping");
    }

    #[test]
    fn io_driver_debug() {
        init_test("io_driver_debug");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriver::new(reactor);

        let debug_text = format!("{driver:?}");
        crate::assert_with_log!(
            debug_text.contains("IoDriver"),
            "debug contains type",
            true,
            debug_text.contains("IoDriver")
        );
        crate::assert_with_log!(
            debug_text.contains("waker_count"),
            "debug contains waker_count",
            true,
            debug_text.contains("waker_count")
        );
        crate::test_complete!("io_driver_debug");
    }

    #[test]
    fn io_stats_default() {
        init_test("io_stats_default");
        let stats = IoStats::default();
        crate::assert_with_log!(stats.polls == 0, "polls", 0usize, stats.polls);
        crate::assert_with_log!(
            stats.events_received == 0,
            "events received",
            0usize,
            stats.events_received
        );
        crate::assert_with_log!(
            stats.wakers_dispatched == 0,
            "wakers dispatched",
            0usize,
            stats.wakers_dispatched
        );
        crate::assert_with_log!(
            stats.unknown_tokens == 0,
            "unknown tokens",
            0usize,
            stats.unknown_tokens
        );
        crate::assert_with_log!(
            stats.registrations == 0,
            "registrations",
            0usize,
            stats.registrations
        );
        crate::assert_with_log!(
            stats.deregistrations == 0,
            "deregistrations",
            0usize,
            stats.deregistrations
        );
        crate::test_complete!("io_stats_default");
    }

    /// Integration test verifying IoDriver works with EpollReactor for real I/O.
    #[cfg(target_os = "linux")]
    mod epoll_integration {
        use super::*;
        use crate::runtime::reactor::{EpollReactor, IoUringCapabilityPolicy};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        #[test]
        fn io_driver_with_epoll_reactor_dispatches_waker() {
            super::init_test("io_driver_with_epoll_reactor_dispatches_waker");
            let reactor = Arc::new(EpollReactor::new().expect("create reactor"));
            let mut driver = IoDriver::new(reactor);

            // Create a unix socket pair
            let (sock_read, mut sock_write) = UnixStream::pair().expect("create socket pair");

            // Register with IoDriver (full flow)
            let (waker, waker_state) = create_test_waker();
            let token = driver
                .register(&sock_read, Interest::READABLE, waker)
                .expect("register should succeed");

            // Waker should not be woken yet
            let initial = waker_state.flag.load(Ordering::SeqCst);
            crate::assert_with_log!(!initial, "waker not yet woken", false, initial);

            // Write data to make sock_read readable
            sock_write.write_all(b"hello").expect("write failed");

            // Turn should poll epoll and dispatch waker
            let count = driver
                .turn(Some(Duration::from_millis(100)))
                .expect("turn should succeed");

            // Should have received the readable event and woken the waker
            crate::assert_with_log!(count >= 1, "event count", true, count >= 1);
            let flag = waker_state.flag.load(Ordering::SeqCst);
            crate::assert_with_log!(flag, "waker fired", true, flag);
            let wake_count = waker_state.count.load(Ordering::SeqCst);
            crate::assert_with_log!(wake_count == 1, "wake count", 1usize, wake_count);

            // Cleanup
            driver.deregister(token).expect("deregister should succeed");
            crate::test_complete!("io_driver_with_epoll_reactor_dispatches_waker");
        }

        #[test]
        fn io_driver_with_epoll_reactor_writable() {
            super::init_test("io_driver_with_epoll_reactor_writable");
            let reactor = Arc::new(EpollReactor::new().expect("create reactor"));
            let mut driver = IoDriver::new(reactor);

            // Create a unix socket pair
            let (sock1, _sock2) = UnixStream::pair().expect("create socket pair");

            // Register for writable
            let (waker, waker_state) = create_test_waker();
            let token = driver
                .register(&sock1, Interest::WRITABLE, waker)
                .expect("register should succeed");

            // Turn should immediately see writable event
            let count = driver
                .turn(Some(Duration::from_millis(100)))
                .expect("turn should succeed");

            crate::assert_with_log!(count >= 1, "event count", true, count >= 1);
            let flag = waker_state.flag.load(Ordering::SeqCst);
            crate::assert_with_log!(flag, "waker fired", true, flag);

            driver.deregister(token).expect("deregister should succeed");
            crate::test_complete!("io_driver_with_epoll_reactor_writable");
        }

        /// A real epoll reactor that reports a chosen backend in its capability
        /// snapshot and counts `wake` calls.
        struct CountingEpoll {
            inner: EpollReactor,
            backend: IoReactorBackend,
            wakes: AtomicUsize,
        }

        impl CountingEpoll {
            fn new(backend: IoReactorBackend) -> Self {
                Self {
                    inner: EpollReactor::new().expect("create reactor"),
                    backend,
                    wakes: AtomicUsize::new(0),
                }
            }
        }

        impl Reactor for CountingEpoll {
            fn capability_snapshot(&self) -> IoReactorCapabilitySnapshot {
                IoReactorCapabilitySnapshot::from_policy(
                    self.backend,
                    None,
                    IoUringCapabilityPolicy::default(),
                    [None, None, None, None, None, None],
                )
            }

            fn register(
                &self,
                source: &dyn Source,
                token: Token,
                interest: Interest,
            ) -> io::Result<()> {
                self.inner.register(source, token, interest)
            }

            fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
                self.inner.modify(token, interest)
            }

            fn deregister(&self, token: Token) -> io::Result<()> {
                self.inner.deregister(token)
            }

            fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
                self.inner.poll(events, timeout)
            }

            fn wake(&self) -> io::Result<()> {
                self.wakes.fetch_add(1, Ordering::SeqCst);
                self.inner.wake()
            }

            fn registration_count(&self) -> usize {
                self.inner.registration_count()
            }
        }

        /// br-asupersync-issue65-criticisms-kpmoy5.1: on an epoll-backed
        /// driver an interest change does not wake the reactor. A backend the
        /// driver cannot identify still gets the wake on every change.
        #[test]
        fn epoll_interest_changes_skip_the_reactor_wake_other_backends_keep_it() {
            super::init_test("epoll_interest_changes_skip_the_reactor_wake_other_backends_keep_it");
            for (backend, wakes_per_change) in [
                (IoReactorBackend::Epoll, 0usize),
                (IoReactorBackend::Injected, 1usize),
            ] {
                let reactor = Arc::new(CountingEpoll::new(backend));
                let handle = IoDriverHandle::new(reactor.clone());
                let (sock, _peer) = UnixStream::pair().expect("create socket pair");
                let (waker, _state) = create_test_waker();
                let mut registration = handle
                    .register(&sock, Interest::READABLE, waker.clone())
                    .expect("register");
                let before = reactor.wakes.load(Ordering::SeqCst);
                for _ in 0..10 {
                    assert!(
                        registration
                            .rearm(Interest::READABLE, &waker)
                            .expect("rearm")
                    );
                }
                registration
                    .set_interest(Interest::READABLE)
                    .expect("set_interest");
                let wakes = reactor.wakes.load(Ordering::SeqCst) - before;
                assert_eq!(
                    wakes,
                    11 * wakes_per_change,
                    "{backend:?}: reactor wakes for 10 re-arms and 1 set_interest"
                );
            }
            crate::test_complete!(
                "epoll_interest_changes_skip_the_reactor_wake_other_backends_keep_it"
            );
        }

        /// Skipping the wake is sound only because an epoll wait blocked on
        /// another thread sees a re-arm: the event must arrive with no
        /// reactor wake at all.
        #[test]
        fn epoll_rearm_reaches_a_poll_blocked_on_another_thread() {
            super::init_test("epoll_rearm_reaches_a_poll_blocked_on_another_thread");
            let reactor = Arc::new(CountingEpoll::new(IoReactorBackend::Epoll));
            let handle = IoDriverHandle::new(reactor.clone());
            let (sock, mut peer) = UnixStream::pair().expect("create socket pair");
            sock.set_nonblocking(true).expect("nonblocking");
            let (waker, state) = create_test_waker();
            let mut registration = handle
                .register(&sock, Interest::READABLE, waker.clone())
                .expect("register");

            // Fire and consume the oneshot event so the registration is disarmed.
            peer.write_all(b"1").expect("write");
            let first = handle
                .turn_with(Some(Duration::from_secs(5)), |_, _| {})
                .expect("turn");
            assert!(first >= 1, "first readable event");
            let mut buf = [0u8; 8];
            let drained = (&sock).read(&mut buf).expect("drain the first byte");
            assert_eq!(drained, 1, "drained the first write");
            let woken_before = state.count.load(Ordering::SeqCst);
            let wakes_before = reactor.wakes.load(Ordering::SeqCst);

            let poller = handle.clone();
            let blocked = std::thread::spawn(move || {
                let start = std::time::Instant::now();
                let polled = poller
                    .turn_with(Some(Duration::from_secs(30)), |_, _| {})
                    .expect("blocked turn");
                (polled, start.elapsed())
            });
            // Let the poll block, then make the socket readable while the
            // registration is disarmed, so nothing is delivered until the re-arm.
            std::thread::sleep(Duration::from_millis(200));
            peer.write_all(b"2").expect("write");
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                registration
                    .rearm(Interest::READABLE, &waker)
                    .expect("rearm")
            );

            let (polled, elapsed) = blocked.join().expect("poller thread");
            assert!(polled >= 1, "the blocked poll returned the re-armed event");
            assert!(
                elapsed < Duration::from_secs(10),
                "the blocked poll waited {elapsed:?} for the re-arm"
            );
            assert!(
                state.count.load(Ordering::SeqCst) > woken_before,
                "the re-armed event woke the waker"
            );
            assert_eq!(
                reactor.wakes.load(Ordering::SeqCst),
                wakes_before,
                "no reactor wake was used"
            );
            crate::test_complete!("epoll_rearm_reaches_a_poll_blocked_on_another_thread");
        }

        /// A waker that owns a driver handle, as a user waker can.
        struct HandleOwningWaker {
            _handle: IoDriverHandle,
        }

        // Waking does nothing; dropping the waker drops its handle, which is
        // the point.
        #[allow(clippy::manual_noop_waker)]
        impl Wake for HandleOwningWaker {
            fn wake(self: Arc<Self>) {}
        }

        /// A waker whose destructor drops a registration of the same driver.
        struct RegistrationOwningWaker {
            _registration: StdMutex<Option<IoRegistration>>,
        }

        // Waking does nothing; dropping the waker drops its registration,
        // which is the point.
        #[allow(clippy::manual_noop_waker)]
        impl Wake for RegistrationOwningWaker {
            fn wake(self: Arc<Self>) {}
        }

        /// Runs `release` on its own thread: a self-deadlock fails the test
        /// instead of hanging it.
        fn returns_within(what: &str, release: impl FnOnce() + Send + 'static) {
            let (done_tx, done) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                release();
                let _ = done_tx.send(());
            });
            let finished = done.recv_timeout(Duration::from_secs(10));
            assert!(
                !matches!(finished, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
                "{what} deadlocked: a waker was dropped under the driver lock (9kb866)"
            );
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }

        /// Registers a socket whose waker owns the driver's only handle. The
        /// returned sockets stay open until the caller drops them.
        fn registration_owning_the_last_handle(
            reactor: &Arc<dyn Reactor>,
        ) -> (
            IoRegistration,
            (UnixStream, UnixStream),
            std::sync::Weak<HandleOwningWaker>,
        ) {
            let handle = IoDriverHandle::new(Arc::clone(reactor));
            let (sock, peer) = UnixStream::pair().expect("create socket pair");
            let owner = Arc::new(HandleOwningWaker {
                _handle: handle.clone(),
            });
            let owner_alive = Arc::downgrade(&owner);
            let registration = handle
                .register(&sock, Interest::READABLE, Waker::from(owner))
                .expect("register");
            drop(handle);
            // The failing state: only the registered waker keeps the
            // dispatcher alive, so dropping that waker retires it.
            assert_eq!(owner_alive.strong_count(), 1, "the slab holds the waker");
            assert!(registration.is_active(), "the registration is live");
            assert_eq!(reactor.registration_count(), 1);
            (registration, (sock, peer), owner_alive)
        }

        /// The waker is gone, the source is deregistered, and the retired
        /// dispatcher no longer retains the reactor.
        fn assert_retired(
            reactor: &Arc<dyn Reactor>,
            owner_alive: &std::sync::Weak<HandleOwningWaker>,
        ) {
            assert_eq!(owner_alive.strong_count(), 0, "the waker was dropped");
            assert_eq!(
                reactor.registration_count(),
                0,
                "the source was deregistered"
            );
            assert_eq!(Arc::strong_count(reactor), 1, "the dispatcher was retired");
        }

        /// br-asupersync-9kb866: an I/O object dropped after its runtime
        /// removed a waker that owned the driver's last handle while holding
        /// the driver lock, and the handle's retirement then locked the driver
        /// again on the same thread.
        #[test]
        fn dropping_a_registration_whose_waker_owns_the_last_handle_retires_the_driver() {
            super::init_test(
                "dropping_a_registration_whose_waker_owns_the_last_handle_retires_the_driver",
            );
            let reactor: Arc<dyn Reactor> = Arc::new(EpollReactor::new().expect("reactor"));
            let (registration, _sockets, owner_alive) =
                registration_owning_the_last_handle(&reactor);
            returns_within("dropping the registration", move || drop(registration));
            assert_retired(&reactor, &owner_alive);
            crate::test_complete!(
                "dropping_a_registration_whose_waker_owns_the_last_handle_retires_the_driver"
            );
        }

        #[test]
        fn deregistering_a_registration_whose_waker_owns_the_last_handle_retires_the_driver() {
            super::init_test(
                "deregistering_a_registration_whose_waker_owns_the_last_handle_retires_the_driver",
            );
            let reactor: Arc<dyn Reactor> = Arc::new(EpollReactor::new().expect("reactor"));
            let (registration, _sockets, owner_alive) =
                registration_owning_the_last_handle(&reactor);
            returns_within("deregistering the registration", move || {
                registration.deregister().expect("deregister");
            });
            assert_retired(&reactor, &owner_alive);
            crate::test_complete!(
                "deregistering_a_registration_whose_waker_owns_the_last_handle_retires_the_driver"
            );
        }

        /// A re-arm or waker update that replaces the handle-owning waker
        /// retires the dispatcher too, and the registration stays usable.
        #[test]
        fn replacing_a_waker_that_owns_the_last_handle_retires_the_driver() {
            super::init_test("replacing_a_waker_that_owns_the_last_handle_retires_the_driver");
            for rearm in [true, false] {
                let reactor: Arc<dyn Reactor> = Arc::new(EpollReactor::new().expect("reactor"));
                let (registration, _sockets, owner_alive) =
                    registration_owning_the_last_handle(&reactor);
                returns_within("replacing the waker", move || {
                    let mut registration = registration;
                    let (waker, _state) = create_test_waker();
                    let replaced = if rearm {
                        registration
                            .rearm(Interest::READABLE, &waker)
                            .expect("rearm")
                    } else {
                        registration.update_waker(waker)
                    };
                    assert!(replaced, "the slab slot held the replaced waker");
                    drop(registration);
                });
                assert_retired(&reactor, &owner_alive);
            }
            crate::test_complete!("replacing_a_waker_that_owns_the_last_handle_retires_the_driver");
        }

        /// The same lock discipline admits any waker destructor that uses the
        /// driver, such as one that owns another registration of it.
        #[test]
        fn a_displaced_waker_can_drop_a_registration_of_the_same_driver() {
            super::init_test("a_displaced_waker_can_drop_a_registration_of_the_same_driver");
            let reactor: Arc<dyn Reactor> = Arc::new(EpollReactor::new().expect("reactor"));
            let backend = Arc::clone(&reactor);
            // Every handle and registration lives on the bounded thread: after
            // a deadlock, dropping one here would block on the held driver.
            returns_within("replacing the registration-owning waker", move || {
                let handle = IoDriverHandle::new(Arc::clone(&backend));
                let (inner_sock, _inner_peer) = UnixStream::pair().expect("create socket pair");
                let (outer_sock, _outer_peer) = UnixStream::pair().expect("create socket pair");
                let (plain, _plain_state) = create_test_waker();
                let inner = handle
                    .register(&inner_sock, Interest::READABLE, plain)
                    .expect("register inner");
                let owner = Arc::new(RegistrationOwningWaker {
                    _registration: StdMutex::new(Some(inner)),
                });
                let owner_alive = Arc::downgrade(&owner);
                let outer = handle
                    .register(&outer_sock, Interest::READABLE, Waker::from(owner))
                    .expect("register outer");
                assert_eq!(backend.registration_count(), 2);
                assert_eq!(owner_alive.strong_count(), 1, "the slab holds the waker");

                let (waker, _state) = create_test_waker();
                assert!(
                    handle.update_waker(outer.token(), waker),
                    "the waker was replaced"
                );
                assert_eq!(
                    owner_alive.strong_count(),
                    0,
                    "the replaced waker was dropped"
                );
                assert_eq!(
                    backend.registration_count(),
                    1,
                    "its destructor deregistered the inner source"
                );
                assert_eq!(handle.waker_count(), 1, "only the outer waker remains");
                drop(outer);
                assert_eq!(backend.registration_count(), 0);
            });
            assert_eq!(Arc::strong_count(&reactor), 1, "the dispatcher was retired");
            crate::test_complete!("a_displaced_waker_can_drop_a_registration_of_the_same_driver");
        }

        /// The public sequence behind 9kb866: an I/O object parked by a
        /// runtime's root future and dropped after that runtime. Default
        /// builds construct this platform reactor.
        #[test]
        fn an_io_object_dropped_after_its_runtime_does_not_deadlock() {
            use crate::io::{AsyncRead, ReadBuf};
            use std::pin::Pin;
            use std::task::Poll;
            super::init_test("an_io_object_dropped_after_its_runtime_does_not_deadlock");
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("local address");
            for multi_worker in [false, true] {
                let runtime = if multi_worker {
                    crate::runtime::RuntimeBuilder::new().worker_threads(2)
                } else {
                    crate::runtime::RuntimeBuilder::current_thread()
                }
                .build()
                .expect("native runtime");
                let (stream, parked) = runtime.block_on(async {
                    let mut stream = crate::net::TcpStream::connect(addr).await.expect("connect");
                    // Park one read: the root's waker stays in the driver slab.
                    let parked = std::future::poll_fn(|task_cx| {
                        let mut byte = [0u8; 1];
                        let mut buf = ReadBuf::new(&mut byte);
                        Poll::Ready(
                            Pin::new(&mut stream)
                                .poll_read(task_cx, &mut buf)
                                .is_pending(),
                        )
                    })
                    .await;
                    (stream, parked)
                });
                let (_server, _) = listener.accept().expect("accept");
                assert!(
                    parked,
                    "the read parked on the reactor (multi_worker={multi_worker})"
                );
                drop(runtime);
                returns_within("dropping the stream after its runtime", move || {
                    drop(stream)
                });
            }
            crate::test_complete!("an_io_object_dropped_after_its_runtime_does_not_deadlock");
        }

        /// GH#85: a parked root must not keep the dispatcher alive after the
        /// runtime's workers stop. A second registration observes dispatcher
        /// retirement while the original stream and its root waker still live.
        #[test]
        fn parked_root_waker_does_not_retain_a_dropped_runtime_driver() {
            use crate::io::{AsyncRead, ReadBuf};
            use std::pin::Pin;
            use std::task::Poll;

            returns_within("retiring a runtime with a parked root socket", || {
                for multi_worker in [false, true] {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let address = listener.local_addr().unwrap();
                    let observer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    let runtime = if multi_worker {
                        crate::runtime::RuntimeBuilder::new().worker_threads(2)
                    } else {
                        crate::runtime::RuntimeBuilder::current_thread()
                    }
                    .build()
                    .unwrap();
                    let (stream, registration) = runtime.block_on(async {
                        let mut stream = crate::net::TcpStream::connect(address).await.unwrap();
                        std::future::poll_fn(|cx| {
                            let mut byte = [0_u8; 1];
                            let mut buf = ReadBuf::new(&mut byte);
                            assert!(Pin::new(&mut stream).poll_read(cx, &mut buf).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        let driver = crate::Cx::current().unwrap().io_driver_handle().unwrap();
                        let registration = driver
                            .register(&observer, Interest::READABLE, Waker::noop().clone())
                            .unwrap();
                        (stream, registration)
                    });
                    let (mut peer, _) = listener.accept().unwrap();
                    assert!(registration.is_active());
                    // The root has finished, so no task remains. Its parked
                    // stream and the observer are live I/O registrations, which
                    // keep a runtime non-quiescent by contract
                    // (RuntimeState::is_quiescent, 29f4cdd7d).
                    assert!(
                        runtime
                            .task_inspector(Default::default())
                            .list_active_tasks()
                            .is_empty(),
                        "the root task retired (multi_worker={multi_worker})"
                    );
                    assert!(
                        !runtime.is_quiescent(),
                        "live registrations are I/O work (multi_worker={multi_worker})"
                    );
                    drop(runtime);
                    assert!(
                        !registration.is_active(),
                        "a root waker retained the stopped runtime (multi_worker={multi_worker})"
                    );
                    drop(registration);
                    drop(stream);
                    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                    assert_eq!(peer.read(&mut [0_u8; 1]).unwrap(), 0);
                }
            });
        }
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn registration_identity_tracks_shared_dispatchers_and_rejects_retired_ones() {
        let reactor = Arc::new(LabReactor::new());
        let first = IoDriverHandle::new(reactor.clone());
        let shared = IoDriverHandle::new(reactor.clone());
        let other = IoDriverHandle::new(Arc::new(LabReactor::new()));
        let (waker, wakes) = create_test_waker();
        let registration = first
            .register(&TestFdSource, Interest::READABLE, waker)
            .unwrap();
        assert!(registration.belongs_to(&first));
        assert!(registration.belongs_to(&shared));
        assert!(!registration.belongs_to(&other));
        reactor.set_ready(registration.token(), Event::readable(registration.token()));
        shared.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap();
        assert_eq!(wakes.count.load(Ordering::SeqCst), 1);
        drop(first);
        assert!(registration.is_active());
        drop(shared);
        assert!(!registration.is_active());

        let successor = IoDriverHandle::new(reactor.clone());
        assert!(!registration.belongs_to(&successor));
        let live = successor
            .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
            .unwrap();
        assert_ne!(live.token(), registration.token());
        drop(registration);
        assert_eq!(
            successor.waker_count(),
            1,
            "old cleanup must preserve the successor"
        );
        assert_eq!(reactor.registration_count(), 1);
        drop(live);
        assert_eq!(successor.waker_count(), 0);
        assert_eq!(reactor.registration_count(), 0);
    }

    #[test]
    fn runtime_service_revocation_preserves_shared_and_manual_owners() {
        let reactor = Arc::new(LabReactor::new());
        let manual = IoDriverHandle::new(reactor.clone());
        let stopped = manual.for_runtime();
        let peer = manual.for_runtime();
        let (stopped_waker, stopped_wakes) = create_test_waker();
        let (peer_waker, peer_wakes) = create_test_waker();
        let (manual_waker, manual_wakes) = create_test_waker();
        let mut stopped_registration = stopped
            .register(&TestFdSource, Interest::READABLE, stopped_waker.clone())
            .unwrap();
        let mut peer_registration = peer
            .register(&TestFdSource, Interest::READABLE, peer_waker.clone())
            .unwrap();
        let mut manual_registration = manual
            .register(&TestFdSource, Interest::READABLE, manual_waker.clone())
            .unwrap();
        let peer_token = peer_registration.token();
        let manual_token = manual_registration.token();

        stopped.revoke_runtime_service();
        assert!(!stopped.clone().is_service_available());
        assert!(peer.is_service_available());
        assert!(manual.is_service_available());
        assert_eq!(stopped_wakes.count.load(Ordering::SeqCst), 0);
        stopped.notify_revoked_service();
        stopped.notify_revoked_service();
        assert_eq!(stopped_wakes.count.load(Ordering::SeqCst), 1);
        assert_eq!(peer_wakes.count.load(Ordering::SeqCst), 0);
        assert_eq!(manual_wakes.count.load(Ordering::SeqCst), 0);
        assert_eq!(manual.waker_count(), 3);
        assert_eq!(reactor.registration_count(), 3);

        assert_eq!(
            stopped_registration
                .rearm(Interest::READABLE, &stopped_waker)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            stopped
                .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        // An interest-only update must keep the original stored waker.
        // Replacing peer slots with no-op wakers during revocation would
        // silently break this public manual-driver usage.
        peer_registration.set_interest(Interest::READABLE).unwrap();
        manual_registration
            .set_interest(Interest::READABLE)
            .unwrap();
        assert_eq!(peer_registration.token(), peer_token);
        assert_eq!(manual_registration.token(), manual_token);
        reactor.set_ready(peer_token, Event::readable(peer_token));
        reactor.set_ready(manual_token, Event::readable(manual_token));
        manual.turn_with(Some(Duration::ZERO), |_, _| {}).unwrap();
        assert_eq!(peer_wakes.count.load(Ordering::SeqCst), 1);
        assert_eq!(manual_wakes.count.load(Ordering::SeqCst), 1);

        // Service refusal must not disable physical token cleanup.
        drop(stopped_registration);
        assert_eq!(manual.waker_count(), 2);
        assert_eq!(reactor.registration_count(), 2);
        drop(peer_registration);
        drop(manual_registration);
        assert!(manual.is_empty());
        assert!(manual.lock().service_tokens.is_empty());
        assert_eq!(reactor.registration_count(), 0);
    }

    #[test]
    fn runtime_service_revocation_notifies_registration_admitted_during_shutdown() {
        use std::sync::mpsc;

        struct HeldRegistration {
            inner: LabReactor,
            entered: mpsc::Sender<()>,
            release: StdMutex<mpsc::Receiver<()>>,
        }

        impl Reactor for HeldRegistration {
            fn register(
                &self,
                source: &dyn Source,
                token: Token,
                interest: Interest,
            ) -> io::Result<()> {
                self.inner.register(source, token, interest)?;
                self.entered.send(()).expect("registration observer");
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release admitted registration");
                Ok(())
            }

            fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
                self.inner.modify(token, interest)
            }

            fn deregister(&self, token: Token) -> io::Result<()> {
                self.inner.deregister(token)
            }

            fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
                self.inner.poll(events, timeout)
            }

            fn wake(&self) -> io::Result<()> {
                self.inner.wake()
            }

            fn registration_count(&self) -> usize {
                self.inner.registration_count()
            }
        }

        let (entered, entered_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let reactor = Arc::new(HeldRegistration {
            inner: LabReactor::new(),
            entered,
            release: StdMutex::new(release_rx),
        });
        let driver = IoDriverHandle::new(reactor).for_runtime();
        let (waker, wakes) = create_test_waker();
        let registering = driver.clone();
        let register_thread = std::thread::spawn(move || {
            registering.register(&TestFdSource, Interest::READABLE, waker)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("register is inside the driver gate before revocation");
        driver.revoke_runtime_service();
        let notifying = driver.clone();
        let notify_thread = std::thread::spawn(move || notifying.notify_revoked_service());
        release.send(()).expect("finish admitted registration");
        let mut registration = register_thread.join().unwrap().unwrap();
        notify_thread.join().unwrap();

        assert_eq!(wakes.count.load(Ordering::SeqCst), 1);
        assert_eq!(
            registration
                .rearm(Interest::READABLE, Waker::noop())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        drop(registration);
        assert!(driver.is_empty());
    }

    #[test]
    fn runtime_service_revocation_runs_wake_and_refusal_cleanup_outside_driver_gate() {
        struct ReentrantWake {
            driver: IoDriverHandle,
            wakes: Arc<AtomicUsize>,
            drops: Arc<AtomicUsize>,
        }

        impl Wake for ReentrantWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                assert_eq!(self.driver.waker_count(), 1);
                assert_eq!(
                    self.driver
                        .register(&TestFdSource, Interest::READABLE, Waker::noop().clone())
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::NotConnected
                );
                self.wakes.fetch_add(1, Ordering::SeqCst);
            }
        }

        impl Drop for ReentrantWake {
            fn drop(&mut self) {
                assert_eq!(self.driver.waker_count(), 1);
                self.drops.fetch_add(1, Ordering::SeqCst);
            }
        }

        let driver = IoDriverHandle::new(Arc::new(LabReactor::new())).for_runtime();
        let wakes = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        let make_waker = || {
            Waker::from(Arc::new(ReentrantWake {
                driver: driver.clone(),
                wakes: Arc::clone(&wakes),
                drops: Arc::clone(&drops),
            }))
        };
        let registration = driver
            .register(&TestFdSource, Interest::READABLE, make_waker())
            .unwrap();
        driver.revoke_runtime_service();
        driver.notify_revoked_service();
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            driver
                .register(&TestFdSource, Interest::READABLE, make_waker())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert!(!driver.update_waker(registration.token(), make_waker()));
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        assert!(!registration.update_waker(make_waker()));
        assert_eq!(drops.load(Ordering::SeqCst), 4);
        drop(registration);
        assert!(driver.is_empty());
    }

    #[test]
    fn io_stats_debug_clone_default() {
        let s = IoStats::default();
        let dbg = format!("{s:?}");
        assert!(dbg.contains("IoStats"));

        let s2 = s;
        assert_eq!(s2.polls, 0);
        assert_eq!(s2.events_received, 0);
        assert_eq!(s2.registrations, 0);
    }

    #[test]
    fn io_uring_capability_snapshot_is_immutable_for_injected_driver() {
        use crate::runtime::reactor::{IoReactorBackend, IoUringCapability};

        let handle = IoDriverHandle::new(Arc::new(LabReactor::new()));
        let snapshot = handle.capability_snapshot();
        assert_eq!(snapshot.backend(), IoReactorBackend::Injected);
        assert_eq!(snapshot.selection_fallback(), None);
        for capability in IoUringCapability::ALL {
            let decision = snapshot.decision(capability);
            assert_eq!(decision.capability(), capability);
            assert!(!decision.requested());
            assert!(!decision.active());
        }
        assert_eq!(handle.clone().capability_snapshot(), snapshot);
    }

    #[test]
    fn on_event_callback_does_not_deadlock() {
        // Test that on_event callbacks can call back into the driver without deadlocking.
        // This is a regression test for the deadlock issue where on_event was called
        // while holding the inner mutex.

        let reactor = Arc::new(LabReactor::new());
        let reactor_handle: Arc<dyn Reactor> = reactor.clone();
        let handle = IoDriverHandle::new(reactor_handle);
        let source = TestFdSource;

        let (waker, waker_state) = create_test_waker();
        let registration = handle
            .register(&source, Interest::READABLE, waker)
            .expect("register test source");
        reactor.inject_event(
            registration.token,
            Event::readable(registration.token),
            Duration::ZERO,
        );

        // Clone handle to capture in callback
        let handle_clone = handle.clone();
        let callback_executed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_clone = callback_executed.clone();

        // Simulate on_event callback that tries to access the driver
        let on_event = move |_event: &Event, _interest: Option<Interest>| {
            flag_clone.store(true, std::sync::atomic::Ordering::SeqCst);

            // This would deadlock if the callback is invoked while holding the mutex
            // Try to access driver stats (requires acquiring the mutex)
            let _stats = handle_clone.stats();

            // Try to check if driver is empty (also requires mutex access)
            let _empty = handle_clone.is_empty();
        };

        let events = handle
            .turn_with(Some(Duration::ZERO), on_event)
            .expect("turn_with should dispatch injected event");

        // Verify the callback was executed
        assert!(callback_executed.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(events, 1);
        assert!(waker_state.flag.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[derive(Clone, Copy)]
    enum DispatchPanicMode {
        Never,
        Wake,
        Retirement,
        Both,
    }

    struct OpaqueDispatchPanic;

    impl Drop for OpaqueDispatchPanic {
        fn drop(&mut self) {
            panic!("secondary dispatch payload must not be dropped");
        }
    }

    struct DispatchPanicProbe {
        mode: DispatchPanicMode,
        opaque_payload: bool,
        wakes: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
    }

    impl Wake for DispatchPanicProbe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            if matches!(self.mode, DispatchPanicMode::Wake | DispatchPanicMode::Both) {
                if self.opaque_payload {
                    std::panic::panic_any(OpaqueDispatchPanic);
                }
                panic!("first wake failure");
            }
        }
    }

    impl Drop for DispatchPanicProbe {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            if matches!(
                self.mode,
                DispatchPanicMode::Retirement | DispatchPanicMode::Both
            ) {
                if self.opaque_payload {
                    std::panic::panic_any(OpaqueDispatchPanic);
                }
                panic!("first retirement failure");
            }
        }
    }

    fn dispatch_panic_probe(
        mode: DispatchPanicMode,
        opaque_payload: bool,
    ) -> (Waker, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let wakes = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(DispatchPanicProbe {
            mode,
            opaque_payload,
            wakes: Arc::clone(&wakes),
            drops: Arc::clone(&drops),
        }));
        (waker, wakes, drops)
    }

    // A consuming wake could abort if its callback and final-owner destructor
    // both panic. Keep that pre-fix failure inside a child process.
    fn dispatch_panic_test_child(test_name: &str) -> bool {
        const CHILD_ENV: &str = "ASUPERSYNC_IO_DISPATCH_PANIC_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).as_deref() == Some(std::ffi::OsStr::new(test_name)) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                &format!("runtime::io_driver::tests::{test_name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, test_name)
            .output()
            .expect("run isolated I/O dispatch regression");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed; 0 failed"),
            "I/O dispatch regression child failed: {}\n{stdout}\n{stderr}",
            output.status
        );
        false
    }

    #[test]
    fn dispatch_wake_and_retirement_panics_preserve_fanout() {
        let name = "dispatch_wake_and_retirement_panics_preserve_fanout";
        if !dispatch_panic_test_child(name) {
            return;
        }
        init_test(name);
        for mode in [
            DispatchPanicMode::Wake,
            DispatchPanicMode::Retirement,
            DispatchPanicMode::Both,
        ] {
            let (first, first_wakes, first_drops) = dispatch_panic_probe(mode, false);
            let (second, second_wakes, second_drops) =
                dispatch_panic_probe(DispatchPanicMode::Both, true);
            let (last, last_state) = create_test_waker();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                wake_each([first, second, last]);
            }));
            let panic = result.expect_err("the first dispatch failure must remain observable");
            let expected = if matches!(mode, DispatchPanicMode::Retirement) {
                "first retirement failure"
            } else {
                "first wake failure"
            };
            assert_eq!(panic.downcast_ref::<&str>(), Some(&expected));
            assert_eq!(first_wakes.load(Ordering::SeqCst), 1);
            assert_eq!(first_drops.load(Ordering::SeqCst), 1);
            assert_eq!(second_wakes.load(Ordering::SeqCst), 1);
            assert_eq!(second_drops.load(Ordering::SeqCst), 1);
            assert_eq!(last_state.count.load(Ordering::SeqCst), 1);
        }
        crate::test_complete!(name);
    }

    #[test]
    fn retirement_batch_panics_preserve_cleanup_without_waking() {
        let name = "retirement_batch_panics_preserve_cleanup_without_waking";
        if !dispatch_panic_test_child(name) {
            return;
        }
        init_test(name);
        let (first, first_wakes, first_drops) =
            dispatch_panic_probe(DispatchPanicMode::Retirement, false);
        let (second, second_wakes, second_drops) =
            dispatch_panic_probe(DispatchPanicMode::Retirement, true);
        let (last, last_wakes, last_drops) = dispatch_panic_probe(DispatchPanicMode::Never, false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            retire_each([first, second, last]);
        }));
        let panic = result.expect_err("the first retirement failure must remain observable");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"first retirement failure")
        );
        for wakes in [first_wakes, second_wakes, last_wakes] {
            assert_eq!(wakes.load(Ordering::SeqCst), 0);
        }
        for drops in [first_drops, second_drops, last_drops] {
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
        crate::test_complete!(name);
    }

    #[test]
    fn callback_panic_precedes_opaque_wake_and_retirement_panics() {
        let name = "callback_panic_precedes_opaque_wake_and_retirement_panics";
        if !dispatch_panic_test_child(name) {
            return;
        }
        init_test(name);
        let (panicking, wakes, drops) = dispatch_panic_probe(DispatchPanicMode::Both, true);
        let (last, last_state) = create_test_waker();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_callbacks_then_wake(|| panic!("event callback failed"), [panicking, last]);
        }));
        let panic = result.expect_err("the callback failure must remain observable");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"event callback failed"));
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(last_state.count.load(Ordering::SeqCst), 1);
        crate::test_complete!(name);
    }

    #[test]
    fn dispatch_during_unwind_preserves_original_failure() {
        let name = "dispatch_during_unwind_preserves_original_failure";
        if !dispatch_panic_test_child(name) {
            return;
        }
        init_test(name);

        struct DispatchOnDrop(Option<[Waker; 2]>);

        impl Drop for DispatchOnDrop {
            fn drop(&mut self) {
                run_callbacks_then_wake(
                    || panic!("cleanup callback failed"),
                    self.0.take().expect("one cleanup batch"),
                );
            }
        }

        let (panicking, wakes, drops) = dispatch_panic_probe(DispatchPanicMode::Both, true);
        let (last, last_state) = create_test_waker();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _batch = DispatchOnDrop(Some([panicking, last]));
            panic!("original operation failed");
        }));
        let panic = result.expect_err("the original operation failure must remain observable");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"original operation failed")
        );
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(last_state.count.load(Ordering::SeqCst), 1);
        crate::test_complete!(name);
    }

    struct PanickingWaker;

    impl Wake for PanickingWaker {
        fn wake(self: Arc<Self>) {
            panic!("this waker panics on purpose");
        }
    }

    /// Registers a well-behaved waker, a panicking one and another
    /// well-behaved one, all ready in one batch, so one of the well-behaved
    /// wakers comes after the panicking one whatever the dispatch order.
    fn ready_batch_around_a_panicking_waker(
        reactor: &LabReactor,
        register_waker: &mut dyn FnMut(Waker) -> Token,
    ) -> [Arc<FlagWaker>; 2] {
        let (before, before_state) = create_test_waker();
        let (after, after_state) = create_test_waker();
        let tokens = [
            register_waker(before),
            register_waker(Waker::from(Arc::new(PanickingWaker))),
            register_waker(after),
        ];
        for token in tokens {
            reactor
                .register(&TestFdSource, token, Interest::READABLE)
                .expect("register");
            reactor.inject_event(token, Event::readable(token), Duration::ZERO);
        }
        [before_state, after_state]
    }

    #[test]
    fn a_panicking_waker_does_not_strand_the_rest_of_its_batch() {
        init_test("a_panicking_waker_does_not_strand_the_rest_of_its_batch");
        let reactor = Arc::new(LabReactor::new());
        let mut driver = IoDriver::new(reactor.clone());
        let states = ready_batch_around_a_panicking_waker(&reactor, &mut |waker| {
            driver.register_waker(waker)
        });

        let turn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            driver.turn(Some(Duration::from_millis(10)))
        }));
        assert!(turn.is_err(), "the waker's panic still reaches the caller");
        for state in &states {
            assert!(state.flag.load(Ordering::SeqCst), "every other waker fired");
        }
        crate::test_complete!("a_panicking_waker_does_not_strand_the_rest_of_its_batch");
    }

    #[test]
    fn a_panicking_waker_does_not_strand_the_rest_of_a_handle_turn() {
        init_test("a_panicking_waker_does_not_strand_the_rest_of_a_handle_turn");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriverHandle::new(reactor.clone());
        let mut tokens = Vec::new();
        let states = ready_batch_around_a_panicking_waker(&reactor, &mut |waker| {
            let token = driver.lock().register_waker(waker);
            tokens.push(token);
            token
        });

        let turn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            driver.turn_with(Some(Duration::from_millis(10)), |_, _| {})
        }));
        assert!(turn.is_err(), "the waker's panic still reaches the caller");
        for state in &states {
            assert!(state.flag.load(Ordering::SeqCst), "every other waker fired");
        }
        // Since 8ff71ca3e (GH#85) retiring the last handle wakes every waker
        // still registered and re-raises the first panic. Deregister this
        // test's wakers so the deliberate panic stays inside the turn under test.
        for token in tokens {
            driver.lock().deregister_waker(token);
        }
        crate::test_complete!("a_panicking_waker_does_not_strand_the_rest_of_a_handle_turn");
    }

    /// Registers two well-behaved wakers, both ready in one batch.
    fn ready_batch_of_two(
        reactor: &LabReactor,
        register_waker: &mut dyn FnMut(Waker) -> Token,
    ) -> [Arc<FlagWaker>; 2] {
        let (first, first_state) = create_test_waker();
        let (second, second_state) = create_test_waker();
        for waker in [first, second] {
            let token = register_waker(waker);
            reactor
                .register(&TestFdSource, token, Interest::READABLE)
                .expect("register");
            reactor.inject_event(token, Event::readable(token), Duration::ZERO);
        }
        [first_state, second_state]
    }

    /// br-asupersync-n89rul L4: an event callback that panics on the batch's
    /// first event still lets every waker of the batch fire, and the panic
    /// still reaches the caller.
    #[test]
    fn a_panicking_event_callback_does_not_strand_its_batch() {
        init_test("a_panicking_event_callback_does_not_strand_its_batch");
        let reactor = Arc::new(LabReactor::new());
        let mut driver = IoDriver::new(reactor.clone());
        let states = ready_batch_of_two(&reactor, &mut |waker| driver.register_waker(waker));

        let turn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            driver.turn_with(Some(Duration::from_millis(10)), |_, _| {
                panic!("this callback panics on purpose");
            })
        }));
        assert!(
            turn.is_err(),
            "the callback's panic still reaches the caller"
        );
        for state in &states {
            assert!(
                state.flag.load(Ordering::SeqCst),
                "every waker of the batch fired"
            );
        }
        crate::test_complete!("a_panicking_event_callback_does_not_strand_its_batch");
    }

    /// The same through `IoDriverHandle::turn_with`, which the runtime's
    /// workers drive.
    #[test]
    fn a_panicking_event_callback_does_not_strand_a_handle_turn() {
        init_test("a_panicking_event_callback_does_not_strand_a_handle_turn");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriverHandle::new(reactor.clone());
        let states = ready_batch_of_two(&reactor, &mut |waker| driver.lock().register_waker(waker));

        let turn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            driver.turn_with(Some(Duration::from_millis(10)), |_, _| {
                panic!("this callback panics on purpose");
            })
        }));
        assert!(
            turn.is_err(),
            "the callback's panic still reaches the caller"
        );
        for state in &states {
            assert!(
                state.flag.load(Ordering::SeqCst),
                "every waker of the batch fired"
            );
        }
        crate::test_complete!("a_panicking_event_callback_does_not_strand_a_handle_turn");
    }

    /// r13 E2 #7: `rearm` compared its waker with the one it had stored
    /// last, not with the slab slot. A waker that `update_waker` put in the
    /// slot in between went unseen, so the next event woke that waker and the
    /// task that had just re-armed was never woken. A slot removed through
    /// the public driver lock was likewise reported as still valid.
    #[test]
    fn io_registration_rearm_compares_its_waker_with_the_slab_slot() {
        init_test("io_registration_rearm_compares_its_waker_with_the_slab_slot");
        let reactor = Arc::new(LabReactor::new());
        let driver = IoDriverHandle::new(reactor.clone());
        let source = TestFdSource;
        let (waker_a, state_a) = create_test_waker();
        let (waker_b, state_b) = create_test_waker();
        let mut reg = driver
            .register(&source, Interest::READABLE, waker_a.clone())
            .expect("register should succeed");
        let token = reg.token();

        let valid = reg
            .rearm(Interest::READABLE, &waker_a)
            .expect("first rearm should succeed");
        crate::assert_with_log!(valid, "first rearm keeps the slot", true, valid);
        let updated = reg.update_waker(waker_b);
        crate::assert_with_log!(updated, "update_waker stores waker b", true, updated);
        let valid = reg
            .rearm(Interest::READABLE, &waker_a)
            .expect("rearm after update_waker should succeed");
        crate::assert_with_log!(valid, "second rearm keeps the slot", true, valid);

        reactor.inject_event(token, Event::readable(token), Duration::ZERO);
        let dispatched = driver
            .lock()
            .turn(Some(Duration::from_millis(10)))
            .expect("turn should succeed");
        crate::assert_with_log!(dispatched == 1, "one event", 1usize, dispatched);
        let woken_a = state_a.count.load(Ordering::SeqCst);
        crate::assert_with_log!(woken_a == 1, "the re-armed waker is woken", 1usize, woken_a);
        let woken_b = state_b.count.load(Ordering::SeqCst);
        crate::assert_with_log!(woken_b == 0, "the replaced waker is not", 0usize, woken_b);

        driver.lock().deregister_waker(token);
        let valid = reg
            .rearm(Interest::READABLE, &waker_a)
            .expect("rearm of a removed slot should succeed");
        crate::assert_with_log!(!valid, "a removed slot is reported", false, valid);

        drop(reg);
        crate::test_complete!("io_registration_rearm_compares_its_waker_with_the_slab_slot");
    }
}

#[cfg(test)]
#[path = "io_driver_conformance_tests.rs"]
pub mod io_driver_conformance_tests;

#[cfg(test)]
#[path = "io_driver_io_driver_conformance_integration_inline_tests.rs"]
mod io_driver_conformance_integration;

#[cfg(all(test, unix))]
#[path = "io_driver/mutation_wake_tests.rs"]
mod mutation_wake_tests;
