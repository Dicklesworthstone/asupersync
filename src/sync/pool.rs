//! Cancel-safe resource pooling with obligation-based return semantics.
//!
//! This module provides a generic resource pooling framework that integrates with
//! asupersync's cancel-safety guarantees. Resources are managed through an
//! obligation-based contract: when a [`PooledResource`] is dropped (or explicitly
//! returned), the underlying resource is automatically sent back to the pool.
//!
//! # Getting Started
//!
//! ## Using the Generic Pool
//!
//! The easiest way to create a pool is with [`GenericPool`] and a factory function:
//!
//! ```no_run
//! use asupersync::Cx;
//! use asupersync::io::AsyncWriteExt;
//! use asupersync::net::TcpStream;
//! use asupersync::sync::{GenericPool, Pool, PoolConfig};
//!
//! // A factory is any `Fn() -> impl Future<Output = Result<R, E>>`.
//! let factory = || async { TcpStream::connect("localhost:5432").await };
//!
//! // Create pool with configuration
//! let pool = GenericPool::new(factory, PoolConfig::default());
//!
//! // Acquire and use a resource
//! async fn example(
//!     cx: &Cx,
//!     pool: &impl Pool<Resource = TcpStream>,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!     let mut conn = pool.acquire(cx).await?;
//!     conn.write_all(b"SELECT 1").await?;
//!     conn.return_to_pool();  // Or just drop - both work!
//!     Ok(())
//! }
//! # let _ = pool;
//! ```
//!
//! ## Implementing the Pool Trait
//!
//! For custom pool implementations, implement the [`Pool`] trait:
//!
//! ```
//! use asupersync::sync::{Pool, PooledResource, PoolStats, PoolFuture, PoolReturnSender};
//! use asupersync::Cx;
//! use std::sync::mpsc;
//!
//! struct MyPool {
//!     return_tx: PoolReturnSender<Vec<u8>>,
//! }
//!
//! impl Pool for MyPool {
//!     type Resource = Vec<u8>;
//!     type Error = std::io::Error;
//!
//!     fn acquire<'a>(&'a self, cx: &'a Cx) -> PoolFuture<'a, Result<PooledResource<Self::Resource>, Self::Error>> {
//!         let resource = vec![0u8; 128];
//!         let pooled = PooledResource::new(resource, self.return_tx.clone());
//!         Box::pin(async move { Ok(pooled) })
//!     }
//!
//!     fn try_acquire(&self) -> Option<PooledResource<Self::Resource>> {
//!         Some(PooledResource::new(vec![0u8; 128], self.return_tx.clone()))
//!     }
//!
//!     fn stats(&self) -> PoolStats { PoolStats::default() }
//!
//!     fn close(&self) -> PoolFuture<'_, ()> {
//!         Box::pin(async move { })
//!     }
//! }
//! ```
//!
//! # Configuration Guide
//!
//! [`PoolConfig`] provides fine-grained control over pool behavior:
//!
//! | Option | Default | Description |
//! |--------|---------|-------------|
//! | `min_size` | 1 | Resources `WarmupStrategy::RequireMinimum` requires warm-up to create |
//! | `max_size` | 10 | Maximum total resources |
//! | `acquire_timeout` | 30s | Timeout for acquire operations |
//! | `idle_timeout` | 600s | Max time a resource can be idle |
//! | `max_lifetime` | 3600s | Max lifetime of a resource |
//!
//! ```
//! use asupersync::sync::PoolConfig;
//! use std::time::Duration;
//!
//! let config = PoolConfig::with_max_size(20)
//!     .min_size(5)
//!     .acquire_timeout(Duration::from_secs(10))
//!     .idle_timeout(Duration::from_secs(300))
//!     .max_lifetime(Duration::from_secs(1800));
//! ```
//!
//! # Cancel-Safety Patterns
//!
//! The pool is designed for cancel-safety at every phase:
//!
//! ## Cancellation During Wait
//!
//! If a task is cancelled while waiting for a resource (pool at capacity),
//! no resource is leaked. The waiter is simply removed from the queue.
//!
//! ## Cancellation While Holding
//!
//! If a task is cancelled while holding a resource, the [`PooledResource`]'s
//! [`Drop`] implementation ensures the resource is returned to the pool:
//!
//! ```no_run
//! use asupersync::Cx;
//! use asupersync::sync::Pool;
//! # struct DbConn;
//! # impl DbConn {
//! #     async fn query(&self, _sql: &str) -> std::io::Result<Vec<String>> {
//! #         Ok(Vec::new())
//! #     }
//! # }
//!
//! async fn risky_operation(
//!     cx: &Cx,
//!     pool: &impl Pool<Resource = DbConn>,
//! ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
//!     let conn = pool.acquire(cx).await?;
//!
//!     // Even if this panics or cx is cancelled, conn will be returned!
//!     let data = conn.query("SELECT * FROM users").await?;
//!
//!     // Explicit return is optional but recommended for clarity
//!     conn.return_to_pool();
//!     Ok(data)
//! }
//! ```
//!
//! ## Discarding Broken Resources
//!
//! If a resource becomes broken (connection error, invalid state), use
//! [`PooledResource::discard()`] to remove it from the pool rather than
//! returning it:
//!
//! ```
//! use asupersync::io::AsyncWriteExt;
//! use asupersync::net::TcpStream;
//! use asupersync::sync::PooledResource;
//!
//! async fn handle_connection(mut conn: PooledResource<TcpStream>) {
//!     // Bind the result first: the write borrows `conn`, and both arms move it.
//!     let written = conn.write_all(b"PING").await;
//!     match written {
//!         Ok(()) => conn.return_to_pool(),
//!         Err(_) => conn.discard(),  // Don't return broken connections
//!     }
//! }
//! ```
//!
//! ## Obligation Tracking
//!
//! The pool uses an obligation-based model. Once you acquire a resource,
//! you have an "obligation" to return it. This obligation is automatically
//! discharged by either:
//!
//! 1. Calling [`return_to_pool()`](PooledResource::return_to_pool)
//! 2. Calling [`discard()`](PooledResource::discard)
//! 3. Dropping the [`PooledResource`] (implicit return)
//!
//! The obligation prevents double-return bugs and ensures resources
//! are always accounted for.
//!
//! # Metrics and Monitoring
//!
//! Use [`Pool::stats()`] to monitor pool health:
//!
//! ```ignore
//! let stats = pool.stats();
//!
//! tracing::info!(
//!     active = stats.active,
//!     idle = stats.idle,
//!     total = stats.total,
//!     max_size = stats.max_size,
//!     waiters = stats.waiters,
//!     acquisitions = stats.total_acquisitions,
//!     "Pool health check"
//! );
//!
//! // Alert if pool is starved
//! if stats.waiters > 10 {
//!     tracing::warn!(waiters = stats.waiters, "Pool congestion detected");
//! }
//!
//! // Alert if utilization is high
//! let utilization = stats.active as f64 / stats.max_size as f64;
//! if utilization > 0.9 {
//!     tracing::warn!(utilization = %format!("{:.0}%", utilization * 100.0), "Pool near capacity");
//! }
//! ```
//!
//! ## Key Metrics
//!
//! | Metric | Meaning |
//! |--------|---------|
//! | `active` | Resources currently held by tasks |
//! | `idle` | Resources waiting to be used |
//! | `total` | Total resources (active + idle) |
//! | `waiters` | Tasks blocked waiting for resources |
//! | `total_acquisitions` | Lifetime acquisition count |
//! | `total_wait_time` | Cumulative wait time |
//!
//! # Troubleshooting
//!
//! ## Pool Exhaustion
//!
//! If `waiters` is high and `total == max_size`, consider:
//! - Increasing `max_size`
//! - Reducing hold time (return resources faster)
//! - Adding circuit breakers to prevent cascading failures
//!
//! ## Resource Leaks
//!
//! If `total` grows but `idle` stays low, resources may be:
//! - Held too long (check `held_duration()`)
//! - Not being returned properly (ensure `return_to_pool()` or drop is called)
//!
//! ## Stale Resources
//!
//! If connections are timing out, consider:
//! - Reducing `idle_timeout` to evict stale resources faster
//! - Reducing `max_lifetime` to force refresh
//! - Adding health checks before returning resources to pool

use crate::sync::atomic::{AtomicBool, Ordering};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::mpsc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::sync::counted::{Mutex as PoolMutex, StoredWaker, before_callback};
use smallvec::SmallVec;

use crate::cx::Cx;
use crate::trace::distributed::{LogicalClockHandle, LogicalTime};

use super::waiter::DeferredWaker;

fn wall_clock_now() -> Instant {
    Instant::now()
}

/// The clock that owns a pool operation's deadlines and wake registrations.
///
/// Acquisition has an explicit owner; warmup captures its polling context once.
/// A driverless owner uses the process clock even if a later poll has a driver.
struct PoolDeadlineClock {
    timer: Option<crate::time::TimerDriverHandle>,
}

impl PoolDeadlineClock {
    fn for_acquire(cx: &Cx) -> Self {
        Self {
            timer: cx.timer_driver(),
        }
    }

    fn current() -> Self {
        Self {
            timer: Cx::current().and_then(|cx| cx.timer_driver()),
        }
    }

    fn now(&self) -> crate::types::Time {
        self.timer.as_ref().map_or_else(
            crate::time::raw_wall_now,
            crate::time::TimerDriverHandle::now,
        )
    }

    async fn timeout_at<F: Future>(
        &self,
        deadline: crate::types::Time,
        future: F,
    ) -> Result<F::Output, crate::time::Elapsed> {
        let mut future = std::pin::pin!(future);
        let mut sleep = None;
        std::future::poll_fn(|task_cx| {
            // Preserve TimeoutFuture's ordering on the owning clock: a driven
            // timeout wins strictly after its deadline; ready work wins at the
            // boundary. Driverless waits retain their ready-work-first order.
            if self
                .timer
                .as_ref()
                .is_some_and(|timer| timer.now() > deadline)
            {
                return Poll::Ready(Err(crate::time::Elapsed::new(deadline)));
            }
            if let Poll::Ready(output) = future.as_mut().poll(task_cx) {
                return Poll::Ready(Ok(output));
            }

            // Bind only after the operation parks, so immediately ready work
            // does not start the shared fallback timer pump.
            let sleep = sleep.get_or_insert_with(|| match &self.timer {
                Some(timer) => crate::time::Sleep::with_timer_driver(deadline, timer.clone()),
                None => crate::time::Sleep::with_wall_clock(deadline),
            });
            Pin::new(sleep)
                .poll_deadline(task_cx)
                .map(|()| Err(crate::time::Elapsed::new(deadline)))
        })
        .await
    }
}

/// Keep the ordinary checkpoint's mask, quota and acknowledgement semantics,
/// while preventing its driverless fallback from borrowing a foreign clock.
fn acquire_checkpoint(cx: &Cx) -> Result<(), PoolError> {
    let _owner = cx
        .timer_driver()
        .is_none()
        .then(|| Cx::set_current(Some(cx.clone())));
    cx.checkpoint().map_err(|_| PoolError::Cancelled)
}

/// Boxed future helper for async trait-like APIs.
pub type PoolFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sender used to return resources back to a pool.
pub type PoolReturnSender<R> = mpsc::Sender<PoolReturn<R>>;

/// Receiver used to observe resources returning to a pool.
pub type PoolReturnReceiver<R> = mpsc::Receiver<PoolReturn<R>>;

type ReturnWakerEntry = (u64, DeferredWaker);
type ReturnWakerList = SmallVec<[ReturnWakerEntry; 4]>;
type ReturnWakers = Arc<PoolMutex<ReturnWakerList>>;

/// Trait for resource pools with cancel-safe acquisition.
pub trait Pool: Send + Sync {
    /// The type of resource managed by this pool.
    type Resource: Send;

    /// Error type for acquisition failures.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Acquire a resource from the pool.
    ///
    /// This may block if no resources are available and the pool
    /// is at capacity. The acquire respects the `Cx` deadline.
    ///
    /// # Cancel-Safety
    ///
    /// - Cancelled while waiting: no resource is leaked.
    /// - [`GenericPool`] also observes cancellation while a resource factory is
    ///   pending, without waiting for the factory or acquisition timeout.
    /// - Cancelled after acquisition: the `PooledResource` returns on drop.
    fn acquire<'a>(
        &'a self,
        cx: &'a Cx,
    ) -> PoolFuture<'a, Result<PooledResource<Self::Resource>, Self::Error>>;

    /// Try to acquire without waiting.
    ///
    /// Returns `None` if no resource is immediately available.
    fn try_acquire(&self) -> Option<PooledResource<Self::Resource>>;

    /// Get current pool statistics.
    fn stats(&self) -> PoolStats;

    /// Close the pool, rejecting new acquisitions. In a [`GenericPool`],
    /// pending factory futures wake and release their creation slots when polled.
    fn close(&self) -> PoolFuture<'_, ()>;

    /// Check if a resource is still healthy/usable.
    ///
    /// A hook for pool implementations to call from their own acquire path.
    /// [`GenericPool`] does not call it: it checks idle resources with the
    /// closure given to [`GenericPool::with_health_check`] when
    /// [`PoolConfig::health_check_on_acquire`] is enabled.
    ///
    /// The default implementation assumes all resources are healthy.
    ///
    /// # Example
    ///
    /// ```ignore
    /// async fn health_check(&self, resource: &TcpStream) -> bool {
    ///     // Try a quick ping
    ///     resource.peer_addr().is_ok()
    /// }
    /// ```
    fn health_check<'a>(&'a self, _resource: &'a Self::Resource) -> PoolFuture<'a, bool> {
        Box::pin(async { true })
    }
}

/// Trait for async resource creation and destruction.
///
/// Provides a structured interface for pool resource lifecycle management.
/// [`GenericPool`] accepts any factory function matching the expected signature;
/// implement this trait when you need custom destroy logic or want a named type.
///
/// # Example
///
/// ```ignore
/// use asupersync::sync::AsyncResourceFactory;
///
/// struct PgFactory { url: String }
///
/// impl AsyncResourceFactory for PgFactory {
///     type Resource = PgConnection;
///     type Error = PgError;
///
///     fn create(&self) -> Pin<Box<dyn Future<Output = Result<Self::Resource, Self::Error>> + Send + '_>> {
///         Box::pin(async { PgConnection::connect(&self.url).await })
///     }
/// }
/// ```
pub trait AsyncResourceFactory: Send + Sync {
    /// The type of resource this factory creates.
    type Resource: Send;

    /// The error type for creation failures.
    ///
    /// Note: this is intentionally `Into<Box<dyn Error>>` rather than requiring
    /// `Error` directly. Some callers use boxed trait-object errors
    /// (`Box<dyn Error + Send + Sync>`), and on some toolchains `Box<dyn Error>`
    /// does not satisfy `Error` bounds due to `Sized`/`?Sized` impl details.
    type Error: Send + Sync + 'static + Into<Box<dyn std::error::Error + Send + Sync>>;

    /// Create a new resource asynchronously.
    #[allow(clippy::type_complexity)]
    fn create(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Resource, Self::Error>> + Send + '_>>;
}

/// Pool usage statistics.
#[derive(Debug, Clone, Default)]
pub struct PoolStats {
    /// Resources currently in use.
    pub active: usize,
    /// Resources idle in pool.
    pub idle: usize,
    /// Total resources (active + idle).
    pub total: usize,
    /// Maximum pool size.
    pub max_size: usize,
    /// Waiters blocked on acquire.
    pub waiters: usize,
    /// Total acquisitions since pool creation.
    pub total_acquisitions: u64,
    /// Total time spent waiting for resources.
    pub total_wait_time: Duration,
}

/// Return messages sent from `PooledResource` back to a pool implementation.
#[derive(Debug)]
pub enum PoolReturn<R> {
    /// Resource is healthy; return to idle pool.
    Return {
        /// The resource being returned.
        resource: R,
        /// How long the resource was held.
        hold_duration: Duration,
        /// When the resource was originally created (for max_lifetime eviction).
        created_at: Instant,
    },
    /// Resource is broken; discard it.
    Discard {
        /// How long the resource was held before being discarded.
        hold_duration: Duration,
    },
}

/// Private transport keeps causal evidence attached to its exact resource.
/// Public custom-pool return messages and their exhaustive variants stay intact.
#[derive(Debug)]
struct GenericPoolReturn<R> {
    message: PoolReturn<R>,
    publication: Option<Box<PoolPublication>>,
}

#[derive(Debug)]
struct PoolPublication {
    runtime: u64,
    time: LogicalTime,
}

enum PoolReturnRoute<R> {
    Custom(PoolReturnSender<R>),
    Generic(mpsc::Sender<GenericPoolReturn<R>>),
}

impl<R> PoolReturnRoute<R> {
    fn send(
        &self,
        message: PoolReturn<R>,
        publication: Option<Box<PoolPublication>>,
    ) -> Result<(), mpsc::SendError<PoolReturn<R>>> {
        match self {
            Self::Custom(sender) => sender.send(message),
            Self::Generic(sender) => sender
                .send(GenericPoolReturn {
                    message,
                    publication,
                })
                .map_err(|error| mpsc::SendError(error.0.message)),
        }
    }
}

/// Retained only for an opt-in checkout. The clock is observational state;
/// unwinding cannot invalidate physical return or obligation accounting.
/// AssertUnwindSafe preserves the wrapper's preexisting auto-trait surface.
#[derive(Debug)]
struct PoolCausalOwner {
    runtime: u64,
    clock: std::panic::AssertUnwindSafe<LogicalClockHandle>,
    allow_host_fallback: bool,
}

impl PoolCausalOwner {
    fn from_cx<Caps>(cx: &Cx<Caps>) -> Option<Self> {
        cx.task_causality_runtime().map(|runtime| Self {
            runtime,
            clock: std::panic::AssertUnwindSafe(cx.logical_clock_handle()),
            allow_host_fallback: false,
        })
    }

    fn for_acquire(cx: Option<&Cx>) -> Option<Self> {
        // A present, untracked task also wins over a tracked explicit Cx.
        Cx::with_current(Self::from_cx).unwrap_or_else(|| {
            cx.and_then(Self::from_cx).map(|mut owner| {
                owner.allow_host_fallback = true;
                owner
            })
        })
    }
}

#[derive(Debug)]
struct ReturnObligation {
    discharged: bool,
}

impl ReturnObligation {
    #[inline]
    fn new() -> Self {
        Self { discharged: false }
    }

    #[inline]
    fn discharge(&mut self) {
        self.discharged = true;
    }

    #[inline]
    fn is_discharged(&self) -> bool {
        self.discharged
    }
}

/// A resource acquired from a pool.
///
/// This type uses an obligation-style contract: when dropped, it
/// returns the resource to the pool unless explicitly discarded.
#[must_use = "PooledResource must be returned or dropped"]
pub struct PooledResource<R> {
    resource: Option<R>,
    return_obligation: ReturnObligation,
    return_tx: PoolReturnRoute<R>,
    /// An unchecked internal acquisition retains its prior release for rollback.
    publication: Option<Box<PoolPublication>>,
    causal_owner: Option<Box<PoolCausalOwner>>,
    handoff_complete: bool,
    acquired_at: Instant,
    created_at: Instant,
    time_getter: fn() -> Instant,
    /// Shared waker list for notifying pool waiters when a resource is
    /// returned.  [`GenericPool`] populates this; custom [`Pool`]
    /// implementations that use only the public `new()` constructor get
    /// `None`, which is harmless — it just means notification relies on
    /// the next `process_returns` call instead of being immediate.
    // Only the private notification registry is asserted unwind-safe. Its
    // critical sections move entries or clone known Arc relays; user Waker
    // callbacks run after unlock. A callback panic cannot leave this registry
    // half-mutated, and neither a guard nor a mutable entry escapes the pool.
    // Keep R's own unwind-safety requirements intact.
    return_wakers: Option<std::panic::AssertUnwindSafe<ReturnWakers>>,
    /// Closed flag of the owning pool: when the pool is closed while this
    /// resource is checked out, returns discard immediately rather than
    /// lingering in the channel (br-asupersync-myvrjv L1).
    closed: Option<Arc<AtomicBool>>,
    /// Caller-flagged "this resource is broken, do not re-pool" bit.
    /// Set via [`mark_broken`](Self::mark_broken). When `true`, the
    /// `Drop` impl routes through `discard_inner` instead of
    /// `return_inner`, ensuring known-bad resources can never poison
    /// the idle pool — even when the holder hits an error path that
    /// drops the wrapper via `?`-propagation rather than calling
    /// [`discard`](Self::discard) explicitly. (br-asupersync-ob62ki)
    #[allow(dead_code)]
    is_broken: bool,
}

impl<R> PooledResource<R> {
    /// Creates a new pooled resource wrapper for a freshly created resource.
    ///
    /// This uses the wall clock for hold-duration bookkeeping.
    #[inline]
    pub fn new(resource: R, return_tx: PoolReturnSender<R>) -> Self {
        Self::new_with_time_getter(resource, return_tx, wall_clock_now)
    }

    /// Creates a new pooled resource wrapper with a custom time source.
    #[inline]
    pub fn new_with_time_getter(
        resource: R,
        return_tx: PoolReturnSender<R>,
        time_getter: fn() -> Instant,
    ) -> Self {
        let now = time_getter();
        Self::new_with_timestamps(
            resource,
            PoolReturnRoute::Custom(return_tx),
            now,
            now,
            time_getter,
        )
    }

    /// Creates a pooled resource wrapper from already-snapshotted timestamps.
    ///
    /// This constructor performs no callbacks, so pool checkout accounting can
    /// remain guarded until the wrapper is complete.
    fn new_with_timestamps(
        resource: R,
        return_tx: PoolReturnRoute<R>,
        acquired_at: Instant,
        created_at: Instant,
        time_getter: fn() -> Instant,
    ) -> Self {
        Self {
            resource: Some(resource),
            return_obligation: ReturnObligation::new(),
            return_tx,
            publication: None,
            causal_owner: None,
            handoff_complete: false,
            acquired_at,
            created_at,
            time_getter,
            return_wakers: None,
            closed: None,
            is_broken: false,
        }
    }

    /// Attach the shared return-notification wakers from a
    /// [`GenericPool`].  Called internally after construction so that
    /// returning/discarding the resource immediately wakes waiting
    /// acquirers.
    fn with_return_notify(mut self, wakers: ReturnWakers) -> Self {
        self.return_wakers = Some(std::panic::AssertUnwindSafe(wakers));
        self
    }

    /// Attach the pool closed flag from a [`GenericPool`].
    /// Returning a resource after the pool is closed discards it
    /// immediately rather than lingering in the channel (br-asupersync-myvrjv L1).
    fn with_closed(mut self, closed: Arc<AtomicBool>) -> Self {
        self.closed = Some(closed);
        self
    }

    fn with_publication(mut self, publication: Option<Box<PoolPublication>>) -> Self {
        self.publication = publication;
        self
    }

    /// Called only after every acquisition/admission refusal has been passed.
    fn complete_handoff(&mut self, cx: Option<&Cx>) {
        let owner = PoolCausalOwner::for_acquire(cx);
        if let (Some(owner), Some(publication)) = (&owner, &self.publication)
            && owner.runtime == publication.runtime
        {
            let _ = owner.clock.receive(&publication.time);
        }
        self.publication = None;
        self.causal_owner = owner.map(Box::new);
        self.handoff_complete = true;
    }

    fn take_return_publication(&mut self) -> Option<Box<PoolPublication>> {
        if matches!(&self.return_tx, PoolReturnRoute::Custom(_)) {
            return None;
        }
        if !self.handoff_complete {
            // Checked admission failed: this resource was never exposed, so
            // preserve its prior release without attributing a failed checkout.
            return self.publication.take();
        }
        let owner = Cx::with_current(PoolCausalOwner::from_cx).unwrap_or_else(|| {
            self.causal_owner
                .take()
                .filter(|owner| owner.allow_host_fallback)
                .map(|owner| *owner)
        });
        self.causal_owner = None;
        owner.map(|owner| {
            // A fixed snapshot excludes later source work. Do not tick in Drop.
            Box::new(PoolPublication {
                runtime: owner.runtime,
                time: owner.clock.now(),
            })
        })
    }

    /// Access the resource.
    #[inline]
    #[must_use]
    pub fn get(&self) -> &R {
        self.resource.as_ref().expect(
            "PooledResource accessed after drop or return - resource has been taken. \
            This indicates a use-after-drop bug or concurrent access violation.",
        )
    }

    /// Mutably access the resource.
    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        self.resource.as_mut().expect(
            "PooledResource accessed after drop or return - resource has been taken. \
            This indicates a use-after-drop bug or concurrent access violation.",
        )
    }

    /// Try to access the resource, returning None if already taken.
    ///
    /// This is a safer alternative to get() that doesn't panic when called
    /// after the resource has been returned or dropped.
    #[inline]
    #[must_use]
    pub fn try_get(&self) -> Option<&R> {
        self.resource.as_ref()
    }

    /// Try to mutably access the resource, returning None if already taken.
    ///
    /// This is a safer alternative to get_mut() that doesn't panic when called
    /// after the resource has been returned or dropped.
    #[inline]
    pub fn try_get_mut(&mut self) -> Option<&mut R> {
        self.resource.as_mut()
    }

    /// Explicitly return the resource to the pool.
    ///
    /// This discharges the return obligation. A resource flagged with
    /// [`mark_broken`](Self::mark_broken) is discarded instead, as on drop.
    pub fn return_to_pool(mut self) {
        if self.is_broken {
            self.discard_inner();
        } else {
            self.return_inner();
        }
    }

    /// Mark the resource as broken and discard it.
    ///
    /// The pool will create a new resource to replace this one.
    pub fn discard(mut self) {
        self.discard_inner();
    }

    /// Flag this resource as broken WITHOUT consuming it.
    ///
    /// Use when the holder discovers mid-use that the resource is in a
    /// bad state (network blip mid-query, server-side connection close,
    /// stored-procedure left an open transaction, etc.) but still needs
    /// to use the wrapper through the rest of an error-handling scope.
    /// The subsequent `Drop` (e.g. via `?`-propagation) routes through
    /// `discard_inner` instead of `return_inner`, so the broken
    /// resource never re-enters the idle pool.
    ///
    /// Idempotent — calling twice is a no-op. (br-asupersync-ob62ki)
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use asupersync::Cx;
    /// # use asupersync::sync::{Pool, PoolError};
    /// # struct Conn;
    /// # struct DbError { broken: bool }
    /// # impl DbError { fn is_connection_broken(&self) -> bool { self.broken } }
    /// # impl From<PoolError> for DbError { fn from(_: PoolError) -> Self { Self { broken: false } } }
    /// # impl Conn {
    /// #     async fn execute_query(&mut self, _sql: &str) -> Result<Vec<String>, DbError> { Ok(Vec::new()) }
    /// # }
    /// # async fn run(cx: &Cx, pool: &impl Pool<Resource = Conn, Error = PoolError>, sql: &str) -> Result<Vec<String>, DbError> {
    /// let mut conn = pool.acquire(cx).await?;
    /// let result = conn.execute_query(sql).await;
    /// match result {
    ///     Ok(rows) => return Ok(rows),
    ///     Err(e) if e.is_connection_broken() => {
    ///         conn.mark_broken();           // ← key call
    ///         return Err(e);                 // Drop now routes to discard
    ///     }
    ///     Err(e) => return Err(e),          // Drop returns to pool (healthy)
    /// }
    /// # }
    /// ```
    #[inline]
    pub fn mark_broken(&mut self) {
        self.is_broken = true;
    }

    /// Returns whether the resource has been flagged as broken.
    /// (br-asupersync-ob62ki)
    #[inline]
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.is_broken
    }

    /// How long this resource has been held.
    #[inline]
    #[must_use]
    pub fn held_duration(&self) -> Duration {
        (self.time_getter)().saturating_duration_since(self.acquired_at)
    }

    fn return_inner(&mut self) {
        if self.return_obligation.is_discharged() {
            return;
        }

        // If the pool was closed while this resource was checked out, do not
        // send the resource into the return channel where it would linger until
        // some future pool call. Instead, discard it immediately and drop the
        // resource locally (br-asupersync-myvrjv L1).
        if self
            .closed
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Acquire))
        {
            self.discard_inner();
            return;
        }

        // The injected clock runs before the slot is settled. If it panics,
        // the settlement still happens with ZERO, and `panics` resumes the
        // clock's panic when it drops (br-asupersync-c11v6v item 6).
        let mut panics = CheckedPoolCleanupPanics::new();
        let mut hold_duration = Duration::ZERO;
        panics.run(|| hold_duration = self.held_duration());
        let mut publication = None;
        panics.run(|| publication = self.take_return_publication());
        if let Some(resource) = self.resource.take() {
            let _ = self.return_tx.send(
                PoolReturn::Return {
                    resource,
                    hold_duration,
                    created_at: self.created_at,
                },
                publication,
            );
        }

        self.return_obligation.discharge();
        // Wake pool waiters so they re-poll and call process_returns
        // to move the returned resource from the mpsc channel into idle.
        self.notify_return_wakers();
    }

    fn discard_inner(&mut self) {
        if self.return_obligation.is_discharged() {
            return;
        }

        // As in return_inner, a panicking clock cannot keep the slot. A
        // resource destructor panic below outranks the clock's panic.
        let mut panics = CheckedPoolCleanupPanics::new();
        let mut hold_duration = Duration::ZERO;
        panics.run(|| hold_duration = self.held_duration());
        // Commit the logical discard before destroying arbitrary resource
        // state. `R::drop` may unwind; the pool must already know that its
        // active slot is reusable, and blocked acquirers must already have
        // been notified, before that destructor runs.
        let discarded = self.resource.take();
        let _ = self
            .return_tx
            .send(PoolReturn::Discard { hold_duration }, None);
        self.return_obligation.discharge();
        // Wake pool waiters — a discard frees a creation slot.
        self.notify_return_wakers();
        drop(discarded);
    }

    /// Wake the first registered pool waiter to act as a dispatcher.
    /// When it polls, it will call `process_returns()` which drains the return
    /// channel and wakes the exact number of subsequent waiters needed based on capacity.
    fn notify_return_wakers(&self) {
        if let Some(ref wakers) = self.return_wakers {
            let waker = {
                let lock = wakers.lock();
                lock.first().map(|(_, waker)| waker.clone_waker())
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

impl<R> Drop for PooledResource<R> {
    /// Routes the resource based on its broken flag:
    ///
    /// * If [`mark_broken`](PooledResource::mark_broken) was called at any
    ///   point during this resource's lifetime, route through
    ///   `discard_inner` so the pool destroys the resource and creates a
    ///   fresh one in its place. This prevents broken connections from
    ///   poisoning the idle pool when the holder hits an error path that
    ///   drops the wrapper via `?`-propagation rather than calling
    ///   [`discard`](PooledResource::discard) explicitly.
    /// * Otherwise (default, healthy path), route through `return_inner`
    ///   so the resource re-enters the idle pool for reuse.
    ///
    /// (br-asupersync-ob62ki)
    fn drop(&mut self) {
        if self.is_broken {
            self.discard_inner();
        } else {
            self.return_inner();
        }
    }
}

impl<R> std::ops::Deref for PooledResource<R> {
    type Target = R;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.get()
    }
}

impl<R> std::ops::DerefMut for PooledResource<R> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.get_mut()
    }
}

// PooledResource is auto-derived as Send when R: Send: both return transports
// and the optional observational clock state are Send.
// No manual unsafe impl needed.

/// A pool checkout whose return liability was admitted before acquisition
/// succeeded.
///
/// [`GenericPool::acquire_checked`] and [`GenericPool::try_acquire_checked`]
/// account this as a runtime [`crate::record::ObligationKind::Lease`]. Explicit
/// healthy return commits the lease; dropping, discarding, or returning a
/// resource marked broken aborts it. Healthy resources are physically returned
/// even on abort. Moving this wrapper does not transfer its original holder's
/// liability. An explicitly stateless context has no runtime token.
///
/// This separate wrapper leaves the legacy [`PooledResource`] public API
/// and auto traits unchanged. A resource need only be `Send`, not `Sync`, to
/// move the checked checkout between threads.
#[must_use = "a checked pool resource must be returned or dropped"]
pub struct CheckedPooledResource<R> {
    pooled: Option<PooledResource<R>>,
    obligation: Option<crate::runtime::obligation_mailbox::ObligationToken>,
}

impl<R> CheckedPooledResource<R> {
    fn admit(pooled: PooledResource<R>, cx: &Cx) -> Result<Self, CheckedPoolError> {
        // Own physical rollback before admission publishes or calls notify.
        let mut checked = Self {
            pooled: Some(pooled),
            obligation: None,
        };
        checked.obligation =
            cx.try_register_obligation_checked(crate::record::ObligationKind::Lease, cx.task_id())?;
        checked
            .pooled
            .as_mut()
            .expect("active checked checkout")
            .complete_handoff(Some(cx));
        Ok(checked)
    }

    /// Borrow the checked-out resource.
    #[must_use]
    pub fn get(&self) -> &R {
        self.pooled.as_ref().expect("active checked checkout").get()
    }

    /// Mutably borrow the checked-out resource.
    pub fn get_mut(&mut self) -> &mut R {
        self.pooled
            .as_mut()
            .expect("active checked checkout")
            .get_mut()
    }

    /// Mark the resource for destruction instead of reuse on any return path.
    pub fn mark_broken(&mut self) {
        self.pooled
            .as_mut()
            .expect("active checked checkout")
            .mark_broken();
    }

    /// Whether the resource has been marked for destruction.
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.pooled
            .as_ref()
            .expect("active checked checkout")
            .is_broken()
    }

    /// Elapsed hold time from the pool's configured clock.
    #[must_use]
    pub fn held_duration(&self) -> Duration {
        self.pooled
            .as_ref()
            .expect("active checked checkout")
            .held_duration()
    }

    /// Return a healthy resource and commit its admitted lease.
    /// A resource marked broken is discarded and its lease aborted.
    pub fn return_to_pool(mut self) {
        self.finish(true, false);
    }

    /// Destroy the resource and abort its admitted lease.
    pub fn discard(mut self) {
        self.finish(false, true);
    }

    fn finish(&mut self, explicit_return: bool, discard: bool) {
        let Some(mut pooled) = self.pooled.take() else {
            return;
        };
        // Retire the legacy destructor before any callback can unwind. Each
        // detached resource, notifier and waker below has one cleanup owner.
        pooled.return_obligation.discharge();
        let mut resource = pooled.resource.take();
        let discard = discard || pooled.is_broken;
        // After close a healthy return is destroyed here too, not parked in the
        // return channel until some later pool call (br-asupersync-myvrjv L1, as
        // PooledResource::return_inner does). The lease outcome is unchanged.
        let pool_closed = pooled
            .closed
            .as_ref()
            .is_some_and(|closed| closed.load(Ordering::Acquire));
        let mut panics = CheckedPoolCleanupPanics::new();
        let mut hold_duration = Duration::ZERO;
        panics.run(|| hold_duration = pooled.held_duration());
        // ZERO is used only if the injected clock panicked; that same panic
        // is propagated after cleanup. It is not a successful duration sample.
        let message = if discard || pool_closed {
            PoolReturn::Discard { hold_duration }
        } else {
            PoolReturn::Return {
                resource: resource.take().expect("active checked resource"),
                hold_duration,
                created_at: pooled.created_at,
            }
        };
        let mut publication = None;
        if !discard && !pool_closed {
            panics.run(|| publication = pooled.take_return_publication());
        }
        let returned = match pooled.return_tx.send(message, publication) {
            Ok(()) => true,
            Err(mpsc::SendError(PoolReturn::Return { resource: lost, .. })) => {
                resource = Some(lost);
                false
            }
            Err(mpsc::SendError(PoolReturn::Discard { .. })) => false,
        };
        // Physical cleanup is queued before quota is synchronously released.
        // No notifier, waker or resource destructor runs during settlement.
        let notification = self.obligation.take().and_then(|token| {
            let (_, notification) = if explicit_return && !discard && returned {
                token.commit_deferred()
            } else {
                token.abort_deferred(crate::record::ObligationAbortReason::Explicit)
            };
            notification
        });
        let waker = pooled
            .return_wakers
            .as_ref()
            .and_then(|wakers| wakers.lock().first().map(|(_, waker)| waker.clone_waker()));
        if let Some(gateway) = notification {
            panics.run(|| gateway.notify());
            panics.run(|| drop(gateway));
        }
        if let Some(waker) = waker {
            // Keep the owner outside the callback catch: consuming wake can
            // combine a wake panic and final-payload Drop panic into an abort.
            panics.run(|| waker.wake_by_ref());
            panics.run(|| drop(waker));
        }
        panics.run(|| drop(resource));
        panics.run(|| drop(pooled));
    }
}

impl<R> Drop for CheckedPooledResource<R> {
    fn drop(&mut self) {
        self.finish(false, false);
    }
}

impl<R> std::ops::Deref for CheckedPooledResource<R> {
    type Target = R;

    fn deref(&self) -> &R {
        self.get()
    }
}

impl<R> std::ops::DerefMut for CheckedPooledResource<R> {
    fn deref_mut(&mut self) -> &mut R {
        self.get_mut()
    }
}

impl<R: std::fmt::Debug> std::fmt::Debug for CheckedPooledResource<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedPooledResource")
            .field(
                "resource",
                &self.pooled.as_ref().and_then(PooledResource::try_get),
            )
            .field("tracked", &self.obligation.is_some())
            .finish_non_exhaustive()
    }
}

/// Complete every independent callback, preserving the original failure even
/// when another callback or its panic payload also has a panicking destructor.
struct CheckedPoolCleanupPanics {
    already_unwinding: bool,
    first: Option<Box<dyn std::any::Any + Send>>,
}

impl CheckedPoolCleanupPanics {
    fn new() -> Self {
        Self {
            already_unwinding: std::thread::panicking(),
            first: None,
        }
    }

    fn run(&mut self, callback: impl FnOnce()) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback)) {
            if self.already_unwinding || self.first.is_some() {
                std::mem::forget(payload);
            } else {
                self.first = Some(payload);
            }
        }
    }
}

impl Drop for CheckedPoolCleanupPanics {
    fn drop(&mut self) {
        if let Some(payload) = self.first.take() {
            if std::thread::panicking() {
                std::mem::forget(payload);
            } else {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

// ============================================================================
// PoolConfig and GenericPool
// ============================================================================

/// Strategy for handling partial warmup failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WarmupStrategy {
    /// Continue with whatever connections succeeded.
    #[default]
    BestEffort,
    /// Fail pool creation if any warmup fails.
    FailFast,
    /// Require at least min_size connections.
    RequireMinimum,
}

/// Configuration for a generic resource pool.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Resources warm-up must create under [`WarmupStrategy::RequireMinimum`].
    /// The pool does not keep this many alive or replace evicted ones.
    pub min_size: usize,
    /// Maximum resources in pool.
    pub max_size: usize,
    /// Timeout for acquire operations.
    pub acquire_timeout: Duration,
    /// Maximum time a resource can be idle before eviction.
    pub idle_timeout: Duration,
    /// Maximum lifetime of a resource.
    pub max_lifetime: Duration,

    // --- Health check options ---
    /// Perform health check before returning idle resources.
    pub health_check_on_acquire: bool,
    /// Periodic health check interval for idle resources. Not applied yet:
    /// no periodic check runs whatever the value; use
    /// `health_check_on_acquire`.
    pub health_check_interval: Option<Duration>,
    /// Remove unhealthy resources immediately when detected. Not applied yet:
    /// an unhealthy resource is always removed, even with `false`.
    pub evict_unhealthy: bool,

    // --- Warmup options ---
    /// Pre-create this many connections on pool init.
    pub warmup_connections: usize,
    /// Timeout for warmup phase.
    pub warmup_timeout: Duration,
    /// Strategy when warmup partially fails.
    pub warmup_failure_strategy: WarmupStrategy,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            min_size: 1,
            max_size: 10,
            acquire_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_mins(10),
            max_lifetime: Duration::from_hours(1),
            // Health check defaults
            health_check_on_acquire: false,
            health_check_interval: None,
            evict_unhealthy: true,
            // Warmup defaults
            warmup_connections: 0,
            warmup_timeout: Duration::from_secs(30),
            warmup_failure_strategy: WarmupStrategy::BestEffort,
        }
    }
}

impl PoolConfig {
    /// Creates a new pool configuration with the given max size.
    #[must_use]
    pub fn with_max_size(max_size: usize) -> Self {
        Self {
            max_size,
            ..Default::default()
        }
    }

    /// Sets how many resources `WarmupStrategy::RequireMinimum` requires
    /// warm-up to create (see [`PoolConfig::min_size`]).
    #[must_use]
    pub fn min_size(mut self, min_size: usize) -> Self {
        self.min_size = min_size;
        self
    }

    /// Sets the maximum pool size.
    #[must_use]
    pub fn max_size(mut self, max_size: usize) -> Self {
        self.max_size = max_size;
        self
    }

    /// Sets the acquire timeout.
    #[must_use]
    pub fn acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Sets the idle timeout.
    #[must_use]
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Sets the max lifetime.
    #[must_use]
    pub fn max_lifetime(mut self, lifetime: Duration) -> Self {
        self.max_lifetime = lifetime;
        self
    }

    /// Enables health checking before returning idle resources.
    #[must_use]
    pub fn health_check_on_acquire(mut self, enabled: bool) -> Self {
        self.health_check_on_acquire = enabled;
        self
    }

    /// Sets the periodic health check interval for idle resources. Not
    /// applied yet (see [`PoolConfig::health_check_interval`]).
    #[must_use]
    pub fn health_check_interval(mut self, interval: Option<Duration>) -> Self {
        self.health_check_interval = interval;
        self
    }

    /// Sets whether to immediately evict unhealthy resources. Not applied
    /// yet (see [`PoolConfig::evict_unhealthy`]).
    #[must_use]
    pub fn evict_unhealthy(mut self, evict: bool) -> Self {
        self.evict_unhealthy = evict;
        self
    }

    /// Sets the number of connections to pre-create during warmup.
    #[must_use]
    pub fn warmup_connections(mut self, count: usize) -> Self {
        self.warmup_connections = count;
        self
    }

    /// Sets the timeout for the warmup phase.
    #[must_use]
    pub fn warmup_timeout(mut self, timeout: Duration) -> Self {
        self.warmup_timeout = timeout;
        self
    }

    /// Sets the strategy for handling partial warmup failures.
    #[must_use]
    pub fn warmup_failure_strategy(mut self, strategy: WarmupStrategy) -> Self {
        self.warmup_failure_strategy = strategy;
        self
    }
}

/// Error type for GenericPool operations.
#[derive(Debug)]
pub enum PoolError {
    /// The pool is closed.
    Closed,
    /// Acquisition timed out.
    Timeout,
    /// Acquisition was cancelled.
    Cancelled,
    /// Resource creation failed.
    CreateFailed(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => write!(f, "pool closed"),
            Self::Timeout => write!(f, "pool acquire timeout"),
            Self::Cancelled => write!(f, "pool acquire cancelled"),
            Self::CreateFailed(e) => write!(f, "resource creation failed: {e}"),
        }
    }
}

impl std::error::Error for PoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CreateFailed(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

/// Failure of an explicitly checked pool acquisition.
///
/// Admission refusal returns the physical checkout to the pool and never
/// changes the existing [`PoolError`] variants or legacy acquisition behavior.
#[derive(Debug)]
#[non_exhaustive]
pub enum CheckedPoolError {
    /// The underlying pool acquisition failed.
    Pool(PoolError),
    /// The runtime refused the return liability before acquisition succeeded.
    Admission(crate::runtime::obligation_mailbox::ObligationAdmissionError),
}

impl std::fmt::Display for CheckedPoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pool(err) => std::fmt::Display::fmt(err, f),
            Self::Admission(err) => std::fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for CheckedPoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pool(err) => Some(err),
            Self::Admission(err) => Some(err),
        }
    }
}

impl From<PoolError> for CheckedPoolError {
    fn from(err: PoolError) -> Self {
        Self::Pool(err)
    }
}

impl From<crate::runtime::obligation_mailbox::ObligationAdmissionError> for CheckedPoolError {
    fn from(err: crate::runtime::obligation_mailbox::ObligationAdmissionError) -> Self {
        Self::Admission(err)
    }
}

/// An idle resource in the pool.
#[derive(Debug)]
struct IdleResource<R> {
    resource: R,
    publication: Option<Box<PoolPublication>>,
    idle_since: Instant,
    created_at: Instant,
}

/// A waiter for a resource.
struct PoolWaiter {
    id: u64,
    waker: DeferredWaker,
}

/// Queue-owned wake state detached from pool locks and ready for retirement.
struct DetachedPoolWakers {
    state_waker: Option<DeferredWaker>,
    return_waker: Option<DeferredWaker>,
    next_dispatcher: Option<StoredWaker>,
    /// The waiter that the detach moved into the FIFO window.
    marginal_waker: Option<StoredWaker>,
}

impl DetachedPoolWakers {
    /// Preserve the return-dispatch baton before retiring task-owned state.
    /// If waking panics, the detached relay owners unwind outside pool locks.
    fn retire(self) {
        let Self {
            state_waker,
            return_waker,
            next_dispatcher,
            marginal_waker,
        } = self;
        if let Some(next) = next_dispatcher {
            next.wake();
        }
        if let Some(marginal) = marginal_waker {
            marginal.wake();
        }
        drop(state_waker);
        drop(return_waker);
    }
}

/// Internal state for the generic pool.
struct GenericPoolState<R> {
    /// Idle resources ready for use.
    idle: std::collections::VecDeque<IdleResource<R>>,
    /// Number of resources currently in use.
    active: usize,
    /// Number of resources currently being created asynchronously.
    creating: usize,
    /// Total resources ever created.
    total_created: u64,
    /// Total acquisitions.
    total_acquisitions: u64,
    /// Total wait time accumulated.
    total_wait_time: Duration,
    /// Whether the pool is closed.
    closed: bool,
    /// Waiters queue (FIFO).
    waiters: std::collections::VecDeque<PoolWaiter>,
    /// Next waiter ID.
    next_waiter_id: u64,
}

/// Future that waits for a resource notification.
struct WaitForNotification<'a, 'b, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    pool: &'a GenericPool<R, F>,
    waiter_id: &'b mut Option<u64>,
    cx: &'a Cx,
    completed: bool,
}

impl<R, F> Future for WaitForNotification<'_, '_, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if acquire_checkpoint(self.cx).is_err() {
            self.completed = true;
            return Poll::Ready(());
        }

        self.pool.process_returns();

        // Construct both queue candidates before either queue lock is held.
        // A task-provided RawWaker may run user code from clone/drop callbacks.
        let mut state_candidate = Some(DeferredWaker::new(StoredWaker::of(cx.waker())));
        let mut return_candidate = Some(DeferredWaker::new(StoredWaker::of(cx.waker())));
        let mut retired_state_waker = None;
        let mut state = self.pool.state.lock();

        if state.closed {
            self.completed = true;
            return Poll::Ready(());
        }

        let total_including_creating = state.active + state.idle.len() + state.creating;
        let available = state.idle.len()
            + self
                .pool
                .config
                .max_size
                .saturating_sub(total_including_creating);

        // Single-pass: check if already queued, update waker/register, and get position.
        let pos = if let Some(id) = *self.waiter_id {
            if let Some(idx) = state.waiters.iter().position(|w| w.id == id) {
                // An eligible waiter completes this internal future now and
                // the outer acquire loop either detaches it on success or
                // polls a fresh WaitForNotification before returning Pending.
                // Keep its queued waker intact so successful dequeue performs
                // the retirement, rather than refreshing it on this ready poll.
                if idx >= available {
                    let w = &mut state.waiters[idx];
                    let candidate = state_candidate
                        .take()
                        .expect("state waker candidate is available");
                    if w.waker.will_wake(cx.waker()) {
                        retired_state_waker = Some(candidate);
                    } else {
                        retired_state_waker = Some(std::mem::replace(&mut w.waker, candidate));
                    }
                }
                idx
            } else {
                // Was removed by try_get_idle but health check failed.
                // Re-register at the FRONT to preserve FIFO fairness.
                state.waiters.reserve(1);
                state.waiters.push_front(PoolWaiter {
                    id,
                    waker: state_candidate
                        .take()
                        .expect("state waker candidate is available"),
                });
                0
            }
        } else {
            let id = state.next_waiter_id;
            state.next_waiter_id = state.next_waiter_id.wrapping_add(1);
            let idx = state.waiters.len();
            state.waiters.reserve(1);
            state.waiters.push_back(PoolWaiter {
                id,
                waker: state_candidate
                    .take()
                    .expect("state waker candidate is available"),
            });
            *self.waiter_id = Some(id);
            idx
        };

        let id = self.waiter_id.expect("waiter_id assigned above");
        drop(state);

        if pos < available {
            self.completed = true;
            drop(retired_state_waker);
            drop(state_candidate);
            drop(return_candidate);
            return Poll::Ready(());
        }

        // Also register in the return_wakers list
        let mut retired_return_waker = None;
        {
            let mut wakers = self.pool.return_wakers.lock();
            if let Some((_, existing)) = wakers.iter_mut().find(|(wid, _)| *wid == id) {
                let candidate = return_candidate
                    .take()
                    .expect("return waker candidate is available");
                if existing.will_wake(cx.waker()) {
                    retired_return_waker = Some(candidate);
                } else {
                    retired_return_waker = Some(std::mem::replace(existing, candidate));
                }
            } else {
                wakers.reserve(1);
                wakers.push((
                    id,
                    return_candidate
                        .take()
                        .expect("return waker candidate is available"),
                ));
            }
        }

        // `close` drains the state queue. If it raced the gap between the
        // state registration and the return-dispatch registration, no later
        // state wake remains for us. Observe the monotone close flag here;
        // any close after this check still finds the state registration.
        let closed_after_registration = self.pool.closed.load(Ordering::Acquire);
        drop(retired_state_waker);
        drop(retired_return_waker);
        drop(state_candidate);
        drop(return_candidate);

        if closed_after_registration {
            self.completed = true;
            return Poll::Ready(());
        }

        // Process returns again to close the race condition:
        // A resource might have been returned between `drop(state)` and locking `return_wakers`.
        self.pool.process_returns();

        Poll::Pending
    }
}

impl<R, F> Drop for WaitForNotification<'_, '_, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    fn drop(&mut self) {
        if !self.completed
            && let Some(id) = *self.waiter_id
        {
            // Remove from the main waiters queue AND, if this cancelled waiter
            // was eligible, wake the waiter that shifts into its eligible slot.
            // This future (`wait_fut`) drops before the sibling `WaiterCleanup`,
            // so we remove the waiter first — WaiterCleanup::drop then finds
            // `pos == None` and its own marginal wake is dead. Without doing the
            // marginal wake here, a cancellation shifts a later waiter into
            // eligibility without waking it, stranding it (with an idle resource
            // free) until `acquire_timeout`. Mirrors WaiterCleanup::drop. (br)
            let mut retired_state_waker = None;
            let marginal_waker: Option<StoredWaker> = {
                let mut state = self.pool.state.lock();
                if let Some(p) = state.waiters.iter().position(|w| w.id == id) {
                    retired_state_waker = state.waiters.remove(p).map(|waiter| waiter.waker);
                    if state.closed {
                        None
                    } else {
                        let total_including_creating =
                            state.active + state.idle.len() + state.creating;
                        let available = state.idle.len()
                            + self
                                .pool
                                .config
                                .max_size
                                .saturating_sub(total_including_creating);
                        if p < available && available > 0 && available - 1 < state.waiters.len() {
                            Some(state.waiters[available - 1].waker.clone_waker())
                        } else {
                            None
                        }
                    }
                } else {
                    None
                }
            };
            // Remove from return_wakers list. If we were the dispatcher (the
            // first entry, which `notify_return_wakers` wakes to drain the
            // return channel via `process_returns`), hand the dispatcher role
            // to the next waiter. Otherwise a resource returned just before
            // this cancellation — which already woke us — would sit undrained
            // in the channel and the remaining waiters would never wake
            // (lost wakeup). (br-asupersync-dq5g7a)
            let (retired_return_waker, next_dispatcher) = self.pool.detach_return_waker(id);

            if let Some(waker) = marginal_waker {
                waker.wake();
            }
            DetachedPoolWakers {
                state_waker: retired_state_waker,
                return_waker: retired_return_waker,
                next_dispatcher,
                marginal_waker: None,
            }
            .retire();
        }
    }
}

/// Roll back an active checkout until a complete [`PooledResource`] owns its
/// return obligation.
///
/// This guard is armed immediately after pool state moves a slot into
/// `active`. It stays armed across health checks, waiter retirement, clocks,
/// and wrapper construction so a panic in any of those steps cannot strand
/// capacity. Once the complete wrapper owns the return obligation, that
/// wrapper becomes responsible for unwind cleanup.
struct ActiveCheckoutGuard<'a, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    pool: &'a GenericPool<R, F>,
    completed: bool,
    health_check_in_progress: bool,
}

impl<'a, R, F> ActiveCheckoutGuard<'a, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    fn new(pool: &'a GenericPool<R, F>) -> Self {
        Self {
            pool,
            completed: false,
            health_check_in_progress: false,
        }
    }

    fn begin_health_check(&mut self) {
        self.health_check_in_progress = true;
    }

    fn finish_health_check(&mut self) {
        self.health_check_in_progress = false;
    }

    fn reject_unhealthy(mut self) {
        self.completed = true;
        self.pool.reject_unhealthy_idle_resource();
    }

    fn commit(mut self) {
        self.completed = true;
    }
}

impl<R, F> Drop for ActiveCheckoutGuard<'_, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    fn drop(&mut self) {
        if !self.completed {
            if self.health_check_in_progress {
                self.pool.reject_unhealthy_idle_resource();
            } else {
                self.pool.rollback_active_checkout();
            }
        }
    }
}

/// The synchronous state mutation that precedes arming a slot reservation.
struct CreateSlotClaim {
    retired_waker: Option<DeferredWaker>,
}

/// Reservation for an in-flight resource creation slot.
///
/// This ensures pool capacity accounting remains correct across async suspend
/// points: if acquire is cancelled while creating a resource, the reservation
/// is released in `Drop`.
struct CreateSlotReservation<'a, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    pool: &'a GenericPool<R, F>,
    committed: bool,
}

impl<'a, R, F> CreateSlotReservation<'a, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    fn try_reserve(pool: &'a GenericPool<R, F>, waiter_id: Option<u64>) -> Option<Self> {
        let CreateSlotClaim { retired_waker } = pool.reserve_create_slot(waiter_id)?;
        let reservation = Self {
            pool,
            committed: false,
        };
        // Arm the accounting guard before retiring user-provided wake state.
        // If that destructor panics, unwinding releases the reserved slot.
        drop(retired_waker);
        Some(reservation)
    }

    fn commit(mut self) -> bool {
        let handed_out = self.pool.commit_create_slot();
        self.committed = true;
        handed_out
    }

    /// Mark the reservation as committed without calling
    /// `commit_create_slot`.  The caller is responsible for adjusting
    /// pool accounting (e.g., via `commit_create_slot_as_idle`).
    fn committed_manually(mut self) {
        self.committed = true;
    }
}

impl<R, F> Drop for CreateSlotReservation<'_, R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    fn drop(&mut self) {
        if !self.committed {
            self.pool.release_create_slot();
        }
    }
}

impl<F, R, E, Fut> AsyncResourceFactory for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<R, E>> + Send + 'static,
    R: Send,
    E: Send + Sync + 'static + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Resource = R;
    type Error = E;

    fn create(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Resource, Self::Error>> + Send + '_>> {
        Box::pin(self())
    }
}

/// A generic resource pool with configurable behavior.
///
/// This pool manages resources created by a factory function and provides
/// cancel-safe acquisition with timeout support.
///
/// # Type Parameters
///
/// - `R`: The resource type
/// - `F`: Factory type that creates resources
pub struct GenericPool<R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    /// Factory to create new resources.
    factory: F,
    /// Configuration.
    config: PoolConfig,
    /// Internal state.
    state: PoolMutex<GenericPoolState<R>>,
    /// Channel for returning resources.
    return_tx: mpsc::Sender<GenericPoolReturn<R>>,
    /// Channel receiver for returned resources.
    return_rx: PoolMutex<mpsc::Receiver<GenericPoolReturn<R>>>,
    /// Time source for lifecycle bookkeeping that should remain deterministic
    /// in tests and virtual-time harnesses.
    time_getter: fn() -> Instant,
    /// Optional synchronous health check function.
    ///
    /// When set and `config.health_check_on_acquire` is true, idle resources
    /// are checked before being returned from `acquire()`.
    #[allow(clippy::type_complexity)]
    health_check_fn: Option<Box<dyn Fn(&R) -> bool + Send + Sync>>,
    /// Shared waker list: [`PooledResource`] drains and wakes these on
    /// return/discard so that [`WaitForNotification`] futures are
    /// re-polled immediately instead of waiting for the next
    /// `process_returns` call.
    return_wakers: ReturnWakers,
    /// Wakes pending factory operations on both the acquire and warmup paths.
    factory_close: super::Notify,
    /// Lock-free snapshot of `GenericPoolState::closed` (monotone false→true).
    closed: Arc<AtomicBool>,
    /// Optional metrics handle for observability.
    #[cfg(feature = "metrics")]
    metrics: Option<PoolMetricsHandle>,
}

impl<R, F> GenericPool<R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    /// Creates a new generic pool with the given factory and configuration.
    pub fn new(factory: F, config: PoolConfig) -> Self {
        Self::with_time_getter(factory, config, wall_clock_now)
    }

    /// Creates a new generic pool with a custom time source for lifecycle
    /// bookkeeping such as idle eviction, hold durations, and warmup-created
    /// timestamps.
    pub fn with_time_getter(factory: F, config: PoolConfig, time_getter: fn() -> Instant) -> Self {
        let (return_tx, return_rx) = mpsc::channel();
        Self {
            factory,
            config,
            state: PoolMutex::new(GenericPoolState {
                idle: std::collections::VecDeque::with_capacity(8),
                active: 0,
                creating: 0,
                total_created: 0,
                total_acquisitions: 0,
                total_wait_time: Duration::ZERO,
                closed: false,
                waiters: std::collections::VecDeque::with_capacity(4),
                next_waiter_id: 0,
            }),
            return_tx,
            return_rx: PoolMutex::new(return_rx),
            time_getter,
            health_check_fn: None,
            return_wakers: Arc::new(PoolMutex::new(SmallVec::new())),
            factory_close: super::Notify::new(),
            closed: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "metrics")]
            metrics: None,
        }
    }

    /// Creates a new pool with default configuration.
    pub fn with_factory(factory: F) -> Self {
        Self::new(factory, PoolConfig::default())
    }

    /// Returns the time source used for lifecycle bookkeeping.
    #[must_use]
    pub const fn time_getter(&self) -> fn() -> Instant {
        self.time_getter
    }

    /// Returns the configuration for this pool.
    #[must_use]
    pub const fn config(&self) -> &PoolConfig {
        &self.config
    }

    /// Acquire a resource and admit its return liability before returning it.
    ///
    /// Waiting, creation, cancellation and timeout retain [`Pool::acquire`]
    /// semantics. Admission happens after physical checkout, outside pool
    /// locks; a refused or unwinding admission returns that resource. A
    /// runtime-associated context without a live holder is refused, while an
    /// explicitly stateless context returns a wrapper without a runtime token.
    pub fn acquire_checked<'a>(
        &'a self,
        cx: &'a Cx,
    ) -> PoolFuture<'a, Result<CheckedPooledResource<R>, CheckedPoolError>> {
        Box::pin(async move {
            let pooled = self.acquire_inner(cx, false).await?;
            CheckedPooledResource::admit(pooled, cx)
        })
    }

    /// Try to check out an idle resource with checked return liability.
    ///
    /// `Ok(None)` means an idle resource is unavailable or an earlier FIFO
    /// waiter has priority; this method does not create a resource. Closed,
    /// cancelled and admission-refused operations return distinct typed errors.
    pub fn try_acquire_checked(
        &self,
        cx: &Cx,
    ) -> Result<Option<CheckedPooledResource<R>>, CheckedPoolError> {
        acquire_checkpoint(cx)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(PoolError::Closed.into());
        }
        let pooled = self.try_acquire_inner(false);
        // Health and clock callbacks may cancel after the initial checkpoint.
        acquire_checkpoint(cx)?;
        match pooled {
            Some(pooled) => CheckedPooledResource::admit(pooled, cx).map(Some),
            None if self.closed.load(Ordering::Acquire) => Err(PoolError::Closed.into()),
            None => Ok(None),
        }
    }

    /// Configures metrics collection for this pool.
    ///
    /// When metrics are enabled, the pool will record:
    /// - Gauges: size, active, idle, pending (waiters)
    /// - Counters: acquired, released, created, destroyed, timeouts
    /// - Histograms: acquire duration, hold duration, wait duration
    ///
    /// All metrics are labeled with the provided `pool_name`.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use opentelemetry::global;
    /// use asupersync::sync::{GenericPool, PoolConfig, PoolMetrics};
    ///
    /// let meter = global::meter("myapp");
    /// let metrics = PoolMetrics::new(&meter);
    ///
    /// let pool = GenericPool::new(factory, PoolConfig::default())
    ///     .with_metrics(metrics.handle("db_pool"));
    /// ```
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn with_metrics(mut self, handle: PoolMetricsHandle) -> Self {
        self.metrics = Some(handle);
        self
    }

    /// Sets a synchronous health check function for idle resources.
    ///
    /// When set and [`PoolConfig::health_check_on_acquire`] is `true`,
    /// each idle resource is checked before being returned from [`Pool::acquire`].
    /// Resources that fail the check are discarded and the next idle resource
    /// is tried, or a new one is created.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let pool = GenericPool::new(factory, config)
    ///     .with_health_check(|conn: &TcpStream| conn.peer_addr().is_ok());
    /// ```
    #[must_use]
    pub fn with_health_check(mut self, check: impl Fn(&R) -> bool + Send + Sync + 'static) -> Self {
        self.health_check_fn = Some(Box::new(check));
        self
    }

    /// Pre-create resources according to [`PoolConfig::warmup_connections`].
    ///
    /// Call this after constructing the pool to pre-fill the idle queue.
    /// The behavior on partial failure is controlled by
    /// [`PoolConfig::warmup_failure_strategy`].
    ///
    /// Returns the number of resources successfully created.
    ///
    /// # Errors
    ///
    /// - [`WarmupStrategy::FailFast`]: Returns on the first creation failure.
    /// - [`WarmupStrategy::RequireMinimum`]: Returns an error if fewer than
    ///   [`PoolConfig::min_size`] resources were created.
    /// - [`WarmupStrategy::BestEffort`]: Never returns an error from warmup.
    /// - [`PoolConfig::warmup_timeout`]: Applies to the entire warmup phase,
    ///   not each individual create attempt.
    pub async fn warmup(&self) -> Result<usize, PoolError> {
        let mut created = 0;
        let mut last_error = None;
        let clock = PoolDeadlineClock::current();
        let warmup_deadline = clock.now() + self.config.warmup_timeout;

        let target = self.config.warmup_connections;
        for _ in 0..target {
            // Reserve a creation slot so concurrent acquire() calls see
            // an accurate capacity picture.  Without this, concurrent
            // acquires could exceed max_size during warmup.
            let Some(slot) = CreateSlotReservation::try_reserve(self, None) else {
                break; // max_size reached (possibly by concurrent activity)
            };

            let now = clock.now();
            let remaining = Duration::from_nanos(warmup_deadline.duration_since(now));
            let create_result = if remaining.is_zero() {
                Err(PoolError::Timeout)
            } else {
                match clock
                    .timeout_at(warmup_deadline, self.create_resource())
                    .await
                {
                    Ok(result) => result,
                    Err(_elapsed) => Err(PoolError::Timeout),
                }
            };

            match create_result {
                Ok(resource) => {
                    // Commit the slot as idle — not active.
                    // CreateSlotReservation::drop is disarmed because we
                    // set committed before drop.
                    slot.committed_manually();
                    self.commit_create_slot_as_idle(resource);
                    created += 1;
                }
                Err(PoolError::Timeout) => match self.config.warmup_failure_strategy {
                    WarmupStrategy::FailFast => return Err(PoolError::Timeout),
                    WarmupStrategy::BestEffort | WarmupStrategy::RequireMinimum => {
                        last_error = Some(PoolError::Timeout);
                        break;
                    }
                },
                Err(e) => {
                    // slot is dropped here → releases the creating count
                    match self.config.warmup_failure_strategy {
                        WarmupStrategy::FailFast => return Err(e),
                        WarmupStrategy::BestEffort | WarmupStrategy::RequireMinimum => {
                            last_error = Some(e);
                        }
                    }
                }
            }
        }

        if self.config.warmup_failure_strategy == WarmupStrategy::RequireMinimum
            && created < self.config.min_size
        {
            return Err(last_error.unwrap_or(PoolError::CreateFailed(
                "warmup did not reach min_size".into(),
            )));
        }

        Ok(created)
    }

    /// Check whether an idle resource passes the configured health check.
    fn is_healthy(&self, resource: &R) -> bool {
        self.health_check_fn.as_ref().is_none_or(|check| {
            before_callback("the health check of a pool");
            check(resource)
        })
    }

    /// Undo accounting for a checkout that never reached the caller.
    ///
    /// Both idle checkout and committed creation increment `active` and
    /// `total_acquisitions` before panic-capable handoff work. Roll those
    /// counters back and notify the newly marginal waiter.
    fn rollback_active_checkout(&self) {
        let waker = {
            let mut state = self.state.lock();
            state.active = state.active.saturating_sub(1);
            state.total_acquisitions = state.total_acquisitions.saturating_sub(1);

            let total = state.active + state.idle.len() + state.creating;
            let available = state.idle.len() + self.config.max_size.saturating_sub(total);
            if available > 0 && available - 1 < state.waiters.len() {
                Some(state.waiters[available - 1].waker.clone_waker())
            } else {
                None
            }
        };

        #[cfg(feature = "metrics")]
        self.update_metrics_gauges();

        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Reject an unhealthy idle resource after undoing its checkout.
    fn reject_unhealthy_idle_resource(&self) {
        self.rollback_active_checkout();

        #[cfg(feature = "metrics")]
        if let Some(ref metrics) = self.metrics {
            metrics.record_destroyed(DestroyReason::Unhealthy);
        }
    }

    /// Detach one return message from the receiver lock.
    fn try_recv_return(&self) -> Result<GenericPoolReturn<R>, mpsc::TryRecvError> {
        let rx = self.return_rx.lock();
        rx.try_recv()
    }

    /// Process returned resources from the return channel.
    #[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
    fn process_returns(&self) {
        let mut panics = CheckedPoolCleanupPanics::new();
        let mut waiters_to_wake: SmallVec<[StoredWaker; 4]> = SmallVec::new();
        // Detach exactly one message from the receiver before inspecting its
        // payload. A closed-pool Return may destroy arbitrary R state, and that
        // destructor must never run while return_rx is locked.
        while let Ok(ret) = self.try_recv_return() {
            match ret.message {
                PoolReturn::Return {
                    resource,
                    hold_duration,
                    created_at,
                } => {
                    // An injected clock may reenter stats/close or panic. Read
                    // it with neither receiver nor state locked, while this
                    // return still owns its active slot. If it fails, discard
                    // the resource and free that slot before resuming unwind.
                    let mut idle_since = None;
                    if !self.closed.load(Ordering::Acquire) {
                        panics.run(|| idle_since = Some((self.time_getter)()));
                    }
                    let mut pending_idle = Some(IdleResource {
                        resource,
                        publication: ret.publication,
                        // A failed clock sample is never published as idle.
                        idle_since: idle_since.unwrap_or(created_at),
                        created_at,
                    });
                    let mut state = self.state.lock();
                    state.active = state.active.saturating_sub(1);

                    // Revalidate after the callback: it may have closed the
                    // pool, even if the pre-sample flag said it was open.
                    if !state.closed && idle_since.is_some() {
                        state.idle.reserve(1);
                        state.idle.push_back(
                            pending_idle
                                .take()
                                .expect("return payload prepared before idle insertion"),
                        );
                    }

                    let total = state.active + state.idle.len() + state.creating;
                    let available = state.idle.len() + self.config.max_size.saturating_sub(total);
                    if available > 0 && available - 1 < state.waiters.len() {
                        waiters_to_wake.push(state.waiters[available - 1].waker.clone_waker());
                    }
                    drop(state);

                    // Resource destruction and instrumentation are independent
                    // of capacity publication. A failure in either must not
                    // strand later returns or the waiters already selected.
                    panics.run(|| drop(pending_idle));
                    #[cfg(feature = "metrics")]
                    if let Some(ref metrics) = self.metrics {
                        panics.run(|| metrics.record_released(hold_duration));
                    }
                }
                PoolReturn::Discard { hold_duration } => {
                    let mut state = self.state.lock();
                    state.active = state.active.saturating_sub(1);

                    let total = state.active + state.idle.len() + state.creating;
                    let available = state.idle.len() + self.config.max_size.saturating_sub(total);
                    if available > 0 && available - 1 < state.waiters.len() {
                        waiters_to_wake.push(state.waiters[available - 1].waker.clone_waker());
                    }
                    drop(state);

                    #[cfg(feature = "metrics")]
                    if let Some(ref metrics) = self.metrics {
                        panics.run(|| metrics.record_released(hold_duration));
                        panics.run(|| metrics.record_destroyed(DestroyReason::Unhealthy));
                    }
                }
            }
        }

        for waker in waiters_to_wake {
            panics.run(|| waker.wake_by_ref());
            panics.run(|| drop(waker));
        }
    }

    /// Try to get an idle resource, returning its original creation time.
    fn try_get_idle(&self, waiter_id: Option<u64>) -> Option<IdleResource<R>> {
        // Snapshot time before locking so an injected clock can neither reenter
        // state nor strand a detached resource during unwind.
        let now = (self.time_getter)();
        loop {
            // This owner predates the state guard so unwind always unlocks
            // before destroying any resource detached by the partition.
            let mut retired_idle = Vec::new();
            let mut state = self.state.lock();
            #[cfg(feature = "metrics")]
            let mut idle_timeout_evictions = 0u64;
            #[cfg(feature = "metrics")]
            let mut max_lifetime_evictions = 0u64;

            let idle_len = state.idle.len();
            let mut expired_count = 0usize;
            for idle in &state.idle {
                let idle_ok =
                    now.saturating_duration_since(idle.idle_since) < self.config.idle_timeout;
                let lifetime_ok =
                    now.saturating_duration_since(idle.created_at) < self.config.max_lifetime;

                if !idle_ok || !lifetime_ok {
                    expired_count += 1;

                    #[cfg(feature = "metrics")]
                    if !idle_ok {
                        idle_timeout_evictions += 1;
                    } else {
                        max_lifetime_evictions += 1;
                    }
                }
            }

            // Reserve before moving any R out of state. The fixed-length
            // pop/requeue pass preserves survivor order and cannot grow either
            // destination after this point.
            retired_idle.reserve(expired_count);
            if expired_count > 0 {
                for _ in 0..idle_len {
                    let idle = state
                        .idle
                        .pop_front()
                        .expect("idle partition length captured under state lock");
                    let idle_ok =
                        now.saturating_duration_since(idle.idle_since) < self.config.idle_timeout;
                    let lifetime_ok =
                        now.saturating_duration_since(idle.created_at) < self.config.max_lifetime;

                    if idle_ok && lifetime_ok {
                        state.idle.push_back(idle);
                    } else {
                        retired_idle.push(idle);
                    }
                }
                drop(state);
                drop(retired_idle);

                // Match the previous retain-before-accounting order, but do
                // the resource destruction and metrics work without state.
                #[cfg(feature = "metrics")]
                if let Some(ref metrics) = self.metrics {
                    for _ in 0..idle_timeout_evictions {
                        metrics.record_destroyed(DestroyReason::IdleTimeout);
                    }
                    for _ in 0..max_lifetime_evictions {
                        metrics.record_destroyed(DestroyReason::MaxLifetime);
                    }
                }

                // A destructor may have reentered the pool, so revalidate the
                // queue and FIFO window before committing any checkout.
                continue;
            }

            // Evictions don't increase `available`: they convert an idle slot
            // into creation capacity for the currently authorized task.
            let total = state.active + state.idle.len() + state.creating;
            let available = state.idle.len() + self.config.max_size.saturating_sub(total);
            let pos = waiter_id.map_or_else(
                || state.waiters.len(),
                |id| {
                    state
                        .waiters
                        .iter()
                        .position(|w| w.id == id)
                        .unwrap_or(state.waiters.len())
                },
            );

            let result = if pos < available && !state.idle.is_empty() {
                // Compute overflow-capable counters before detaching R.
                let active = state.active + 1;
                let total_acquisitions = state.total_acquisitions + 1;
                let idle = state
                    .idle
                    .pop_front()
                    .expect("non-empty idle queue checked under state lock");
                state.active = active;
                state.total_acquisitions = total_acquisitions;
                // Waiter remains queued until acquire succeeds, or stays when
                // a health check fails so FIFO position is preserved.
                Some(idle)
            } else {
                None
            };
            drop(state);
            return result;
        }
    }

    /// Reserve a creation slot under max-size accounting.
    fn reserve_create_slot(&self, waiter_id: Option<u64>) -> Option<CreateSlotClaim> {
        let mut state = self.state.lock();
        let total = state.active + state.idle.len() + state.creating;
        if state.closed || total >= self.config.max_size {
            return None;
        }

        let available = state.idle.len() + self.config.max_size.saturating_sub(total);
        let pos = waiter_id.map_or_else(
            || state.waiters.len(),
            |id| {
                state
                    .waiters
                    .iter()
                    .position(|w| w.id == id)
                    .unwrap_or(state.waiters.len())
            },
        );

        if pos >= available {
            return None;
        }

        state.creating += 1;
        let retired_waker = (waiter_id.is_some() && pos < state.waiters.len()).then(|| {
            state
                .waiters
                .remove(pos)
                .expect("waiter position was validated")
                .waker
        });
        drop(state);
        Some(CreateSlotClaim { retired_waker })
    }

    /// Release an uncommitted creation slot and notify one waiter.
    fn release_create_slot(&self) {
        let waker = {
            let mut state = self.state.lock();
            state.creating = state.creating.saturating_sub(1);
            let total = state.active + state.idle.len() + state.creating;
            let available = state.idle.len() + self.config.max_size.saturating_sub(total);
            if available > 0 && available - 1 < state.waiters.len() {
                Some(state.waiters[available - 1].waker.clone_waker())
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Commit a completed creation slot into active accounting.
    ///
    /// Returns `true` when the created resource may still be handed out.
    /// If the pool was closed while creation was in flight, this returns
    /// `false` and the caller must drop the freshly created resource.
    fn commit_create_slot(&self) -> bool {
        let mut state = self.state.lock();
        let creating = state.creating.saturating_sub(1);
        let total_created = state.total_created + 1;

        if state.closed {
            state.creating = creating;
            state.total_created = total_created;
            return false;
        }

        // Precompute every overflow-capable counter before mutating state. The
        // active checkout guard cannot be armed until this transition returns,
        // so a debug-overflow panic must leave the reservation intact for its
        // own Drop rollback.
        let active = state.active + 1;
        let total_acquisitions = state.total_acquisitions + 1;
        state.creating = creating;
        state.total_created = total_created;
        state.active = active;
        state.total_acquisitions = total_acquisitions;
        true
    }

    /// Commit a completed creation slot as an idle resource (for warmup).
    /// Unlike `commit_create_slot`, this does NOT increment `active` or
    /// `total_acquisitions` — the resource goes straight to the idle queue.
    fn commit_create_slot_as_idle(&self, resource: R) {
        let mut panics = CheckedPoolCleanupPanics::new();
        let mut now = None;
        if !self.closed.load(Ordering::Acquire) {
            panics.run(|| now = Some((self.time_getter)()));
        }
        // Keep the resource owned outside the lock even when the clock failed
        // or reentrantly closed the pool. Neither case may retain its reserved
        // creation slot, or let R::drop run under state.
        let mut pending_resource = Some(resource);
        let mut pending_idle = now.map(|now| IdleResource {
            resource: pending_resource
                .take()
                .expect("warmup resource has one owner"),
            publication: None,
            idle_since: now,
            created_at: now,
        });
        let waker = {
            let mut state = self.state.lock();
            state.creating = state.creating.saturating_sub(1);
            state.total_created += 1;

            if !state.closed && pending_idle.is_some() {
                state.idle.reserve(1);
                state.idle.push_back(
                    pending_idle
                        .take()
                        .expect("warmup payload prepared before idle insertion"),
                );
            }

            let total = state.active + state.idle.len() + state.creating;
            let available = state.idle.len() + self.config.max_size.saturating_sub(total);
            if available > 0 && available - 1 < state.waiters.len() {
                Some(state.waiters[available - 1].waker.clone_waker())
            } else {
                None
            }
        };

        panics.run(|| drop(pending_idle));
        panics.run(|| drop(pending_resource));
        if let Some(waker) = waker {
            panics.run(|| waker.wake_by_ref());
            panics.run(|| drop(waker));
        }
    }

    /// Create a new resource using the factory.
    async fn create_resource(&self) -> Result<R, PoolError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PoolError::Closed);
        }
        let mut factory = self.factory.create();
        let mut closed = std::pin::pin!(
            self.factory_close
                .wait_until(|| self.closed.load(Ordering::Acquire))
        );
        std::future::poll_fn(|task_cx| {
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(PoolError::Closed));
            }
            if let Poll::Ready(result) = factory.as_mut().poll(task_cx) {
                return Poll::Ready(result.map_err(|e| PoolError::CreateFailed(e.into())));
            }
            // Register only for a pending factory. The predicate observes a
            // close during the factory poll or before registration, and the
            // broadcast wakes us for any subsequent close.
            closed.as_mut().poll(task_cx).map(|()| Err(PoolError::Closed))
        })
        .await
    }

    /// Observe cancellation during an acquire's factory or capacity wait.
    ///
    /// Factories need not carry a Cx, and a timeout expires only at its actual
    /// deadline. Give each pending operation its own cancellation registration
    /// so cancellation alone wakes it, including outside a runtime task. Keep
    /// checkpoints authoritative so cancellation masks retain their semantics.
    async fn wait_for_acquire_operation<T>(
        cx: &Cx,
        operation: impl Future<Output = T>,
    ) -> Result<T, PoolError> {
        let mut operation = std::pin::pin!(operation);
        let mut cancellation = None;
        std::future::poll_fn(|task_cx| {
            if acquire_checkpoint(cx).is_err() {
                return Poll::Ready(Err(PoolError::Cancelled));
            }

            let polled = operation.as_mut().poll(task_cx);
            if polled.is_pending() {
                cancellation
                    .get_or_insert_with(|| crate::channel::OwnedCancelRegistration::new(cx.clone()))
                    .refresh(task_cx.waker());
            }

            // The factory, or a Waker clone/retirement callback during
            // registration, may have cancelled the caller. Do not hand out a
            // resource produced in that race or miss a pre-registration cancel.
            if acquire_checkpoint(cx).is_err() {
                return Poll::Ready(Err(PoolError::Cancelled));
            }
            polled.map(Ok)
        })
        .await
    }

    /// Compute the remaining time for an acquire attempt after applying both
    /// the pool timeout and any tighter deadline carried by the caller's `Cx`.
    fn remaining_acquire_timeout(
        &self,
        cx: &Cx,
        acquire_start: crate::types::Time,
        now: crate::types::Time,
    ) -> Result<Duration, PoolError> {
        let elapsed = Duration::from_nanos(now.duration_since(acquire_start));
        if elapsed >= self.config.acquire_timeout {
            return Err(PoolError::Timeout);
        }

        let remaining = self.config.acquire_timeout.saturating_sub(elapsed);
        if let Some(budget_remaining) = cx.budget().remaining_time(now) {
            if budget_remaining.is_zero() {
                return Err(PoolError::Cancelled);
            }
            Ok(remaining.min(budget_remaining))
        } else {
            Ok(remaining)
        }
    }

    /// Detach a waiter by ID without retiring its task waker under the lock.
    ///
    /// Also returns the waker of the waiter this detach moves into the FIFO
    /// window, as `WaiterCleanup` does. An acquirer that took an idle
    /// resource stays queued through its health check while `available`
    /// already counts the checkout, so a waiter that polled in that gap saw
    /// itself outside the window and parked; nothing else wakes it.
    fn detach_waiter(&self, id: u64) -> (Option<DeferredWaker>, Option<StoredWaker>) {
        let mut state = self.state.lock();
        let Some(position) = state.waiters.iter().position(|waiter| waiter.id == id) else {
            return (None, None);
        };
        let retired = state.waiters.remove(position).map(|waiter| waiter.waker);
        let marginal = if state.closed {
            None
        } else {
            let total = state.active + state.idle.len() + state.creating;
            let available = state.idle.len() + self.config.max_size.saturating_sub(total);
            (position < available && available > 0 && available - 1 < state.waiters.len())
                .then(|| state.waiters[available - 1].waker.clone_waker())
        };
        drop(state);
        (retired, marginal)
    }

    /// Detach a return-dispatch waiter and preserve the dispatcher baton.
    fn detach_return_waker(&self, id: u64) -> (Option<DeferredWaker>, Option<StoredWaker>) {
        let mut retired_waker = None;
        let next_dispatcher = {
            let mut wakers = self.return_wakers.lock();
            if let Some(position) = wakers.iter().position(|(waiter_id, _)| *waiter_id == id) {
                let was_dispatcher = position == 0;
                retired_waker = Some(wakers.remove(position).1);
                if was_dispatcher {
                    wakers.first().map(|(_, next)| next.clone_waker())
                } else {
                    None
                }
            } else {
                None
            }
        };
        (retired_waker, next_dispatcher)
    }

    /// Detach both registrations for one acquire before running user code.
    fn detach_waiter_registrations(&self, id: u64) -> DetachedPoolWakers {
        let (state_waker, marginal_waker) = self.detach_waiter(id);
        let (return_waker, next_dispatcher) = self.detach_return_waker(id);
        DetachedPoolWakers {
            state_waker,
            return_waker,
            next_dispatcher,
            marginal_waker,
        }
    }

    /// Record elapsed wait time for blocked acquires.
    #[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
    fn record_wait_time(&self, wait_duration: Duration) {
        if wait_duration.is_zero() {
            return;
        }

        let mut state = self.state.lock();
        state.total_wait_time = state
            .total_wait_time
            .checked_add(wait_duration)
            .unwrap_or(Duration::MAX);
        drop(state);

        #[cfg(feature = "metrics")]
        if let Some(ref metrics) = self.metrics {
            metrics.record_wait(wait_duration);
        }
    }

    /// Update metrics gauges from current pool state.
    #[cfg(feature = "metrics")]
    fn update_metrics_gauges(&self) {
        if let Some(ref metrics) = self.metrics {
            let stats = {
                let state = self.state.lock();
                PoolStats {
                    active: state.active,
                    idle: state.idle.len(),
                    total: state.active + state.idle.len() + state.creating,
                    max_size: self.config.max_size,
                    waiters: state.waiters.len(),
                    total_acquisitions: state.total_acquisitions,
                    total_wait_time: state.total_wait_time,
                }
            };
            metrics.update_gauges(&stats);
        }
    }
}

impl<R, F> GenericPool<R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    #[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
    #[allow(clippy::too_many_lines)]
    fn acquire_inner<'a>(
        &'a self,
        cx: &'a Cx,
        complete_handoff: bool,
    ) -> PoolFuture<'a, Result<PooledResource<R>, PoolError>> {
        Box::pin(async move {
            struct WaiterCleanup<'a, R, F>
            where
                R: Send + 'static,
                F: AsyncResourceFactory<Resource = R>,
            {
                pool: &'a GenericPool<R, F>,
                waiter_id: Option<u64>,
            }

            impl<R, F> Drop for WaiterCleanup<'_, R, F>
            where
                R: Send + 'static,
                F: AsyncResourceFactory<Resource = R>,
            {
                fn drop(&mut self) {
                    if let Some(id) = self.waiter_id {
                        let mut retired_state_waker = None;
                        let marginal_waker = {
                            let mut state = self.pool.state.lock();
                            let pos = state.waiters.iter().position(|w| w.id == id);
                            if let Some(p) = pos {
                                retired_state_waker =
                                    state.waiters.remove(p).map(|waiter| waiter.waker);
                            }

                            if state.closed {
                                None
                            } else {
                                let total_including_creating =
                                    state.active + state.idle.len() + state.creating;
                                let available = state.idle.len()
                                    + self
                                        .pool
                                        .config
                                        .max_size
                                        .saturating_sub(total_including_creating);

                                pos.and_then(|p| {
                                    if p < available
                                        && available > 0
                                        && available - 1 < state.waiters.len()
                                    {
                                        Some(state.waiters[available - 1].waker.clone_waker())
                                    } else {
                                        None
                                    }
                                })
                            }
                        };

                        let (retired_return_waker, next_dispatcher) =
                            self.pool.detach_return_waker(id);

                        if let Some(w) = marginal_waker {
                            w.wake();
                        }
                        DetachedPoolWakers {
                            state_waker: retired_state_waker,
                            return_waker: retired_return_waker,
                            next_dispatcher,
                            marginal_waker: None,
                        }
                        .retire();
                    }
                    self.pool.process_returns();
                }
            }

            let clock = PoolDeadlineClock::for_acquire(cx);
            let get_now = || clock.now();
            let acquire_start = get_now();
            let mut cleanup = WaiterCleanup {
                pool: self,
                waiter_id: None,
            };

            loop {
                // Process any pending returns
                self.process_returns();

                // A waiter can resume because of cancellation/deadline as well
                // as because a resource became available. Re-check before taking
                // any fast path so cancelled acquirers do not steal capacity.
                if acquire_checkpoint(cx).is_err() {
                    return Err(PoolError::Cancelled);
                }

                // Check if closed (lock-free fast path).
                if self.closed.load(Ordering::Acquire) {
                    return Err(PoolError::Closed);
                }

                // Try to get a healthy idle resource.
                while let Some(IdleResource {
                    resource,
                    created_at,
                    publication,
                    ..
                }) = self.try_get_idle(cleanup.waiter_id)
                {
                    let mut checkout = ActiveCheckoutGuard::new(self);
                    let is_healthy = if self.config.health_check_on_acquire {
                        checkout.begin_health_check();
                        let healthy = self.is_healthy(&resource);
                        checkout.finish_health_check();
                        healthy
                    } else {
                        true
                    };

                    if acquire_checkpoint(cx).is_err() {
                        return Err(PoolError::Cancelled);
                    }
                    // Health checks run outside state and may close the pool.
                    // Keep cancellation precedence and roll back the detached
                    // checkout before exposing it to the caller.
                    if self.closed.load(Ordering::Acquire) {
                        return Err(PoolError::Closed);
                    }

                    if !is_healthy {
                        checkout.reject_unhealthy();
                        continue;
                    }

                    if let Some(id) = cleanup.waiter_id {
                        let detached = self.detach_waiter_registrations(id);
                        cleanup.waiter_id = None;
                        detached.retire();
                    }

                    let acquire_duration =
                        Duration::from_nanos(get_now().duration_since(acquire_start));

                    let acquired_at = (self.time_getter)();
                    // Cleanup can dispatch returns and run user callbacks.
                    // Keep checkout rollback armed until those callbacks and
                    // the final cancellation/close checks have completed.
                    drop(cleanup);
                    if acquire_checkpoint(cx).is_err() {
                        return Err(PoolError::Cancelled);
                    }
                    if self.closed.load(Ordering::Acquire) {
                        return Err(PoolError::Closed);
                    }
                    let mut pooled = PooledResource::new_with_timestamps(
                        resource,
                        PoolReturnRoute::Generic(self.return_tx.clone()),
                        acquired_at,
                        created_at,
                        self.time_getter,
                    )
                    .with_return_notify(Arc::clone(&self.return_wakers))
                    .with_closed(Arc::clone(&self.closed))
                    .with_publication(publication);
                    checkout.commit();

                    // Count the acquisition only after responsibility has
                    // transferred to the complete wrapper.
                    #[cfg(feature = "metrics")]
                    if let Some(ref metrics) = self.metrics {
                        metrics.record_acquired(acquire_duration);
                        self.update_metrics_gauges();
                    }

                    if complete_handoff {
                        pooled.complete_handoff(Some(cx));
                    }
                    return Ok(pooled);
                }

                // Try to create a new resource if under capacity
                if let Some(create_slot) =
                    CreateSlotReservation::try_reserve(self, cleanup.waiter_id)
                {
                    if let Some(id) = cleanup.waiter_id {
                        let detached = self.detach_waiter_registrations(id);
                        cleanup.waiter_id = None;
                        detached.retire();
                    }

                    let now = get_now();
                    let remaining = match self.remaining_acquire_timeout(cx, acquire_start, now) {
                        Ok(remaining) => remaining,
                        Err(PoolError::Timeout) => {
                            #[cfg(feature = "metrics")]
                            if let Some(ref metrics) = self.metrics {
                                metrics.record_timeout(Duration::from_nanos(
                                    now.duration_since(acquire_start),
                                ));
                            }
                            return Err(PoolError::Timeout);
                        }
                        Err(PoolError::Cancelled) => return Err(PoolError::Cancelled),
                        Err(other) => return Err(other),
                    };

                    if remaining.is_zero() {
                        #[cfg(feature = "metrics")]
                        if let Some(ref metrics) = self.metrics {
                            metrics.record_timeout(Duration::from_nanos(
                                now.duration_since(acquire_start),
                            ));
                        }
                        return if acquire_checkpoint(cx).is_err() {
                            Err(PoolError::Cancelled)
                        } else {
                            Err(PoolError::Timeout)
                        };
                    }

                    let create_result = Self::wait_for_acquire_operation(
                        cx,
                        clock.timeout_at(now + remaining, self.create_resource()),
                    )
                    .await;
                    // Dropping a completed factory or its wake registration
                    // can also run user code. Check again before committing the
                    // reserved slot or publishing the factory's result.
                    if acquire_checkpoint(cx).is_err() {
                        return Err(PoolError::Cancelled);
                    }
                    let resource = match create_result? {
                        Ok(Ok(res)) => res,
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            if acquire_checkpoint(cx).is_err() {
                                return Err(PoolError::Cancelled);
                            }

                            #[cfg(feature = "metrics")]
                            if let Some(ref metrics) = self.metrics {
                                metrics.record_timeout(Duration::from_nanos(
                                    get_now().duration_since(acquire_start),
                                ));
                            }
                            return Err(PoolError::Timeout);
                        }
                    };

                    let committed = create_slot.commit();
                    let checkout = committed.then(|| ActiveCheckoutGuard::new(self));
                    let acquire_duration =
                        Duration::from_nanos(get_now().duration_since(acquire_start));

                    // The factory succeeded even if handoff is interrupted.
                    #[cfg(feature = "metrics")]
                    if let Some(ref metrics) = self.metrics {
                        metrics.record_created();
                    }

                    if !committed {
                        #[cfg(feature = "metrics")]
                        self.update_metrics_gauges();
                        return Err(PoolError::Closed);
                    }

                    let acquired_at = (self.time_getter)();
                    drop(cleanup);
                    if acquire_checkpoint(cx).is_err() {
                        return Err(PoolError::Cancelled);
                    }
                    if self.closed.load(Ordering::Acquire) {
                        return Err(PoolError::Closed);
                    }
                    let mut pooled = PooledResource::new_with_timestamps(
                        resource,
                        PoolReturnRoute::Generic(self.return_tx.clone()),
                        acquired_at,
                        acquired_at,
                        self.time_getter,
                    )
                    .with_return_notify(Arc::clone(&self.return_wakers))
                    .with_closed(Arc::clone(&self.closed));
                    checkout
                        .expect("committed creation slot arms active checkout guard")
                        .commit();

                    // Count the acquisition only after responsibility has
                    // transferred to the complete wrapper.
                    #[cfg(feature = "metrics")]
                    if let Some(ref metrics) = self.metrics {
                        metrics.record_acquired(acquire_duration);
                        self.update_metrics_gauges();
                    }

                    if complete_handoff {
                        pooled.complete_handoff(Some(cx));
                    }
                    return Ok(pooled);
                }

                // Check for timeout
                let now = get_now();
                let remaining = match self.remaining_acquire_timeout(cx, acquire_start, now) {
                    Ok(remaining) => remaining,
                    Err(PoolError::Timeout) => {
                        let elapsed = Duration::from_nanos(now.duration_since(acquire_start));
                        #[cfg(feature = "metrics")]
                        if let Some(ref metrics) = self.metrics {
                            metrics.record_timeout(elapsed);
                        }
                        return Err(PoolError::Timeout);
                    }
                    Err(PoolError::Cancelled) => return Err(PoolError::Cancelled),
                    Err(other) => return Err(other),
                };

                // Check for cancellation
                if let Err(_e) = acquire_checkpoint(cx) {
                    return Err(PoolError::Cancelled);
                }

                // Wait for a resource to become available
                let wait_started = now;
                let wait_fut = WaitForNotification {
                    pool: self,
                    waiter_id: &mut cleanup.waiter_id,
                    cx,
                    completed: false,
                };
                let timed_out = match Self::wait_for_acquire_operation(
                    cx,
                    clock.timeout_at(now + remaining, wait_fut),
                )
                .await
                {
                    Ok(result) => result.is_err(),
                    Err(error) => {
                        self.record_wait_time(Duration::from_nanos(
                            get_now().duration_since(wait_started),
                        ));
                        return Err(error);
                    }
                };
                if timed_out {
                    let wait_duration =
                        Duration::from_nanos(get_now().duration_since(wait_started));
                    if acquire_checkpoint(cx).is_err() {
                        self.record_wait_time(wait_duration);
                        return Err(PoolError::Cancelled);
                    }

                    #[cfg(feature = "metrics")]
                    if let Some(ref metrics) = self.metrics {
                        metrics.record_timeout(wait_duration);
                    }
                    self.record_wait_time(wait_duration);
                    return Err(PoolError::Timeout);
                }
                self.record_wait_time(Duration::from_nanos(get_now().duration_since(wait_started)));
            }
        })
    }

    #[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
    fn try_acquire_inner(&self, complete_handoff: bool) -> Option<PooledResource<R>> {
        let acquire_start = (self.time_getter)();

        self.process_returns();

        if self.closed.load(Ordering::Acquire) {
            return None;
        }

        while let Some(IdleResource {
            resource,
            created_at,
            publication,
            ..
        }) = self.try_get_idle(None)
        {
            let mut checkout = ActiveCheckoutGuard::new(self);
            let is_healthy = if self.config.health_check_on_acquire {
                checkout.begin_health_check();
                let healthy = self.is_healthy(&resource);
                checkout.finish_health_check();
                healthy
            } else {
                true
            };

            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if !is_healthy {
                checkout.reject_unhealthy();
                continue;
            }

            #[cfg(feature = "metrics")]
            let acquire_duration = self
                .metrics
                .as_ref()
                .map(|_| (self.time_getter)().saturating_duration_since(acquire_start));

            let acquired_at = (self.time_getter)();
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            let mut pooled = PooledResource::new_with_timestamps(
                resource,
                PoolReturnRoute::Generic(self.return_tx.clone()),
                acquired_at,
                created_at,
                self.time_getter,
            )
            .with_return_notify(Arc::clone(&self.return_wakers))
            .with_closed(Arc::clone(&self.closed))
            .with_publication(publication);
            checkout.commit();

            // Count the acquisition only after responsibility has transferred
            // to the complete wrapper.
            #[cfg(feature = "metrics")]
            if let (Some(metrics), Some(acquire_duration)) = (&self.metrics, acquire_duration) {
                metrics.record_acquired(acquire_duration);
                self.update_metrics_gauges();
            }

            if complete_handoff {
                pooled.complete_handoff(None);
            }
            return Some(pooled);
        }

        None
    }
}

impl<R, F> Pool for GenericPool<R, F>
where
    R: Send + 'static,
    F: AsyncResourceFactory<Resource = R>,
{
    type Resource = R;
    type Error = PoolError;

    fn acquire<'a>(
        &'a self,
        cx: &'a Cx,
    ) -> PoolFuture<'a, Result<PooledResource<Self::Resource>, Self::Error>> {
        self.acquire_inner(cx, true)
    }

    fn try_acquire(&self) -> Option<PooledResource<Self::Resource>> {
        self.try_acquire_inner(true)
    }

    fn stats(&self) -> PoolStats {
        self.process_returns();

        let pool_stats = {
            let state = self.state.lock();
            PoolStats {
                active: state.active,
                idle: state.idle.len(),
                total: state.active + state.idle.len() + state.creating,
                max_size: self.config.max_size,
                waiters: state.waiters.len(),
                total_acquisitions: state.total_acquisitions,
                total_wait_time: state.total_wait_time,
            }
        };

        // Update metrics gauges
        #[cfg(feature = "metrics")]
        if let Some(ref metrics) = self.metrics {
            metrics.update_gauges(&pool_stats);
        }

        pool_stats
    }

    fn close(&self) -> PoolFuture<'_, ()> {
        Box::pin(async move {
            let (waiters, idle_resources) = {
                let mut state = self.state.lock();
                state.closed = true;
                self.closed.store(true, Ordering::Release);

                // Detach both destructor-capable queues, then notify/destroy
                // only after releasing the state lock.
                let waiters = std::mem::take(&mut state.waiters);
                let idle_resources = std::mem::take(&mut state.idle);
                (waiters, idle_resources)
            };

            #[cfg(feature = "metrics")]
            let idle_count = idle_resources.len();

            // Closing has already detached every waiter. Finish the whole
            // fanout even if a task's wake or final waker destructor panics.
            let mut panics = CheckedPoolCleanupPanics::new();
            panics.run(|| self.factory_close.notify_waiters());
            for waiter in waiters {
                panics.run(|| waiter.waker.clone_waker().wake());
                panics.run(|| drop(waiter));
            }

            #[cfg(feature = "metrics")]
            if let Some(ref metrics) = self.metrics {
                for _ in 0..idle_count {
                    panics.run(|| metrics.record_destroyed(DestroyReason::Unhealthy));
                }
            }

            for idle in idle_resources {
                panics.run(|| drop(idle));
            }

            // Resources returned before the close are still in the return
            // channel. Settle them now: the pool is closed, so each one is
            // destroyed and leaves the active count, rather than staying open
            // until some later acquire, stats call or the pool's drop.
            panics.run(|| self.process_returns());
            #[cfg(feature = "metrics")]
            panics.run(|| self.update_metrics_gauges());
        })
    }
}

// ============================================================================
// Pool Metrics (OpenTelemetry integration)
// ============================================================================

/// Reason why a resource was destroyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroyReason {
    /// Resource failed health check.
    Unhealthy,
    /// Resource exceeded idle timeout.
    IdleTimeout,
    /// Resource exceeded max lifetime.
    MaxLifetime,
}

impl DestroyReason {
    /// Returns the label value for this destroy reason.
    #[must_use]
    pub const fn as_label(&self) -> &'static str {
        match self {
            Self::Unhealthy => "unhealthy",
            Self::IdleTimeout => "idle_timeout",
            Self::MaxLifetime => "max_lifetime",
        }
    }
}

#[cfg(feature = "metrics")]
mod pool_metrics {
    use super::{DestroyReason, Duration, PoolStats};
    use crate::sync::atomic::{AtomicU64, Ordering};
    use opentelemetry::KeyValue;
    use opentelemetry::metrics::{Counter, Histogram, Meter, ObservableGauge};
    use std::sync::Arc;

    /// Shared state backing observable gauges for pool metrics.
    #[derive(Debug, Default)]
    pub struct PoolMetricsState {
        /// Current pool size (active + idle).
        pub size: AtomicU64,
        /// Currently active (checked-out) resources.
        pub active: AtomicU64,
        /// Currently idle (available) resources.
        pub idle: AtomicU64,
        /// Number of waiters in queue.
        pub pending: AtomicU64,
    }

    impl PoolMetricsState {
        /// Creates a new metrics state.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Update all gauge values from pool stats.
        pub fn update_from_stats(&self, stats: &PoolStats) {
            self.size.store(stats.total as u64, Ordering::Relaxed);
            self.active.store(stats.active as u64, Ordering::Relaxed);
            self.idle.store(stats.idle as u64, Ordering::Relaxed);
            self.pending.store(stats.waiters as u64, Ordering::Relaxed);
        }
    }

    /// OpenTelemetry metrics for resource pools.
    ///
    /// This struct provides comprehensive observability for pool operations including:
    /// - Gauges for current pool state (size, active, idle, pending)
    /// - Counters for operations (acquired, released, created, destroyed, timeouts)
    /// - Histograms for latencies (acquire, hold, wait durations)
    ///
    /// # Example
    ///
    /// ```ignore
    /// use opentelemetry::global;
    /// use asupersync::sync::{GenericPool, PoolConfig, PoolMetrics};
    ///
    /// let meter = global::meter("myapp");
    /// let metrics = PoolMetrics::new(&meter);
    ///
    /// let pool = GenericPool::new(factory, PoolConfig::default())
    ///     .with_metrics(metrics.handle("db_pool"));
    /// ```
    #[derive(Clone)]
    pub struct PoolMetrics {
        // Gauges (backed by shared state)
        #[allow(dead_code)]
        size: ObservableGauge<u64>,
        #[allow(dead_code)]
        active: ObservableGauge<u64>,
        #[allow(dead_code)]
        idle: ObservableGauge<u64>,
        #[allow(dead_code)]
        pending: ObservableGauge<u64>,

        // Counters
        acquired_total: Counter<u64>,
        released_total: Counter<u64>,
        created_total: Counter<u64>,
        destroyed_total: Counter<u64>,
        timeouts_total: Counter<u64>,

        // Histograms
        acquire_duration: Histogram<f64>,
        hold_duration: Histogram<f64>,
        wait_duration: Histogram<f64>,

        // Shared state for observable gauges
        state: Arc<PoolMetricsState>,
    }

    impl std::fmt::Debug for PoolMetrics {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PoolMetrics")
                .field("state", &self.state)
                .finish_non_exhaustive()
        }
    }

    impl PoolMetrics {
        /// Creates a new `PoolMetrics` instance from an OpenTelemetry meter.
        #[must_use]
        pub fn new(meter: &Meter) -> Self {
            let state = Arc::new(PoolMetricsState::new());

            let size = meter
                .u64_observable_gauge("asupersync.pool.size")
                .with_description("Current pool size (active + idle)")
                .with_callback({
                    let state = Arc::clone(&state);
                    move |observer| {
                        observer.observe(state.size.load(Ordering::Relaxed), &[]);
                    }
                })
                .build();

            let active = meter
                .u64_observable_gauge("asupersync.pool.active")
                .with_description("Currently checked-out resources")
                .with_callback({
                    let state = Arc::clone(&state);
                    move |observer| {
                        observer.observe(state.active.load(Ordering::Relaxed), &[]);
                    }
                })
                .build();

            let idle = meter
                .u64_observable_gauge("asupersync.pool.idle")
                .with_description("Available idle resources")
                .with_callback({
                    let state = Arc::clone(&state);
                    move |observer| {
                        observer.observe(state.idle.load(Ordering::Relaxed), &[]);
                    }
                })
                .build();

            let pending = meter
                .u64_observable_gauge("asupersync.pool.pending")
                .with_description("Waiters in queue")
                .with_callback({
                    let state = Arc::clone(&state);
                    move |observer| {
                        observer.observe(state.pending.load(Ordering::Relaxed), &[]);
                    }
                })
                .build();

            let acquired_total = meter
                .u64_counter("asupersync.pool.acquired_total")
                .with_description("Total successful acquires")
                .build();

            let released_total = meter
                .u64_counter("asupersync.pool.released_total")
                .with_description("Total returns to pool")
                .build();

            let created_total = meter
                .u64_counter("asupersync.pool.created_total")
                .with_description("Resources created")
                .build();

            let destroyed_total = meter
                .u64_counter("asupersync.pool.destroyed_total")
                .with_description("Resources destroyed")
                .build();

            let timeouts_total = meter
                .u64_counter("asupersync.pool.timeouts_total")
                .with_description("Acquire timeouts")
                .build();

            let acquire_duration = meter
                .f64_histogram("asupersync.pool.acquire_duration_seconds")
                .with_description("Time to acquire a resource")
                .build();

            let hold_duration = meter
                .f64_histogram("asupersync.pool.hold_duration_seconds")
                .with_description("Time resource is held")
                .build();

            let wait_duration = meter
                .f64_histogram("asupersync.pool.wait_duration_seconds")
                .with_description("Time waiting in queue")
                .build();

            Self {
                size,
                active,
                idle,
                pending,
                acquired_total,
                released_total,
                created_total,
                destroyed_total,
                timeouts_total,
                acquire_duration,
                hold_duration,
                wait_duration,
                state,
            }
        }

        /// Returns a reference to the shared metrics state.
        #[must_use]
        pub fn state(&self) -> &Arc<PoolMetricsState> {
            &self.state
        }

        /// Records a successful acquire operation.
        pub fn record_acquired(&self, pool_name: &str, duration: Duration) {
            let labels = [KeyValue::new("pool_name", pool_name.to_string())];
            self.acquired_total.add(1, &labels);
            self.acquire_duration
                .record(duration.as_secs_f64(), &labels);
        }

        /// Records a resource release (return to pool).
        pub fn record_released(&self, pool_name: &str, hold_duration: Duration) {
            let labels = [KeyValue::new("pool_name", pool_name.to_string())];
            self.released_total.add(1, &labels);
            self.hold_duration
                .record(hold_duration.as_secs_f64(), &labels);
        }

        /// Records a resource creation.
        pub fn record_created(&self, pool_name: &str) {
            let labels = [KeyValue::new("pool_name", pool_name.to_string())];
            self.created_total.add(1, &labels);
        }

        /// Records a resource destruction.
        pub fn record_destroyed(&self, pool_name: &str, reason: DestroyReason) {
            let labels = [
                KeyValue::new("pool_name", pool_name.to_string()),
                KeyValue::new("reason", reason.as_label()),
            ];
            self.destroyed_total.add(1, &labels);
        }

        /// Records an acquire timeout.
        pub fn record_timeout(&self, pool_name: &str, wait_duration: Duration) {
            let labels = [KeyValue::new("pool_name", pool_name.to_string())];
            self.timeouts_total.add(1, &labels);
            self.wait_duration
                .record(wait_duration.as_secs_f64(), &labels);
        }

        /// Records time spent waiting in queue (for successful acquires after waiting).
        pub fn record_wait(&self, pool_name: &str, wait_duration: Duration) {
            let labels = [KeyValue::new("pool_name", pool_name.to_string())];
            self.wait_duration
                .record(wait_duration.as_secs_f64(), &labels);
        }

        /// Updates gauge values from pool statistics.
        pub fn update_gauges(&self, stats: &PoolStats) {
            self.state.update_from_stats(stats);
        }

        /// Creates a handle for a named pool.
        #[must_use]
        pub fn handle(&self, pool_name: impl Into<String>) -> PoolMetricsHandle {
            let pool_name = pool_name.into();
            let labels = [KeyValue::new("pool_name", pool_name.clone())];
            PoolMetricsHandle {
                metrics: self.clone(),
                pool_name,
                labels,
            }
        }
    }

    /// Handle to pool metrics with a specific pool name.
    ///
    /// This struct wraps `PoolMetrics` and binds it to a specific pool name,
    /// automatically adding the `pool_name` label to all recorded metrics.
    /// The label is pre-computed once at construction to avoid per-call
    /// String allocation.
    #[derive(Clone)]
    pub struct PoolMetricsHandle {
        metrics: PoolMetrics,
        pool_name: String,
        labels: [KeyValue; 1],
    }

    impl std::fmt::Debug for PoolMetricsHandle {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PoolMetricsHandle")
                .field("pool_name", &self.pool_name)
                .finish_non_exhaustive()
        }
    }

    impl PoolMetricsHandle {
        /// Returns the pool name for this handle.
        #[must_use]
        pub fn pool_name(&self) -> &str {
            &self.pool_name
        }

        /// Records a successful acquire operation.
        pub fn record_acquired(&self, duration: Duration) {
            self.metrics.acquired_total.add(1, &self.labels);
            self.metrics
                .acquire_duration
                .record(duration.as_secs_f64(), &self.labels);
        }

        /// Records a resource release (return to pool).
        pub fn record_released(&self, hold_duration: Duration) {
            self.metrics.released_total.add(1, &self.labels);
            self.metrics
                .hold_duration
                .record(hold_duration.as_secs_f64(), &self.labels);
        }

        /// Records a resource creation.
        pub fn record_created(&self) {
            self.metrics.created_total.add(1, &self.labels);
        }

        /// Records a resource destruction.
        pub fn record_destroyed(&self, reason: DestroyReason) {
            let labels = [
                self.labels[0].clone(),
                KeyValue::new("reason", reason.as_label()),
            ];
            self.metrics.destroyed_total.add(1, &labels);
        }

        /// Records an acquire timeout.
        pub fn record_timeout(&self, wait_duration: Duration) {
            self.metrics.timeouts_total.add(1, &self.labels);
            self.metrics
                .wait_duration
                .record(wait_duration.as_secs_f64(), &self.labels);
        }

        /// Records time spent waiting in queue.
        pub fn record_wait(&self, wait_duration: Duration) {
            self.metrics
                .wait_duration
                .record(wait_duration.as_secs_f64(), &self.labels);
        }

        /// Updates gauge values from pool statistics.
        pub fn update_gauges(&self, stats: &PoolStats) {
            self.metrics.update_gauges(stats);
        }

        /// Returns a reference to the underlying metrics state.
        #[must_use]
        pub fn state(&self) -> &Arc<PoolMetricsState> {
            self.metrics.state()
        }
    }
}

#[cfg(feature = "metrics")]
pub use pool_metrics::{PoolMetrics, PoolMetricsHandle, PoolMetricsState};

#[cfg(test)]
include!("pool_tests.rs");
