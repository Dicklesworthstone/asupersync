//! hyper v1 runtime bridge for Asupersync.
//!
//! Implements `hyper::rt::{Executor, Timer, Sleep}` using an explicit spawn
//! callback and Asupersync's public sleep future. The sibling [`crate::io`]
//! module supplies the hyper `Read`/`Write` implementations.
//!
//! These adapters satisfy selected hyper runtime traits. They do not install a
//! Tokio runtime, and therefore do not by themselves make higher-level crates
//! such as reqwest, axum, or tonic usable when those crates require
//! `tokio::runtime::Handle::current()` or other Tokio runtime services.
//!
//! # Usage
//!
//! ```ignore
//! use asupersync_tokio_compat::hyper_bridge::{AsupersyncExecutor, AsupersyncTimer};
//!
//! let handle = runtime.handle();
//! let executor = AsupersyncExecutor::with_spawn_fn(move |fut| {
//!     let _ = handle.spawn(fut);
//! });
//! let timer = AsupersyncTimer::new();
//!
//! // Use with hyper's connection builder
//! let builder = hyper::server::conn::http2::Builder::new(executor)
//!     .timer(timer);
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type SpawnFn = dyn Fn(BoxedTask) + Send + Sync;

/// Executor that forwards futures to a caller-supplied spawn callback.
///
/// The callback must publish each future into the appropriate Asupersync
/// region. Region ownership is a caller obligation, not something this type
/// can infer from hyper's context-free `Executor::execute` method.
///
/// # Design
///
/// hyper's `Executor::execute` does not provide a `Cx`, so the adapter
/// stores a spawn function that captures the current runtime context.
/// The spawn function is set during adapter entry (e.g., `with_hyper_conn`)
/// and routes new tasks into the correct region.
///
/// # Invariants Preserved
///
/// - **INV-2 (Structured concurrency)**: The explicit callback is the only
///   allowed publication boundary and must provide region ownership
/// - **INV-4 (No obligation leaks)**: The callback must track task handles
#[derive(Clone)]
pub struct AsupersyncExecutor {
    spawn_fn: Arc<SpawnFn>,
    has_spawn_fn: bool,
}

impl std::fmt::Debug for AsupersyncExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsupersyncExecutor")
            .field("has_spawn_fn", &self.has_spawn_fn)
            .finish_non_exhaustive()
    }
}

impl AsupersyncExecutor {
    /// Create an executor with a custom spawn function.
    ///
    /// The spawn function is called for each `execute()` invocation and must
    /// route the future into the appropriate Asupersync region.
    pub fn with_spawn_fn<F>(spawn_fn: F) -> Self
    where
        F: Fn(BoxedTask) + Send + Sync + 'static,
    {
        Self {
            spawn_fn: Arc::new(spawn_fn),
            has_spawn_fn: true,
        }
    }

    /// Create a no-op executor that intentionally discards spawned futures
    /// without running them.
    ///
    /// This is useful only for compile-time trait validation and unit tests
    /// that explicitly want spawned futures discarded. In production, use
    /// [`with_spawn_fn`](Self::with_spawn_fn) to wire into an Asupersync
    /// region.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            spawn_fn: Arc::new(|_| {
                // Intentionally drops the future. Used for compile-time trait
                // validation and tests that don't need actual execution.
            }),
            has_spawn_fn: false,
        }
    }
}

impl Default for AsupersyncExecutor {
    /// Returns an unwired executor whose [`hyper::rt::Executor::execute`]
    /// panics immediately instead of silently dropping futures.
    ///
    /// Construct a working executor with [`AsupersyncExecutor::with_spawn_fn`],
    /// or call [`AsupersyncExecutor::noop`] explicitly in tests that intend to
    /// discard spawned futures.
    fn default() -> Self {
        Self {
            spawn_fn: Arc::new(|_| {
                // ubs:ignore - intentional fail-loud default executor panic naming `with_spawn_fn`
                panic!(
                    "AsupersyncExecutor::default() has no spawn callback wired and cannot execute futures; \
                     construct it with AsupersyncExecutor::with_spawn_fn(...) to spawn into an Asupersync region \
                     (or call AsupersyncExecutor::noop() explicitly in tests that discard tasks)"
                );
            }),
            has_spawn_fn: false,
        }
    }
}

impl<F> hyper::rt::Executor<F> for AsupersyncExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        (self.spawn_fn)(Box::pin(future));
    }
}

/// Timer that uses wall-clock time with proper waker registration.
///
/// Each sleep future spawns a lightweight background thread that sleeps
/// until the deadline and then wakes the polling task. This is suitable
/// for adapter use (HTTP timeouts, keep-alive) where timer counts are
/// moderate.
///
/// # Invariants Preserved
///
/// - **REL-3 (Deterministic replay)**: In lab mode, callers should use
///   `AsupersyncTimer::with_time_source` to override the clock. The
///   current implementation uses wall-clock `Instant`.
#[derive(Clone, Debug)]
pub struct AsupersyncTimer {
    _private: (),
}

impl AsupersyncTimer {
    /// Create a new timer backed by wall-clock time.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

impl Default for AsupersyncTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl hyper::rt::Timer for AsupersyncTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(AsupersyncSleep::new(duration))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(AsupersyncSleep::new_until(deadline))
    }

    fn reset(&self, sleep: &mut Pin<Box<dyn hyper::rt::Sleep>>, new_deadline: Instant) {
        // Downcast back to AsupersyncSleep to reset. Since we only ever return
        // AsupersyncSleep from this timer, this downcast is safe.
        // Wait, hyper::rt::Sleep doesn't have Any, but we can just re-assign it.
        *sleep = self.sleep_until(new_deadline);
    }
}

/// A sleep future backed by Asupersync's native `Sleep`.
///
/// This delegates to the runtime's timer wheel (if available via `Cx::current()`)
/// to avoid spawning an OS thread per sleep future, which is critical for
/// high-concurrency network servers.
struct AsupersyncSleep {
    inner: asupersync::time::Sleep,
}

impl AsupersyncSleep {
    fn new(duration: Duration) -> Self {
        let now = asupersync::time::wall_now();
        Self {
            inner: asupersync::time::sleep(now, duration),
        }
    }

    fn new_until(deadline: Instant) -> Self {
        let now_instant = Instant::now();
        let duration = deadline.saturating_duration_since(now_instant);
        Self::new(duration)
    }
}

impl Future for AsupersyncSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

// hyper::rt::Sleep is a marker trait with no methods beyond Future<Output=()>.
impl hyper::rt::Sleep for AsupersyncSleep {}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::rt::Timer;
    use std::sync::Arc;
    use std::task::{Wake, Waker};

    struct FlagWaker(std::sync::atomic::AtomicBool);

    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn noop_waker() -> Waker {
        std::task::Waker::noop().clone()
    }

    #[test]
    fn executor_implements_hyper_trait() {
        let _exec: Box<dyn hyper::rt::Executor<Pin<Box<dyn Future<Output = ()> + Send>>>> =
            Box::new(AsupersyncExecutor::noop());
    }

    #[test]
    fn executor_with_custom_spawn_fn() {
        let spawned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawned_clone = Arc::clone(&spawned);

        let exec = AsupersyncExecutor::with_spawn_fn(move |_fut| {
            spawned_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        hyper::rt::Executor::execute(&exec, async {});
        assert!(spawned.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn timer_implements_hyper_trait() {
        let timer = AsupersyncTimer::new();
        let _sleep = hyper::rt::Timer::sleep(&timer, Duration::from_millis(100));
    }

    #[test]
    fn timer_sleep_until_creates_sleep() {
        let timer = AsupersyncTimer::new();
        let deadline = Instant::now() + Duration::from_secs(1);
        let _sleep = hyper::rt::Timer::sleep_until(&timer, deadline);
    }

    #[test]
    fn sleep_completes_for_past_deadline() {
        let timer = AsupersyncTimer::new();
        // Deadline in the past should resolve immediately.
        let mut sleep = timer.sleep(Duration::ZERO);

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let poll = sleep.as_mut().poll(&mut cx);
        assert!(matches!(poll, Poll::Ready(())));
    }

    #[test]
    fn sleep_completes_for_future_deadline() {
        let timer = AsupersyncTimer::new();
        let mut sleep = timer.sleep(Duration::from_millis(50));

        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _flag_clone = Arc::clone(&flag);

        // Create a waker that sets the flag when woken.
        let waker_obj = Arc::new(FlagWaker(std::sync::atomic::AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&waker_obj));
        let mut cx = Context::from_waker(&waker);

        // First poll should return Pending and rely on native time/thread fallback
        let poll = sleep.as_mut().poll(&mut cx);
        assert!(matches!(poll, Poll::Pending));

        // Wait for the timer to fire.
        std::thread::sleep(Duration::from_millis(150));

        // Polling again should return Ready.
        let waker2 = noop_waker();
        let mut cx2 = Context::from_waker(&waker2);
        let poll = sleep.as_mut().poll(&mut cx2);
        assert!(matches!(poll, Poll::Ready(())));
    }

    #[test]
    fn timer_reset_creates_new_sleep() {
        let timer = AsupersyncTimer::new();
        let mut sleep = timer.sleep(Duration::from_secs(60));

        // Reset to past deadline.
        let past_deadline = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        timer.reset(&mut sleep, past_deadline);

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let poll = sleep.as_mut().poll(&mut cx);
        assert!(matches!(poll, Poll::Ready(())));
    }

    #[test]
    fn noop_executor_does_not_panic() {
        let exec = AsupersyncExecutor::noop();
        // Should not panic - just drops the future.
        hyper::rt::Executor::execute(&exec, async {
            // This body never runs.
        });
    }
}
