//! Bracket combinator for resource safety.
//!
//! The bracket pattern runs explicit acquire/use/release logic and makes a
//! bounded best-effort attempt to drive release during drop if cancellation
//! interrupts the normal path. It follows the acquire/use/release pattern
//! familiar from RAII and try-finally.
//!
//! # Cancel Safety
//!
//! The [`bracket`] function and [`Bracket`] struct try to run release
//! synchronously during drop if the returned future is cancelled during the
//! use or release phases. Release futures that can make progress under a
//! noop waker complete during this drop path; futures that require external
//! wakeups fail closed if they exhaust the bounded drop loop.
//!
//! `bracket_in` has no such limit: a task of the caller's region runs the release to
//! its end, also after the returned future was dropped. The caller states how many of
//! its polls are masked from cancellation.

use crate::cx::Cx;
#[cfg(feature = "full-runtime")]
use crate::cx::resource_bracket::{BracketConfig, BracketReport, BracketUseFuture};
#[cfg(feature = "full-runtime")]
use crate::runtime::{JoinError, SpawnError};
use crate::tracing_compat::error;
#[cfg(feature = "full-runtime")]
use crate::types::Outcome;
use std::future::Future;
use std::panic::Location;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

const DROP_RELEASE_POLL_BUDGET: usize = 10_000;

/// Error returned by [`Bracket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BracketError<E> {
    /// The inner acquire or use function returned an error.
    Inner(E),
    /// The future was polled after it had already returned a terminal result.
    PolledAfterCompletion,
}

impl<E: std::fmt::Display> std::fmt::Display for BracketError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(err) => write!(f, "bracket inner error: {err}"),
            Self::PolledAfterCompletion => {
                write!(f, "bracket future polled after completion")
            }
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for BracketError<E> {}

// ============================================================================
// Cancel-Safe Bracket Implementation
// ============================================================================

/// State machine phase for the bracket combinator.
enum BracketPhase<A, UF, RF> {
    /// Acquiring the resource.
    Acquiring(Pin<Box<A>>),
    /// Using the resource.
    Using(Pin<Box<UF>>),
    /// Releasing the resource.
    Releasing(Pin<Box<RF>>),
    /// Terminal state - completed or acquire failed.
    Done,
}

/// Internal state for cancel-safe bracket.
struct BracketState<Res, T, E, A, UF, R, RF> {
    phase: BracketPhase<A, UF, RF>,
    /// The release function (consumed when transitioning to Releasing).
    release_fn: Option<R>,
    /// Resource retained for release (a clone after successful handoff to use).
    resource_for_release: Option<Res>,
    /// The result from the use phase (stored for return after release).
    use_result: Option<std::thread::Result<Result<T, E>>>,
}

/// Cancel-safe bracket combinator future.
///
/// This struct implements `Future` and runs explicit acquire/use/release
/// phases, with bounded best-effort drop-time cleanup if cancellation interrupts
/// the normal path.
///
/// # Cancel Safety
///
/// When dropped during the `Using` or `Releasing` phases, the `Drop`
/// implementation makes a bounded best-effort attempt to synchronously
/// drive the release future to completion. Immediately-progressable release
/// futures are cleaned up even on cancellation; externally-woken release
/// futures fail closed if they exhaust that bounded drop loop.
/// A resource-clone panic after acquisition still releases the original
/// resource before propagating the panic. Unused use-constructor captures are
/// retired before release; their secondary destructor panics do not skip it.
/// Catchable panics from retiring a use future do not skip release. Cleanup
/// futures are retired before any deferred panic is resumed; a release failure
/// takes precedence over a use-phase failure. During an existing unwind,
/// catchable cleanup failures do not replace the original panic.
///
/// # Example
/// ```ignore
/// let bracket = Bracket::new(
///     async { Ok::<_, ()>(file) },
///     |f| Box::pin(async move { f.read().await }),
///     |f| Box::pin(async move { f.close().await }),
/// );
/// let result = bracket.await;
/// ```
pub struct Bracket<Res, T, E, A, U, UF, R, RF>
where
    R: FnOnce(Res) -> RF,
    RF: Future<Output = ()>,
{
    state: BracketState<Res, T, E, A, UF, R, RF>,
    /// The use function (consumed when transitioning from Acquiring to Using).
    use_fn: Option<U>,
    /// The caller that created the bracket, for the report of a lost release.
    created_at: &'static Location<'static>,
}

// Bracket is Unpin because its pinned state lives behind Pin<Box<_>> and the
// remaining fields are not self-referential.
impl<Res, T, E, A, U, UF, R, RF> Unpin for Bracket<Res, T, E, A, U, UF, R, RF>
where
    R: FnOnce(Res) -> RF,
    RF: Future<Output = ()>,
{
}

impl<Res, T, E, A, U, UF, R, RF> Bracket<Res, T, E, A, U, UF, R, RF>
where
    A: Future<Output = Result<Res, E>>,
    U: FnOnce(Res) -> UF,
    UF: Future<Output = Result<T, E>>,
    R: FnOnce(Res) -> RF,
    RF: Future<Output = ()>,
    Res: Clone,
{
    /// Creates a new cancel-safe bracket combinator.
    #[must_use]
    #[track_caller]
    pub fn new(acquire: A, use_fn: U, release: R) -> Self {
        Self {
            state: BracketState {
                phase: BracketPhase::Acquiring(Box::pin(acquire)),
                release_fn: Some(release),
                resource_for_release: None,
                use_result: None,
            },
            use_fn: Some(use_fn),
            created_at: Location::caller(),
        }
    }

    fn transition_to_releasing(&mut self) -> std::thread::Result<()> {
        // A completed or panicked future may still hold locks until Drop.
        // Retire it before invoking the release constructor, not merely before
        // polling the release future.
        let previous_phase = std::mem::replace(&mut self.state.phase, BracketPhase::Done);
        let retirement =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(previous_phase)));

        // A failed resource clone leaves the use constructor uninvoked. Its
        // captures may need the completed acquire future's locks, and release
        // may need theirs. Retire them between those two phases. A secondary
        // unused-capture panic must neither replace the clone panic nor skip
        // resource release.
        if let Some(unused) = self.use_fn.take()
            && let Err(unused_panic) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(unused)))
            && let Err(payload_panic) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(unused_panic)))
        {
            std::mem::forget(payload_panic);
        }

        let release_fn = self
            .state
            .release_fn
            .take()
            .expect("release_fn consumed twice");
        let resource = self
            .state
            .resource_for_release
            .take()
            .expect("resource_for_release missing");

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| release_fn(resource))) {
            Ok(release_fut) => {
                self.state.phase = BracketPhase::Releasing(Box::pin(release_fut));
                // Install cleanup even if retiring the old future panicked:
                // Bracket::drop can then drive release during the unwind.
                retirement
            }
            Err(payload) => {
                self.state.phase = BracketPhase::Done;
                Err(payload)
            }
        }
    }
}

impl<Res, T, E, A, U, UF, R, RF> Future for Bracket<Res, T, E, A, U, UF, R, RF>
where
    A: Future<Output = Result<Res, E>>,
    U: FnOnce(Res) -> UF,
    UF: Future<Output = Result<T, E>>,
    R: FnOnce(Res) -> RF,
    RF: Future<Output = ()>,
    Res: Clone,
{
    type Output = Result<T, BracketError<E>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Bracket is Unpin when all its fields are Unpin (which they are due to bounds)
        let this = self.get_mut();

        loop {
            match &mut this.state.phase {
                BracketPhase::Acquiring(acquire_fut) => {
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        acquire_fut.as_mut().poll(cx)
                    })) {
                        Err(panic_payload) => {
                            this.state.phase = BracketPhase::Done;
                            std::panic::resume_unwind(panic_payload);
                        }
                        Ok(Poll::Pending) => return Poll::Pending,
                        Ok(Poll::Ready(Err(e))) => {
                            this.state.phase = BracketPhase::Done;
                            return Poll::Ready(Err(BracketError::Inner(e)));
                        }
                        Ok(Poll::Ready(Ok(resource))) => {
                            // Preserve the successful path's identity: use receives
                            // the original resource and release receives its clone.
                            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                resource.clone()
                            })) {
                                Ok(release_resource) => {
                                    this.state.resource_for_release = Some(release_resource);
                                }
                                Err(panic_payload) => {
                                    // Acquisition succeeded even though cloning failed.
                                    // Keep the original alive and drive ordinary async
                                    // release before propagating the clone panic.
                                    this.state.resource_for_release = Some(resource);
                                    this.state.use_result = Some(Err(panic_payload));

                                    if let Err(release_panic) = this.transition_to_releasing() {
                                        std::panic::resume_unwind(release_panic);
                                    }
                                    continue;
                                }
                            }

                            // Retire acquire before the use constructor can touch
                            // resources still held by the completed future.
                            let use_fn = this.use_fn.take().expect("use_fn consumed twice");
                            let acquire_phase =
                                std::mem::replace(&mut this.state.phase, BracketPhase::Done);
                            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                drop(acquire_phase);
                                use_fn(resource)
                            })) {
                                Ok(use_fut) => {
                                    this.state.phase = BracketPhase::Using(Box::pin(use_fut));
                                }
                                Err(panic_payload) => {
                                    this.state.use_result = Some(Err(panic_payload));
                                    if let Err(release_panic) = this.transition_to_releasing() {
                                        std::panic::resume_unwind(release_panic);
                                    }
                                }
                            }
                            // Continue loop to poll use phase
                        }
                    }
                }

                BracketPhase::Using(use_fut) => {
                    // Catch panics during use
                    let poll_result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            use_fut.as_mut().poll(cx)
                        }));

                    match poll_result {
                        Ok(Poll::Pending) => return Poll::Pending,
                        Ok(Poll::Ready(result)) => {
                            // Use completed, store result and transition to Releasing
                            this.state.use_result = Some(Ok(result));
                            if let Err(release_panic) = this.transition_to_releasing() {
                                std::panic::resume_unwind(release_panic);
                            }
                            // Continue loop to poll release phase
                        }
                        Err(panic_payload) => {
                            // Use panicked, store panic and transition to Releasing
                            this.state.use_result = Some(Err(panic_payload));
                            if let Err(release_panic) = this.transition_to_releasing() {
                                std::panic::resume_unwind(release_panic);
                            }
                            // Continue loop to poll release phase
                        }
                    }
                }

                BracketPhase::Releasing(release_fut) => {
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        release_fut.as_mut().poll(cx)
                    })) {
                        Err(panic_payload) => {
                            this.state.phase = BracketPhase::Done;
                            std::panic::resume_unwind(panic_payload);
                        }
                        Ok(Poll::Pending) => return Poll::Pending,
                        Ok(Poll::Ready(())) => {
                            this.state.phase = BracketPhase::Done;
                            // Return the stored use result
                            match this.state.use_result.take().expect("use_result missing") {
                                Ok(result) => {
                                    return Poll::Ready(result.map_err(BracketError::Inner));
                                }
                                Err(panic_payload) => std::panic::resume_unwind(panic_payload),
                            }
                        }
                    }
                }

                BracketPhase::Done => {
                    return Poll::Ready(Err(BracketError::PolledAfterCompletion));
                }
            }
        }
    }
}

impl<Res, T, E, A, U, UF, R, RF> Drop for Bracket<Res, T, E, A, U, UF, R, RF>
where
    R: FnOnce(Res) -> RF,
    RF: Future<Output = ()>,
{
    fn drop(&mut self) {
        let already_panicking = std::thread::panicking();
        let mut retirement_panic = None;
        let mut release_panic = None;

        // Retire the unfinished phase before constructing cleanup, even if
        // that future's destructor panics. Its fields (including held locks)
        // finish dropping inside the catch before release touches the resource.
        let release_fut: Option<Pin<Box<RF>>> =
            match std::mem::replace(&mut self.state.phase, BracketPhase::Done) {
                unfinished @ (BracketPhase::Acquiring(_) | BracketPhase::Using(_)) => {
                    retirement_panic =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(unfinished)))
                            .err();
                    if let (Some(release_fn), Some(resource)) = (
                        self.state.release_fn.take(),
                        self.state.resource_for_release.take(),
                    ) {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            release_fn(resource)
                        })) {
                            Ok(fut) => Some(Box::pin(fut)),
                            Err(payload) => {
                                release_panic = Some(payload);
                                None
                            }
                        }
                    } else {
                        None
                    }
                }
                BracketPhase::Releasing(fut) => Some(fut),
                BracketPhase::Done => None,
            };

        let mut cleanup_budget_exhausted = false;
        if let Some(mut release_fut) = release_fut {
            // Drop cannot suspend for external wakeups. Preserve the existing
            // bounded best-effort cleanup policy and its fail-closed result.
            let mut cx = Context::from_waker(Waker::noop());
            let mut settled = false;
            for _ in 0..DROP_RELEASE_POLL_BUDGET {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    release_fut.as_mut().poll(&mut cx)
                })) {
                    Ok(Poll::Ready(())) => {
                        settled = true;
                        break;
                    }
                    Err(payload) => {
                        release_panic = Some(payload);
                        settled = true;
                        break;
                    }
                    Ok(Poll::Pending) => std::hint::spin_loop(),
                }
            }
            cleanup_budget_exhausted = !settled;

            // Retire cleanup before resuming any saved panic. Otherwise a
            // release destructor that panics would run during that unwind and
            // abort the process instead of leaving a catchable primary panic.
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(release_fut)))
            {
                // A release poll failure remains primary if its destructor
                // also fails; either release failure takes precedence over use.
                if release_panic.is_none() {
                    release_panic = Some(payload);
                }
            }
        }
        if cleanup_budget_exhausted {
            // The panic below may give way to another one, or to an unwind that
            // already runs. This event is then the only sign of the lost release.
            report_lost_release(self.created_at);
        }

        // During an existing unwind, cleanup still runs, but a secondary
        // catchable phase panic must not replace the caller's original panic.
        if already_panicking {
            return;
        }
        if let Some(payload) = release_panic.or(retirement_panic) {
            std::panic::resume_unwind(payload);
        }
        if let Some(Err(payload)) = self.state.use_result.take() {
            std::panic::resume_unwind(payload);
        }
        assert!(
            !cleanup_budget_exhausted,
            "bracket release future did not complete within drop-time cleanup poll budget"
        );
    }
}

/// Reports a release that [`Bracket`] gave up while it was dropped. A panic of the
/// subscriber stays here, because it would abort the process during an unwind.
fn report_lost_release(created_at: &'static Location<'static>) {
    let reported = std::panic::catch_unwind(|| {
        // Without `tracing-integration`, the macro reads none of its arguments.
        let _ = created_at;
        error!(
            bracket = %created_at,
            polls = DROP_RELEASE_POLL_BUDGET,
            "a dropped bracket gave up its unfinished release"
        );
    });
    if let Err(payload) = reported {
        std::mem::forget(payload);
    }
}

// ============================================================================
// bracket() Function - Convenience Constructor
// ============================================================================

/// Executes the bracket pattern: acquire, use, release.
///
/// This function runs the release function on the normal completion path,
/// and makes a bounded best-effort drop-time cleanup attempt if the future
/// is cancelled after acquire succeeds.
///
/// **Prefer `bracket_in` wherever a [`Cx`] is at hand and the closures, their futures
/// and the resource are `Send + 'static`.** This function knows no `Cx`. A
/// cancellation that arrives during the release therefore ends it at its next
/// checkpoint, and a release that waits for a timer, a socket or another thread
/// cannot finish once the future was dropped. It remains the choice for resources
/// that are not `Send`, that borrow, or that are used outside a runtime.
///
/// # Cancel Safety
///
/// This function attempts synchronous release during drop when cancellation
/// interrupts the use or release phases. Release futures that can complete
/// under the bounded noop-waker drop loop will be cleaned up; release
/// futures that require external wakeups fail closed if they exhaust that
/// bounded cleanup budget: the drop panics, unless the thread already unwinds,
/// and an error event names the place that created the bracket.
///
/// # Arguments
/// * `acquire` - Future that acquires the resource
/// * `use_fn` - Function that uses the resource
/// * `release` - Function that releases the resource
///
/// # Returns
/// The result of the use function, after release has completed.
///
/// # Example
/// ```ignore
/// let result = bracket(
///     async { open_file("data.txt").await },
///     |file| Box::pin(async move { file.read_all().await }),
///     |file| Box::pin(async move { file.close().await }),
/// ).await;
/// ```
#[track_caller]
pub fn bracket<Res, T, E, A, U, UF, R, RF>(
    acquire: A,
    use_fn: U,
    release: R,
) -> Bracket<Res, T, E, A, U, UF, R, RF>
where
    A: Future<Output = Result<Res, E>>,
    U: FnOnce(Res) -> UF,
    UF: Future<Output = Result<T, E>>,
    R: FnOnce(Res) -> RF,
    RF: Future<Output = ()>,
    Res: Clone,
{
    Bracket::new(acquire, use_fn, release)
}

/// Why [`bracket_in`] returned no report.
#[cfg(feature = "full-runtime")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BracketInError {
    /// The runtime accepted no task for the bracket. Nothing was acquired.
    #[error("the bracket was not started: {0}")]
    Spawn(#[source] SpawnError),
    /// The task of the bracket ended without a report.
    #[error("the bracket ended without a report: {0}")]
    Join(#[source] JoinError),
}

/// Acquires a resource, lends it to `use_resource` and releases it on every path:
/// success, error, cancellation, panic, and drop of the returned future.
///
/// This calls [`Cx::spawn_bracket`] and waits for its report. Acquisition and use run
/// in a child region. When that region is quiet, a task of the caller's region runs
/// the release and can wait there for timers, sockets and other threads.
///
/// - **Cancellation of the caller** is passed on to the use, with its reason. This
///   function still returns only after the release, with the report.
/// - **Dropping the returned future** requests the same cancellation without waiting.
///   The caller's region does not close before the release has ended.
///
/// `config` states how many polls of the release run with cancellation masked
/// ([`BracketConfig::release_masked_polls`]). It limits the mask, not the release: later
/// polls go on unmasked, and an operation of the release that observes cancellation can
/// then end early.
///
/// The price compared with [`bracket`] is that the closures, their futures and the
/// resource must be `Send + 'static`. The resource needs no `Clone`.
///
/// # Returns
///
/// A report, also when the work failed: it keeps the outcome of the use apart from
/// that of the release. [`BracketReport::is_success`] covers all of it. When the runtime
/// could not prove the child region quiet, the resource was not released and
/// [`BracketReport::unreleased`] hands it back.
///
/// # Errors
///
/// [`BracketInError::Spawn`] if the runtime accepted no task, before anything was
/// acquired. [`BracketInError::Join`] if the task ended without a report.
///
/// # Example
///
/// ```
/// use asupersync::combinator::bracket_in;
/// use asupersync::cx::resource_bracket::{BracketConfig, BracketUseFuture};
/// use asupersync::{Cx, Outcome, main};
///
/// #[main]
/// async fn main(cx: &Cx) {
///     let report = bracket_in(
///         cx,
///         BracketConfig::new(64),
///         |_| async { Outcome::<_, &'static str>::Ok(vec![1, 2, 3]) },
///         |_, numbers: &mut Vec<i32>| -> BracketUseFuture<'_, i32, &'static str> {
///             Box::pin(async move { Outcome::Ok(numbers.iter().sum()) })
///         },
///         |_, _numbers| async { Outcome::<(), &'static str>::Ok(()) },
///     )
///     .await
///     .expect("a runtime is at hand");
///     assert!(report.is_success(), "{report:?}");
///     assert!(matches!(report.usage.unwrap().outcome, Outcome::Ok(6)));
/// }
/// ```
#[cfg(feature = "full-runtime")]
pub async fn bracket_in<R, T, E, C, A, AF, U, F, FF>(
    cx: &Cx,
    config: BracketConfig,
    acquire: A,
    use_resource: U,
    release: F,
) -> Result<BracketReport<R, T, E, C>, BracketInError>
where
    R: Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
    C: Send + 'static,
    A: FnOnce(Cx) -> AF + Send + 'static,
    AF: Future<Output = Outcome<R, E>> + Send + 'static,
    U: for<'a> FnOnce(Cx, &'a mut R) -> BracketUseFuture<'a, T, E> + Send + 'static,
    F: FnOnce(Cx, R) -> FF + Send + 'static,
    FF: Future<Output = Outcome<(), C>> + Send + 'static,
{
    let mut handle = cx
        .spawn_bracket(config, acquire, use_resource, release)
        .map_err(BracketInError::Spawn)?;
    handle.join_in(cx).await.map_err(BracketInError::Join)
}

/// A simpler bracket that doesn't require Clone on the resource.
///
/// The release function receives an `Option<Res>` which is `Some` if the
/// use function returned it, `None` if the use function consumed it or panicked.
///
/// # Cancel Safety — WEAKER than `Bracket`
///
/// Unlike [`Bracket`], this function is a plain `async fn` with no `Drop`
/// handler. If the returned future is dropped during `release().await`,
/// the release work is abandoned. `bracket_in` needs no `Clone` either and
/// completes the release; use [`bracket`] (which requires `Res: Clone`) where the
/// resource cannot be `Send + 'static`.
pub async fn bracket_move<Res, T, E, A, U, R, RF>(acquire: A, use_fn: U, release: R) -> Result<T, E>
where
    A: Future<Output = Result<Res, E>>,
    U: FnOnce(Res) -> (T, Option<Res>),
    R: FnOnce(Option<Res>) -> RF,
    RF: Future<Output = ()>,
{
    // Acquire the resource
    let resource = acquire.await?;

    // Use the resource
    // use_fn is not a future here, it's FnOnce -> T. So it runs synchronously.
    // If it panics, we must catch it to run release.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| use_fn(resource)));

    match result {
        Ok((value, leftover)) => {
            release(leftover).await;
            Ok(value)
        }
        Err(payload) => {
            // Resource was moved into use_fn. If use_fn panicked, we assume resource is lost/dropped?
            // Wait, use_fn takes Res by value. If it panics, Res is dropped.
            // So we can't release it (it's gone).
            // We pass None to release.
            release(None).await;
            std::panic::resume_unwind(payload)
        }
    }
}

/// Commit section: runs a future with bounded cancel masking.
///
/// This is useful for two-phase commit operations where a short critical
/// section needs a bounded window of cancellation masking.
///
/// The future is polled with cancellation masked for at most `max_polls`
/// polls. Once that masked budget is exhausted, subsequent polls run
/// unmasked so cancellation-aware checkpoints can observe pending cancel
/// requests instead of deferring them forever.
///
/// # Arguments
/// * `cx` - The capability context
/// * `max_polls` - Maximum number of polls that keep cancellation masked
/// * `f` - The future to run
///
/// # Example
/// ```ignore
/// let permit = tx.reserve(cx).await?;
/// commit_section(cx, 10, async {
///     permit.send(message);  // Keep this section short
/// }).await;
/// ```
pub async fn commit_section<F, T>(cx: &Cx, max_polls: u32, f: F) -> T
where
    F: Future<Output = T>,
{
    let mut wake_guard = cx.masked_poll_guard();
    let mut future = Box::pin(f);
    let mut masked_polls = 0u32;
    std::future::poll_fn(|task_cx| {
        if masked_polls < max_polls {
            masked_polls = masked_polls.saturating_add(1);
            let keep_parked = masked_polls < max_polls;
            let (polled, suppressed) =
                cx.masked_poll(keep_parked, || future.as_mut().poll(task_cx));
            wake_guard.set_suppressed(suppressed);
            polled
        } else {
            wake_guard.set_suppressed(false);
            future.as_mut().poll(task_cx)
        }
    })
    .await
}

/// Commit section that returns a Result.
///
/// Similar to `commit_section` but for fallible operations.
///
/// `max_polls` bounds how many polls run under cancellation masking before
/// later polls proceed unmasked.
pub async fn try_commit_section<F, T, E>(cx: &Cx, max_polls: u32, f: F) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let mut wake_guard = cx.masked_poll_guard();
    let mut future = Box::pin(f);
    let mut masked_polls = 0u32;
    std::future::poll_fn(|task_cx| {
        if masked_polls < max_polls {
            masked_polls = masked_polls.saturating_add(1);
            let keep_parked = masked_polls < max_polls;
            let (polled, suppressed) =
                cx.masked_poll(keep_parked, || future.as_mut().poll(task_cx));
            wake_guard.set_suppressed(suppressed);
            polled
        } else {
            wake_guard.set_suppressed(false);
            future.as_mut().poll(task_cx)
        }
    })
    .await
}

#[cfg(test)]
#[path = "bracket_inline_tests.rs"]
mod tests;
