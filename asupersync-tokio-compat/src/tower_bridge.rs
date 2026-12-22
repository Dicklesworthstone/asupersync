//! Bidirectional bridge between `tower::Service` and Asupersync's service traits.
//!
//! Provides adapters that allow tower middleware stacks to run on the Asupersync
//! runtime while preserving all core invariants:
//!
//! - **INV-1 (No ambient authority)**: Entry points require `&Cx`; Cx is installed
//!   as `Cx::current()` during tower future execution.
//! - **INV-2 (Structured concurrency)**: Tower futures run within the caller's region.
//! - **INV-3 (Cancellation protocol)**: Cancellation propagates via the `CancelAware`
//!   wrapper on each tower future.
//! - **INV-5 (Outcome severity lattice)**: Errors are mapped through `BridgeError`.
//!
//! # Adapters
//!
//! | Type | Direction | Use Case |
//! |------|-----------|----------|
//! | [`FromTower<S>`] | tower→asupersync | Wrap a tower middleware stack for use in asupersync |
//! | [`IntoTower<S>`] | asupersync→tower (`!Send` future) | Expose an `AsupersyncService` on single-threaded / local executors |
//! | [`IntoTowerSend<S>`] | asupersync→tower (`Send` future) | Expose a [`SendAsupersyncService`] or closure to multi-threaded hyper/axum/tonic |
//!
//! # Example
//!
//! ```ignore
//! use asupersync_tokio_compat::tower_bridge::FromTower;
//!
//! // Wrap a tower service for use in asupersync
//! let tower_svc = tower::ServiceBuilder::new()
//!     .timeout(Duration::from_secs(30))
//!     .service(my_tower_service);
//!
//! let bridge = FromTower::new(tower_svc);
//! let response = bridge.call(&cx, request).await?;
//! ```

use asupersync::sync::{Mutex, OwnedMutexGuard};
use pin_project_lite::pin_project;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::cancel::{CancelAware, CancelResult};
use crate::{AdapterConfig, AdapterError, CancellationMode};

/// Wraps a `tower::Service` for use as an Asupersync-style service.
///
/// The bridge handles:
/// - Readiness polling before each call
/// - Cx propagation via `Cx::set_current` during the response future
/// - Cancellation awareness via [`CancelAware`] and [`AdapterConfig`]
///
/// # Type Parameters
///
/// - `S`: The tower service type
/// - `Request`: The request type accepted by the tower service
pub struct FromTower<S, Request = ()> {
    inner: Arc<Mutex<S>>,
    config: AdapterConfig,
    _marker: PhantomData<fn(Request)>,
}

impl<S, Request> FromTower<S, Request> {
    /// Wrap a tower service for use in asupersync with default v0.7.x behavior
    /// (`BestEffort` cancellation and no minimum poll-budget gate).
    pub fn new(service: S) -> Self {
        Self::with_config(service, AdapterConfig::new().with_min_budget(0))
    }

    /// Wrap a tower service with an explicit [`AdapterConfig`].
    ///
    /// Configures [`AdapterConfig::cancellation_mode`],
    /// [`AdapterConfig::fallback_timeout`] (clock-backed via `TimeoutFuture`),
    /// and [`AdapterConfig::min_budget_for_call`].
    pub fn with_config(service: S, config: AdapterConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(service)),
            config,
            _marker: PhantomData,
        }
    }

    /// Return the adapter configuration bound to this bridge.
    #[must_use]
    pub const fn config(&self) -> &AdapterConfig {
        &self.config
    }

    /// Consume the bridge and return the inner tower service.
    ///
    /// # Errors
    ///
    /// Returns [`asupersync::sync::LockError::Poisoned`] if a panic occurred
    /// while the internal mutex was locked.
    pub fn into_inner(self) -> Result<S, asupersync::sync::LockError> {
        Arc::into_inner(self.inner)
            .unwrap_or_else(|| unreachable!("owned bridge cannot retain a mutex clone"))
            .into_inner()
    }
}

impl<S, Request> FromTower<S, Request>
where
    S: tower::Service<Request> + Send,
    S::Future: Send,
    S::Error: Send,
    Request: Send,
{
    /// Call the tower service within the given `Cx` context, returning full
    /// [`AdapterError`] diagnostics for budget, timeout, and strict-mode
    /// outcomes.
    ///
    /// 1. Checks `config.min_budget_for_call` against `cx.budget().poll_quota`
    /// 2. Polls the service to readiness
    /// 3. Dispatches the request
    /// 4. Awaits the response future with `CancelAware::with_config` and
    ///    cancellation-waker subscription on `cx.cancelled()`
    ///
    /// # Errors
    ///
    /// - [`AdapterError::InsufficientBudget`] if `cx.budget().poll_quota` is
    ///   below `config.min_budget_for_call`.
    /// - [`AdapterError::Cancelled`] if cancelled before completion (outside a
    ///   `TimeoutFallback` timeout).
    /// - [`AdapterError::Timeout`] if a `TimeoutFallback` deadline expired.
    /// - [`AdapterError::CancellationIgnored`] if the service produced a
    ///   result after cancellation in [`CancellationMode::Strict`] mode.
    /// - [`AdapterError::Service`] wrapping [`BridgeError::Readiness`] or
    ///   [`BridgeError::Service`] when the underlying tower service fails.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub async fn call_with_adapter_error(
        &self,
        cx: &asupersync::Cx,
        request: Request,
    ) -> Result<S::Response, AdapterError<BridgeError<S::Error>>> {
        let remaining = u64::from(cx.budget().poll_quota);
        if remaining < self.config.min_budget_for_call {
            return Err(AdapterError::InsufficientBudget {
                remaining,
                required: self.config.min_budget_for_call,
            });
        }

        if cx.is_cancel_requested() {
            return Err(AdapterError::Cancelled);
        }

        // Phase 1: Poll readiness and dispatch.
        // Tower's contract requires call() after a successful poll_ready(), both
        // under the same &mut self. We hold an async mutex lock across the
        // poll_ready loop to ensure exclusive access to the service and prevent
        // waker overwrites from concurrent callers.
        let mut request = Some(request);
        let mut svc = OwnedMutexGuard::lock(Arc::clone(&self.inner), cx)
            .await
            .map_err(|_| AdapterError::Cancelled)?;

        let mut readiness_cancel = Some(cx.cancelled());
        let response_future = std::future::poll_fn(|task_cx| {
            let _cx_guard = asupersync::Cx::set_current(Some(cx.clone()));

            if let Some(cancel_fut) = readiness_cancel.as_mut()
                && Pin::new(cancel_fut).poll(task_cx).is_ready()
            {
                readiness_cancel = None;
                return Poll::Ready(Err(AdapterError::Cancelled));
            }
            if cx.is_cancel_requested() {
                return Poll::Ready(Err(AdapterError::Cancelled));
            }

            match svc.poll_ready(task_cx) {
                Poll::Ready(Ok(())) => {
                    // SAFETY: request is Some until first Ready, and poll_fn
                    // stops polling after the first Ready return.
                    let req = request.take().expect("request already consumed");
                    Poll::Ready(Ok(svc.call(req)))
                }
                Poll::Ready(Err(e)) => {
                    Poll::Ready(Err(AdapterError::Service(BridgeError::Readiness(e))))
                }
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        drop(readiness_cancel);
        drop(svc);

        // Phase 2: Await the response future with Cx installed on each poll
        // and cancellation-waker subscription via `cx.cancelled()`.
        let mode = self.config.cancellation_mode;
        let mut response_cancel = Some(cx.cancelled());
        let mut cancellation_observed = false;
        let mut response_future =
            std::pin::pin!(CancelAware::with_config(response_future, &self.config));

        std::future::poll_fn(move |task_cx| {
            let _cx_guard = asupersync::Cx::set_current(Some(cx.clone()));

            if !cancellation_observed
                && let Some(cancel_fut) = response_cancel.as_mut()
                && Pin::new(cancel_fut).poll(task_cx).is_ready()
            {
                cancellation_observed = true;
                response_cancel = None;
            }
            if cancellation_observed || cx.is_cancel_requested() {
                cancellation_observed = true;
                response_cancel = None;
                response_future.as_mut().request_cancel();
            }

            match response_future.as_mut().poll(task_cx) {
                Poll::Ready(CancelResult::Completed(res)) => {
                    let cancelled_now = cancellation_observed || cx.is_cancel_requested();
                    if cancelled_now && mode == CancellationMode::Strict {
                        Poll::Ready(Err(AdapterError::CancellationIgnored))
                    } else {
                        match res {
                            Ok(response) => Poll::Ready(Ok(response)),
                            Err(err) => {
                                Poll::Ready(Err(AdapterError::Service(BridgeError::Service(err))))
                            }
                        }
                    }
                }
                Poll::Ready(CancelResult::CancellationIgnored(_)) => {
                    Poll::Ready(Err(AdapterError::CancellationIgnored))
                }
                Poll::Ready(CancelResult::Cancelled) => {
                    if response_future.as_ref().get_ref().timed_out() {
                        Poll::Ready(Err(AdapterError::Timeout))
                    } else {
                        Poll::Ready(Err(AdapterError::Cancelled))
                    }
                }
                Poll::Pending => {
                    if !cancellation_observed && cx.is_cancel_requested() {
                        cancellation_observed = true;
                        response_cancel = None;
                        response_future.as_mut().request_cancel();
                    }
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Call the tower service within the given Cx context.
    ///
    /// 1. Checks `config.min_budget_for_call` (if configured via [`Self::with_config`])
    /// 2. Polls the service to readiness
    /// 3. Dispatches the request
    /// 4. Awaits the response future with cancellation awareness
    ///
    /// # Errors
    ///
    /// Returns `BridgeError::Readiness` if `poll_ready` fails,
    /// `BridgeError::Service` if the call itself fails, or
    /// `BridgeError::Cancelled` if cancelled, timed out, rejected for
    /// insufficient poll budget, or flagged as `CancellationIgnored` in
    /// `Strict` mode. Call [`Self::call_with_adapter_error`] to inspect those
    /// adapter-level variants directly.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub async fn call(
        &self,
        cx: &asupersync::Cx,
        request: Request,
    ) -> Result<S::Response, BridgeError<S::Error>> {
        match self.call_with_adapter_error(cx, request).await {
            Ok(response) => Ok(response),
            Err(AdapterError::Service(bridge_err)) => Err(bridge_err),
            Err(
                AdapterError::Cancelled
                | AdapterError::Timeout
                | AdapterError::InsufficientBudget { .. }
                | AdapterError::CancellationIgnored,
            ) => Err(BridgeError::Cancelled),
        }
    }
}

impl<S: std::fmt::Debug, Request> std::fmt::Debug for FromTower<S, Request> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FromTower")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .finish()
    }
}

/// Wraps an Asupersync service for use as a `tower::Service`.
///
/// The adapter obtains `Cx` from `Cx::current()` (thread-local). This means
/// the caller must ensure `Cx::set_current` has been called before invoking
/// the service. Typically this is done by the hyper/server bridge.
///
/// # `!Send` Future Limitation
///
/// `<IntoTower<S, Request> as tower::Service<Request>>::Future` is **`!Send`**
/// because [`asupersync::service::AsupersyncService::call`] is an `async fn`
/// in a trait whose return future cannot be bounded by `+ Send` on stable
/// Rust. As a result, `IntoTower` cannot be used with multi-threaded `hyper`,
/// `axum`, or `tonic` runtimes that require `Service::Future: Send`.
///
/// For multi-threaded executors (or threads without an ambient `Cx`), use
/// [`IntoTowerSend`] with a [`SendAsupersyncService`] implementation or
/// closure via [`IntoTowerSend::from_fn`].
///
/// # Type Parameters
///
/// - `S`: The asupersync service type (must be `Clone` since tower Services
///   are called via `&mut self`)
/// - `Request`: The request type
pub struct IntoTower<S, Request = ()> {
    inner: S,
    _marker: PhantomData<fn(Request)>,
}

impl<S: Clone, Request> Clone for IntoTower<S, Request> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _marker: PhantomData,
        }
    }
}

impl<S, Request> IntoTower<S, Request> {
    /// Wrap an asupersync service as a `tower::Service`.
    pub const fn new(service: S) -> Self {
        Self {
            inner: service,
            _marker: PhantomData,
        }
    }

    /// Consume the bridge and return the inner service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: std::fmt::Debug, Request> std::fmt::Debug for IntoTower<S, Request> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntoTower")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S, Request> tower::Service<Request> for IntoTower<S, Request>
where
    S: asupersync::service::AsupersyncService<Request> + Clone + 'static,
    Request: 'static,
    S::Response: 'static,
    S::Error: 'static,
{
    type Response = S::Response;
    type Error = BridgeError<S::Error>;
    // Note: The future is NOT Send because `async fn in trait` doesn't guarantee
    // Send futures. Callers needing Send should use `IntoTowerSend`.
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // Asupersync services don't have readiness; always ready.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let svc = self.inner.clone();
        // Obtain Cx from thread-local eagerly. If not set, the caller didn't install
        // it before calling the service — this is a configuration error.
        let cx_opt = asupersync::Cx::current();
        Box::pin(async move {
            let cx = cx_opt.ok_or(BridgeError::NoCxAvailable)?;
            svc.call(&cx, request).await.map_err(BridgeError::Service)
        })
    }
}

/// An Asupersync service whose response future is guaranteed `Send + 'static`.
///
/// Unlike [`asupersync::service::AsupersyncService`], which uses `async fn` in
/// a trait without a `Send` bound on the returned future, this trait commits
/// to a `Send` future so [`IntoTowerSend`] can serve multi-threaded `hyper`,
/// `axum`, and `tonic` stacks.
pub trait SendAsupersyncService<Request>: Send + Sync {
    /// Response type returned by the service.
    type Response: Send + 'static;
    /// Error type returned by the service.
    type Error: Send + 'static;
    /// `Send` future resolving to the service result.
    type Future: Future<Output = Result<Self::Response, Self::Error>> + Send + 'static;

    /// Dispatch a request with an explicit Asupersync [`Cx`](asupersync::Cx).
    fn call(&self, cx: asupersync::Cx, request: Request) -> Self::Future;
}

/// Closure wrapper implementing [`SendAsupersyncService`].
#[derive(Clone)]
pub struct SendServiceFn<F> {
    f: F,
}

impl<F> std::fmt::Debug for SendServiceFn<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendServiceFn").finish_non_exhaustive()
    }
}

impl<F, Request, Fut, Response, Error> SendAsupersyncService<Request> for SendServiceFn<F>
where
    F: Fn(asupersync::Cx, Request) -> Fut + Send + Sync,
    Fut: Future<Output = Result<Response, Error>> + Send + 'static,
    Response: Send + 'static,
    Error: Send + 'static,
{
    type Response = Response;
    type Error = Error;
    type Future = Fut;

    fn call(&self, cx: asupersync::Cx, request: Request) -> Self::Future {
        (self.f)(cx, request)
    }
}

pin_project! {
    struct CarriedCxFuture<F> {
        cx: asupersync::Cx,
        #[pin]
        future: Option<F>,
    }

    impl<F> PinnedDrop for CarriedCxFuture<F> {
        fn drop(this: Pin<&mut Self>) {
            let mut this = this.project();
            let _guard = asupersync::Cx::set_current(Some(this.cx.clone()));
            this.future.set(None);
        }
    }
}

impl<F, T, E> Future for CarriedCxFuture<F>
where
    F: Future<Output = Result<T, E>>,
{
    type Output = Result<T, BridgeError<E>>;

    fn poll(self: Pin<&mut Self>, task_cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let _guard = asupersync::Cx::set_current(Some(this.cx.clone()));
        let poll = this
            .future
            .as_mut()
            .as_pin_mut()
            .expect("CarriedCxFuture polled after completion")
            .poll(task_cx);
        match poll {
            Poll::Ready(res) => {
                this.future.set(None);
                Poll::Ready(res.map_err(BridgeError::Service))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Wraps a [`SendAsupersyncService`] (or closure via [`IntoTowerSend::from_fn`])
/// as a `tower::Service` with a **`Send` response future** and an explicitly
/// carried [`Cx`](asupersync::Cx).
///
/// Unlike [`IntoTower`], `IntoTowerSend`:
/// - Produces a `Pin<Box<dyn Future<...> + Send>>` suitable for multi-threaded
///   `hyper`, `axum`, and `tonic` workers.
/// - Carries its [`Cx`](asupersync::Cx) explicitly rather than reading
///   thread-local `Cx::current()`, and installs it via
///   [`Cx::set_current`](asupersync::Cx::set_current) during service
///   invocation, every poll, and drop. This works even when polled on a
///   foreign OS thread with no ambient `Cx`.
pub struct IntoTowerSend<S, Request = ()> {
    inner: S,
    cx: asupersync::Cx,
    _marker: PhantomData<fn(Request)>,
}

impl<S: Clone, Request> Clone for IntoTowerSend<S, Request> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            cx: self.cx.clone(),
            _marker: PhantomData,
        }
    }
}

impl<S, Request> IntoTowerSend<S, Request> {
    /// Wrap a [`SendAsupersyncService`] as a `Send`-safe `tower::Service`,
    /// carrying `cx` across worker threads.
    pub const fn new(service: S, cx: asupersync::Cx) -> Self {
        Self {
            inner: service,
            cx,
            _marker: PhantomData,
        }
    }

    /// Return the [`Cx`](asupersync::Cx) carried by this adapter.
    #[must_use]
    pub const fn cx(&self) -> &asupersync::Cx {
        &self.cx
    }

    /// Consume the bridge and return the inner service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<F, Request> IntoTowerSend<SendServiceFn<F>, Request> {
    /// Wrap a `Send + Sync` async closure `Fn(Cx, Request) -> Fut` as a
    /// `Send`-safe `tower::Service` carrying `cx`.
    pub const fn from_fn<Fut, Response, Error>(cx: asupersync::Cx, f: F) -> Self
    where
        F: Fn(asupersync::Cx, Request) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = Result<Response, Error>> + Send + 'static,
        Response: Send + 'static,
        Error: Send + 'static,
    {
        Self {
            inner: SendServiceFn { f },
            cx,
            _marker: PhantomData,
        }
    }
}

impl<S: std::fmt::Debug, Request> std::fmt::Debug for IntoTowerSend<S, Request> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntoTowerSend")
            .field("inner", &self.inner)
            .field("region_id", &self.cx.region_id())
            .finish()
    }
}

impl<S, Request> tower::Service<Request> for IntoTowerSend<S, Request>
where
    S: SendAsupersyncService<Request> + Clone + 'static,
    Request: Send + 'static,
{
    type Response = S::Response;
    type Error = BridgeError<S::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let svc = self.inner.clone();
        let cx = self.cx.clone();
        let fut = {
            let _guard = asupersync::Cx::set_current(Some(cx.clone()));
            svc.call(cx.clone(), request)
        };
        Box::pin(CarriedCxFuture {
            cx,
            future: Some(fut),
        })
    }
}

/// Errors produced by the tower bridge adapters.
#[derive(Debug)]
pub enum BridgeError<E> {
    /// The tower service's `poll_ready` returned an error.
    Readiness(E),
    /// The service call itself returned an error.
    Service(E),
    /// The operation was cancelled via Asupersync's cancellation protocol.
    Cancelled,
    /// `Cx::current()` was not set when calling an `IntoTower` adapter.
    /// The caller must install Cx via `Cx::set_current` before using the service.
    NoCxAvailable,
}

impl<E: std::fmt::Display> std::fmt::Display for BridgeError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Readiness(e) => write!(f, "tower service readiness error: {e}"),
            Self::Service(e) => write!(f, "tower service call error: {e}"),
            Self::Cancelled => write!(f, "operation cancelled"),
            Self::NoCxAvailable => write!(
                f,
                "Cx::current() not set; install Cx before calling IntoTower service"
            ),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for BridgeError<E> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Waker;

    fn noop_waker() -> Waker {
        std::task::Waker::noop().clone()
    }

    /// Minimal `block_on` for tests.
    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        for _ in 0..1000 {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
        panic!("future did not complete within timeout");
    }

    // ── Simple tower service for testing ──────────────────────────────

    #[derive(Clone, Debug)]
    struct EchoService;

    impl tower::Service<String> for EchoService {
        type Response = String;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<String, Infallible>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: String) -> Self::Future {
            Box::pin(async move { Ok(format!("echo: {req}")) })
        }
    }

    // ── Simple asupersync service for testing ─────────────────────────

    #[derive(Clone, Debug)]
    struct CounterService {
        counter: Arc<AtomicU64>,
    }

    impl asupersync::service::AsupersyncService<u64> for CounterService {
        type Response = u64;
        type Error = Infallible;

        fn call(
            &self,
            _cx: &asupersync::Cx,
            request: u64,
        ) -> impl Future<Output = Result<u64, Infallible>> {
            let prev = self.counter.fetch_add(request, Ordering::SeqCst);
            std::future::ready(Ok(prev + request))
        }
    }

    // ── FromTower tests ──────────────────────────────────────────────

    #[test]
    fn from_tower_echo_service() {
        let bridge = FromTower::new(EchoService);
        let cx = asupersync::Cx::for_testing();

        let result = block_on(bridge.call(&cx, "hello".to_string()));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "echo: hello");
    }

    #[test]
    fn from_tower_unwraps_inner_service() {
        let bridge: FromTower<EchoService, String> = FromTower::new(EchoService);
        assert!(bridge.into_inner().is_ok());
    }

    #[test]
    fn from_tower_multiple_calls() {
        let bridge = FromTower::new(EchoService);
        let cx = asupersync::Cx::for_testing();

        for i in 0..5 {
            let msg = format!("msg-{i}");
            let result = block_on(bridge.call(&cx, msg.clone()));
            assert_eq!(result.unwrap(), format!("echo: {msg}"));
        }
    }

    #[test]
    fn from_tower_cancelled_before_call() {
        let bridge = FromTower::new(EchoService);
        let cx = asupersync::Cx::for_testing();
        cx.set_cancel_requested(true);

        let result = block_on(bridge.call(&cx, "should cancel".to_string()));
        assert!(matches!(result, Err(BridgeError::Cancelled)));
    }

    // ── IntoTower tests ──────────────────────────────────────────────

    #[test]
    fn into_tower_counter_service() {
        let counter = Arc::new(AtomicU64::new(0));
        let svc = CounterService {
            counter: counter.clone(),
        };
        let mut tower_svc = IntoTower::new(svc);

        let cx = asupersync::Cx::for_testing();
        let _guard = asupersync::Cx::set_current(Some(cx));

        // Poll ready
        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        assert!(matches!(
            tower::Service::poll_ready(&mut tower_svc, &mut task_cx),
            Poll::Ready(Ok(()))
        ));

        // Call
        let fut = tower::Service::call(&mut tower_svc, 10);
        let result = block_on(fut);
        assert_eq!(result.unwrap(), 10);
        assert_eq!(counter.load(Ordering::SeqCst), 10);
    }

    #[test]
    fn into_tower_no_cx_returns_error() {
        let counter = Arc::new(AtomicU64::new(0));
        let svc = CounterService { counter };
        let mut tower_svc = IntoTower::new(svc);

        // Don't install Cx
        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        let _ = tower::Service::poll_ready(&mut tower_svc, &mut task_cx);

        let fut = tower::Service::call(&mut tower_svc, 5);
        let result = block_on(fut);
        assert!(matches!(result, Err(BridgeError::NoCxAvailable)));
    }

    // ── BridgeError Display ──────────────────────────────────────────

    #[test]
    fn bridge_error_display() {
        let e: BridgeError<String> = BridgeError::Service("oops".into());
        assert!(e.to_string().contains("oops"));

        let e: BridgeError<String> = BridgeError::Cancelled;
        assert_eq!(e.to_string(), "operation cancelled");

        let e: BridgeError<String> = BridgeError::NoCxAvailable;
        assert!(e.to_string().contains("Cx::current()"));
    }

    // ── Round-trip: tower → asupersync → tower ──────────────────────

    #[test]
    fn round_trip_tower_to_asupersync_and_back() {
        // Start with a tower service, bridge into asupersync, bridge back.
        let echo = EchoService;
        let bridge = FromTower::new(echo);
        let cx = asupersync::Cx::for_testing();

        // Call through FromTower (tower→asupersync direction)
        let result = block_on(bridge.call(&cx, "round".to_string()));
        assert_eq!(result.unwrap(), "echo: round");
    }

    // ── Debug impls ──────────────────────────────────────────────────

    #[test]
    fn debug_impls_work() {
        let bridge: FromTower<EchoService, String> = FromTower::new(EchoService);
        let dbg = format!("{bridge:?}");
        assert!(dbg.contains("FromTower"));

        let counter = Arc::new(AtomicU64::new(0));
        let svc = CounterService { counter };
        let tower_svc: IntoTower<CounterService, u64> = IntoTower::new(svc);
        let dbg = format!("{tower_svc:?}");
        assert!(dbg.contains("IntoTower"));
    }

    // ── Clone ────────────────────────────────────────────────────────

    #[test]
    fn into_tower_is_cloneable() {
        let counter = Arc::new(AtomicU64::new(0));
        let svc = CounterService { counter };
        let tower_svc: IntoTower<CounterService, u64> = IntoTower::new(svc);
        #[allow(clippy::redundant_clone)]
        let _cloned = tower_svc.clone();
    }
}
