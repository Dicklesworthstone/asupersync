//! Regression and contract tests for asupersync-bi2462.223 (`asupersync-tokio-compat`):
//! - `AsupersyncExecutor::default()` fails loudly naming `with_spawn_fn`
//!   instead of silently dropping hyper HTTP/2 tasks.
//! - `CancellationMode::TimeoutFallback` uses a real clock (`TimeoutFuture`)
//!   that lets multi-poll work finish inside the fallback window (even while
//!   `Cx` is cancelled) and cuts it when the window elapses.
//! - `AdapterConfig::min_budget_for_call` and `fallback_timeout: None` are
//!   enforced consistently across `CancelAware`, `with_tokio_context_with_config`,
//!   and `FromTower::with_config`.
//! - `IntoTowerSend` produces a `Send` future and carries its explicit `Cx`
//!   across foreign threads with no ambient `Cx`.

use asupersync::time::{TimerDriverHandle, VirtualClock};
use asupersync::types::{Budget, CancelKind, RegionId, TaskId};
use asupersync::{Cx, Time};
use asupersync_tokio_compat::cancel::{CancelAware, CancelResult, CancelSignal};
use asupersync_tokio_compat::runtime::with_tokio_context_with_config;
use asupersync_tokio_compat::{AdapterConfig, AdapterError, CancellationMode};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

struct MultiPollWork {
    remaining_steps: usize,
    step_delay: Duration,
    polls: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
    wake_in_flight: bool,
    step_ready: Arc<AtomicBool>,
    wake_handle: Option<std::thread::JoinHandle<()>>,
}

impl MultiPollWork {
    fn new(
        steps: usize,
        step_delay: Duration,
        polls: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    ) -> Self {
        Self {
            remaining_steps: steps,
            step_delay,
            polls,
            dropped,
            wake_in_flight: false,
            step_ready: Arc::new(AtomicBool::new(false)),
            wake_handle: None,
        }
    }
}

impl Drop for MultiPollWork {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        if let Some(handle) = self.wake_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Future for MultiPollWork {
    type Output = &'static str;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::SeqCst);

        if self.wake_in_flight {
            if !self.step_ready.swap(false, Ordering::SeqCst) {
                return Poll::Pending;
            }
            if let Some(handle) = self.wake_handle.take() {
                let _ = handle.join();
            }
            self.wake_in_flight = false;
            self.remaining_steps -= 1;
            if self.remaining_steps == 0 {
                return Poll::Ready("committed");
            }
        } else if self.remaining_steps == 0 {
            return Poll::Ready("committed");
        }

        self.wake_in_flight = true;
        let waker = cx.waker().clone();
        let delay = self.step_delay;
        let ready = Arc::clone(&self.step_ready);
        self.wake_handle = Some(std::thread::spawn(move || {
            std::thread::sleep(delay);
            ready.store(true, Ordering::SeqCst);
            waker.wake();
        }));
        Poll::Pending
    }
}

#[test]
fn timeout_fallback_completes_200ms_work_under_1s_and_cuts_under_50ms() {
    // Case 1: 5 wake-driven polls over ~200ms under a 1s fallback window completes.
    let cx_1s = Cx::for_testing();
    let cfg_1s = AdapterConfig::new()
        .with_cancellation_mode(CancellationMode::TimeoutFallback)
        .with_fallback_timeout(Duration::from_secs(1))
        .with_min_budget(1);
    let polls_1s = Arc::new(AtomicUsize::new(0));
    let dropped_1s = Arc::new(AtomicBool::new(false));
    let cancel_cx = cx_1s.clone();
    let started_1s = Instant::now();
    let cancel_thread_1s = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        cancel_cx.cancel_fast(CancelKind::User);
    });
    let res_1s =
        futures_lite::future::block_on(with_tokio_context_with_config(&cx_1s, &cfg_1s, || {
            MultiPollWork::new(
                5,
                Duration::from_millis(40),
                Arc::clone(&polls_1s),
                Arc::clone(&dropped_1s),
            )
        }));
    let _ = cancel_thread_1s.join();
    let elapsed_1s = started_1s.elapsed();
    eprintln!(
        "case=1s_fallback mode={:?} polls_used={} time_used_ms={} result={res_1s:?}",
        cfg_1s.cancellation_mode,
        polls_1s.load(Ordering::SeqCst),
        elapsed_1s.as_millis(),
    );
    assert!(
        matches!(res_1s, Ok(CancelResult::Completed("committed"))),
        "expected completion inside 1s fallback window, got {res_1s:?}"
    );
    assert!(
        polls_1s.load(Ordering::SeqCst) >= 5,
        "expected >= 5 polls for multi-poll work, got {}",
        polls_1s.load(Ordering::SeqCst)
    );
    assert!(dropped_1s.load(Ordering::SeqCst));

    // Case 2: Same ~200ms multi-poll work under a 50ms fallback window is cut with Timeout.
    let cx_50ms = Cx::for_testing();
    let cfg_50ms = AdapterConfig::new()
        .with_cancellation_mode(CancellationMode::TimeoutFallback)
        .with_fallback_timeout(Duration::from_millis(50))
        .with_min_budget(1);
    let polls_50ms = Arc::new(AtomicUsize::new(0));
    let dropped_50ms = Arc::new(AtomicBool::new(false));
    let cancel_cx2 = cx_50ms.clone();
    let started_50ms = Instant::now();
    let cancel_thread_50ms = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        cancel_cx2.cancel_fast(CancelKind::User);
    });
    let res_50ms =
        futures_lite::future::block_on(with_tokio_context_with_config(&cx_50ms, &cfg_50ms, || {
            MultiPollWork::new(
                5,
                Duration::from_millis(40),
                Arc::clone(&polls_50ms),
                Arc::clone(&dropped_50ms),
            )
        }));
    let _ = cancel_thread_50ms.join();
    let elapsed_50ms = started_50ms.elapsed();
    eprintln!(
        "case=50ms_fallback mode={:?} polls_used={} time_used_ms={} result={res_50ms:?}",
        cfg_50ms.cancellation_mode,
        polls_50ms.load(Ordering::SeqCst),
        elapsed_50ms.as_millis(),
    );
    assert!(
        matches!(res_50ms, Err(AdapterError::Timeout)),
        "expected AdapterError::Timeout when 200ms work exceeds 50ms fallback, got {res_50ms:?}"
    );
    assert!(
        elapsed_50ms < Duration::from_millis(180),
        "expected 50ms fallback to cut before 200ms work finishes, took {elapsed_50ms:?}"
    );
    assert!(
        dropped_50ms.load(Ordering::SeqCst),
        "timed-out inner future must be dropped before returning"
    );
}

#[test]
fn timeout_fallback_uses_cx_virtual_clock_and_does_not_short_circuit_when_cancelled() {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
    let timer_driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(1, 0),
        TaskId::new_for_test(1, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer_driver.clone()),
        None,
    );
    let _guard = Cx::set_current(Some(cx.clone()));

    let config = AdapterConfig::new()
        .with_cancellation_mode(CancellationMode::TimeoutFallback)
        .with_fallback_timeout(Duration::from_millis(250));
    let signal = CancelSignal::new();
    let ready_flag = Arc::new(AtomicBool::new(false));
    let ready_inner = Arc::clone(&ready_flag);
    let fut = std::future::poll_fn(move |_| {
        if ready_inner.load(Ordering::SeqCst) {
            Poll::Ready("finished-at-200ms")
        } else {
            Poll::Pending
        }
    });

    let mut aware = std::pin::pin!(CancelAware::with_config_and_signal(
        fut,
        &config,
        signal.clone(),
    ));
    let mut task_cx = Context::from_waker(Waker::noop());

    // Initial poll before cancellation.
    assert!(aware.as_mut().poll(&mut task_cx).is_pending());

    // Cancel BOTH the ambient Cx AND the CancelSignal.
    // `asupersync::time::Sleep::poll` would short-circuit here; `TimeoutFuture`
    // must wait until the virtual clock advances by 250ms.
    cx.cancel_fast(CancelKind::User);
    signal.cancel();
    assert!(aware.as_mut().poll(&mut task_cx).is_pending());

    // Advance 100ms (< 250ms) and poll multiple times: must stay Pending.
    clock.advance(100_000_000);
    let _ = timer_driver.process_timers();
    assert!(aware.as_mut().poll(&mut task_cx).is_pending());

    // Advance to 200ms (< 250ms) and let inner finish: must return Completed.
    clock.advance(100_000_000);
    let _ = timer_driver.process_timers();
    ready_flag.store(true, Ordering::SeqCst);
    let outcome = aware.as_mut().poll(&mut task_cx);
    eprintln!(
        "case=virtual_clock_complete mode={:?} polls_used={} fallback_elapsed={:?} outcome={outcome:?}",
        aware.as_ref().get_ref().mode(),
        aware.as_ref().get_ref().polls_used(),
        aware.as_ref().get_ref().fallback_elapsed(),
    );
    assert!(matches!(
        outcome,
        Poll::Ready(CancelResult::Completed("finished-at-200ms"))
    ));
    assert!(!aware.as_ref().get_ref().timed_out());
    assert_eq!(
        aware.as_ref().get_ref().fallback_elapsed(),
        Some(Duration::from_millis(200))
    );

    // Second check: inner stays pending past 250ms -> cuts at virtual deadline with timed_out() == true.
    let signal2 = CancelSignal::new();
    let cfg2 = AdapterConfig::new()
        .with_cancellation_mode(CancellationMode::TimeoutFallback)
        .with_fallback_timeout(Duration::from_millis(50));
    let mut aware2 = std::pin::pin!(CancelAware::with_config_and_signal(
        std::future::pending::<()>(),
        &cfg2,
        signal2.clone(),
    ));
    signal2.cancel();
    assert!(aware2.as_mut().poll(&mut task_cx).is_pending());

    clock.advance(49_000_000);
    let _ = timer_driver.process_timers();
    assert!(aware2.as_mut().poll(&mut task_cx).is_pending());

    clock.advance(2_000_000);
    let _ = timer_driver.process_timers();
    let expired = aware2.as_mut().poll(&mut task_cx);
    eprintln!(
        "case=virtual_clock_expire mode={:?} polls_used={} fallback_elapsed={:?} timed_out={} outcome={expired:?}",
        aware2.as_ref().get_ref().mode(),
        aware2.as_ref().get_ref().polls_used(),
        aware2.as_ref().get_ref().fallback_elapsed(),
        aware2.as_ref().get_ref().timed_out(),
    );
    assert!(matches!(expired, Poll::Ready(CancelResult::Cancelled)));
    assert!(aware2.as_ref().get_ref().timed_out());
    assert_eq!(
        aware2.as_ref().get_ref().fallback_elapsed(),
        Some(Duration::from_millis(51))
    );
}

#[test]
fn timeout_fallback_none_grants_no_grace_window() {
    let mut cfg = AdapterConfig::new().with_cancellation_mode(CancellationMode::TimeoutFallback);
    cfg.fallback_timeout = None;

    let signal = CancelSignal::new();
    let mut aware = std::pin::pin!(CancelAware::with_config_and_signal(
        std::future::pending::<()>(),
        &cfg,
        signal.clone(),
    ));
    let mut task_cx = Context::from_waker(Waker::noop());
    signal.cancel();
    let out = aware.as_mut().poll(&mut task_cx);
    assert!(matches!(out, Poll::Ready(CancelResult::Cancelled)));
    assert!(!aware.as_ref().get_ref().timed_out());
    assert_eq!(aware.as_ref().get_ref().polls_used(), 1);
}

#[test]
fn min_budget_for_call_enforced_by_with_tokio_context_with_config() {
    let cx = Cx::for_testing_with_budget(Budget::new().with_poll_quota(3));
    let cfg = AdapterConfig::new().with_min_budget(10);
    let invoked = AtomicBool::new(false);
    let result = futures_lite::future::block_on(with_tokio_context_with_config(&cx, &cfg, || {
        invoked.store(true, Ordering::SeqCst);
        std::future::ready(42_u8)
    }));
    assert!(!invoked.load(Ordering::SeqCst));
    assert!(matches!(
        result,
        Err(AdapterError::InsufficientBudget {
            remaining: 3,
            required: 10
        })
    ));
}

#[cfg(feature = "hyper-bridge")]
mod hyper_tests {
    use asupersync::http::h1::server::HostPolicy;
    use asupersync::http::h1::types::{Request as H1Request, Response as H1Response};
    use asupersync::http::h2::listener::{Http2Listener, Http2ListenerConfig};
    use asupersync::runtime::RuntimeBuilder;
    use asupersync_tokio_compat::hyper_bridge::{AsupersyncExecutor, AsupersyncTimer};
    use asupersync_tokio_compat::io::TokioIo;
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use hyper::body::Bytes;
    use std::time::Duration;

    #[test]
    fn default_executor_panics_naming_with_spawn_fn() {
        let exec = AsupersyncExecutor::default();
        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hyper::rt::Executor::execute(&exec, async {});
        }));
        let payload = panic_result
            .expect_err("AsupersyncExecutor::default() must panic instead of dropping futures");
        let msg = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            msg.contains("with_spawn_fn"),
            "panic message must name `with_spawn_fn`, got: {msg:?}"
        );
    }

    fn probe_default_executor_h2_panic(addr: std::net::SocketAddr) -> bool {
        let default_exec = AsupersyncExecutor::default();
        let rt = RuntimeBuilder::current_thread()
            .build()
            .expect("build client rt");
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rt.block_on(async move {
                let stream = asupersync::net::TcpStream::connect(addr)
                    .await
                    .expect("connect for default exec");
                let hs = hyper::client::conn::http2::Builder::new(default_exec)
                    .timer(AsupersyncTimer::new())
                    .handshake(TokioIo::new(stream));
                let now = asupersync::time::wall_now();
                if let Ok(Ok((mut tx, conn))) =
                    asupersync::time::timeout(now, Duration::from_millis(500), hs).await
                {
                    let req = Request::builder()
                        .method("POST")
                        .uri("http://localhost/default-exec")
                        .body(Full::new(Bytes::from_static(b"dropped")))
                        .expect("build req");
                    let now2 = asupersync::time::wall_now();
                    let _ = asupersync::time::timeout(
                        now2,
                        Duration::from_millis(300),
                        tx.send_request(req),
                    )
                    .await;
                    drop(conn);
                }
            });
        }));
        res.err().is_some_and(|payload| {
            let msg = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("");
            msg.contains("with_spawn_fn")
        })
    }

    #[test]
    fn hyper_http2_roundtrip_and_default_executor_failure() {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .build()
            .expect("build runtime");
        let handle = runtime.handle();
        let spawn_handle = handle.clone();
        let wired_exec = AsupersyncExecutor::with_spawn_fn(move |fut| {
            drop(spawn_handle.spawn(fut));
        });

        let (body_text, default_panicked_with_hint) = runtime.block_on(async {
            let h2_config = Http2ListenerConfig::default()
                .host_policy(HostPolicy::allow_list(vec!["localhost".to_string()]));
            let listener = Http2Listener::bind_with_config(
                "127.0.0.1:0",
                |req: H1Request| async move {
                    let req_body = String::from_utf8_lossy(&req.body);
                    let reply = format!("ok-h2:{}:{}", req.uri, req_body);
                    H1Response::new(200, "OK", reply.into_bytes())
                },
                h2_config,
            )
            .await
            .expect("bind h2 listener");
            let addr = listener.local_addr().expect("local addr");
            let shutdown = listener.shutdown_signal();

            let srv_handle = handle.clone();
            let server_task = handle.spawn(async move {
                let _ = listener.run(&srv_handle).await;
            });

            // 1. Wired executor completes a real HTTP/2 POST round-trip.
            let client_stream = asupersync::net::TcpStream::connect(addr)
                .await
                .expect("connect h2 server");
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(wired_exec.clone())
                .timer(AsupersyncTimer::new())
                .handshake(TokioIo::new(client_stream))
                .await
                .expect("h2 client handshake");

            let conn_task = handle.spawn(async move {
                let _ = conn.await;
            });

            let req = Request::builder()
                .method("POST")
                .uri("http://localhost/bi2462-223")
                .body(Full::new(Bytes::from_static(b"hello-h2")))
                .expect("build request");
            let resp = sender.send_request(req).await.expect("send h2 request");
            assert_eq!(resp.status(), hyper::StatusCode::OK);
            let collected = resp
                .into_body()
                .collect()
                .await
                .expect("collect h2 body")
                .to_bytes();
            let body_text = String::from_utf8(collected.to_vec()).expect("utf8 body");

            drop(sender);
            conn_task.await;

            // 2. Default executor panics during hyper HTTP/2 handshake/execution
            // naming `with_spawn_fn` rather than silently dropping hyper's H2 task.
            let panicked_with_hint =
                std::thread::spawn(move || probe_default_executor_h2_panic(addr))
                    .join()
                    .expect("default executor probe thread must not abort");

            let _ = shutdown.begin_drain(Duration::from_millis(200));
            server_task.await;

            (body_text, panicked_with_hint)
        });

        assert_eq!(body_text, "ok-h2:/bi2462-223:hello-h2");
        assert!(
            default_panicked_with_hint,
            "hyper HTTP/2 client using AsupersyncExecutor::default() must panic naming `with_spawn_fn`"
        );
    }
}

#[cfg(feature = "tower-bridge")]
mod tower_tests {
    use super::MultiPollWork;
    use asupersync::Cx;
    use asupersync::types::{Budget, CancelKind};
    use asupersync_tokio_compat::tower_bridge::{FromTower, IntoTowerSend, SendAsupersyncService};
    use asupersync_tokio_compat::{AdapterConfig, AdapterError, CancellationMode};
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};
    use tower::Service;

    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}

    const fn assert_tower_service_future_send<S, Req>()
    where
        S: tower::Service<Req> + Send + Sync,
        S::Future: Send,
    {
    }

    #[derive(Clone)]
    struct SlowTowerService {
        steps: usize,
        step_delay: Duration,
        polls: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    impl tower::Service<String> for SlowTowerService {
        type Response = String;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<String, Infallible>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: String) -> Self::Future {
            let work = MultiPollWork::new(
                self.steps,
                self.step_delay,
                Arc::clone(&self.polls),
                Arc::clone(&self.dropped),
            );
            Box::pin(async move {
                let status = work.await;
                Ok(format!("{req}:{status}"))
            })
        }
    }

    #[derive(Clone)]
    struct EchoSendService;

    impl SendAsupersyncService<String> for EchoSendService {
        type Response = String;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<String, Infallible>> + Send>>;

        fn call(&self, cx: Cx, request: String) -> Self::Future {
            Box::pin(async move {
                let current_req_id = Cx::current().and_then(|c| c.request_id());
                let passed_req_id = cx.request_id();
                assert_eq!(
                    current_req_id, passed_req_id,
                    "IntoTowerSend must install carried Cx as Cx::current() on every poll"
                );
                Ok(format!(
                    "{request}:req={}",
                    current_req_id.as_deref().unwrap_or("none")
                ))
            })
        }
    }

    #[test]
    fn from_tower_with_config_honors_timeout_fallback_and_budget() {
        // 1. Insufficient budget rejects before invoking service.
        let polls_budget = Arc::new(AtomicUsize::new(0));
        let dropped_budget = Arc::new(AtomicBool::new(false));
        let svc_budget = SlowTowerService {
            steps: 1,
            step_delay: Duration::from_millis(5),
            polls: Arc::clone(&polls_budget),
            dropped: Arc::clone(&dropped_budget),
        };
        let bridge_budget =
            FromTower::with_config(svc_budget, AdapterConfig::new().with_min_budget(10));
        let low_cx = Cx::for_testing_with_budget(Budget::new().with_poll_quota(2));
        let err = futures_lite::future::block_on(
            bridge_budget.call_with_adapter_error(&low_cx, "denied".to_string()),
        );
        assert!(matches!(
            err,
            Err(AdapterError::InsufficientBudget {
                remaining: 2,
                required: 10
            })
        ));
        assert_eq!(polls_budget.load(Ordering::SeqCst), 0);

        // 2. 200ms multi-poll tower future completes under 1s TimeoutFallback.
        let polls_ok = Arc::new(AtomicUsize::new(0));
        let dropped_ok = Arc::new(AtomicBool::new(false));
        let svc_ok = SlowTowerService {
            steps: 5,
            step_delay: Duration::from_millis(40),
            polls: Arc::clone(&polls_ok),
            dropped: Arc::clone(&dropped_ok),
        };
        let cfg_ok = AdapterConfig::new()
            .with_cancellation_mode(CancellationMode::TimeoutFallback)
            .with_fallback_timeout(Duration::from_secs(1));
        let bridge_ok = FromTower::with_config(svc_ok, cfg_ok);
        let cx_ok = Cx::for_testing();
        let cancel_ok = cx_ok.clone();
        let started_ok = Instant::now();
        let t_ok = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            cancel_ok.cancel_fast(CancelKind::User);
        });
        let res_ok = futures_lite::future::block_on(
            bridge_ok.call_with_adapter_error(&cx_ok, "write-1".to_string()),
        );
        let _ = t_ok.join();
        eprintln!(
            "case=from_tower_1s mode=TimeoutFallback polls_used={} time_used_ms={} result={res_ok:?}",
            polls_ok.load(Ordering::SeqCst),
            started_ok.elapsed().as_millis(),
        );
        assert_eq!(
            res_ok.expect("should complete inside 1s fallback"),
            "write-1:committed"
        );

        // 3. Same 200ms tower future cut with AdapterError::Timeout under 50ms fallback.
        let polls_cut = Arc::new(AtomicUsize::new(0));
        let dropped_cut = Arc::new(AtomicBool::new(false));
        let svc_cut = SlowTowerService {
            steps: 5,
            step_delay: Duration::from_millis(40),
            polls: Arc::clone(&polls_cut),
            dropped: Arc::clone(&dropped_cut),
        };
        let cfg_cut = AdapterConfig::new()
            .with_cancellation_mode(CancellationMode::TimeoutFallback)
            .with_fallback_timeout(Duration::from_millis(50));
        let bridge_cut = FromTower::with_config(svc_cut, cfg_cut);
        let cx_cut = Cx::for_testing();
        let cancel_cut = cx_cut.clone();
        let started_cut = Instant::now();
        let t_cut = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            cancel_cut.cancel_fast(CancelKind::User);
        });
        let res_cut = futures_lite::future::block_on(
            bridge_cut.call_with_adapter_error(&cx_cut, "write-2".to_string()),
        );
        let _ = t_cut.join();
        eprintln!(
            "case=from_tower_50ms mode=TimeoutFallback polls_used={} time_used_ms={} result={res_cut:?}",
            polls_cut.load(Ordering::SeqCst),
            started_cut.elapsed().as_millis(),
        );
        assert!(matches!(res_cut, Err(AdapterError::Timeout)));
        assert!(dropped_cut.load(Ordering::SeqCst));
    }

    #[test]
    fn into_tower_send_is_send_and_runs_on_thread_without_ambient_cx() {
        // Compile-time Send/Sync proofs for both trait-based and closure-based IntoTowerSend.
        assert_send::<IntoTowerSend<EchoSendService, String>>();
        assert_sync::<IntoTowerSend<EchoSendService, String>>();
        assert_tower_service_future_send::<IntoTowerSend<EchoSendService, String>, String>();

        let cx = Cx::for_testing();
        cx.set_request_id("bi2462-223-req");
        let svc_trait = IntoTowerSend::new(EchoSendService, cx.clone());
        let svc_fn = IntoTowerSend::from_fn(cx, |carried_cx: Cx, req: String| async move {
            let active = Cx::current().and_then(|c| c.request_id());
            assert_eq!(active.as_deref(), Some("bi2462-223-req"));
            assert_eq!(carried_cx.region_id(), Cx::current().unwrap().region_id());
            Ok::<String, Infallible>(format!("fn:{req}:{}", active.unwrap()))
        });

        // Move both adapters and their futures to a brand-new OS thread with NO ambient Cx.
        let handle = std::thread::spawn(move || {
            assert!(
                Cx::current().is_none(),
                "foreign worker thread must start with no ambient Cx"
            );

            let mut svc1 = svc_trait;
            let mut task_cx = Context::from_waker(Waker::noop());
            assert!(matches!(svc1.poll_ready(&mut task_cx), Poll::Ready(Ok(()))));
            let fut1 = svc1.call("hello".to_string());
            let out1 = futures_lite::future::block_on(fut1).expect("trait IntoTowerSend call");
            assert_eq!(out1, "hello:req=bi2462-223-req");
            assert!(
                Cx::current().is_none(),
                "Cx::current() must be restored to None after trait future completes"
            );

            let mut svc2 = svc_fn;
            assert!(matches!(svc2.poll_ready(&mut task_cx), Poll::Ready(Ok(()))));
            let fut2 = svc2.call("world".to_string());
            let out2 = futures_lite::future::block_on(fut2).expect("closure IntoTowerSend call");
            assert_eq!(out2, "fn:world:bi2462-223-req");
            assert!(
                Cx::current().is_none(),
                "Cx::current() must be restored to None after closure future completes"
            );
        });

        handle.join().expect("foreign worker thread must not panic");
    }
}

/// E2E-COMPAT-01 and -02 of the compatibility suite (asupersync-bi2462.294.8): hyper on both ends of
/// a socket with this crate's executor, and work that is cancelled in the middle of a write.
#[cfg(all(feature = "hyper-bridge", feature = "tower-bridge"))]
mod e2e_compat {
    use super::MultiPollWork;
    use asupersync::Cx;
    use asupersync::net::{TcpListener, TcpStream};
    use asupersync::runtime::{Runtime, RuntimeBuilder, RuntimeHandle};
    use asupersync::time::{sleep, timeout, wall_now};
    use asupersync::types::CancelKind;
    use asupersync_tokio_compat::cancel::CancelResult;
    use asupersync_tokio_compat::hyper_bridge::{AsupersyncExecutor, AsupersyncTimer};
    use asupersync_tokio_compat::io::TokioIo;
    use asupersync_tokio_compat::runtime::with_tokio_context_with_config;
    use asupersync_tokio_compat::tower_bridge::{FromTower, IntoTowerSend};
    use asupersync_tokio_compat::{AdapterConfig, AdapterError, CancellationMode};
    use futures_lite::FutureExt;
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::client::conn::http2::SendRequest;
    use hyper::{Request, Response};
    use std::collections::HashSet;
    use std::convert::Infallible;
    use std::future::Future;
    use std::io::Write;
    use std::panic::AssertUnwindSafe;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::thread::ThreadId;
    use std::time::{Duration, Instant};
    use tower::Service;

    const REQUESTS: usize = 100;
    const LIMIT: Duration = Duration::from_secs(30);

    fn row(scenario: &str, step: &str, expected: &str, observed: &str, started: Instant) {
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.223\",\
             \"scenario_id\":\"{scenario}\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
             \"duration_ms\":{}}}",
            started.elapsed().as_millis()
        );
    }

    /// What the server's service saw.
    #[derive(Default)]
    struct Seen {
        inside: AtomicUsize,
        threads: Mutex<HashSet<ThreadId>>,
    }

    /// The asupersync service. It answers only once `together` requests are inside it, so all of
    /// them are under way at the same time, and it notes every thread that polls it.
    async fn answer(
        cx: Cx,
        request: Request<Incoming>,
        seen: Arc<Seen>,
        together: usize,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = request.uri().path().to_owned();
        let body = request.into_body().collect().await;
        let body = body.expect("the request body").to_bytes();
        seen.inside.fetch_add(1, Ordering::AcqRel);
        loop {
            let current = Cx::current().expect("the adapter installs its context");
            assert_eq!(current.region_id(), cx.region_id(), "it is the carried one");
            seen.threads
                .lock()
                .expect("threads")
                .insert(std::thread::current().id());
            if seen.inside.load(Ordering::Acquire) >= together {
                break;
            }
            sleep(wall_now(), Duration::from_millis(1)).await;
        }
        let sum: u64 = body.iter().copied().map(u64::from).sum();
        let text = format!("{path} {} {sum}", body.len());
        Ok(Response::new(Full::new(Bytes::from(text))))
    }

    fn body_of(index: usize) -> Vec<u8> {
        (0..index * 37)
            .map(|at| u8::try_from((at + index) % 251).expect("below 251"))
            .collect()
    }

    fn answer_to(index: usize) -> String {
        let body = body_of(index);
        let sum: u64 = body.iter().copied().map(u64::from).sum();
        format!("/item/{index} {} {sum}", body.len())
    }

    /// Serves one connection with hyper's own HTTP/2 server. `Err` holds the message with which it
    /// stopped, a panic included.
    async fn serve_one(
        listener: TcpListener,
        executor: AsupersyncExecutor,
        seen: Arc<Seen>,
        together: usize,
    ) -> Result<(), String> {
        let (stream, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let cx = Cx::current().expect("a task has a context");
        let adapter = IntoTowerSend::from_fn(cx, move |cx, request: Request<Incoming>| {
            answer(cx, request, Arc::clone(&seen), together)
        });
        let service = hyper::service::service_fn(move |request| adapter.clone().call(request));
        let connection = hyper::server::conn::http2::Builder::new(executor)
            .timer(AsupersyncTimer::new())
            .serve_connection(TokioIo::new(stream), service);
        match AssertUnwindSafe(connection).catch_unwind().await {
            Ok(ended) => ended.map_err(|error| error.to_string()),
            Err(payload) => Err(payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(ToString::to_string))
                .unwrap_or_else(|| "a panic without a message".to_owned())),
        }
    }

    fn wired(handle: &RuntimeHandle) -> AsupersyncExecutor {
        let handle = handle.clone();
        AsupersyncExecutor::with_spawn_fn(move |task| drop(handle.spawn(task)))
    }

    async fn connect(
        address: std::net::SocketAddr,
        handle: &RuntimeHandle,
    ) -> SendRequest<Full<Bytes>> {
        let stream = TcpStream::connect(address).await.expect("connect");
        let (sender, connection) = hyper::client::conn::http2::Builder::new(wired(handle))
            .timer(AsupersyncTimer::new())
            .handshake(TokioIo::new(stream))
            .await
            .expect("the HTTP/2 handshake");
        drop(handle.spawn(async move { drop(connection.await) }));
        sender
    }

    async fn ask(mut sender: SendRequest<Full<Bytes>>, index: usize) -> Result<String, String> {
        let request = Request::post(format!("http://localhost/item/{index}"))
            .body(Full::new(Bytes::from(body_of(index))))
            .expect("a valid request");
        sender.ready().await.map_err(|error| error.to_string())?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| error.to_string())?;
        let body = response.into_body().collect().await;
        let body = body.map_err(|error| error.to_string())?.to_bytes();
        String::from_utf8(body.to_vec()).map_err(|error| error.to_string())
    }

    fn runtime() -> Runtime {
        RuntimeBuilder::multi_thread()
            .worker_threads(4)
            .build()
            .expect("build the runtime")
    }

    #[test]
    fn e2e_compat01_hyper_serves_100_requests_at_once_on_the_wired_executor() {
        let started = Instant::now();
        let runtime = runtime();
        let handle = runtime.handle();
        let seen = Arc::new(Seen::default());
        let correct = runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let serving = serve_one(listener, wired(&handle), Arc::clone(&seen), REQUESTS);
            let server = handle.spawn(serving);
            let sender = connect(address, &handle).await;
            let asked: Vec<_> = (0..REQUESTS)
                .map(|index| handle.spawn(ask(sender.clone(), index)))
                .collect();
            drop(sender);
            let mut correct = 0;
            for (index, answer) in asked.into_iter().enumerate() {
                let answer = timeout(wall_now(), LIMIT, answer).await;
                if answer == Ok(Ok(answer_to(index))) {
                    correct += 1;
                } else {
                    eprintln!("request {index}: {answer:?}");
                }
            }
            // The last sender is gone, so the client closes and the server's task ends.
            let ended = timeout(wall_now(), LIMIT, server).await;
            assert!(ended.is_ok(), "the server ends with its connection");
            correct
        });
        let threads = seen.threads.lock().expect("threads").len();
        let observed = format!("{correct} correct answers");
        row(
            "E2E-COMPAT-01",
            "100 requests at once, wired executor",
            "100 correct answers",
            &observed,
            started,
        );
        let measured = format!("{threads} threads polled the service");
        row(
            "E2E-COMPAT-01",
            "threads",
            "a measurement",
            &measured,
            started,
        );
        assert_eq!(correct, REQUESTS);
        assert!(threads > 1, "{measured}");
    }

    /// One request to a server on `executor`. Gives the answer, if there is one, and the message
    /// with which the server stopped.
    fn ask_a_server_on(executor: AsupersyncExecutor) -> (Option<String>, String) {
        let runtime = runtime();
        let handle = runtime.handle();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let server = handle.spawn(serve_one(listener, executor, Arc::default(), 1));
            let sender = connect(address, &handle).await;
            let limit = Duration::from_secs(5);
            let answer = timeout(wall_now(), limit, ask(sender, 3)).await;
            let ended = timeout(wall_now(), limit, server).await;
            let stopped = match ended {
                Ok(Ok(())) => "it served to the end".to_owned(),
                Ok(Err(message)) => message,
                Err(_) => "it never stopped".to_owned(),
            };
            (answer.ok().and_then(Result::ok), stopped)
        })
    }

    #[test]
    fn e2e_compat01_a_server_on_the_default_executor_stops_and_names_the_remedy() {
        let started = Instant::now();
        let (default_answer, default_stop) = ask_a_server_on(AsupersyncExecutor::default());
        let observed = if default_stop.contains("with_spawn_fn") {
            "stopped, names with_spawn_fn"
        } else {
            "no word of with_spawn_fn"
        };
        row(
            "E2E-COMPAT-01",
            "default executor",
            "stopped, names with_spawn_fn",
            observed,
            started,
        );

        let started = Instant::now();
        let (answer, stopped) = ask_a_server_on(AsupersyncExecutor::noop());
        let observed = answer
            .as_ref()
            .map_or("no answer, no message", |_| "an answer");
        row(
            "E2E-COMPAT-01",
            "control: noop executor",
            "no answer, no message",
            observed,
            started,
        );
        assert_eq!(answer, None, "the control discards every task");
        assert!(!stopped.contains("with_spawn_fn"), "{stopped}");
        assert_eq!(default_answer, None, "nobody ran the request");
        assert!(default_stop.contains("with_spawn_fn"), "{default_stop}");
    }

    /// A write in three steps over 200 ms, by code that knows nothing of the cancellation.
    async fn write_three_lines(path: PathBuf) {
        for (index, line) in ["one\n", "two\n", "three\n"].into_iter().enumerate() {
            if index > 0 {
                let pause = Duration::from_millis(100);
                MultiPollWork::new(1, pause, Arc::default(), Arc::default()).await;
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open the file");
            file.write_all(line.as_bytes()).expect("write a line");
        }
    }

    #[derive(Clone)]
    struct Writer;

    impl Service<PathBuf> for Writer {
        type Response = ();
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<(), Infallible>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, path: PathBuf) -> Self::Future {
            Box::pin(async move {
                write_three_lines(path).await;
                Ok(())
            })
        }
    }

    fn lines(path: &Path) -> usize {
        std::fs::read_to_string(path).map_or(0, |text| text.lines().count())
    }

    /// Writes through one entry point and cancels after the first line. Gives what the caller is
    /// told and what is in the file once a write that went on would be over.
    fn write_and_cancel(through: &str, fallback: Option<Duration>) -> String {
        static RUN: AtomicUsize = AtomicUsize::new(0);
        let run = RUN.fetch_add(1, Ordering::Relaxed);
        let name = format!("bi2462-223-{}-{run}", std::process::id());
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let mut config =
            AdapterConfig::new().with_cancellation_mode(CancellationMode::TimeoutFallback);
        config.fallback_timeout = fallback;

        let cx = Cx::for_testing();
        let canceller = {
            let (cx, path) = (cx.clone(), path.clone());
            std::thread::spawn(move || {
                let started = Instant::now();
                while lines(&path) == 0 && started.elapsed() < LIMIT {
                    std::thread::sleep(Duration::from_millis(1));
                }
                cx.cancel_fast(CancelKind::User);
                lines(&path)
            })
        };
        let told = futures_lite::future::block_on(async {
            if through == "FromTower" {
                let bridge = FromTower::with_config(Writer, config);
                match bridge.call_with_adapter_error(&cx, path.clone()).await {
                    Ok(()) => "completed",
                    Err(AdapterError::Timeout) => "cut by the time limit",
                    Err(AdapterError::Cancelled) => "cancelled",
                    Err(_) => "another error",
                }
            } else {
                let write = || write_three_lines(path.clone());
                match with_tokio_context_with_config(&cx, &config, write).await {
                    Ok(CancelResult::Completed(())) => "completed",
                    Err(AdapterError::Timeout) => "cut by the time limit",
                    Ok(CancelResult::Cancelled) => "cancelled",
                    Ok(_) | Err(_) => "another result",
                }
            }
        });
        let at_cancellation = canceller.join().expect("the canceller");
        assert!(at_cancellation < 3, "cancelled in the middle of the write");
        std::thread::sleep(Duration::from_millis(400));
        let written = if lines(&path) == 3 {
            "the whole file"
        } else {
            "a part of it"
        };
        format!("{told}, {written}")
    }

    #[test]
    fn e2e_compat02_a_cancelled_write_completes_or_its_caller_learns_that_it_was_cut() {
        let cases = [
            (Some(1_000), "1 s", "completed, the whole file"),
            (Some(50), "50 ms", "cut by the time limit, a part of it"),
            (None, "off (control)", "cancelled, a part of it"),
        ];
        let mut wrong = Vec::new();
        for through in ["FromTower", "with_tokio_context_with_config"] {
            for (fallback_ms, name, expected) in cases {
                let started = Instant::now();
                let observed = write_and_cancel(through, fallback_ms.map(Duration::from_millis));
                let step = format!("{through}, fallback {name}");
                row("E2E-COMPAT-02", &step, expected, &observed, started);
                if observed != expected {
                    wrong.push(format!("{step}: {observed}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
