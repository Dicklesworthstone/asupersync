//! Downstream consumer exercising `asupersync` with
//! `default-features = false, features = ["host-supplied-runtime"]`.
//!
//! Verifies:
//! 1. Omitting any required host-supplied service (clock, I/O, wake/parking
//!    notifier) or requesting any runtime-managed OS thread service returns a
//!    typed `HostSuppliedServiceError` with no silent fallback.
//! 2. Driving virtual timers, readiness I/O (`Reactor` + `IoDriverHandle`),
//!    completion I/O (`HostCompletionReactor`), structured cancellation with
//!    obligations, and explicit shutdown completes cleanly with zero ambient OS
//!    threads (`/proc/self/status` `Threads: 1` throughout on Linux) and zero
//!    outstanding operations at teardown.

use asupersync::channel::mpsc;
use asupersync::runtime::reactor::{
    CompletionOp, CompletionOutcome, CompletionReactor, Event, Events, HostCompletionReactor,
    Interest, Reactor, Source, Token,
};
use asupersync::runtime::{
    BlockingAdmissionPolicy, HostSuppliedServiceKind, IoDriverHandle, NativeThreadHostServices,
    RootDrainOutcome, RuntimeBuilder,
};
use asupersync::time::{TimerDriverHandle, VirtualClock, sleep};
use asupersync::{CancelKind, CancelReason, Cx, Time};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(unix)]
struct SyntheticHostSource(std::os::unix::io::RawFd);

#[cfg(unix)]
impl std::os::unix::io::AsRawFd for SyntheticHostSource {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.0
    }
}

#[cfg(windows)]
struct SyntheticHostSource(std::os::windows::io::RawSocket);

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for SyntheticHostSource {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        self.0
    }
}

#[cfg(not(any(unix, windows)))]
struct SyntheticHostSource(i32);

/// Pure safe embedder-supplied readiness reactor (zero OS syscalls, zero threads).
#[derive(Default)]
struct EmbedderReactor {
    inner: Mutex<EmbedderReactorState>,
    wake_calls: AtomicUsize,
}

#[derive(Default)]
struct EmbedderReactorState {
    registered: HashMap<Token, Interest>,
    ready: VecDeque<Event>,
}

impl EmbedderReactor {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn registered_tokens(&self) -> Vec<Token> {
        let mut tokens: Vec<Token> = self
            .inner
            .lock()
            .unwrap()
            .registered
            .keys()
            .copied()
            .collect();
        tokens.sort();
        tokens
    }

    fn inject_event(&self, event: Event) {
        self.inner.lock().unwrap().ready.push_back(event);
    }

    fn wake_count(&self) -> usize {
        self.wake_calls.load(Ordering::Acquire)
    }
}

impl Reactor for EmbedderReactor {
    fn register(&self, _source: &dyn Source, token: Token, interest: Interest) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.registered.contains_key(&token) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "token already registered",
            ));
        }
        inner.registered.insert(token, interest);
        Ok(())
    }

    fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner
            .registered
            .get_mut(&token)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "token not registered"))?;
        *entry = interest;
        Ok(())
    }

    fn deregister(&self, token: Token) -> io::Result<()> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .registered
            .remove(&token)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "token not registered"))?;
        Ok(())
    }

    fn poll(&self, events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
        events.clear();
        let mut inner = self.inner.lock().unwrap();
        let mut count = 0usize;
        while let Some(ev) = inner.ready.pop_front() {
            if inner.registered.contains_key(&ev.token) {
                events.push(ev);
                count += 1;
            }
        }
        Ok(count)
    }

    fn wake(&self) -> io::Result<()> {
        self.wake_calls.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn registration_count(&self) -> usize {
        self.inner.lock().unwrap().registered.len()
    }
}

/// Future that registers a synthetic source on the embedder-supplied `IoDriverHandle`
/// and resolves once the embedder delivers readiness.
struct HostIoWait {
    io_driver: IoDriverHandle,
    source_fd: i32,
    reg: Option<asupersync::runtime::IoRegistration>,
    armed: Arc<AtomicBool>,
}

impl Future for HostIoWait {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.reg.is_some() && self.armed.swap(false, Ordering::AcqRel) {
            return Poll::Ready(Ok(()));
        }
        #[cfg(unix)]
        let source = SyntheticHostSource(self.source_fd);
        #[cfg(windows)]
        let source = SyntheticHostSource(self.source_fd as std::os::windows::io::RawSocket);
        #[cfg(not(any(unix, windows)))]
        let source = SyntheticHostSource(self.source_fd);
        let reg = match self
            .io_driver
            .register(&source, Interest::READABLE, cx.waker().clone())
        {
            Ok(reg) => reg,
            Err(err) => return Poll::Ready(Err(err)),
        };
        self.reg = Some(reg);
        self.armed.store(true, Ordering::Release);
        Poll::Pending
    }
}

#[cfg(target_os = "linux")]
fn current_process_thread_count() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<usize>().ok();
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn current_process_thread_count() -> Option<usize> {
    None
}

fn verify_negative_omitted_and_forbidden_services() {
    let clock = Arc::new(VirtualClock::new());
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let reactor = EmbedderReactor::new();
    let wake_notifier: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});

    // 1. Remove clock -> typed Clock failure (no silent WallClock fallback).
    let err = RuntimeBuilder::host_supplied()
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("omitting clock must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::Clock);

    // 2. Remove I/O -> typed Io failure (no silent Epoll/OS reactor fallback).
    let err = RuntimeBuilder::host_supplied()
        .with_timer_driver(timers.clone())
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("omitting I/O must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::Io);

    // 3. Remove wake/parking hook -> typed WakeNotifier failure.
    let err = RuntimeBuilder::host_supplied()
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .build_host_supplied()
        .err()
        .expect("omitting wake notifier must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::WakeNotifier);

    // 4. Request worker_threads(2) -> typed WorkerThreads refusal.
    let err = RuntimeBuilder::host_supplied()
        .worker_threads(2)
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("worker_threads > 1 must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::WorkerThreads);

    // 5. Request blocking pool -> typed BlockingPool refusal.
    let err = RuntimeBuilder::host_supplied()
        .blocking_threads(1, 2)
        .blocking_admission_policy(BlockingAdmissionPolicy::Unbounded)
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("blocking pool must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::BlockingPool);

    // 6. Request background_io_driver -> typed BackgroundIoDriver refusal.
    let err = RuntimeBuilder::host_supplied()
        .background_io_driver(true)
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("background_io_driver must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::BackgroundIoDriver);

    // 7. Request deadline monitor -> typed DeadlineMonitor refusal.
    let err = RuntimeBuilder::host_supplied()
        .deadline_monitoring(|m| m.enabled(true))
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("deadline monitor must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::DeadlineMonitor);

    // 8. Request resource sampling -> typed ResourceSampling refusal.
    let err = RuntimeBuilder::host_supplied()
        .resource_sampling(Duration::from_millis(200))
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("resource sampling must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::ResourceSampling);

    // 9. Request NativeThreadHostServices -> typed HostServices refusal.
    let err = RuntimeBuilder::host_supplied()
        .host_services(Arc::new(NativeThreadHostServices::new()))
        .with_timer_driver(timers.clone())
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build_host_supplied()
        .err()
        .expect("NativeThreadHostServices must fail closed");
    assert_eq!(err.service, HostSuppliedServiceKind::HostServices);

    // 10. Ordinary `RuntimeBuilder::host_supplied().build()` also refuses omitted services.
    let err = RuntimeBuilder::host_supplied()
        .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
        .with_wake_notifier(Arc::clone(&wake_notifier))
        .build()
        .err()
        .expect("host_supplied().build() must not silently fall back");
    assert!(
        err.to_string().contains("Clock"),
        "expected Clock diagnostic in error: {err}"
    );
}

fn main() {
    if let Some(t) = current_process_thread_count() {
        assert_eq!(t, 1, "expected 1 OS thread at start, got {t}");
    }

    verify_negative_omitted_and_forbidden_services();

    let clock = Arc::new(VirtualClock::new());
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let reactor = EmbedderReactor::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&reactor) as Arc<dyn Reactor>);
    let completion = HostCompletionReactor::new(8).expect("host completion reactor");
    let wake_notifies = Arc::new(AtomicUsize::new(0));
    let wake_cb: Arc<dyn Fn() + Send + Sync> = {
        let count = Arc::clone(&wake_notifies);
        Arc::new(move || {
            count.fetch_add(1, Ordering::AcqRel);
        })
    };
    completion.attach_pump_waker(Arc::clone(&wake_cb));

    let runtime = RuntimeBuilder::host_supplied()
        .with_timer_driver(timers.clone())
        .with_io_driver(io_driver.clone())
        .with_wake_notifier(Arc::clone(&wake_cb))
        .build_host_supplied()
        .expect("build host-supplied runtime");

    if let Some(t) = current_process_thread_count() {
        assert_eq!(t, 1, "runtime build must not spawn OS threads, got {t}");
    }

    let order: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let (tx, mut rx) = mpsc::channel::<&'static str>(4);

    // Task 1: virtual-clock timer task.
    let order_t = Arc::clone(&order);
    let timer_handle = runtime
        .handle()
        .try_spawn(async move {
            let now = Cx::current()
                .and_then(|cx| cx.timer_driver())
                .map_or(Time::ZERO, |d| d.now());
            sleep(now, Duration::from_millis(50)).await;
            order_t.lock().unwrap().push("timer_done");
            101_u32
        })
        .expect("spawn timer task");

    // Task 2: supplied readiness I/O task.
    let order_io = Arc::clone(&order);
    let task_io_driver = io_driver.clone();
    let io_handle = runtime
        .handle()
        .try_spawn(async move {
            HostIoWait {
                io_driver: task_io_driver,
                source_fd: 42,
                reg: None,
                armed: Arc::new(AtomicBool::new(false)),
            }
            .await
            .expect("supplied I/O readiness");
            order_io.lock().unwrap().push("io_done");
            202_u32
        })
        .expect("spawn I/O task");

    // Task 3: cancellable structured task holding a two-phase mpsc permit obligation.
    let order_c = Arc::clone(&order);
    let cancel_ready = Arc::new(AtomicBool::new(false));
    let cancel_ready_task = Arc::clone(&cancel_ready);
    let mut cancel_handle = runtime.block_on(async move {
        let cx = Cx::current().expect("block_on installs root Cx");
        cx.spawn(move |child_cx| async move {
            let permit = tx
                .reserve(&child_cx)
                .await
                .expect("reserve obligation permit");
            cancel_ready_task.store(true, Ordering::Release);
            loop {
                if child_cx.checkpoint().is_err() {
                    permit.abort();
                    order_c.lock().unwrap().push("cancel_drained");
                    return 303_u32;
                }
                asupersync::runtime::yield_now().await;
            }
        })
        .expect("spawn structured cancellable task")
    });

    // Submit a host completion op alongside readiness I/O.
    let op_id = completion
        .submit(CompletionOp::EventWait {
            fd: 77,
            interest: Interest::READABLE,
        })
        .expect("submit host completion op");
    assert_eq!(completion.pending_submissions().len(), 1);

    // Initial pump: registers timer, registers I/O source, and reserves obligation.
    let _ = runtime.pump(64).expect("initial pump");
    assert!(cancel_ready.load(Ordering::Acquire), "obligation reserved");
    let tokens = reactor.registered_tokens();
    assert_eq!(tokens.len(), 1, "expected 1 supplied reactor registration");

    // Step 1: advance virtual clock and fire timer.
    clock.advance(50_000_000);
    let fired = timers.process_timers();
    assert_eq!(fired, 1, "expected exactly 1 virtual timer firing");
    let _ = runtime.pump(64).expect("pump after timer");

    // Step 2: inject supplied readiness event + complete host completion op.
    reactor.inject_event(Event::readable(tokens[0]));
    let io_woken = io_driver
        .turn_with(Some(Duration::ZERO), |_, _| {})
        .expect("io turn");
    assert_eq!(io_woken, 1, "expected 1 supplied I/O wakeup");
    assert!(completion.complete_host_op(
        op_id,
        CompletionOutcome::Completed {
            bytes_transferred: 0
        },
        None
    ));
    let mut comp_events = Vec::new();
    let reaped = completion
        .reap(&mut comp_events, 8, Some(Duration::ZERO))
        .expect("reap completion");
    assert_eq!(reaped, 1);
    assert_eq!(comp_events[0].id, op_id);
    let _ = runtime.pump(64).expect("pump after I/O");

    // Step 3: cancel task 3 and pump until its obligation aborts cleanly.
    cancel_handle.abort_with_reason(CancelReason::new(CancelKind::User));
    let _ = runtime.pump(64).expect("pump after cancel");

    // Join all three tasks via caller-driven `block_on`.
    let (v1, v2, v3) = runtime.block_on(async move {
        let cx = Cx::current().expect("root Cx");
        let a = timer_handle.await;
        let b = io_handle.await;
        let c = cancel_handle
            .join(&cx)
            .await
            .expect("cancelled task cleaned up");
        (a, b, c)
    });
    assert_eq!((v1, v2, v3), (101, 202, 303));
    assert!(
        rx.try_recv().is_err(),
        "aborted permit must emit no message"
    );

    if let Some(t) = current_process_thread_count() {
        assert_eq!(t, 1, "pumping must keep process at 1 OS thread, got {t}");
    }

    // Verify deterministic observable order & clean shutdown.
    let observed = order.lock().unwrap().clone();
    assert_eq!(observed, vec!["timer_done", "io_done", "cancel_drained"]);
    assert!(
        wake_notifies.load(Ordering::Acquire) > 0,
        "embedder wake notifier must have been signalled"
    );

    let comp_shutdown = completion.shutdown().expect("completion shutdown");
    assert_eq!(comp_shutdown.outstanding_operations, 0);
    assert_eq!(comp_shutdown.outstanding_buffers, 0);
    assert_eq!(reactor.registration_count(), 0);

    let drain = runtime.shutdown_drained(Duration::from_secs(1));
    assert_eq!(drain.outcome, RootDrainOutcome::Quiescent);
    assert_eq!(drain.live_tasks, 0);
    assert_eq!(drain.pending_obligations, 0);

    if let Some(t) = current_process_thread_count() {
        assert_eq!(t, 1, "shutdown must leave process at 1 OS thread, got {t}");
    }

    println!(
        "HOST_SUPPLIED_OK threads={} wakes={} reactor_wakes={} order={:?} outstanding_io=0 live_tasks={} pending_obligations={}",
        current_process_thread_count().unwrap_or(1),
        wake_notifies.load(Ordering::Acquire),
        reactor.wake_count(),
        observed,
        drain.live_tasks,
        drain.pending_obligations
    );
}
