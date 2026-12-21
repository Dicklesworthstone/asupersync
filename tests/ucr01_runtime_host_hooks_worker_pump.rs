//! Focused public-API integration tests for FrankenOS UCR-01
//! (`asupersync-fos-ucr-01-535`): public `RuntimeHostServices`, worker
//! ownership, virtual clock + host completion-ring injection, single-step
//! pumping without an ambient executor, wake counting, cancellation
//! single-completion guarantees, late post-cancel event suppression, and
//! bounded non-blocking shutdown.

#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]
#![allow(missing_docs)]

use asupersync::Cx;
use asupersync::runtime::reactor::{Event, Events, Interest, Reactor, Source, Token};
use asupersync::runtime::{
    BlockingAdmissionPolicy, BrowserHostServices, CallerDrivenHostServices, IoDriverHandle,
    IoRegistration, NativeLocalHost, NativeThreadHostServices, Runtime, RuntimeBuilder,
    RuntimeHostServices, RuntimeHostServicesKind, RuntimePumpError, RuntimePumpOutcome,
    RuntimeWorkerOwnership,
};
use asupersync::time::{TimerDriverHandle, VirtualClock, sleep};
use asupersync::types::Time;
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

const WATCHDOG: Duration = Duration::from_secs(10);

struct RingSource;

#[cfg(unix)]
impl std::os::fd::AsRawFd for RingSource {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        0
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for RingSource {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        0
    }
}

#[derive(Debug, Default)]
struct HostRingInner {
    registrations: HashMap<Token, Interest>,
    pending_events: VecDeque<Event>,
    payloads: HashMap<Token, u64>,
    polls: usize,
    wakes: usize,
    raw_stale_events_emitted: usize,
}

/// Minimal host-owned completion ring implementing only the public `Reactor`
/// trait. Unlike a filtering reactor, `inject_raw_event_even_if_deregistered`
/// intentionally emits a late completion event for a previously cancelled token
/// directly out of `poll()` so tests prove `IoDriver` + `Runtime::pump` ignore
/// late events after cancellation without waking or double-completing.
#[derive(Debug, Default)]
struct HostCompletionRing {
    inner: Mutex<HostRingInner>,
}

impl HostCompletionRing {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn inject_completion(&self, token: Token, payload: u64) {
        let mut inner = self.inner.lock().expect("host ring lock");
        inner.payloads.insert(token, payload);
        inner.pending_events.push_back(Event::readable(token));
    }

    fn inject_raw_event_even_if_deregistered(&self, token: Token) {
        let mut inner = self.inner.lock().expect("host ring lock");
        inner.pending_events.push_back(Event::readable(token));
    }

    fn take_payload(&self, token: Token) -> Option<u64> {
        self.inner
            .lock()
            .expect("host ring lock")
            .payloads
            .remove(&token)
    }

    fn polls(&self) -> usize {
        self.inner.lock().expect("host ring lock").polls
    }

    fn raw_stale_events_emitted(&self) -> usize {
        self.inner
            .lock()
            .expect("host ring lock")
            .raw_stale_events_emitted
    }
}

impl Reactor for HostCompletionRing {
    fn register(&self, _source: &dyn Source, token: Token, interest: Interest) -> io::Result<()> {
        let mut inner = self.inner.lock().expect("host ring lock");
        if inner.registrations.contains_key(&token) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "token already registered",
            ));
        }
        inner.registrations.insert(token, interest);
        Ok(())
    }

    fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
        let mut inner = self.inner.lock().expect("host ring lock");
        let Some(slot) = inner.registrations.get_mut(&token) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "token not registered",
            ));
        };
        *slot = interest;
        Ok(())
    }

    fn deregister(&self, token: Token) -> io::Result<()> {
        let mut inner = self.inner.lock().expect("host ring lock");
        if inner.registrations.remove(&token).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "token not registered",
            ));
        }
        inner.payloads.remove(&token);
        Ok(())
    }

    fn poll(&self, events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
        events.clear();
        let mut inner = self.inner.lock().expect("host ring lock");
        inner.polls += 1;
        let mut count = 0;
        while let Some(ev) = inner.pending_events.pop_front() {
            if !inner.registrations.contains_key(&ev.token) {
                inner.raw_stale_events_emitted += 1;
            }
            events.push(ev);
            count += 1;
        }
        Ok(count)
    }

    fn wake(&self) -> io::Result<()> {
        self.inner.lock().expect("host ring lock").wakes += 1;
        Ok(())
    }

    fn registration_count(&self) -> usize {
        self.inner
            .lock()
            .expect("host ring lock")
            .registrations
            .len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalCompletion {
    Delivered(u64),
    Cancelled,
}

fn completed<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected completed task before reading output"),
    }
}

fn pump_host_until(host: &NativeLocalHost<'_>, max_turns: usize, mut done: impl FnMut() -> bool) {
    for _ in 0..max_turns {
        if done() {
            return;
        }
        let report = host.pump(8).expect("bounded host turn succeeds");
        assert!(report.steps <= 8);
    }
    assert!(done(), "condition did not hold within bounded host turns");
}

#[test]
fn host_services_public_seam_ownership_and_fail_closed_validation() {
    let caller_services: Arc<dyn RuntimeHostServices> = Arc::new(CallerDrivenHostServices::new());
    assert_eq!(
        caller_services.kind(),
        RuntimeHostServicesKind::NativeCallerDriven
    );
    assert_eq!(
        caller_services.worker_ownership(),
        RuntimeWorkerOwnership::HostCallerDriven
    );
    assert!(!caller_services.starts_background_worker_threads());
    assert!(caller_services.supports_native_pump());
    assert!(caller_services.browser_pump().is_none());

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .host_services(Arc::clone(&caller_services))
        .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
        .build()
        .expect("build caller-driven runtime via public host_services seam");
    assert_eq!(
        runtime.host_services_kind(),
        RuntimeHostServicesKind::NativeCallerDriven
    );
    assert_eq!(
        runtime.worker_ownership(),
        RuntimeWorkerOwnership::HostCallerDriven
    );
    let idle = runtime
        .pump_step()
        .expect("idle pump_step on caller-driven");
    assert_eq!(idle.outcome(), RuntimePumpOutcome::Idle);
    assert!(idle.is_idle());
    assert!(!idle.made_progress());

    // Fail-closed validation when CallerDrivenHostServices is misconfigured.
    for (label, builder) in [
        (
            "worker_threads",
            RuntimeBuilder::new()
                .worker_threads(2)
                .host_services(Arc::clone(&caller_services)),
        ),
        (
            "background_io_driver",
            RuntimeBuilder::new()
                .worker_threads(1)
                .host_services(Arc::clone(&caller_services))
                .background_io_driver(true),
        ),
        (
            "on_thread_start",
            RuntimeBuilder::new()
                .worker_threads(1)
                .host_services(Arc::clone(&caller_services))
                .on_thread_start(|| {}),
        ),
    ] {
        assert!(
            builder.build().is_err(),
            "{label} must fail closed with CallerDrivenHostServices"
        );
    }

    // NativeThreadHostServices owns worker threads and refuses native pump.
    let native_services: Arc<dyn RuntimeHostServices> = Arc::new(NativeThreadHostServices::new());
    assert_eq!(
        native_services.worker_ownership(),
        RuntimeWorkerOwnership::RuntimeManagedThreads
    );
    assert!(native_services.starts_background_worker_threads());
    assert!(!native_services.supports_native_pump());
    let native_rt = RuntimeBuilder::new()
        .worker_threads(1)
        .host_services(native_services)
        .build()
        .expect("build native-thread runtime via public host_services seam");
    assert_eq!(
        native_rt.worker_ownership(),
        RuntimeWorkerOwnership::RuntimeManagedThreads
    );
    assert_eq!(
        native_rt.pump_step(),
        Err(RuntimePumpError::UnsupportedTopology)
    );

    // BrowserHostServices owns a single worker through BrowserWorkerPump.
    let browser_services: Arc<dyn RuntimeHostServices> =
        Arc::new(BrowserHostServices::with_burst_limit(8));
    assert_eq!(
        browser_services.worker_ownership(),
        RuntimeWorkerOwnership::BrowserMicrotaskPump
    );
    assert!(!browser_services.starts_background_worker_threads());
    assert!(!browser_services.supports_native_pump());
    assert!(browser_services.browser_pump().is_some());
    let browser_rt = RuntimeBuilder::new()
        .worker_threads(1)
        .host_services(browser_services)
        .build()
        .expect("build browser-pump runtime via public host_services seam");
    assert_eq!(
        browser_rt.worker_ownership(),
        RuntimeWorkerOwnership::BrowserMicrotaskPump
    );
    assert!(browser_rt.browser_pump().is_some());
    assert_eq!(
        browser_rt.pump_step(),
        Err(RuntimePumpError::UnsupportedTopology)
    );
}

#[test]
fn single_pump_with_injected_clock_and_pending_completion_requires_no_ambient_executor() {
    assert!(
        Runtime::current_handle().is_none(),
        "no ambient runtime handle may exist before host driving"
    );

    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let ring = HostCompletionRing::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&ring) as Arc<dyn Reactor>);

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .host_services(Arc::new(CallerDrivenHostServices::new()))
        .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
        .with_timer_driver(timers.clone())
        .with_io_driver(io_driver.clone())
        .build()
        .expect("build caller-driven runtime with injected clock and ring");
    let host = runtime.native_host().expect("bind native local host");

    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_counter = Arc::clone(&wake_count);
    runtime
        .set_wake_notifier(Arc::new(move || {
            wake_counter.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install wake notifier");

    // Initial idle step with zero work.
    let initial = host.pump(8).expect("initial idle turn");
    assert_eq!(initial.outcome(), RuntimePumpOutcome::Idle);
    assert!(initial.is_idle());

    // Spawn a local task that registers a completion slot on the host ring and
    // awaits its completion without touching any OS thread or ambient executor.
    let registered_token = Arc::new(Mutex::new(None::<Token>));
    let completions = Arc::new(Mutex::new(Vec::<TerminalCompletion>::new()));
    let observed_now = Arc::new(Mutex::new(None::<Time>));
    let task_token = Arc::clone(&registered_token);
    let task_completions = Arc::clone(&completions);
    let task_now = Arc::clone(&observed_now);
    let task_ring = Arc::clone(&ring);
    let task_io = io_driver.clone();

    let task = host
        .try_spawn_local(async move {
            let cx = Cx::current().expect("host turn installs task Cx");
            *task_now.lock().expect("clock slot") = Some(cx.now());
            let mut reg: Option<IoRegistration> = None;
            let outcome = poll_fn(|poll_cx| {
                if cx.is_cancel_requested() {
                    reg.take();
                    return Poll::Ready(TerminalCompletion::Cancelled);
                }
                let current_token = match reg.as_ref() {
                    Some(existing) => existing.token(),
                    None => {
                        let created = task_io
                            .register(&RingSource, Interest::READABLE, poll_cx.waker().clone())
                            .expect("register ring source");
                        let tok = created.token();
                        *task_token.lock().expect("token slot") = Some(tok);
                        reg = Some(created);
                        tok
                    }
                };
                if let Some(payload) = task_ring.take_payload(current_token) {
                    reg.take();
                    Poll::Ready(TerminalCompletion::Delivered(payload))
                } else {
                    if let Some(existing) = reg.as_mut() {
                        let _ = existing.rearm(Interest::READABLE, poll_cx.waker());
                    }
                    Poll::Pending
                }
            })
            .await;
            task_completions
                .lock()
                .expect("completion log")
                .push(outcome);
            outcome
        })
        .expect("spawn local ring waiter");

    // Step until task registers on the host ring and parks.
    pump_host_until(&host, 16, || {
        registered_token.lock().expect("token slot").is_some()
    });
    let token = registered_token
        .lock()
        .expect("token slot")
        .expect("task registered token");
    assert_eq!(
        *observed_now.lock().expect("clock slot"),
        Some(Time::from_secs(100))
    );
    assert!(!task.is_finished());
    assert!(completions.lock().expect("completion log").is_empty());

    // Advance virtual time with NO ready work and step: must stay idle with 0
    // spurious wakes and exact virtual time advancement.
    let wakes_before_idle = wake_count.load(Ordering::SeqCst);
    clock.advance(25_000_000);
    assert_eq!(timers.now(), Time::from_nanos(100_025_000_000));
    let idle_after_advance = host.pump(8).expect("idle turn after virtual advance");
    assert_eq!(idle_after_advance.outcome(), RuntimePumpOutcome::Idle);
    assert_eq!(wake_count.load(Ordering::SeqCst), wakes_before_idle);
    assert!(!task.is_finished());

    // Inject ONE pending completion and drive the pump ONCE (`pump_step`).
    let wakes_before_inject = wake_count.load(Ordering::SeqCst);
    let polls_before_inject = ring.polls();
    ring.inject_completion(token, 0xCAFE_BEEF);
    let step_report = host
        .pump_step()
        .expect("single pump_step delivers pending completion");
    assert_eq!(
        step_report.outcome(),
        RuntimePumpOutcome::BudgetExhausted { steps: 1 }
    );
    assert!(step_report.made_progress());
    assert_eq!(ring.polls(), polls_before_inject + 1);
    assert!(
        wake_count.load(Ordering::SeqCst) > wakes_before_inject,
        "completion delivery must wake the host notifier"
    );
    assert!(
        task.is_finished(),
        "single pump step must complete the woken task"
    );
    assert_eq!(
        completed(task).expect("join completed ring task"),
        TerminalCompletion::Delivered(0xCAFE_BEEF)
    );
    assert_eq!(
        completions.lock().expect("completion log").as_slice(),
        &[TerminalCompletion::Delivered(0xCAFE_BEEF)]
    );
    assert!(
        Runtime::current_handle().is_none(),
        "ambient executor handle must remain absent after host step returns"
    );

    // Structured non-blocking shutdown.
    host.request_root_drain().expect("request root drain");
    pump_host_until(&host, 32, || host.root_drain_progress().is_quiescent());
    runtime.clear_wake_notifier().expect("clear wake notifier");
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn cancellation_emits_single_terminal_completion_and_ignores_late_event() {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(50)));
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let ring = HostCompletionRing::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&ring) as Arc<dyn Reactor>);

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .host_services(Arc::new(CallerDrivenHostServices::new()))
        .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
        .with_timer_driver(timers)
        .with_io_driver(io_driver.clone())
        .build()
        .expect("build caller-driven runtime");
    let host = runtime.native_host().expect("bind native local host");

    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_counter = Arc::clone(&wake_count);
    runtime
        .set_wake_notifier(Arc::new(move || {
            wake_counter.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install wake notifier");

    // Hold one active unrelated registration on the host completion ring so
    // `poll_busy_io()` actually invokes `ring.poll()` after `task` cancels,
    // ensuring the late raw event for `token` is genuinely emitted by the ring
    // and discarded by `IoDriver` + `Runtime::pump`.
    let keepalive_reg = io_driver
        .register(&RingSource, Interest::READABLE, Waker::noop().clone())
        .expect("register unrelated keepalive ring source");

    let registered_token = Arc::new(Mutex::new(None::<Token>));
    let completions = Arc::new(Mutex::new(Vec::<TerminalCompletion>::new()));
    let task_token = Arc::clone(&registered_token);
    let task_completions = Arc::clone(&completions);
    let task_ring = Arc::clone(&ring);
    let task_io = io_driver;

    // A second task waiting on a future virtual timer ensures time advance
    // without reaching deadline produces no ready work.
    let timer_done = Arc::new(AtomicUsize::new(0));
    let timer_flag = Arc::clone(&timer_done);
    let timer_task = host
        .try_spawn_local(async move {
            let cx = Cx::current().expect("timer task Cx");
            sleep(cx.now(), Duration::from_secs(10)).await;
            if cx.checkpoint().is_ok() {
                timer_flag.fetch_add(1, Ordering::SeqCst);
            }
        })
        .expect("spawn timer task");

    let spawner = host
        .try_spawn_local(async move {
            let parent_cx = Cx::current().expect("spawner Cx");
            parent_cx
                .spawn(move |cx| async move {
                    let mut reg: Option<IoRegistration> = None;
                    let outcome = poll_fn(|poll_cx| {
                        if cx.is_cancel_requested() {
                            reg.take();
                            return Poll::Ready(TerminalCompletion::Cancelled);
                        }
                        let current_token = match reg.as_ref() {
                            Some(existing) => existing.token(),
                            None => {
                                let created = task_io
                                    .register(
                                        &RingSource,
                                        Interest::READABLE,
                                        poll_cx.waker().clone(),
                                    )
                                    .expect("register ring source");
                                let tok = created.token();
                                *task_token.lock().expect("token slot") = Some(tok);
                                reg = Some(created);
                                tok
                            }
                        };
                        if let Some(payload) = task_ring.take_payload(current_token) {
                            reg.take();
                            Poll::Ready(TerminalCompletion::Delivered(payload))
                        } else {
                            if let Some(existing) = reg.as_mut() {
                                let _ = existing.rearm(Interest::READABLE, poll_cx.waker());
                            }
                            Poll::Pending
                        }
                    })
                    .await;
                    task_completions
                        .lock()
                        .expect("completion log")
                        .push(outcome);
                    outcome
                })
                .expect("spawn cancellable child task")
        })
        .expect("spawn child launcher");

    pump_host_until(&host, 32, || spawner.is_finished());
    let task = completed(spawner).expect("retrieve child TaskHandle");

    pump_host_until(&host, 32, || {
        registered_token.lock().expect("token slot").is_some()
    });
    // Drain to idle before advancing virtual time.
    pump_host_until(&host, 16, || host.pump(8).expect("drain").is_idle());
    let token = registered_token
        .lock()
        .expect("token slot")
        .expect("token registered");
    assert_eq!(ring.registration_count(), 2);

    // Advance virtual time by 2s (before 10s timer): still zero ready work.
    clock.advance(2_000_000_000);
    let idle = host.pump(8).expect("idle before timer deadline");
    assert_eq!(idle.outcome(), RuntimePumpOutcome::Idle);
    assert_eq!(timer_done.load(Ordering::SeqCst), 0);

    // Cancel the parked I/O task and drive bounded turns to completion.
    task.abort();
    pump_host_until(&host, 16, || task.is_finished());
    assert_eq!(
        completions.lock().expect("completion log").as_slice(),
        &[TerminalCompletion::Cancelled]
    );
    assert_eq!(
        ring.registration_count(),
        1,
        "cancellation must deregister the cancelled ring token while keeping unrelated registrations intact"
    );

    // A second abort after terminal completion cannot emit a second completion.
    task.abort();
    let post_double_abort = host.pump(8).expect("pump after repeated abort");
    assert_eq!(post_double_abort.outcome(), RuntimePumpOutcome::Idle);
    assert_eq!(completions.lock().expect("completion log").len(), 1);

    // Inject a LATE raw completion event for the already-cancelled token even
    // after deregistration: the host ring emits the raw event during poll(),
    // and IoDriver + Runtime::pump must ignore it with 0 wakes and 0 extra completions.
    let wakes_before_late = wake_count.load(Ordering::SeqCst);
    ring.inject_raw_event_even_if_deregistered(token);
    let late_turn = host.pump(8).expect("pump with late post-cancel event");
    assert_eq!(late_turn.outcome(), RuntimePumpOutcome::Idle);
    assert_eq!(
        ring.raw_stale_events_emitted(),
        1,
        "test must actually exercise a late raw event emitted after deregistration"
    );
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        wakes_before_late,
        "late event after cancellation must not wake any task or host notifier"
    );
    assert_eq!(
        completions.lock().expect("completion log").as_slice(),
        &[TerminalCompletion::Cancelled],
        "late event after cancellation must never emit a second completion"
    );

    // Drop the unrelated keepalive registration and drain cleanly.
    drop(keepalive_reg);
    assert_eq!(ring.registration_count(), 0);
    host.request_root_drain().expect("request root drain");
    pump_host_until(&host, 32, || host.root_drain_progress().is_quiescent());
    assert!(timer_task.is_finished());
    assert_eq!(timer_done.load(Ordering::SeqCst), 0);
    runtime.clear_wake_notifier().expect("detach notifier");
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn simultaneous_cancel_and_pending_completion_emits_at_most_one_completion() {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(1)));
    let timers = TimerDriverHandle::with_virtual_clock(clock);
    let ring = HostCompletionRing::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&ring) as Arc<dyn Reactor>);

    let runtime = RuntimeBuilder::caller_driven()
        .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
        .with_timer_driver(timers)
        .with_io_driver(io_driver.clone())
        .build()
        .expect("build caller-driven runtime");
    let host = runtime.native_host().expect("bind native local host");

    let registered_token = Arc::new(Mutex::new(None::<Token>));
    let completions = Arc::new(Mutex::new(Vec::<TerminalCompletion>::new()));
    let task_token = Arc::clone(&registered_token);
    let task_completions = Arc::clone(&completions);
    let task_ring = Arc::clone(&ring);

    let spawner = host
        .try_spawn_local(async move {
            let parent_cx = Cx::current().expect("race spawner Cx");
            parent_cx
                .spawn(move |cx| async move {
                    let mut reg: Option<IoRegistration> = None;
                    let outcome = poll_fn(|poll_cx| {
                        if cx.is_cancel_requested() {
                            reg.take();
                            return Poll::Ready(TerminalCompletion::Cancelled);
                        }
                        let current_token = match reg.as_ref() {
                            Some(existing) => existing.token(),
                            None => {
                                let created = io_driver
                                    .register(
                                        &RingSource,
                                        Interest::READABLE,
                                        poll_cx.waker().clone(),
                                    )
                                    .expect("register ring source");
                                let tok = created.token();
                                *task_token.lock().expect("token slot") = Some(tok);
                                reg = Some(created);
                                tok
                            }
                        };
                        if let Some(payload) = task_ring.take_payload(current_token) {
                            reg.take();
                            Poll::Ready(TerminalCompletion::Delivered(payload))
                        } else {
                            if let Some(existing) = reg.as_mut() {
                                let _ = existing.rearm(Interest::READABLE, poll_cx.waker());
                            }
                            Poll::Pending
                        }
                    })
                    .await;
                    task_completions
                        .lock()
                        .expect("completion log")
                        .push(outcome);
                    outcome
                })
                .expect("spawn race child task")
        })
        .expect("spawn race launcher");

    pump_host_until(&host, 32, || spawner.is_finished());
    let task = completed(spawner).expect("retrieve race child TaskHandle");

    pump_host_until(&host, 32, || {
        registered_token.lock().expect("token slot").is_some()
    });
    let token = registered_token
        .lock()
        .expect("token slot")
        .expect("token registered");

    // Race both completion delivery AND cancellation before the next turn.
    ring.inject_completion(token, 777);
    task.abort();
    pump_host_until(&host, 32, || task.is_finished());

    let log = completions.lock().expect("completion log").clone();
    assert_eq!(
        log.len(),
        1,
        "racing cancellation and completion must emit exactly one terminal outcome"
    );
    assert_eq!(log[0], TerminalCompletion::Cancelled);

    // Extra turns cannot produce a second completion.
    let after = host.pump(8).expect("post-race idle turn");
    assert_eq!(after.outcome(), RuntimePumpOutcome::Idle);
    assert_eq!(completions.lock().expect("completion log").len(), 1);

    host.request_root_drain().expect("request root drain");
    pump_host_until(&host, 32, || host.root_drain_progress().is_quiescent());
    assert!(runtime.shutdown_timeout(WATCHDOG));
}
