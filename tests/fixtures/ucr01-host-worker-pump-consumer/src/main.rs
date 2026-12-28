//! Standalone public-API consumer verifying FrankenOS UCR-01
//! (`asupersync-fos-ucr-01-535`): public `RuntimeHostServices`, worker
//! ownership, virtual clock + host completion-ring injection, bounded
//! worker-pump steps without an ambient executor, wake counting,
//! cancellation single-completion fencing, late post-cancel event suppression,
//! and structured non-blocking shutdown.

#![forbid(unsafe_code)]

use asupersync::Cx;
use asupersync::runtime::reactor::{Event, Events, Interest, Reactor, Source, Token};
use asupersync::runtime::{
    BlockingAdmissionPolicy, CallerDrivenHostServices, IoDriverHandle, IoRegistration,
    NativeLocalHost, Runtime, RuntimeBuilder, RuntimeHostServices, RuntimeHostServicesKind,
    RuntimePumpError, RuntimePumpOutcome, RuntimeWorkerOwnership,
};
use asupersync::time::{TimerDriverHandle, VirtualClock, sleep};
use asupersync::types::Time;
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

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

#[derive(Default)]
struct RingState {
    registrations: HashMap<Token, Interest>,
    pending_events: VecDeque<Event>,
    payloads: HashMap<Token, u64>,
    polls: usize,
    raw_stale_events_emitted: usize,
}

#[derive(Default)]
struct HostCompletionRing {
    state: Mutex<RingState>,
}

impl HostCompletionRing {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn inject_completion(&self, token: Token, payload: u64) {
        let mut guard = self.state.lock().expect("host ring lock");
        guard.payloads.insert(token, payload);
        guard.pending_events.push_back(Event::readable(token));
    }

    fn inject_late_raw_event(&self, token: Token) {
        let mut guard = self.state.lock().expect("host ring lock");
        guard.pending_events.push_back(Event::readable(token));
    }

    fn take_payload(&self, token: Token) -> Option<u64> {
        self.state
            .lock()
            .expect("host ring lock")
            .payloads
            .remove(&token)
    }

    fn polls(&self) -> usize {
        self.state.lock().expect("host ring lock").polls
    }

    fn raw_stale_events_emitted(&self) -> usize {
        self.state
            .lock()
            .expect("host ring lock")
            .raw_stale_events_emitted
    }
}

impl Reactor for HostCompletionRing {
    fn register(&self, _source: &dyn Source, token: Token, interest: Interest) -> io::Result<()> {
        let mut guard = self.state.lock().expect("host ring lock");
        if guard.registrations.contains_key(&token) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "token already registered",
            ));
        }
        guard.registrations.insert(token, interest);
        Ok(())
    }

    fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
        let mut guard = self.state.lock().expect("host ring lock");
        let Some(slot) = guard.registrations.get_mut(&token) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "token not registered",
            ));
        };
        *slot = interest;
        Ok(())
    }

    fn deregister(&self, token: Token) -> io::Result<()> {
        let mut guard = self.state.lock().expect("host ring lock");
        if guard.registrations.remove(&token).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "token not registered",
            ));
        }
        guard.payloads.remove(&token);
        Ok(())
    }

    fn poll(&self, events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
        events.clear();
        let mut guard = self.state.lock().expect("host ring lock");
        guard.polls += 1;
        let mut delivered = 0;
        while let Some(ev) = guard.pending_events.pop_front() {
            if !guard.registrations.contains_key(&ev.token) {
                guard.raw_stale_events_emitted += 1;
            }
            events.push(ev);
            delivered += 1;
        }
        Ok(delivered)
    }

    fn wake(&self) -> io::Result<()> {
        Ok(())
    }

    fn registration_count(&self) -> usize {
        self.state
            .lock()
            .expect("host ring lock")
            .registrations
            .len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalEvent {
    Delivered(u64),
    Cancelled,
}

fn outcome_label(outcome: RuntimePumpOutcome) -> &'static str {
    match outcome {
        RuntimePumpOutcome::Idle => "Idle",
        RuntimePumpOutcome::Progressed { .. } => "Progressed",
        RuntimePumpOutcome::BudgetExhausted { .. } => "BudgetExhausted",
    }
}

fn read_completed<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("future must be completed before reading"),
    }
}

fn drive_until(host: &NativeLocalHost<'_>, max_turns: usize, mut done: impl FnMut() -> bool) {
    for _ in 0..max_turns {
        if done() {
            return;
        }
        let report = host.pump(8).expect("bounded host turn");
        assert!(report.steps <= 8);
    }
    assert!(done(), "expected host condition within bounded turns");
}

fn run_failing_control() -> ExitCode {
    // Deliberate negative control: simulate an unfenced host adapter that
    // bypasses deregistration/single-completion checking and emits a second
    // completion when a late event arrives after cancellation.
    let mut completions = vec![TerminalEvent::Cancelled];
    let late_event_payload = 0x0BAD_5EED_u64;
    completions.push(TerminalEvent::Delivered(late_event_payload));
    if completions.len() != 1 {
        eprintln!(
            "FIRST_DIVERGENCE: unfenced completion adapter emitted {} terminal completions ({completions:?}) after late post-cancel event",
            completions.len()
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    if std::env::args().any(|arg| arg == "--failing-control") {
        return run_failing_control();
    }

    assert!(
        Runtime::current_handle().is_none(),
        "no ambient executor may be installed before host driving"
    );

    let services: Arc<dyn RuntimeHostServices> = Arc::new(CallerDrivenHostServices::new());
    assert_eq!(services.kind(), RuntimeHostServicesKind::NativeCallerDriven);
    assert_eq!(
        services.worker_ownership(),
        RuntimeWorkerOwnership::HostCallerDriven
    );
    assert!(!services.starts_background_worker_threads());
    assert!(services.supports_native_pump());

    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let ring = HostCompletionRing::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&ring) as Arc<dyn Reactor>);

    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .host_services(services)
        .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
        .with_timer_driver(timers.clone())
        .with_io_driver(io_driver.clone())
        .build()
        .expect("build caller-driven runtime via public host_services");

    assert_eq!(
        runtime.host_services_kind(),
        RuntimeHostServicesKind::NativeCallerDriven
    );
    assert_eq!(
        runtime.worker_ownership(),
        RuntimeWorkerOwnership::HostCallerDriven
    );

    let host = runtime.native_host().expect("bind native local host");
    let wakes = Arc::new(AtomicUsize::new(0));
    let wake_cb = Arc::clone(&wakes);
    runtime
        .set_wake_notifier(Arc::new(move || {
            wake_cb.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install wake notifier");

    // 1. Spawn a future timer far ahead (10s) and two completion-ring tasks:
    //    task_ok completes via injected ring event; task_cancel is cancelled
    //    and then receives a late raw completion event.
    let timer_fired = Arc::new(AtomicUsize::new(0));
    let timer_flag = Arc::clone(&timer_fired);
    let timer_handle = host
        .try_spawn_local(async move {
            let cx = Cx::current().expect("timer task Cx");
            sleep(cx.now(), Duration::from_secs(10)).await;
            if cx.checkpoint().is_ok() {
                timer_flag.fetch_add(1, Ordering::SeqCst);
            }
        })
        .expect("spawn timer task");

    let ok_token_slot = Arc::new(Mutex::new(None::<Token>));
    let ok_log = Arc::new(Mutex::new(Vec::<TerminalEvent>::new()));
    let ok_token_w = Arc::clone(&ok_token_slot);
    let ok_log_w = Arc::clone(&ok_log);
    let ok_ring = Arc::clone(&ring);
    let ok_io = io_driver.clone();
    let task_ok = host
        .try_spawn_local(async move {
            let cx = Cx::current().expect("ok task Cx");
            let mut reg: Option<IoRegistration> = None;
            let outcome = poll_fn(|poll_cx| {
                if cx.is_cancel_requested() {
                    reg.take();
                    return Poll::Ready(TerminalEvent::Cancelled);
                }
                let tok = match reg.as_ref() {
                    Some(existing) => existing.token(),
                    None => {
                        let created = ok_io
                            .register(&RingSource, Interest::READABLE, poll_cx.waker().clone())
                            .expect("register ok ring source");
                        let tok = created.token();
                        *ok_token_w.lock().expect("ok token lock") = Some(tok);
                        reg = Some(created);
                        tok
                    }
                };
                if let Some(payload) = ok_ring.take_payload(tok) {
                    reg.take();
                    Poll::Ready(TerminalEvent::Delivered(payload))
                } else {
                    if let Some(existing) = reg.as_mut() {
                        let _ = existing.rearm(Interest::READABLE, poll_cx.waker());
                    }
                    Poll::Pending
                }
            })
            .await;
            ok_log_w.lock().expect("ok log lock").push(outcome);
            outcome
        })
        .expect("spawn ok ring task");

    let keepalive_reg = io_driver
        .register(&RingSource, Interest::READABLE, Waker::noop().clone())
        .expect("register unrelated keepalive ring source");

    let cancel_token_slot = Arc::new(Mutex::new(None::<Token>));
    let cancel_log = Arc::new(Mutex::new(Vec::<TerminalEvent>::new()));
    let cancel_token_w = Arc::clone(&cancel_token_slot);
    let cancel_log_w = Arc::clone(&cancel_log);
    let cancel_ring = Arc::clone(&ring);
    let cancel_io = io_driver;
    let cancel_spawner = host
        .try_spawn_local(async move {
            let parent_cx = Cx::current().expect("cancel spawner Cx");
            parent_cx
                .spawn(move |cx| async move {
                    let mut reg: Option<IoRegistration> = None;
                    let outcome = poll_fn(|poll_cx| {
                        if cx.is_cancel_requested() {
                            reg.take();
                            return Poll::Ready(TerminalEvent::Cancelled);
                        }
                        let tok = match reg.as_ref() {
                            Some(existing) => existing.token(),
                            None => {
                                let created = cancel_io
                                    .register(
                                        &RingSource,
                                        Interest::READABLE,
                                        poll_cx.waker().clone(),
                                    )
                                    .expect("register cancel ring source");
                                let tok = created.token();
                                *cancel_token_w.lock().expect("cancel token lock") = Some(tok);
                                reg = Some(created);
                                tok
                            }
                        };
                        if let Some(payload) = cancel_ring.take_payload(tok) {
                            reg.take();
                            Poll::Ready(TerminalEvent::Delivered(payload))
                        } else {
                            if let Some(existing) = reg.as_mut() {
                                let _ = existing.rearm(Interest::READABLE, poll_cx.waker());
                            }
                            Poll::Pending
                        }
                    })
                    .await;
                    cancel_log_w.lock().expect("cancel log lock").push(outcome);
                    outcome
                })
                .expect("spawn cancellable child task")
        })
        .expect("spawn cancel launcher");

    // 2. Bounded progression turn: drain initial admissions until all parked.
    let progress_report = host.pump(16).expect("initial bounded progression turn");
    let progress_outcome = outcome_label(progress_report.outcome());
    assert_eq!(progress_outcome, "Progressed");
    assert!(progress_report.steps > 0);
    drive_until(&host, 16, || {
        cancel_spawner.is_finished()
            && ok_token_slot.lock().expect("ok token").is_some()
            && cancel_token_slot.lock().expect("cancel token").is_some()
    });
    let task_cancel = read_completed(cancel_spawner).expect("retrieve cancel TaskHandle");
    drive_until(&host, 8, || host.pump(8).expect("settle idle").is_idle());

    let ok_token = ok_token_slot.lock().expect("ok token").expect("ok token");
    let cancel_token = cancel_token_slot
        .lock()
        .expect("cancel token")
        .expect("cancel token");

    // 3. Advance virtual time with NO ready work (from 10s -> 12.5s; timer at 20s).
    let wakes_before_idle_advance = wakes.load(Ordering::SeqCst);
    clock.advance(2_500_000_000);
    let idle_after_advance = host.pump(8).expect("idle turn after virtual advance");
    let idle_outcome = outcome_label(idle_after_advance.outcome());
    let idle_wakes_delta = wakes.load(Ordering::SeqCst) - wakes_before_idle_advance;
    assert_eq!(idle_outcome, "Idle");
    assert_eq!(idle_after_advance.steps, 0);
    assert_eq!(idle_wakes_delta, 0);
    assert_eq!(timers.now(), Time::from_nanos(12_500_000_000));

    // 4. Inject ONE completion and step ONCE via pump_step().
    let wakes_before_completion = wakes.load(Ordering::SeqCst);
    let polls_before_completion = ring.polls();
    ring.inject_completion(ok_token, 42_001);
    let single_step = host.pump_step().expect("single step delivers completion");
    let single_step_outcome = outcome_label(single_step.outcome());
    let completion_wakes_delta = wakes.load(Ordering::SeqCst) - wakes_before_completion;
    assert_eq!(single_step_outcome, "BudgetExhausted");
    assert_eq!(single_step.steps, 1);
    assert_eq!(ring.polls(), polls_before_completion + 1);
    assert!(completion_wakes_delta >= 1);
    assert!(task_ok.is_finished());
    let ok_value = read_completed(task_ok).expect("join ok task");
    assert_eq!(ok_value, TerminalEvent::Delivered(42_001));
    assert_eq!(ok_log.lock().expect("ok log").len(), 1);

    // 5. Cancel task_cancel, verify single Cancelled completion, then inject
    //    a late raw event after cancellation and step again.
    task_cancel.abort();
    drive_until(&host, 16, || task_cancel.is_finished());
    assert_eq!(
        cancel_log.lock().expect("cancel log").as_slice(),
        &[TerminalEvent::Cancelled]
    );
    assert_eq!(ring.registration_count(), 1);

    // Repeated abort + late post-cancel raw event on the ring.
    task_cancel.abort();
    let wakes_before_late = wakes.load(Ordering::SeqCst);
    ring.inject_late_raw_event(cancel_token);
    let late_report = host.pump(8).expect("pump after late post-cancel event");
    let late_outcome = outcome_label(late_report.outcome());
    let late_wakes_delta = wakes.load(Ordering::SeqCst) - wakes_before_late;
    let stale_events_emitted = ring.raw_stale_events_emitted();
    assert_eq!(late_outcome, "Idle");
    assert_eq!(late_report.steps, 0);
    assert_eq!(stale_events_emitted, 1);
    assert_eq!(late_wakes_delta, 0);
    assert_eq!(cancel_log.lock().expect("cancel log").len(), 1);

    // 6. Drop the keepalive registration and run structured non-blocking shutdown.
    drop(keepalive_reg);
    assert_eq!(ring.registration_count(), 0);
    host.request_root_drain().expect("request root drain");
    drive_until(&host, 32, || host.root_drain_progress().is_quiescent());
    let quiescent_after_drain = host.root_drain_progress().is_quiescent();
    assert!(quiescent_after_drain);
    assert!(timer_handle.is_finished());
    assert_eq!(timer_fired.load(Ordering::SeqCst), 0);

    runtime.clear_wake_notifier().expect("clear wake notifier");
    let shutdown_probe_rt = runtime.clone();
    shutdown_probe_rt.shutdown_background();
    let post_shutdown_refused = matches!(host.pump_step(), Err(RuntimePumpError::Shutdown));
    assert!(post_shutdown_refused);
    let shutdown_completed = runtime.shutdown_timeout(Duration::from_secs(10));
    assert!(shutdown_completed);
    let ambient_executor_absent = Runtime::current_handle().is_none();
    assert!(ambient_executor_absent);

    println!(
        "{{\"status\":\"ok\",\"host_services_kind\":\"native-caller-driven\",\"worker_ownership\":\"HostCallerDriven\",\"ambient_executor_absent\":{ambient_executor_absent},\"virtual_clock_after_advance_ns\":{},\"initial_progress_outcome\":\"{progress_outcome}\",\"idle_after_advance_outcome\":\"{idle_outcome}\",\"idle_wakes_delta\":{idle_wakes_delta},\"single_step_outcome\":\"{single_step_outcome}\",\"single_step_count\":{},\"completion_wakes_delta\":{completion_wakes_delta},\"ok_completions\":{},\"cancel_completions\":{},\"stale_events_emitted\":{stale_events_emitted},\"late_event_outcome\":\"{late_outcome}\",\"late_event_wakes_delta\":{late_wakes_delta},\"quiescent_after_drain\":{quiescent_after_drain},\"post_shutdown_refused\":{post_shutdown_refused},\"shutdown_completed\":{shutdown_completed}}}",
        timers.now().as_nanos(),
        single_step.steps,
        ok_log.lock().expect("ok log").len(),
        cancel_log.lock().expect("cancel log").len(),
    );

    ExitCode::SUCCESS
}

#[cfg(test)]
mod lab_tests {
    use asupersync::{Cx, lab::LabRuntime, lab_test};

    #[lab_test(seeds = 1..3)]
    fn runtime_form(lab: &mut LabRuntime) {
        assert!(lab.config().seed < 3);
    }

    #[lab_test(seeds = 1..3)]
    async fn task_form(cx: &Cx) {
        cx.checkpoint().expect("nobody cancels this task");
    }
}

#[cfg(test)]
mod imported_tests {
    use asupersync::{lab::LabRuntime, lab_test, test};

    // The entry macros drop the argument's type, so an import of `Cx` for it alone would be reported as unused.
    #[test]
    async fn entry_form(cx: &asupersync::Cx) {
        cx.checkpoint().expect("nobody cancels this task");
    }

    #[lab_test]
    fn lab_form(lab: &mut LabRuntime) {
        assert_eq!(lab.config().seed, 0);
    }
}
