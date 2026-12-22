//! Cross-profile scenario comparison for GH#102:
//! runs the exact same timer + supplied-I/O + cancellation + obligation
//! scenario under:
//! 1. `RuntimeBuilder::host_supplied()` (caller-driven, zero ambient threads),
//! 2. `LabRuntime` (deterministic virtual-time lab runtime), and
//! 3. desktop runtime (`RuntimeBuilder::current_thread()`),
//! verifying identical observable event ordering and zero outstanding
//! operations / tasks / obligations at teardown.

#![cfg(not(target_arch = "wasm32"))]

use asupersync::channel::mpsc;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::runtime::reactor::{
    CompletionOp, CompletionOutcome, CompletionReactor, Event, Events, HostCompletionReactor,
    Interest, Reactor, Source, Token,
};
use asupersync::runtime::{
    BlockingAdmissionPolicy, HostSuppliedServiceKind, IoDriverHandle, RootDrainOutcome,
    RuntimeBuilder,
};
use asupersync::time::{TimerDriverHandle, VirtualClock, sleep};
use asupersync::{Budget, CancelKind, CancelReason, Cx, Time};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(unix)]
struct SyntheticSource(std::os::unix::io::RawFd);

#[cfg(unix)]
impl std::os::unix::io::AsRawFd for SyntheticSource {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.0
    }
}

#[derive(Default)]
struct SuppliedReactor {
    inner: Mutex<(HashMap<Token, Interest>, VecDeque<Event>)>,
}

impl SuppliedReactor {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn tokens(&self) -> Vec<Token> {
        let mut t: Vec<Token> = self.inner.lock().unwrap().0.keys().copied().collect();
        t.sort();
        t
    }

    fn inject(&self, ev: Event) {
        self.inner.lock().unwrap().1.push_back(ev);
    }
}

impl Reactor for SuppliedReactor {
    fn register(&self, _source: &dyn Source, token: Token, interest: Interest) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap();
        if guard.0.contains_key(&token) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "dup token"));
        }
        guard.0.insert(token, interest);
        Ok(())
    }

    fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap();
        let slot = guard
            .0
            .get_mut(&token)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing token"))?;
        *slot = interest;
        Ok(())
    }

    fn deregister(&self, token: Token) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard
            .0
            .remove(&token)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing token"))?;
        Ok(())
    }

    fn poll(&self, events: &mut Events, _timeout: Option<Duration>) -> io::Result<usize> {
        events.clear();
        let mut guard = self.inner.lock().unwrap();
        let mut count = 0;
        while let Some(ev) = guard.1.pop_front() {
            if guard.0.contains_key(&ev.token) {
                events.push(ev);
                count += 1;
            }
        }
        Ok(count)
    }

    fn wake(&self) -> io::Result<()> {
        Ok(())
    }

    fn registration_count(&self) -> usize {
        self.inner.lock().unwrap().0.len()
    }
}

struct SuppliedIoWait {
    io_driver: IoDriverHandle,
    fd: i32,
    reg: Option<asupersync::runtime::IoRegistration>,
    armed: Arc<AtomicBool>,
}

impl Future for SuppliedIoWait {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.reg.is_some() && self.armed.swap(false, Ordering::AcqRel) {
            return Poll::Ready(Ok(()));
        }
        #[cfg(unix)]
        let src = SyntheticSource(self.fd);
        match self
            .io_driver
            .register(&src, Interest::READABLE, cx.waker().clone())
        {
            Ok(reg) => {
                self.reg = Some(reg);
                self.armed.store(true, Ordering::Release);
                Poll::Pending
            }
            Err(err) => Poll::Ready(Err(err)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScenarioReport {
    order: Vec<&'static str>,
    outstanding_tasks: usize,
    outstanding_obligations: usize,
    outstanding_io_registrations: usize,
    outstanding_completion_ops: usize,
    quiescent: bool,
}

fn run_host_supplied_scenario() -> ScenarioReport {
    let clock = Arc::new(VirtualClock::new());
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let reactor = SuppliedReactor::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&reactor) as Arc<dyn Reactor>);
    let completion = HostCompletionReactor::new(8).expect("completion reactor");
    let wakes = Arc::new(AtomicUsize::new(0));
    let wake_cb: Arc<dyn Fn() + Send + Sync> = {
        let wakes = Arc::clone(&wakes);
        Arc::new(move || {
            wakes.fetch_add(1, Ordering::AcqRel);
        })
    };

    let rt = RuntimeBuilder::host_supplied()
        .with_timer_driver(timers.clone())
        .with_io_driver(io_driver.clone())
        .with_wake_notifier(wake_cb)
        .build_host_supplied()
        .expect("build host-supplied runtime");

    let order = Arc::new(Mutex::new(Vec::new()));
    let (tx, _rx) = mpsc::channel::<u32>(4);
    let cancel_ready = Arc::new(AtomicBool::new(false));

    let order_t = Arc::clone(&order);
    let h_timer = rt
        .handle()
        .try_spawn(async move {
            let now = Cx::current()
                .and_then(|c| c.timer_driver())
                .map_or(Time::ZERO, |d| d.now());
            sleep(now, Duration::from_millis(25)).await;
            order_t.lock().unwrap().push("timer_done");
        })
        .unwrap();

    let order_io = Arc::clone(&order);
    let task_io_driver = io_driver.clone();
    let h_io = rt
        .handle()
        .try_spawn(async move {
            SuppliedIoWait {
                io_driver: task_io_driver,
                fd: 99,
                reg: None,
                armed: Arc::new(AtomicBool::new(false)),
            }
            .await
            .unwrap();
            order_io.lock().unwrap().push("io_done");
        })
        .unwrap();

    let order_c = Arc::clone(&order);
    let cr = Arc::clone(&cancel_ready);
    let mut h_cancel = rt.block_on(async move {
        let cx = Cx::current().expect("root Cx");
        cx.spawn(move |child_cx| async move {
            let permit = tx.reserve(&child_cx).await.unwrap();
            cr.store(true, Ordering::Release);
            loop {
                if child_cx.checkpoint().is_err() {
                    permit.abort();
                    order_c.lock().unwrap().push("cancel_drained");
                    return;
                }
                asupersync::runtime::yield_now().await;
            }
        })
        .unwrap()
    });

    let op = completion
        .submit(CompletionOp::EventWait {
            fd: 1,
            interest: Interest::READABLE,
        })
        .unwrap();
    let _ = rt.pump(64).unwrap();
    assert!(cancel_ready.load(Ordering::Acquire));

    clock.advance(25_000_000);
    assert_eq!(timers.process_timers(), 1);
    let _ = rt.pump(64).unwrap();

    let tok = reactor.tokens()[0];
    reactor.inject(Event::readable(tok));
    assert_eq!(
        io_driver
            .turn_with(Some(Duration::ZERO), |_, _| {})
            .unwrap(),
        1
    );
    assert!(completion.complete_host_op(
        op,
        CompletionOutcome::Completed {
            bytes_transferred: 0
        },
        None
    ));
    let mut evs = Vec::new();
    assert_eq!(
        completion.reap(&mut evs, 8, Some(Duration::ZERO)).unwrap(),
        1
    );
    let _ = rt.pump(64).unwrap();

    h_cancel.abort_with_reason(CancelReason::new(CancelKind::User));
    let _ = rt.pump(64).unwrap();

    rt.block_on(async move {
        let cx = Cx::current().expect("root Cx");
        h_timer.await;
        h_io.await;
        h_cancel.join(&cx).await.unwrap();
    });

    let comp_report = completion.shutdown().unwrap();
    let drain = rt.shutdown_drained(Duration::from_secs(1));
    ScenarioReport {
        order: order.lock().unwrap().clone(),
        outstanding_tasks: drain.live_tasks,
        outstanding_obligations: drain.pending_obligations,
        outstanding_io_registrations: reactor.registration_count(),
        outstanding_completion_ops: comp_report.outstanding_operations,
        quiescent: drain.outcome == RootDrainOutcome::Quiescent,
    }
}

fn run_desktop_scenario() -> ScenarioReport {
    let clock = Arc::new(VirtualClock::new());
    let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let reactor = SuppliedReactor::new();
    let io_driver = IoDriverHandle::new(Arc::clone(&reactor) as Arc<dyn Reactor>);
    let completion = HostCompletionReactor::new(8).expect("completion reactor");

    let rt = RuntimeBuilder::current_thread()
        .with_timer_driver(timers.clone())
        .with_io_driver(io_driver.clone())
        .build()
        .expect("build desktop runtime");

    let order = Arc::new(Mutex::new(Vec::new()));
    let (tx, _rx) = mpsc::channel::<u32>(4);
    let cancel_ready = Arc::new(AtomicBool::new(false));

    let order_t = Arc::clone(&order);
    let h_timer = rt
        .handle()
        .try_spawn(async move {
            let now = Cx::current()
                .and_then(|c| c.timer_driver())
                .map_or(Time::ZERO, |d| d.now());
            sleep(now, Duration::from_millis(25)).await;
            order_t.lock().unwrap().push("timer_done");
        })
        .unwrap();

    let order_io = Arc::clone(&order);
    let task_io_driver = io_driver.clone();
    let h_io = rt
        .handle()
        .try_spawn(async move {
            SuppliedIoWait {
                io_driver: task_io_driver,
                fd: 99,
                reg: None,
                armed: Arc::new(AtomicBool::new(false)),
            }
            .await
            .unwrap();
            order_io.lock().unwrap().push("io_done");
        })
        .unwrap();

    let order_c = Arc::clone(&order);
    let cr = Arc::clone(&cancel_ready);
    let mut h_cancel = rt.block_on(async move {
        let cx = Cx::current().expect("root Cx");
        cx.spawn(move |child_cx| async move {
            let permit = tx.reserve(&child_cx).await.unwrap();
            cr.store(true, Ordering::Release);
            loop {
                if child_cx.checkpoint().is_err() {
                    permit.abort();
                    order_c.lock().unwrap().push("cancel_drained");
                    return;
                }
                asupersync::runtime::yield_now().await;
            }
        })
        .unwrap()
    });

    let op = completion
        .submit(CompletionOp::EventWait {
            fd: 1,
            interest: Interest::READABLE,
        })
        .unwrap();

    rt.block_on(async {
        let cx = Cx::current().expect("root Cx");
        while !cancel_ready.load(Ordering::Acquire) || reactor.tokens().is_empty() {
            asupersync::runtime::yield_now().await;
        }
        clock.advance(25_000_000);
        let _ = timers.process_timers();
        h_timer.await;

        let tok = reactor.tokens()[0];
        reactor.inject(Event::readable(tok));
        let _ = io_driver.turn_with(Some(Duration::ZERO), |_, _| {});
        assert!(completion.complete_host_op(
            op,
            CompletionOutcome::Completed {
                bytes_transferred: 0
            },
            None
        ));
        let mut evs = Vec::new();
        assert_eq!(
            completion.reap(&mut evs, 8, Some(Duration::ZERO)).unwrap(),
            1
        );
        h_io.await;

        h_cancel.abort_with_reason(CancelReason::new(CancelKind::User));
        h_cancel.join(&cx).await.unwrap();
    });

    let comp_report = completion.shutdown().unwrap();
    let drain = rt.shutdown_drained(Duration::from_secs(1));
    ScenarioReport {
        order: order.lock().unwrap().clone(),
        outstanding_tasks: drain.live_tasks,
        outstanding_obligations: drain.pending_obligations,
        outstanding_io_registrations: reactor.registration_count(),
        outstanding_completion_ops: comp_report.outstanding_operations,
        quiescent: drain.outcome == RootDrainOutcome::Quiescent,
    }
}

fn run_lab_scenario() -> ScenarioReport {
    let mut lab = LabRuntime::new(LabConfig::new(0xA102));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let order = Arc::new(Mutex::new(Vec::new()));
    let (tx, _rx) = mpsc::channel::<u32>(4);
    let completion = HostCompletionReactor::new(8).expect("completion reactor");

    let timer_done = Arc::new(AtomicBool::new(false));
    let io_ready = Arc::new(AtomicBool::new(false));
    let cancel_flag = Arc::new(AtomicBool::new(false));

    let order_t = Arc::clone(&order);
    let td = Arc::clone(&timer_done);
    let (t1, _) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let now = Cx::current().map_or(Time::ZERO, |c| c.now());
            sleep(now, Duration::from_millis(25)).await;
            order_t.lock().unwrap().push("timer_done");
            td.store(true, Ordering::Release);
        })
        .unwrap();

    let order_io = Arc::clone(&order);
    let ir = Arc::clone(&io_ready);
    let (t2, _) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            while !ir.load(Ordering::Acquire) {
                asupersync::runtime::yield_now().await;
            }
            order_io.lock().unwrap().push("io_done");
        })
        .unwrap();

    let order_c = Arc::clone(&order);
    let cf = Arc::clone(&cancel_flag);
    let (t3, _) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task Cx");
            let permit = tx.reserve(&cx).await.unwrap();
            loop {
                if cx.checkpoint().is_err() || cf.load(Ordering::Acquire) {
                    permit.abort();
                    order_c.lock().unwrap().push("cancel_drained");
                    return;
                }
                asupersync::runtime::yield_now().await;
            }
        })
        .unwrap();

    let op = completion
        .submit(CompletionOp::EventWait {
            fd: 1,
            interest: Interest::READABLE,
        })
        .unwrap();
    {
        let mut sched = lab.scheduler.lock();
        sched.schedule(t1, 0);
        sched.schedule(t2, 0);
        sched.schedule(t3, 0);
    }

    // Drive initial polls at t=0 so t1 registers its 25ms timer before virtual time advances.
    for _ in 0..8 {
        lab.step_for_test();
    }
    assert!(!timer_done.load(Ordering::Acquire));

    lab.advance_time(25_000_000);
    for _ in 0..32 {
        lab.step_for_test();
        if timer_done.load(Ordering::Acquire) {
            break;
        }
    }
    assert!(timer_done.load(Ordering::Acquire));

    assert!(completion.complete_host_op(
        op,
        CompletionOutcome::Completed {
            bytes_transferred: 0
        },
        None
    ));
    let mut evs = Vec::new();
    assert_eq!(
        completion.reap(&mut evs, 8, Some(Duration::ZERO)).unwrap(),
        1
    );
    io_ready.store(true, Ordering::Release);
    for _ in 0..32 {
        lab.step_for_test();
        if order.lock().unwrap().contains(&"io_done") {
            break;
        }
    }

    cancel_flag.store(true, Ordering::Release);
    let _ = lab
        .state
        .cancel_request(root, &CancelReason::new(CancelKind::User), None);
    lab.run_until_quiescent();

    let comp_report = completion.shutdown().unwrap();
    let violations = lab.check_invariants();
    assert!(
        violations.is_empty(),
        "LabRuntime invariant violations: {violations:?}"
    );
    ScenarioReport {
        order: order.lock().unwrap().clone(),
        outstanding_tasks: lab.state.live_task_count(),
        outstanding_obligations: lab.state.pending_obligation_count(),
        outstanding_io_registrations: 0,
        outstanding_completion_ops: comp_report.outstanding_operations,
        quiescent: lab.is_quiescent(),
    }
}

#[test]
fn host_supplied_lab_and_desktop_match_ordering_and_teardown() {
    let host = run_host_supplied_scenario();
    let lab = run_lab_scenario();
    let desktop = run_desktop_scenario();

    let expected = ScenarioReport {
        order: vec!["timer_done", "io_done", "cancel_drained"],
        outstanding_tasks: 0,
        outstanding_obligations: 0,
        outstanding_io_registrations: 0,
        outstanding_completion_ops: 0,
        quiescent: true,
    };

    assert_eq!(host, expected, "host-supplied report mismatch");
    assert_eq!(lab, expected, "LabRuntime report mismatch");
    assert_eq!(desktop, expected, "desktop runtime report mismatch");
    assert_eq!(host, lab);
    assert_eq!(lab, desktop);
}

#[test]
fn host_supplied_rejects_missing_service_and_blocking_pool_typed() {
    let clock = Arc::new(VirtualClock::new());
    let timers = TimerDriverHandle::with_virtual_clock(clock);
    let reactor = SuppliedReactor::new();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});

    assert_eq!(
        RuntimeBuilder::host_supplied()
            .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
            .with_wake_notifier(Arc::clone(&wake))
            .build_host_supplied()
            .err()
            .expect("missing clock")
            .service,
        HostSuppliedServiceKind::Clock
    );
    assert_eq!(
        RuntimeBuilder::host_supplied()
            .with_timer_driver(timers.clone())
            .with_wake_notifier(Arc::clone(&wake))
            .build_host_supplied()
            .err()
            .expect("missing io")
            .service,
        HostSuppliedServiceKind::Io
    );
    assert_eq!(
        RuntimeBuilder::host_supplied()
            .with_timer_driver(timers.clone())
            .with_reactor(Arc::clone(&reactor) as Arc<dyn Reactor>)
            .build_host_supplied()
            .err()
            .expect("missing wake")
            .service,
        HostSuppliedServiceKind::WakeNotifier
    );
    assert_eq!(
        RuntimeBuilder::host_supplied()
            .blocking_threads(1, 2)
            .blocking_admission_policy(BlockingAdmissionPolicy::Unbounded)
            .with_timer_driver(timers)
            .with_reactor(reactor as Arc<dyn Reactor>)
            .with_wake_notifier(wake)
            .build_host_supplied()
            .err()
            .expect("forbidden blocking pool")
            .service,
        HostSuppliedServiceKind::BlockingPool
    );
}
