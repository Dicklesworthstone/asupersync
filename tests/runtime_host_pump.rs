//! Native host-loop integration for bounded, caller-driven runtime turns.
//!
//! These tests drive public runtime handles exclusively through `pump`; joining
//! a completed task never supplies hidden `block_on` progress.

#![cfg(not(target_arch = "wasm32"))]
#![allow(missing_docs)]

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::runtime::{RootDrainOutcome, Runtime, RuntimeBuilder, RuntimePumpError, yield_now};
use asupersync::time::{TimerDriverHandle, sleep};
use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

const TURN_BUDGET: usize = 8;
const MAX_TURNS: usize = 128;
const WATCHDOG: Duration = Duration::from_secs(10);

fn caller_runtime() -> Runtime {
    RuntimeBuilder::caller_driven()
        .build()
        .expect("build caller-driven runtime")
}

fn pump_until(runtime: &Runtime, mut finished: impl FnMut() -> bool) {
    for _ in 0..MAX_TURNS {
        if finished() {
            return;
        }
        let report = runtime.pump(TURN_BUDGET).expect("host turn succeeds");
        assert!(report.steps <= TURN_BUDGET, "host turn exceeded its budget");
    }
    assert!(
        finished(),
        "ready work did not complete within bounded host turns"
    );
}

fn completed<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("host turns must complete the task before it is joined"),
    }
}

struct CountDrop(Arc<AtomicUsize>);

impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn an_idle_turn_returns_without_waiting_for_work() {
    let runtime = caller_runtime();
    let report = runtime.pump(TURN_BUDGET).expect("idle host turn");

    assert_eq!(report.steps, 0);
    assert!(!report.budget_exhausted);
    assert_eq!(report.next_wake_after, None);
}

#[test]
fn tasks_run_only_when_the_host_supplies_a_nonzero_turn() {
    let runtime = caller_runtime();
    let polls = Arc::new(AtomicUsize::new(0));
    let tasks = [10_usize, 20, 30].map(|value| {
        let polls = Arc::clone(&polls);
        runtime.handle().spawn(async move {
            polls.fetch_add(1, Ordering::SeqCst);
            value
        })
    });

    assert_eq!(polls.load(Ordering::SeqCst), 0);
    let zero = runtime.pump(0).expect("zero-budget host turn");
    assert_eq!(zero.steps, 0);
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    let first = runtime.pump(1).expect("single-step host turn");
    assert!(first.steps <= 1);
    assert!(polls.load(Ordering::SeqCst) <= 1);
    pump_until(&runtime, || tasks.iter().all(|task| task.is_finished()));

    assert_eq!(polls.load(Ordering::SeqCst), 3);
    assert_eq!(tasks.into_iter().map(completed).sum::<usize>(), 60);
    assert!(runtime.is_quiescent());
}

#[test]
fn a_self_waking_task_cannot_extend_the_hosts_turn_budget() {
    let runtime = caller_runtime();
    let polls = Arc::new(AtomicUsize::new(0));
    let finish = Arc::new(AtomicBool::new(false));
    let task_polls = Arc::clone(&polls);
    let task_finish = Arc::clone(&finish);
    let task = runtime.handle().spawn(poll_fn(move |cx| {
        let count = task_polls.fetch_add(1, Ordering::SeqCst) + 1;
        // A broken implementation must fail the budget assertions instead of
        // hanging the entire test binary in an unbounded self-wake loop.
        if task_finish.load(Ordering::SeqCst) || count >= 1_024 {
            Poll::Ready(count)
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }));

    // Admission itself may consume a turn step. Once polled, the task remains
    // continuously ready, so later turns test the actual dispatch budget.
    for _ in 0..MAX_TURNS {
        if polls.load(Ordering::SeqCst) != 0 {
            break;
        }
        assert!(runtime.pump(1).expect("admit self-waking task").steps <= 1);
    }
    assert!(polls.load(Ordering::SeqCst) > 0);

    for budget in [3, 2, 1] {
        let before = polls.load(Ordering::SeqCst);
        let report = runtime.pump(budget).expect("bounded busy turn");
        let polled = polls.load(Ordering::SeqCst) - before;
        assert_eq!(report.steps, budget);
        assert!(report.budget_exhausted);
        assert!(polled > 0, "ready task stopped making progress");
        assert!(polled <= budget, "a task was polled beyond the host budget");
        assert!(!task.is_finished());
    }

    finish.store(true, Ordering::SeqCst);
    pump_until(&runtime, || task.is_finished());
    assert_eq!(completed(task), polls.load(Ordering::SeqCst));
}

#[test]
fn ordinary_worker_topologies_refuse_host_pumping() {
    for builder in [
        RuntimeBuilder::current_thread(),
        RuntimeBuilder::new().worker_threads(2),
    ] {
        let runtime = builder.build().expect("build ordinary worker runtime");
        assert!(matches!(
            runtime.pump(1),
            Err(RuntimePumpError::UnsupportedTopology)
        ));
        assert!(matches!(
            runtime.set_wake_notifier(Arc::new(|| {})),
            Err(RuntimePumpError::UnsupportedTopology)
        ));
        assert!(matches!(
            runtime.clear_wake_notifier(),
            Err(RuntimePumpError::UnsupportedTopology)
        ));
    }
}

#[test]
fn a_stopped_runtime_refuses_new_host_turns_and_notifiers() {
    let runtime = caller_runtime();
    runtime.clone().shutdown_background();

    assert!(matches!(runtime.pump(1), Err(RuntimePumpError::Shutdown)));
    assert!(matches!(
        runtime.set_wake_notifier(Arc::new(|| {})),
        Err(RuntimePumpError::Shutdown)
    ));
    runtime
        .clear_wake_notifier()
        .expect("a stopped runtime can detach its host notifier");
}

#[test]
fn concurrent_shutdown_waits_for_the_host_turn_before_retiring_task_storage() {
    struct Retired {
        drops: Arc<AtomicUsize>,
        in_poll: Arc<AtomicBool>,
        dropped_during_poll: Arc<AtomicBool>,
    }

    impl Drop for Retired {
        fn drop(&mut self) {
            if self.in_poll.load(Ordering::Acquire) {
                self.dropped_during_poll.store(true, Ordering::Release);
            }
            self.drops.fetch_add(1, Ordering::Release);
        }
    }

    let runtime = caller_runtime();
    let started = Arc::new(AtomicBool::new(false));
    let drops = Arc::new(AtomicUsize::new(0));
    let in_poll = Arc::new(AtomicBool::new(false));
    let dropped_during_poll = Arc::new(AtomicBool::new(false));
    let retired = Retired {
        drops: Arc::clone(&drops),
        in_poll: Arc::clone(&in_poll),
        dropped_during_poll: Arc::clone(&dropped_during_poll),
    };
    let task_started = Arc::clone(&started);
    let parked = runtime.handle().spawn(async move {
        let _retired = retired;
        task_started.store(true, Ordering::Release);
        std::future::pending::<()>().await;
    });
    pump_until(&runtime, || started.load(Ordering::Acquire));

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let occupied = runtime.handle().spawn(async move {
        in_poll.store(true, Ordering::Release);
        entered_tx.send(()).expect("announce occupied task poll");
        release_rx
            .recv_timeout(WATCHDOG)
            .expect("release the occupied task poll");
        in_poll.store(false, Ordering::Release);
    });
    let pumping_runtime = runtime.clone();
    let pumping = std::thread::spawn(move || pumping_runtime.pump(TURN_BUDGET));
    entered_rx
        .recv_timeout(WATCHDOG)
        .expect("host turn owns the worker while polling");

    // Give the reaper an opportunity to retire the parked sibling while the
    // other task is inside its poll. The worker loan must keep that table live.
    let completed_while_polling = runtime.clone().shutdown_timeout(Duration::from_millis(100));
    let retired_before_return = drops.load(Ordering::Acquire);
    // Always unblock and join the pumping thread before any regression assert.
    let _ = release_tx.send(());
    let pump_result = pumping.join().expect("host turn returns its worker loan");
    let eventually_completed = runtime.shutdown_timeout(WATCHDOG);

    assert!(
        !completed_while_polling,
        "an active host turn prevents final teardown"
    );
    assert_eq!(
        retired_before_return, 0,
        "the host turn still owns task storage"
    );
    assert!(
        !dropped_during_poll.load(Ordering::Acquire),
        "the reaper retired a sibling while a host turn was polling"
    );
    assert!(matches!(pump_result, Err(RuntimePumpError::Shutdown)));
    assert!(
        eventually_completed,
        "teardown completes after the host turn"
    );
    assert_eq!(drops.load(Ordering::Acquire), 1);
    assert!(parked.is_finished());
    assert!(occupied.is_finished());
}

fn queue_local_task_for_the_next_host_turn(
    runtime: &Runtime,
    retained_runtime: Option<asupersync::runtime::RuntimeHandle>,
    drops: Arc<AtomicUsize>,
    polled: Arc<AtomicBool>,
) -> asupersync::runtime::LocalJoinHandle<()> {
    let child_drops = Arc::clone(&drops);
    let child_polled = Arc::clone(&polled);
    let parent = runtime.handle().spawn(
        #[allow(clippy::async_yields_async)]
        async move {
            let local = Rc::new(());
            let capture = CountDrop(child_drops);
            Runtime::current_handle()
                .expect("host task has an ambient runtime handle")
                .try_spawn_local(async move {
                    let _local = local;
                    let _capture = capture;
                    let _retained_runtime = retained_runtime;
                    child_polled.store(true, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                })
                .expect("worker poll may queue a local task")
        },
    );
    for _ in 0..MAX_TURNS {
        if parent.is_finished() {
            break;
        }
        assert!(runtime.pump(1).expect("queue local admission").steps <= 1);
    }
    assert!(
        parent.is_finished(),
        "the parent must complete its one poll"
    );
    let child = completed(parent);
    assert!(!child.is_finished());
    assert!(
        !polled.load(Ordering::SeqCst),
        "the last parent poll retains its local admission for the next turn"
    );
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    child
}

#[test]
fn runtime_drop_cancels_local_admissions_before_the_owner_thread_exits() {
    let runtime = caller_runtime();
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicBool::new(false));
    let child = queue_local_task_for_the_next_host_turn(
        &runtime,
        None,
        Arc::clone(&drops),
        Arc::clone(&polled),
    );

    drop(runtime);

    assert!(
        child.is_finished(),
        "runtime drop must resolve its queued local join"
    );
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(!polled.load(Ordering::SeqCst));
    assert!(matches!(
        completed(child),
        Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
    ));
}

#[test]
fn explicit_shutdown_releases_runtime_captures_in_queued_local_admissions() {
    let runtime = caller_runtime();
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicBool::new(false));
    let child = queue_local_task_for_the_next_host_turn(
        &runtime,
        Some(runtime.handle()),
        Arc::clone(&drops),
        Arc::clone(&polled),
    );

    assert!(
        runtime.shutdown_timeout(WATCHDOG),
        "owner-thread cancellation must break a queued factory's runtime cycle"
    );
    assert!(child.is_finished());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(!polled.load(Ordering::SeqCst));
    assert!(matches!(
        completed(child),
        Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
    ));
}

#[test]
fn native_teardown_preserves_another_runtimes_local_admissions() {
    let first = caller_runtime();
    let second = caller_runtime();
    let first_drops = Arc::new(AtomicUsize::new(0));
    let first_polled = Arc::new(AtomicBool::new(false));
    let second_drops = Arc::new(AtomicUsize::new(0));
    let second_polled = Arc::new(AtomicBool::new(false));
    let first_child = queue_local_task_for_the_next_host_turn(
        &first,
        None,
        Arc::clone(&first_drops),
        Arc::clone(&first_polled),
    );
    let second_child = queue_local_task_for_the_next_host_turn(
        &second,
        None,
        Arc::clone(&second_drops),
        Arc::clone(&second_polled),
    );

    drop(first);

    assert!(first_child.is_finished());
    assert_eq!(first_drops.load(Ordering::SeqCst), 1);
    assert!(!first_polled.load(Ordering::SeqCst));
    assert!(!second_child.is_finished());
    assert_eq!(second_drops.load(Ordering::SeqCst), 0);
    assert!(!second_polled.load(Ordering::SeqCst));
    pump_until(&second, || second_polled.load(Ordering::SeqCst));
    assert!(!second_child.is_finished());
    assert!(second.shutdown_timeout(WATCHDOG));
    assert_eq!(second_drops.load(Ordering::SeqCst), 1);
    assert!(matches!(
        completed(first_child),
        Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
    ));
    assert!(matches!(
        completed(second_child),
        Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
    ));
}

#[test]
fn a_stopped_owner_turn_retires_queued_and_parked_local_runtime_captures() {
    for admit_before_shutdown in [false, true] {
        let runtime = caller_runtime();
        let drops = Arc::new(AtomicUsize::new(0));
        let polled = Arc::new(AtomicBool::new(false));
        let child = queue_local_task_for_the_next_host_turn(
            &runtime,
            Some(runtime.handle()),
            Arc::clone(&drops),
            Arc::clone(&polled),
        );
        if admit_before_shutdown {
            pump_until(&runtime, || polled.load(Ordering::SeqCst));
        }

        let shutting_down = runtime.clone();
        std::thread::spawn(move || shutting_down.shutdown_background())
            .join()
            .expect("foreign shutdown closes admission");
        assert_eq!(
            drops.load(Ordering::SeqCst),
            0,
            "a foreign reaper cannot destroy owner-thread local captures"
        );

        assert!(matches!(runtime.pump(0), Err(RuntimePumpError::Shutdown)));
        assert!(matches!(runtime.pump(0), Err(RuntimePumpError::Shutdown)));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(polled.load(Ordering::SeqCst), admit_before_shutdown);
        assert!(child.is_finished());
        assert!(runtime.shutdown_timeout(WATCHDOG));
        assert!(matches!(
            completed(child),
            Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
        ));
    }
}

#[test]
fn shutdown_during_the_final_host_poll_retires_local_admissions_before_return() {
    let runtime = caller_runtime();
    let drops = Arc::new(AtomicUsize::new(0));
    let polled = Arc::new(AtomicBool::new(false));
    let queued = Arc::new(AtomicBool::new(false));
    let child_drops = Arc::clone(&drops);
    let child_polled = Arc::clone(&polled);
    let task_queued = Arc::clone(&queued);
    let retained_runtime = runtime.handle();
    let (queued_tx, queued_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let parent = runtime.handle().spawn(
        #[allow(clippy::async_yields_async)]
        async move {
            let local = Rc::new(());
            let capture = CountDrop(child_drops);
            let child = Runtime::current_handle()
                .expect("host task has an ambient runtime handle")
                .try_spawn_local(async move {
                    let _local = local;
                    let _capture = capture;
                    let _retained_runtime = retained_runtime;
                    child_polled.store(true, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                })
                .expect("queue local work during the last permitted poll");
            task_queued.store(true, Ordering::SeqCst);
            queued_tx
                .send(())
                .expect("announce the queued local admission");
            release_rx
                .recv_timeout(WATCHDOG)
                .expect("release the last host poll");
            child
        },
    );
    let shutting_down = runtime.clone();
    let shutdown = std::thread::spawn(move || {
        queued_rx
            .recv_timeout(WATCHDOG)
            .expect("the host queued local work inside its poll");
        shutting_down.shutdown_background();
        let _ = release_tx.send(());
    });

    let mut final_turn = None;
    for _ in 0..MAX_TURNS {
        let result = runtime.pump(1);
        if queued.load(Ordering::SeqCst) || result.is_err() {
            final_turn = Some(result);
            break;
        }
    }
    // Release/join the shutdown actor and finish teardown before asserting,
    // including when the old pump returns a stale budget-exhausted report.
    let shutdown_result = shutdown.join();
    let retired_before_return = drops.load(Ordering::SeqCst);
    let parent_finished = parent.is_finished();
    let teardown_completed = runtime.shutdown_timeout(WATCHDOG);

    assert!(shutdown_result.is_ok());
    assert!(matches!(final_turn, Some(Err(RuntimePumpError::Shutdown))));
    assert_eq!(retired_before_return, 1);
    assert!(parent_finished);
    assert!(teardown_completed);
    assert!(!polled.load(Ordering::SeqCst));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    let child = completed(parent);
    assert!(child.is_finished());
    assert!(matches!(
        completed(child),
        Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
    ));
}

#[test]
fn reentrant_pumping_returns_busy_and_preserves_the_outer_turn() {
    let runtime = Arc::new(caller_runtime());
    let nested_runtime = Arc::clone(&runtime);
    let task = runtime.handle().spawn(async move {
        assert!(matches!(
            nested_runtime.pump(1),
            Err(RuntimePumpError::Busy)
        ));
        73_usize
    });

    pump_until(&runtime, || task.is_finished());
    assert_eq!(completed(task), 73);
    let next = runtime.handle().spawn(async { 19_usize });
    pump_until(&runtime, || next.is_finished());
    assert_eq!(completed(next), 19);
}

#[test]
fn non_send_children_survive_between_host_turns() {
    let runtime = caller_runtime();
    let started = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let drops = Arc::new(AtomicUsize::new(0));
    let child_started = Arc::clone(&started);
    let child_finished = Arc::clone(&finished);
    let child_drops = Arc::clone(&drops);

    let parent = runtime.handle().spawn(async move {
        let cx = Cx::current().expect("task has an installed context");
        let mut child = {
            let local = Rc::new(Cell::new(40_usize));
            cx.spawn_local(move |_| async move {
                let _drop = CountDrop(child_drops);
                child_started.store(true, Ordering::SeqCst);
                local.set(local.get() + 1);
                yield_now().await;
                assert_eq!(local.get(), 41);
                local.set(local.get() + 1);
                child_finished.store(true, Ordering::SeqCst);
                local.get()
            })
            .expect("host turn installs the local spawn lane")
        };
        child.join(&cx).await.expect("local child completes")
    });

    for _ in 0..MAX_TURNS {
        if started.load(Ordering::SeqCst) {
            break;
        }
        assert!(runtime.pump(1).expect("single local-task turn").steps <= 1);
    }
    assert!(started.load(Ordering::SeqCst));
    assert!(!finished.load(Ordering::SeqCst));
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert!(!parent.is_finished());

    pump_until(&runtime, || parent.is_finished());
    assert_eq!(completed(parent), 42);
    assert!(finished.load(Ordering::SeqCst));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn cross_thread_wakes_notify_the_host_without_driving_tasks() {
    let runtime = caller_runtime();
    let notifications = Arc::new(AtomicUsize::new(0));
    let callback_notifications = Arc::clone(&notifications);
    runtime
        .set_wake_notifier(Arc::new(move || {
            callback_notifications.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install host wake notifier");

    let (sender, mut receiver) = oneshot::channel::<usize>();
    let started = Arc::new(AtomicBool::new(false));
    let task_started = Arc::clone(&started);
    let task = runtime.handle().spawn(async move {
        let cx = Cx::current().expect("task context");
        task_started.store(true, Ordering::SeqCst);
        receiver.recv(&cx).await.expect("cross-thread value")
    });
    pump_until(&runtime, || started.load(Ordering::SeqCst));
    assert!(!task.is_finished());
    let before = notifications.load(Ordering::SeqCst);

    std::thread::spawn(move || {
        sender
            .send_blocking(91)
            .expect("publish cross-thread value")
    })
    .join()
    .expect("sender thread completes");

    assert!(
        notifications.load(Ordering::SeqCst) > before,
        "an external wake must signal the host before its next turn"
    );
    assert!(!task.is_finished(), "a notifier must not drive the runtime");
    pump_until(&runtime, || task.is_finished());
    assert_eq!(completed(task), 91);
}

#[test]
fn installing_a_notifier_signals_work_queued_before_the_host_attaches() {
    let runtime = caller_runtime();
    let task = runtime.handle().spawn(async { 47_usize });
    let notifications = Arc::new(AtomicUsize::new(0));
    let callback_notifications = Arc::clone(&notifications);

    runtime
        .set_wake_notifier(Arc::new(move || {
            callback_notifications.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("attach host to existing runtime work");

    assert!(
        notifications.load(Ordering::SeqCst) > 0,
        "installation must signal work queued before the callback existed"
    );
    assert!(
        !task.is_finished(),
        "initial notification only schedules a host turn"
    );
    pump_until(&runtime, || task.is_finished());
    assert_eq!(completed(task), 47);
}

#[test]
fn replacing_and_clearing_notifiers_releases_their_captures() {
    let runtime = caller_runtime();
    let first_calls = Arc::new(AtomicUsize::new(0));
    let first_drops = Arc::new(AtomicUsize::new(0));
    let first_capture = CountDrop(Arc::clone(&first_drops));
    let callback_first_calls = Arc::clone(&first_calls);
    runtime
        .set_wake_notifier(Arc::new(move || {
            let _keep_capture = &first_capture;
            callback_first_calls.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install first notifier");
    assert_eq!(first_drops.load(Ordering::SeqCst), 0);
    let first_before = first_calls.load(Ordering::SeqCst);

    let second_calls = Arc::new(AtomicUsize::new(0));
    let second_drops = Arc::new(AtomicUsize::new(0));
    let second_capture = CountDrop(Arc::clone(&second_drops));
    let callback_second_calls = Arc::clone(&second_calls);
    runtime
        .set_wake_notifier(Arc::new(move || {
            let _keep_capture = &second_capture;
            callback_second_calls.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("replace notifier");
    assert_eq!(first_drops.load(Ordering::SeqCst), 1);
    assert_eq!(second_drops.load(Ordering::SeqCst), 0);
    let second_before = second_calls.load(Ordering::SeqCst);

    let first_task = runtime.handle().spawn(async { 11_usize });
    assert_eq!(first_calls.load(Ordering::SeqCst), first_before);
    assert!(second_calls.load(Ordering::SeqCst) > second_before);
    pump_until(&runtime, || first_task.is_finished());
    assert_eq!(completed(first_task), 11);

    runtime.clear_wake_notifier().expect("detach host notifier");
    assert_eq!(second_drops.load(Ordering::SeqCst), 1);
    let detached_calls = second_calls.load(Ordering::SeqCst);
    let second_task = runtime.handle().spawn(async { 29_usize });
    pump_until(&runtime, || second_task.is_finished());
    assert_eq!(completed(second_task), 29);
    assert_eq!(first_calls.load(Ordering::SeqCst), first_before);
    assert_eq!(second_calls.load(Ordering::SeqCst), detached_calls);
    runtime
        .clear_wake_notifier()
        .expect("clearing twice is harmless");
}

#[test]
fn retained_wakers_and_timer_handles_do_not_keep_host_captures_alive() {
    let timers = TimerDriverHandle::with_wall_clock();
    let runtime = RuntimeBuilder::caller_driven()
        .with_timer_driver(timers.clone())
        .build()
        .expect("build runtime with externally retained timers");
    let calls = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let capture = CountDrop(Arc::clone(&drops));
    let callback_calls = Arc::clone(&calls);
    runtime
        .set_wake_notifier(Arc::new(move || {
            let _keep_capture = &capture;
            callback_calls.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install host notifier");

    let saved_waker = Arc::new(Mutex::new(None));
    let task_waker = Arc::clone(&saved_waker);
    let task = runtime.handle().spawn(poll_fn(move |cx| {
        *task_waker.lock().expect("waker slot") = Some(cx.waker().clone());
        Poll::<()>::Pending
    }));
    pump_until(&runtime, || {
        saved_waker.lock().expect("waker slot").is_some()
    });
    let waker = saved_waker
        .lock()
        .expect("waker slot")
        .take()
        .expect("task exported its waker");
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    drop(task);
    drop(runtime);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    let after_drop = calls.load(Ordering::SeqCst);
    waker.wake_by_ref();
    let timer = timers.register(
        timers.now() + Duration::from_secs(30),
        Waker::noop().clone(),
    );
    assert_eq!(calls.load(Ordering::SeqCst), after_drop);
    assert!(timers.cancel(&timer));
}

#[test]
fn external_earlier_timer_registration_and_update_notify_the_host() {
    let timers = TimerDriverHandle::with_wall_clock();
    let runtime = RuntimeBuilder::caller_driven()
        .with_timer_driver(timers.clone())
        .build()
        .expect("build runtime with shared native timer driver");
    let notifications = Arc::new(AtomicUsize::new(0));
    let callback_notifications = Arc::clone(&notifications);
    runtime
        .set_wake_notifier(Arc::new(move || {
            callback_notifications.fetch_add(1, Ordering::SeqCst);
        }))
        .expect("install timer host notifier");

    let later = timers.register(
        timers.now() + Duration::from_secs(60),
        Waker::noop().clone(),
    );
    let before_register = notifications.load(Ordering::SeqCst);
    let registration_timers = timers.clone();
    let earlier = std::thread::spawn(move || {
        registration_timers.register(
            registration_timers.now() + Duration::from_secs(20),
            Waker::noop().clone(),
        )
    })
    .join()
    .expect("external timer registration completes");
    assert!(
        notifications.load(Ordering::SeqCst) > before_register,
        "an earlier external timer must invalidate the host's previous wake time"
    );
    let next = runtime
        .pump(1)
        .expect("observe externally registered deadline")
        .next_wake_after
        .expect("external timer has a host deadline");
    assert!(next <= Duration::from_secs(20));

    let before_update = notifications.load(Ordering::SeqCst);
    let update_timers = timers.clone();
    let updated = std::thread::spawn(move || {
        update_timers.update(
            &later,
            update_timers.now() + Duration::from_secs(10),
            Waker::noop().clone(),
        )
    })
    .join()
    .expect("external timer update completes");
    assert!(
        notifications.load(Ordering::SeqCst) > before_update,
        "moving an existing timer earlier must signal the host"
    );
    let next = runtime
        .pump(1)
        .expect("observe updated external deadline")
        .next_wake_after
        .expect("updated timer has a host deadline");
    assert!(next <= Duration::from_secs(10));
    assert!(timers.cancel(&earlier));
    assert!(timers.cancel(&updated));
}

#[cfg(all(feature = "full-runtime", any(unix, windows)))]
#[test]
fn native_readiness_is_polled_on_each_nonzero_host_turn() {
    use asupersync::runtime::{Event, Interest, IoDriverHandle, LabReactor};
    use std::task::Wake;

    // LabReactor never inspects the source descriptor. These implementations
    // name a virtual registration without opening an OS resource.
    struct LabSource;

    #[cfg(unix)]
    impl std::os::fd::AsRawFd for LabSource {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            0
        }
    }

    #[cfg(windows)]
    impl std::os::windows::io::AsRawSocket for LabSource {
        fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
            0
        }
    }

    struct CountWake(Arc<AtomicUsize>);

    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let lab = Arc::new(LabReactor::new());
    let driver = IoDriverHandle::new(lab.clone());
    let runtime = RuntimeBuilder::caller_driven()
        .with_io_driver(driver.clone())
        .build()
        .expect("build host runtime with lab I/O");
    let wakes = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(CountWake(Arc::clone(&wakes))));
    let mut registration = driver
        .register(&LabSource, Interest::READABLE, waker.clone())
        .expect("register virtual readable source");
    let token = registration.token();
    let initial_time = lab.now();

    // There are no ready tasks or events, but the registration still needs
    // future polling. The host must receive a finite, nonzero sleep bound.
    let before = driver.stats();
    let idle = runtime.pump(1).expect("poll pending I/O");
    assert_eq!(idle.steps, 0);
    assert!(!idle.budget_exhausted);
    let wait = idle
        .next_wake_after
        .expect("pending I/O must prevent indefinite host sleep");
    assert!(wait > Duration::ZERO);
    assert!(wait <= Duration::from_millis(250));
    assert_eq!(driver.stats().polls, before.polls + 1);
    assert_eq!(wakes.load(Ordering::SeqCst), 0);
    assert_eq!(lab.now(), initial_time);

    // A blocking or time-advancing reactor turn would consume this event
    // before the test advances virtual time.
    lab.inject_event(token, Event::readable(token), Duration::from_secs(1));

    // Four turns are far below the ordinary worker's 64-step busy-I/O
    // cadence. Every nonzero host turn must independently poll readiness.
    for expected_wakes in 1..=4_usize {
        assert!(
            registration
                .rearm(Interest::READABLE, &waker)
                .expect("rearm virtual readable source")
        );
        lab.set_ready(token, Event::readable(token));
        let before = driver.stats();

        let zero = runtime.pump(0).expect("zero-budget I/O turn");
        assert_eq!(zero.steps, 0);
        assert_eq!(driver.stats().polls, before.polls);
        assert_eq!(driver.stats().events_received, before.events_received);
        assert_eq!(wakes.load(Ordering::SeqCst), expected_wakes - 1);

        let report = runtime.pump(1).expect("deliver immediate readiness");
        let after = driver.stats();
        assert_eq!(report.steps, 0);
        assert!(!report.budget_exhausted);
        assert_eq!(after.polls, before.polls + 1);
        assert_eq!(after.events_received, before.events_received + 1);
        assert_eq!(after.wakers_dispatched, before.wakers_dispatched + 1);
        assert_eq!(wakes.load(Ordering::SeqCst), expected_wakes);
        assert_eq!(lab.now(), initial_time);
    }

    // Only the delayed event remains. Polling must return immediately
    // without advancing virtual time or delivering that future readiness.
    let before = driver.stats();
    let waiting = runtime
        .pump(1)
        .expect("poll future readiness without waiting");
    let after = driver.stats();
    assert_eq!(waiting.steps, 0);
    assert!(!waiting.budget_exhausted);
    assert_eq!(after.polls, before.polls + 1);
    assert_eq!(after.events_received, before.events_received);
    assert_eq!(after.wakers_dispatched, before.wakers_dispatched);
    assert_eq!(wakes.load(Ordering::SeqCst), 4);
    assert_eq!(lab.now(), initial_time);
    let wait = waiting
        .next_wake_after
        .expect("pending I/O retains its finite host wake bound");
    assert!(wait > Duration::ZERO);
    assert!(wait <= Duration::from_millis(250));

    registration
        .deregister()
        .expect("remove virtual I/O registration");
    assert_eq!(
        runtime
            .pump(1)
            .expect("idle after deregistration")
            .next_wake_after,
        None
    );
}

#[test]
fn a_pending_native_timer_provides_the_hosts_next_wake_hint() {
    let runtime = caller_runtime();
    let delay = Duration::from_secs(30);
    let task = runtime.handle().spawn(async move {
        let cx = Cx::current().expect("timer task context");
        sleep(cx.now(), delay).await;
    });

    let report = runtime.pump(TURN_BUDGET).expect("register native timer");
    assert!(report.steps <= TURN_BUDGET);
    assert!(!report.budget_exhausted);
    assert!(
        !task.is_finished(),
        "a host turn must not wait for the timer"
    );
    let next = report
        .next_wake_after
        .expect("pending timer has a host hint");
    assert!(next <= delay);
}

#[test]
fn native_timer_deadlines_advance_between_host_turns() {
    let runtime = caller_runtime();
    let delay = Duration::from_millis(25);
    let task = runtime.handle().spawn(async move {
        let cx = Cx::current().expect("timer task context");
        let started = Instant::now();
        sleep(cx.now(), delay).await;
        started.elapsed()
    });

    let watchdog = Instant::now();
    while !task.is_finished() {
        assert!(
            watchdog.elapsed() < WATCHDOG,
            "native timer stopped advancing"
        );
        let report = runtime.pump(TURN_BUDGET).expect("native timer host turn");
        assert!(report.steps <= TURN_BUDGET);
        if !task.is_finished() {
            let next = report
                .next_wake_after
                .expect("parked timer has a wake hint");
            std::thread::sleep(next.min(Duration::from_millis(5)));
        }
    }

    assert!(
        completed(task) >= delay,
        "native timer fired before its deadline"
    );
}

#[test]
fn root_drain_cleans_up_a_task_parked_by_a_host_turn() {
    let runtime = caller_runtime();
    let (_sender, mut receiver) = oneshot::channel::<()>();
    let started = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    let drops = Arc::new(AtomicUsize::new(0));
    let task_started = Arc::clone(&started);
    let task_cancelled = Arc::clone(&cancelled);
    let task_drops = Arc::clone(&drops);
    let task = runtime.handle().spawn(async move {
        let cx = Cx::current().expect("cancelled task context");
        let _drop = CountDrop(task_drops);
        task_started.store(true, Ordering::SeqCst);
        task_cancelled.store(receiver.recv(&cx).await.is_err(), Ordering::SeqCst);
    });
    pump_until(&runtime, || started.load(Ordering::SeqCst));
    assert!(!task.is_finished());
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    let report = runtime.shutdown_drained(WATCHDOG);
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent);
    assert!(task.is_finished());
    assert!(cancelled.load(Ordering::SeqCst));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(runtime.is_quiescent());
}

#[cfg(all(feature = "full-runtime", any(unix, windows)))]
mod io_registration_wakes {
    use super::{CountDrop, WATCHDOG};
    use asupersync::runtime::{
        Interest, IoDriverHandle, LabReactor, Runtime, RuntimeBuilder, RuntimePumpError,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Waker;
    use std::time::Duration;

    // The lab reactor uses only the registration token, not an OS descriptor.
    struct LabSource;

    #[cfg(unix)]
    impl std::os::fd::AsRawFd for LabSource {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            0
        }
    }

    #[cfg(windows)]
    impl std::os::windows::io::AsRawSocket for LabSource {
        fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
            0
        }
    }

    fn host_runtime(driver: IoDriverHandle) -> Runtime {
        RuntimeBuilder::caller_driven()
            .with_io_driver(driver)
            .build()
            .expect("build caller-driven I/O host")
    }

    fn notifications(runtime: &Runtime) -> Arc<AtomicUsize> {
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        runtime
            .set_wake_notifier(Arc::new(move || {
                callback_calls.fetch_add(1, Ordering::SeqCst);
            }))
            .expect("install I/O host notifier");
        calls
    }

    #[test]
    fn external_registration_wakes_an_idle_host_before_its_next_turn() {
        let lab = Arc::new(LabReactor::new());
        let driver = IoDriverHandle::new(lab);
        let runtime = host_runtime(driver.clone());
        let calls = notifications(&runtime);
        let idle = runtime.pump(1).expect("observe an empty I/O host");
        assert_eq!(idle.steps, 0);
        assert_eq!(idle.next_wake_after, None);
        let before_calls = calls.load(Ordering::SeqCst);
        let before_stats = driver.stats();

        let registering = driver.clone();
        let registration = std::thread::spawn(move || {
            registering.register(&LabSource, Interest::READABLE, Waker::noop().clone())
        })
        .join()
        .expect("external registration thread completes")
        .expect("external source is registered");

        // No host turn has run since the indefinite-sleep hint. Publishing the
        // registration itself must interrupt that sleep without polling I/O.
        assert!(
            calls.load(Ordering::SeqCst) > before_calls,
            "new I/O must wake a host that previously had no deadline"
        );
        assert_eq!(driver.stats().polls, before_stats.polls);
        assert_eq!(driver.stats().events_received, before_stats.events_received);
        let report = runtime.pump(1).expect("observe newly registered I/O");
        let wait = report
            .next_wake_after
            .expect("the registration gives the awakened host a finite polling bound");
        assert!(wait > Duration::ZERO);
        assert!(wait <= Duration::from_millis(250));

        registration
            .deregister()
            .expect("remove external registration");
        runtime.clear_wake_notifier().expect("detach I/O host");
    }

    #[test]
    fn independently_constructed_handles_notify_and_respect_host_detachment() {
        let lab = Arc::new(LabReactor::new());
        let serviced = IoDriverHandle::new(lab.clone());
        let runtime = host_runtime(serviced);
        let calls = notifications(&runtime);
        assert_eq!(
            runtime
                .pump(1)
                .expect("observe an empty host")
                .next_wake_after,
            None
        );

        // This is a separate constructor after the host subscribed, not a
        // clone of the handle installed in the runtime.
        let publisher = IoDriverHandle::new(lab.clone());
        let before = calls.load(Ordering::SeqCst);
        let first = publisher
            .register(&LabSource, Interest::READABLE, Waker::noop().clone())
            .expect("register through an independent shared-reactor handle");
        assert!(
            calls.load(Ordering::SeqCst) > before,
            "host subscriptions belong to the shared physical dispatcher"
        );

        runtime
            .clear_wake_notifier()
            .expect("detach host notification");
        let after_clear = calls.load(Ordering::SeqCst);
        let detached = publisher
            .register(&LabSource, Interest::READABLE, Waker::noop().clone())
            .expect("I/O remains usable while its host callback is detached");
        assert_eq!(calls.load(Ordering::SeqCst), after_clear);

        let replacement_calls = notifications(&runtime);
        let replacement_before = replacement_calls.load(Ordering::SeqCst);
        let another_publisher = IoDriverHandle::new(lab);
        let reattached = another_publisher
            .register(&LabSource, Interest::READABLE, Waker::noop().clone())
            .expect("register after the host attaches a replacement callback");
        assert!(replacement_calls.load(Ordering::SeqCst) > replacement_before);
        assert_eq!(calls.load(Ordering::SeqCst), after_clear);

        first.deregister().expect("remove first registration");
        detached
            .deregister()
            .expect("remove detached-host registration");
        reattached
            .deregister()
            .expect("remove replacement-host registration");
        runtime
            .clear_wake_notifier()
            .expect("detach replacement callback");
    }

    #[test]
    fn shared_reactor_preserves_live_host_notifications_after_peer_shutdown() {
        let lab = Arc::new(LabReactor::new());
        let publisher = IoDriverHandle::new(lab.clone());
        let first = host_runtime(IoDriverHandle::new(lab.clone()));
        let second = host_runtime(IoDriverHandle::new(lab));
        let first_calls = Arc::new(AtomicUsize::new(0));
        let first_drops = Arc::new(AtomicUsize::new(0));
        let first_capture = CountDrop(Arc::clone(&first_drops));
        let first_callback_calls = Arc::clone(&first_calls);
        first
            .set_wake_notifier(Arc::new(move || {
                let _keep_capture = &first_capture;
                first_callback_calls.fetch_add(1, Ordering::SeqCst);
            }))
            .expect("install first host notifier");

        let second_calls = Arc::new(AtomicUsize::new(0));
        let second_drops = Arc::new(AtomicUsize::new(0));
        let second_capture = CountDrop(Arc::clone(&second_drops));
        let second_callback_calls = Arc::clone(&second_calls);
        second
            .set_wake_notifier(Arc::new(move || {
                let _keep_capture = &second_capture;
                second_callback_calls.fetch_add(1, Ordering::SeqCst);
            }))
            .expect("install second host notifier");
        assert_eq!(
            first
                .pump(1)
                .expect("observe first idle host")
                .next_wake_after,
            None
        );
        assert_eq!(
            second
                .pump(1)
                .expect("observe second idle host")
                .next_wake_after,
            None
        );

        let first_before = first_calls.load(Ordering::SeqCst);
        let second_before = second_calls.load(Ordering::SeqCst);
        let shared = publisher
            .register(&LabSource, Interest::READABLE, Waker::noop().clone())
            .expect("publish work to both I/O hosts");
        assert!(first_calls.load(Ordering::SeqCst) > first_before);
        assert!(second_calls.load(Ordering::SeqCst) > second_before);

        // The manually retained driver must not keep a dropped host or its
        // callback captures alive, and pruning that host must preserve peers.
        drop(first);
        assert_eq!(first_drops.load(Ordering::SeqCst), 1);
        assert_eq!(second_drops.load(Ordering::SeqCst), 0);
        let first_after_drop = first_calls.load(Ordering::SeqCst);
        let second_before = second_calls.load(Ordering::SeqCst);
        let surviving = publisher
            .register(&LabSource, Interest::READABLE, Waker::noop().clone())
            .expect("publish work after one host drops");
        assert_eq!(first_calls.load(Ordering::SeqCst), first_after_drop);
        assert!(second_calls.load(Ordering::SeqCst) > second_before);

        // A retained Runtime value after explicit shutdown must also stop
        // notifications, while the independent manual driver remains usable.
        second.clone().shutdown_background();
        assert!(matches!(second.pump(1), Err(RuntimePumpError::Shutdown)));
        let second_after_shutdown = second_calls.load(Ordering::SeqCst);
        let after_shutdown = publisher
            .register(&LabSource, Interest::READABLE, Waker::noop().clone())
            .expect("manual registration survives runtime-service shutdown");
        assert_eq!(first_calls.load(Ordering::SeqCst), first_after_drop);
        assert_eq!(second_calls.load(Ordering::SeqCst), second_after_shutdown);
        second
            .clear_wake_notifier()
            .expect("release the stopped host callback");
        assert_eq!(second_drops.load(Ordering::SeqCst), 1);
        assert!(second.shutdown_timeout(WATCHDOG));

        shared.deregister().expect("remove shared registration");
        surviving
            .deregister()
            .expect("remove surviving-host registration");
        after_shutdown
            .deregister()
            .expect("remove post-shutdown registration");
    }
}

mod native_local_hosts {
    use super::*;
    use asupersync::runtime::{NativeLocalHost, SpawnError};

    fn pump_host_until(host: &NativeLocalHost<'_>, mut finished: impl FnMut() -> bool) {
        for _ in 0..MAX_TURNS {
            if finished() {
                return;
            }
            let report = host.pump(TURN_BUDGET).expect("bound host turn succeeds");
            assert!(report.steps <= TURN_BUDGET);
        }
        assert!(finished(), "bound host did not finish ready local work");
    }

    #[test]
    fn a_native_host_submits_non_send_work_before_and_between_turns() {
        let runtime = caller_runtime();
        assert_eq!(runtime.pump(0).expect("probe without binding").steps, 0);
        let host = runtime.native_host().expect("bind before the first turn");
        let state = Rc::new(Cell::new(40_usize));
        let task_state = Rc::clone(&state);
        let first = host
            .try_spawn_local(async move {
                task_state.set(task_state.get() + 1);
                yield_now().await;
                task_state.set(task_state.get() + 1);
                task_state
            })
            .expect("submit a local future from the host thread");

        assert_eq!(state.get(), 40);
        assert!(!first.is_finished());
        let zero = host.pump(0).expect("bound zero-budget turn");
        assert_eq!(zero.steps, 0);
        assert!(zero.budget_exhausted);
        assert_eq!(state.get(), 40);

        for _ in 0..MAX_TURNS {
            if state.get() == 41 {
                break;
            }
            assert!(host.pump(1).expect("start the local future").steps <= 1);
        }
        assert_eq!(state.get(), 41);
        assert!(!first.is_finished());

        let second_state = Rc::new(Cell::new(0));
        let task_second_state = Rc::clone(&second_state);
        let second = host.spawn_local(async move {
            task_second_state.set(1);
            yield_now().await;
            task_second_state.set(2);
            73_usize
        });

        // A host view grants explicit local submission authority; holding it
        // does not install ambient worker TLS for the legacy Runtime method.
        assert!(matches!(
            runtime.try_spawn_local(async {}),
            Err(SpawnError::LocalSchedulerUnavailable)
        ));
        pump_host_until(&host, || first.is_finished() && second.is_finished());

        let returned = completed(first).expect("join the non-Send output");
        assert!(Rc::ptr_eq(&returned, &state));
        assert_eq!(returned.get(), 42);
        assert_eq!(completed(second).expect("join the later local task"), 73);
        assert_eq!(second_state.get(), 2);
        assert!(runtime.is_quiescent());
    }

    #[test]
    fn recreating_a_host_view_preserves_queued_and_parked_local_work() {
        let runtime = caller_runtime();
        let started = Rc::new(Cell::new(false));
        let ready = Rc::new(Cell::new(false));
        let queued_polled = Rc::new(Cell::new(false));
        let wake = Arc::new(Mutex::new(None::<Waker>));
        let drops = Arc::new(AtomicUsize::new(0));
        let (parked, queued) = {
            let host = runtime.native_host().expect("bind the local host");
            let task_started = Rc::clone(&started);
            let task_ready = Rc::clone(&ready);
            let task_wake = Arc::clone(&wake);
            let parked_capture = CountDrop(Arc::clone(&drops));
            let parked = host.spawn_local(async move {
                let _capture = parked_capture;
                task_started.set(true);
                poll_fn(move |cx| {
                    if task_ready.get() {
                        Poll::Ready(17_usize)
                    } else {
                        *task_wake.lock().expect("store the local task waker") =
                            Some(cx.waker().clone());
                        Poll::Pending
                    }
                })
                .await
            });
            pump_host_until(&host, || started.get());
            assert!(!parked.is_finished());

            let task_queued_polled = Rc::clone(&queued_polled);
            let queued_capture = CountDrop(Arc::clone(&drops));
            let queued = host.spawn_local(async move {
                let _capture = queued_capture;
                task_queued_polled.set(true);
                29_usize
            });
            (parked, queued)
        };

        assert!(!parked.is_finished());
        assert!(!queued.is_finished());
        assert!(!queued_polled.get());
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        let host = runtime.native_host().expect("recreate on the bound thread");
        ready.set(true);
        wake.lock()
            .expect("take the local task waker")
            .take()
            .expect("the parked task registered its waker")
            .wake();
        pump_host_until(&host, || parked.is_finished() && queued.is_finished());

        assert_eq!(completed(parked).expect("join the parked task"), 17);
        assert_eq!(completed(queued).expect("join the queued task"), 29);
        assert!(queued_polled.get());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn binding_survives_view_drop_and_refuses_foreign_runtime_driving() {
        let runtime = caller_runtime();
        let polled = Rc::new(Cell::new(false));
        let task_polled = Rc::clone(&polled);
        let task = {
            let host = runtime.native_host().expect("bind the original owner");
            host.spawn_local(async move {
                task_polled.set(true);
                43_usize
            })
        };
        let foreign_runtime = runtime.clone();
        let refused = std::thread::spawn(move || {
            (
                matches!(foreign_runtime.native_host(), Err(RuntimePumpError::Busy)),
                matches!(foreign_runtime.pump(0), Err(RuntimePumpError::Busy)),
                matches!(foreign_runtime.pump(1), Err(RuntimePumpError::Busy)),
            )
        })
        .join()
        .expect("foreign affinity probes return");

        assert_eq!(refused, (true, true, true));
        assert!(!polled.get());
        assert!(!task.is_finished());
        let host = runtime
            .native_host()
            .expect("the original owner still binds");
        pump_host_until(&host, || task.is_finished());
        assert_eq!(completed(task).expect("join on the original owner"), 43);
        assert!(polled.get());
    }

    #[test]
    fn late_binding_is_refused_without_pinning_an_unbound_send_runtime() {
        let runtime = caller_runtime();
        let first = runtime.pump(1).expect("perform an unbound host turn");
        assert_eq!(first.steps, 0);
        assert!(matches!(runtime.native_host(), Err(RuntimePumpError::Busy)));

        let task = runtime.handle().spawn(async { 61_usize });
        let transferred_runtime = runtime.clone();
        let value = std::thread::spawn(move || {
            pump_until(&transferred_runtime, || task.is_finished());
            completed(task)
        })
        .join()
        .expect("an unbound Send-only runtime can move between threads");
        assert_eq!(value, 61);
        assert!(matches!(runtime.native_host(), Err(RuntimePumpError::Busy)));

        let previously_driven = caller_runtime();
        assert_eq!(previously_driven.block_on(async { 19_usize }), 19);
        assert!(matches!(
            previously_driven.native_host(),
            Err(RuntimePumpError::Busy)
        ));
    }

    #[test]
    fn native_host_binding_refuses_ordinary_worker_topologies() {
        for builder in [
            RuntimeBuilder::current_thread(),
            RuntimeBuilder::new().worker_threads(2),
        ] {
            let runtime = builder.build().expect("build an ordinary worker runtime");
            assert!(matches!(
                runtime.native_host(),
                Err(RuntimePumpError::UnsupportedTopology)
            ));
        }
    }

    #[test]
    fn native_host_shutdown_cancels_queued_work_and_refuses_new_admissions() {
        let runtime = caller_runtime();
        let host = runtime.native_host().expect("bind before shutdown");
        let drops = Arc::new(AtomicUsize::new(0));
        let polled = Rc::new(Cell::new(false));
        let task_polled = Rc::clone(&polled);
        let queued_capture = CountDrop(Arc::clone(&drops));
        let retained_runtime = runtime.handle();
        let task = host.spawn_local(async move {
            let _capture = queued_capture;
            let _retained_runtime = retained_runtime;
            task_polled.set(true);
        });

        // Request shutdown while the borrowed host view is still live: queued
        // local admissions cancel synchronously (breaking the retained_runtime
        // cycle) and subsequent host operations refuse new work immediately.
        runtime.clone().shutdown_background();
        assert!(!polled.get());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(task.is_finished());
        assert!(matches!(
            completed(task),
            Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
        ));

        let rejected_capture = CountDrop(Arc::clone(&drops));
        let rejected_local = Rc::clone(&polled);
        assert!(matches!(
            host.try_spawn_local(async move {
                let _capture = rejected_capture;
                rejected_local.set(true);
            }),
            Err(SpawnError::RuntimeUnavailable)
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert!(!polled.get());
        assert!(matches!(host.pump(1), Err(RuntimePumpError::Shutdown)));
        assert!(matches!(
            runtime.native_host(),
            Err(RuntimePumpError::Shutdown)
        ));

        // Releasing the final owner reference after cancelling queued captures
        // allows bounded teardown to finish cleanly (no leaked worker loan).
        assert!(
            runtime.shutdown_timeout(WATCHDOG),
            "shutdown completes once the final runtime owner drops after cancelling queued local work"
        );
    }

    #[test]
    fn owner_thread_exit_cancels_bound_local_tasks_on_their_owner() {
        struct OwnerDrop {
            owner: std::thread::ThreadId,
            drops: Arc<AtomicUsize>,
            wrong_thread: Arc<AtomicBool>,
        }

        impl Drop for OwnerDrop {
            fn drop(&mut self) {
                if std::thread::current().id() != self.owner {
                    self.wrong_thread.store(true, Ordering::SeqCst);
                }
                self.drops.fetch_add(1, Ordering::SeqCst);
            }
        }

        let runtime = caller_runtime();
        let thread_runtime = runtime.clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let wrong_thread = Arc::new(AtomicBool::new(false));
        let thread_drops = Arc::clone(&drops);
        let thread_wrong = Arc::clone(&wrong_thread);
        let (parked, queued) = std::thread::spawn(move || {
            let host = thread_runtime.native_host().expect("bind the owner thread");
            let started = Rc::new(Cell::new(false));
            let task_started = Rc::clone(&started);
            let parked_capture = OwnerDrop {
                owner: std::thread::current().id(),
                drops: Arc::clone(&thread_drops),
                wrong_thread: Arc::clone(&thread_wrong),
            };
            let parked = host.spawn_local(async move {
                let _capture = parked_capture;
                task_started.set(true);
                std::future::pending::<()>().await;
            });
            pump_host_until(&host, || started.get());
            assert!(!parked.is_finished());

            let queued_local = Rc::new(());
            let queued_capture = OwnerDrop {
                owner: std::thread::current().id(),
                drops: thread_drops,
                wrong_thread: thread_wrong,
            };
            let queued = host.spawn_local(async move {
                let _local = queued_local;
                let _capture = queued_capture;
                std::future::pending::<()>().await;
            });
            (parked, queued)
        })
        .join()
        .expect("owner exits with both admitted and unadmitted local work");

        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert!(!wrong_thread.load(Ordering::SeqCst));
        let tasks: [_; 2] = (parked, queued).into();
        for task in tasks {
            assert!(task.is_finished());
            assert!(matches!(
                completed(task),
                Err(asupersync::runtime::JoinError::Cancelled(reason)) if reason.is_shutdown()
            ));
        }
        // Binding is permanent: owner exit retires its local work rather than
        // silently assigning the runtime's local lane to another OS thread.
        assert!(matches!(runtime.native_host(), Err(RuntimePumpError::Busy)));
        assert!(matches!(runtime.pump(0), Err(RuntimePumpError::Busy)));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

mod root_drain_turns {
    use super::*;
    use asupersync::runtime::{NativeLocalHost, SpawnError};
    use std::task::Wake;

    fn turn_until(host: &NativeLocalHost<'_>, mut done: impl FnMut() -> bool) {
        for _ in 0..MAX_TURNS {
            if done() {
                return;
            }
            let report = host.pump(1).expect("bounded root-drain turn");
            assert!(report.steps <= 1);
        }
        assert!(done(), "root cleanup did not advance within bounded turns");
    }

    #[test]
    fn a_root_drain_request_signals_the_host_without_closing_inline() {
        let runtime = caller_runtime();
        let host = runtime.native_host().expect("bind the host before close");
        let notifications = Arc::new(AtomicUsize::new(0));
        let callback_notifications = Arc::clone(&notifications);
        runtime
            .set_wake_notifier(Arc::new(move || {
                callback_notifications.fetch_add(1, Ordering::SeqCst);
            }))
            .expect("install a root-drain wake latch");
        let initial = runtime.root_drain_progress();
        assert_eq!(initial.live_tasks, 0);
        assert_eq!(initial.pending_spawns, 0);
        assert!(!initial.root_closed);
        assert!(!initial.is_quiescent(), "an empty open root is still live");

        let before = notifications.load(Ordering::SeqCst);
        runtime
            .request_root_drain()
            .expect("queue root cancellation");
        assert!(notifications.load(Ordering::SeqCst) > before);
        host.request_root_drain()
            .expect("repeat the queued request");
        for _ in 0..4 {
            assert_eq!(runtime.root_drain_progress(), initial);
            assert_eq!(host.root_drain_progress(), initial);
        }
        let zero = host.pump(0).expect("zero-budget close probe");
        assert_eq!(zero.steps, 0);
        assert_eq!(runtime.root_drain_progress(), initial);

        turn_until(&host, || host.root_drain_progress().is_quiescent());
        let closed = runtime.root_drain_progress();
        assert!(closed.root_closed);
        assert_eq!(closed.live_regions, 0);
        assert_eq!(closed.live_tasks, 0);
        host.request_root_drain().expect("repeat after root close");
        host.pump(1).expect("consume the harmless repeated close");
        assert_eq!(runtime.root_drain_progress(), closed);
    }

    #[test]
    fn host_turns_drain_local_cancellation_and_parked_prepared_finalizers() {
        let runtime = caller_runtime();
        let host = runtime.native_host().expect("bind the cleanup owner");
        runtime
            .configure_prepared_cleanup(2)
            .expect("reserve two root finalizers");
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let drops = Arc::new(AtomicUsize::new(0));

        let first_events = Arc::clone(&events);
        let first_capture = CountDrop(Arc::clone(&drops));
        assert!(
            runtime
                .prepare_async_cleanup(async move {
                    let _capture = first_capture;
                    first_events
                        .lock()
                        .expect("record first finalizer")
                        .push("first");
                })
                .is_ok(),
            "prepare the older finalizer"
        );

        let last_started = Arc::new(AtomicBool::new(false));
        let last_ready = Arc::new(AtomicBool::new(false));
        let last_waker = Arc::new(Mutex::new(None::<Waker>));
        let last_events = Arc::clone(&events);
        let finalizer_started = Arc::clone(&last_started);
        let finalizer_ready = Arc::clone(&last_ready);
        let finalizer_waker = Arc::clone(&last_waker);
        let last_capture = CountDrop(Arc::clone(&drops));
        assert!(
            runtime
                .prepare_async_cleanup(async move {
                    let _capture = last_capture;
                    last_events
                        .lock()
                        .expect("record finalizer start")
                        .push("last-start");
                    finalizer_started.store(true, Ordering::SeqCst);
                    poll_fn(move |cx| {
                        if finalizer_ready.load(Ordering::SeqCst) {
                            Poll::Ready(())
                        } else {
                            *finalizer_waker.lock().expect("retain finalizer wake") =
                                Some(cx.waker().clone());
                            Poll::Pending
                        }
                    })
                    .await;
                    last_events
                        .lock()
                        .expect("record finalizer finish")
                        .push("last-done");
                })
                .is_ok(),
            "prepare the newer finalizer"
        );

        let started = Rc::new(Cell::new(false));
        let task_started = Rc::clone(&started);
        let task_events = Arc::clone(&events);
        let task_capture = CountDrop(Arc::clone(&drops));
        let task = host.spawn_local(async move {
            let _capture = task_capture;
            let cx = Cx::current().expect("local task cancellation context");
            task_started.set(true);
            cx.cancelled().await;
            assert!(cx.checkpoint().is_err(), "acknowledge local cancellation");
            task_events
                .lock()
                .expect("record cancellation")
                .push("task-cancel");
            yield_now().await;
            task_events
                .lock()
                .expect("record task cleanup")
                .push("task-cleaned");
        });
        turn_until(&host, || started.get());
        assert!(!task.is_finished());
        host.request_root_drain()
            .expect("start cooperative root close");
        assert!(events.lock().expect("observe before driving").is_empty());

        turn_until(&host, || last_started.load(Ordering::SeqCst));
        assert!(task.is_finished());
        completed(task).expect("the local task completed its cleanup");
        assert_eq!(
            events.lock().expect("observe LIFO start").as_slice(),
            ["task-cancel", "task-cleaned", "last-start"]
        );
        let parked = host.root_drain_progress();
        assert!(!parked.is_quiescent());
        assert!(!parked.root_closed);
        assert!(parked.live_tasks > 0);
        assert!(parked.queued_finalizers > 0);
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // The event loop regains control while a real finalizer is Pending.
        // Progress reads and zero-budget turns cannot consume that cleanup.
        for _ in 0..4 {
            assert_eq!(runtime.root_drain_progress(), parked);
            assert_eq!(host.pump(0).expect("do not drive parked cleanup").steps, 0);
            assert_eq!(host.root_drain_progress(), parked);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
        last_ready.store(true, Ordering::SeqCst);
        last_waker
            .lock()
            .expect("take finalizer wake")
            .take()
            .expect("the finalizer registered a real wake")
            .wake();
        turn_until(&host, || host.root_drain_progress().is_quiescent());

        assert_eq!(
            events
                .lock()
                .expect("observe completed LIFO cleanup")
                .as_slice(),
            [
                "task-cancel",
                "task-cleaned",
                "last-start",
                "last-done",
                "first"
            ]
        );
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        let complete = runtime.root_drain_progress();
        assert!(complete.root_closed);
        assert_eq!(complete.live_tasks, 0);
        assert_eq!(complete.pending_obligations, 0);
        assert_eq!(complete.live_regions, 0);
        assert_eq!(complete.queued_finalizers, 0);
        assert_eq!(complete.pending_spawns, 0);
        assert!(!complete.has_pending_obligation_posts);
        assert!(!complete.has_outstanding_cancel_dispatches);
        assert!(!complete.has_prepared_cleanup_retirements);
        assert!(!complete.has_heap_retirements);

        // Duplicate shutdown requests must not restart either finalizer.
        runtime
            .request_root_drain()
            .expect("repeat completed shutdown");
        host.pump(1).expect("consume the repeated root command");
        assert!(host.root_drain_progress().is_quiescent());
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        assert_eq!(events.lock().expect("observe stable cleanup").len(), 5);
    }

    #[test]
    fn root_progress_counts_late_local_publications_until_admission_denial_retires() {
        let runtime = caller_runtime();
        let host = runtime.native_host().expect("bind the admission owner");
        host.request_root_drain().expect("close the empty root");
        turn_until(&host, || host.root_drain_progress().is_quiescent());

        let polled = Rc::new(Cell::new(false));
        let task_polled = Rc::clone(&polled);
        let drops = Arc::new(AtomicUsize::new(0));
        let capture = CountDrop(Arc::clone(&drops));
        let late = host
            .try_spawn_local(async move {
                let _capture = capture;
                task_polled.set(true);
            })
            .expect("publication precedes the worker's authoritative admission");
        let pending = host.root_drain_progress();
        assert!(pending.root_closed);
        assert_eq!(pending.live_tasks, 0);
        assert_eq!(pending.pending_spawns, 1);
        assert!(!pending.is_quiescent());
        assert!(!late.is_finished());

        for _ in 0..4 {
            assert_eq!(runtime.root_drain_progress(), pending);
        }
        host.pump(0)
            .expect("leave denied admission to a nonzero turn");
        assert_eq!(host.root_drain_progress(), pending);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(!polled.get());

        turn_until(&host, || host.root_drain_progress().is_quiescent());
        assert!(late.is_finished());
        assert!(matches!(
            completed(late),
            Err(asupersync::runtime::JoinError::Cancelled(_))
        ));
        assert!(!polled.get());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.root_drain_progress().pending_spawns, 0);
    }

    #[test]
    fn draining_one_host_preserves_another_runtimes_queued_local_work() {
        let first = caller_runtime();
        let second = caller_runtime();
        let first_host = first.native_host().expect("bind the first root");
        let second_host = second.native_host().expect("bind the second root");
        let polled = Rc::new(Cell::new(false));
        let task_polled = Rc::clone(&polled);
        let drops = Arc::new(AtomicUsize::new(0));
        let capture = CountDrop(Arc::clone(&drops));
        let survivor = second_host.spawn_local(async move {
            let _capture = capture;
            task_polled.set(true);
            83_usize
        });

        first
            .request_root_drain()
            .expect("request only the first root");
        turn_until(&first_host, || first.root_drain_progress().is_quiescent());
        assert!(!survivor.is_finished());
        assert!(!polled.get());
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        let second_pending = second.root_drain_progress();
        assert!(!second_pending.root_closed);
        assert_eq!(second_pending.pending_spawns, 1);
        assert!(!second_pending.is_quiescent());

        turn_until(&second_host, || survivor.is_finished());
        assert_eq!(completed(survivor).expect("join the unaffected task"), 83);
        assert!(polled.get());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!second.root_drain_progress().is_quiescent());
        second_host
            .request_root_drain()
            .expect("close the surviving root");
        turn_until(&second_host, || {
            second_host.root_drain_progress().is_quiescent()
        });
        assert!(first.root_drain_progress().is_quiescent());
    }

    #[test]
    fn a_foreign_root_request_waits_for_owner_turns_to_dispatch_cancellation() {
        struct CancellationWake {
            callbacks: Arc<AtomicUsize>,
            task: Waker,
        }

        impl Wake for CancellationWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.callbacks.fetch_add(1, Ordering::SeqCst);
                self.task.wake_by_ref();
            }
        }

        let runtime = caller_runtime();
        let host = runtime.native_host().expect("bind the local owner");
        let started = Rc::new(Cell::new(false));
        let task_started = Rc::clone(&started);
        let callbacks = Arc::new(AtomicUsize::new(0));
        let task_callbacks = Arc::clone(&callbacks);
        let cleaned = Arc::new(AtomicBool::new(false));
        let task_cleaned = Arc::clone(&cleaned);
        let task = host.spawn_local(async move {
            let cx = Cx::current().expect("registered cancellation context");
            task_started.set(true);
            let mut cancellation = std::pin::pin!(cx.cancelled());
            // Observe the public cancellation future through a forwarding
            // waker, so inline dispatch is visible without private Cx hooks.
            poll_fn(|task_cx| {
                let observer = Waker::from(Arc::new(CancellationWake {
                    callbacks: Arc::clone(&task_callbacks),
                    task: task_cx.waker().clone(),
                }));
                let mut observed_cx = Context::from_waker(&observer);
                cancellation.as_mut().poll(&mut observed_cx)
            })
            .await;
            assert!(cx.checkpoint().is_err(), "acknowledge root cancellation");
            assert!(
                cx.cancel_reason()
                    .is_some_and(|reason| reason.is_shutdown())
            );
            task_cleaned.store(true, Ordering::SeqCst);
            101_usize
        });
        turn_until(&host, || started.get());
        let before = host.root_drain_progress();
        let requester = runtime.clone();
        let observed = std::thread::spawn(move || {
            requester
                .request_root_drain()
                .expect("publish from another thread");
            requester
                .request_root_drain()
                .expect("repeat the foreign publication");
            requester.root_drain_progress()
        })
        .join()
        .expect("foreign request returns without borrowing the owner's worker");

        assert_eq!(observed, before);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert!(!cleaned.load(Ordering::SeqCst));
        assert!(!task.is_finished());
        host.pump(0)
            .expect("zero turns do not dispatch cancellation");
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert_eq!(host.root_drain_progress(), before);

        turn_until(&host, || host.root_drain_progress().is_quiescent());
        assert!(callbacks.load(Ordering::SeqCst) > 0);
        assert!(cleaned.load(Ordering::SeqCst));
        assert_eq!(
            completed(task).expect("join the cooperatively cleaned task"),
            101
        );

        runtime.clone().shutdown_background();
        assert!(matches!(
            runtime.request_root_drain(),
            Err(SpawnError::RuntimeUnavailable)
        ));
        assert!(matches!(
            host.request_root_drain(),
            Err(SpawnError::RuntimeUnavailable)
        ));
    }
}
