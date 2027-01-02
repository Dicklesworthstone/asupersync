//! A host with a scheduler of its own chooses the next task of a lab
//! (asupersync-8a41ym, asked for by FrankenOS).
//!
//! Everything here goes through the public API, as such a host does.

#![allow(missing_docs)]

use asupersync::Cx;
use asupersync::cx::ChildRegionSpec;
use asupersync::future::yield_now;
use asupersync::lab::runtime::ForcedScheduleLimits;
use asupersync::lab::{HostStepError, LabConfig, LabRuntime, ReadyChoice, StepOpening};
use asupersync::runtime::scheduler::DispatchLane;
use asupersync::time::sleep;
use asupersync::types::{Budget, CancelReason, TaskId};
use parking_lot::Mutex;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::thread;
use std::time::Duration;

type Log = Arc<Mutex<Vec<&'static str>>>;

fn lab_with(root: impl Future<Output = ()> + Send + 'static) -> (LabRuntime, TaskId) {
    let mut lab = LabRuntime::new(LabConfig::new(0x8A41));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = lab
        .state
        .create_task(region, Budget::INFINITE, root)
        .expect("create the root task");
    lab.scheduler.lock().schedule(task, 0);
    (lab, task)
}

/// A task that starts "a" and "b" with `Cx::spawn` and waits for them. Each
/// runs, yields and runs again.
fn two_children(log: Log) -> LabRuntime {
    let root = async move {
        let cx = Cx::current().expect("a lab task has a context");
        let children = ["a", "b"].map(|name| {
            let log = Arc::clone(&log);
            cx.spawn(move |_cx| async move {
                log.lock().push(name);
                yield_now().await;
                log.lock().push(name);
            })
            .expect("spawn a child")
        });
        for mut child in children {
            child.join(&cx).await.expect("a child ends");
        }
    };
    lab_with(root).0
}

/// The same two children, but each sleeps in between, for the same time.
fn two_sleepers(log: Log) -> LabRuntime {
    let root = async move {
        let cx = Cx::current().expect("a lab task has a context");
        let children = ["a", "b"].map(|name| {
            let log = Arc::clone(&log);
            cx.spawn(move |cx| async move {
                log.lock().push(name);
                sleep(cx.now(), Duration::from_millis(1)).await;
                log.lock().push(name);
            })
            .expect("spawn a child")
        });
        for mut child in children {
            child.join(&cx).await.expect("a child ends");
        }
    };
    lab_with(root).0
}

/// Opens the next step that has choices.
fn open(lab: &mut LabRuntime) -> Vec<ReadyChoice> {
    for _ in 0..16 {
        match lab.open_step().expect("a host may choose here") {
            StepOpening::Open => return lab.ready_choices(64).expect("a complete list"),
            StepOpening::Spent => {}
            StepOpening::Idle => panic!("nothing can run"),
        }
    }
    panic!("the runtime uses every step for itself");
}

/// Runs until nothing is left to do. `choose` picks from each list.
fn drive(lab: &mut LabRuntime, mut choose: impl FnMut(&[ReadyChoice]) -> usize) {
    for _ in 0..256 {
        match lab.open_step().expect("a host may choose here") {
            StepOpening::Open => {
                let choices = lab.ready_choices(64).expect("a complete list");
                let choice = choices[choose(&choices)];
                lab.step_choice(choice).expect("a listed choice is valid");
            }
            StepOpening::Spent => {}
            StepOpening::Idle => {
                if lab.advance_to_next_timer() == 0 {
                    return;
                }
            }
        }
    }
    panic!("the run does not end");
}

/// Records the run that `choose` makes and replays it on a fresh runtime.
fn record_and_replay(
    workload: fn(Log) -> LabRuntime,
    choose: impl FnMut(&[ReadyChoice]) -> usize,
) -> Vec<&'static str> {
    let log = Log::default();
    let mut lab = workload(Arc::clone(&log));
    lab.start_forced_schedule_recording(256)
        .expect("start the recording");
    drive(&mut lab, choose);
    assert!(lab.is_quiescent());
    let schedule = lab
        .finish_forced_schedule_recording()
        .expect("a complete recording");

    let replayed = Log::default();
    let mut fresh = workload(Arc::clone(&replayed));
    let report = fresh
        .run_forced_schedule(&schedule, ForcedScheduleLimits::new(256, 1024))
        .expect("the recording of a host replays");
    assert!(report.quiescent);
    assert_eq!(report.dispatches, schedule.dispatches().len());
    assert_eq!(report.schedule_hash, schedule.terminal_schedule_hash());
    let log = log.lock().clone();
    assert_eq!(*replayed.lock(), log);
    log
}

#[test]
fn the_host_runs_two_spawned_tasks_in_the_order_it_wants() {
    let first = record_and_replay(two_children, |_| 0);
    assert_eq!(first, ["a", "a", "b", "b"]);
    let last = record_and_replay(two_children, |choices| choices.len() - 1);
    assert_eq!(last, ["b", "b", "a", "a"]);
    let mut second_next = false;
    let in_turn = record_and_replay(two_children, |choices| {
        let choice = usize::from(second_next && choices.len() == 2);
        second_next ^= choices.len() == 2;
        choice
    });
    assert_eq!(in_turn, ["a", "b", "a", "b"]);
}

#[test]
fn a_run_in_which_the_host_moves_the_time_replays_too() {
    let first = record_and_replay(two_sleepers, |_| 0);
    assert_eq!(first, ["a", "b", "a", "b"]);
    let last = record_and_replay(two_sleepers, |choices| choices.len() - 1);
    assert_eq!(last, ["b", "a", "b", "a"]);
}

#[test]
fn a_choice_from_an_earlier_step_is_refused_and_polls_nothing() {
    let log = Log::default();
    let mut lab = two_children(Arc::clone(&log));
    assert_eq!(lab.ready_choices(8), Err(HostStepError::NoOpenStep));
    let root = open(&mut lab)[0];
    lab.step_choice(root).expect("the root task runs");
    assert_eq!(lab.step_choice(root), Err(HostStepError::NoOpenStep));

    let children = open(&mut lab);
    let [a, b] = children[..] else {
        panic!("not two children: {children:?}");
    };
    let stale = |choice: ReadyChoice, lab: &LabRuntime| {
        Err(HostStepError::StaleChoice {
            chosen: choice.step(),
            open: lab.steps(),
        })
    };
    assert_eq!(lab.step_choice(root), stale(root, &lab));
    assert!(log.lock().is_empty(), "a refused choice polls nothing");

    // The refusal has left the step open.
    lab.step_choice(a).expect("the choice of this step runs");
    let again = open(&mut lab);
    let tasks: Vec<_> = again.iter().map(ReadyChoice::task).collect();
    assert_eq!(tasks, [a.task(), b.task()]);
    assert_eq!(lab.step_choice(b), stale(b, &lab), "though b may run");
    lab.step_choice(again[0]).expect("a runs to its end");

    let after = open(&mut lab);
    assert!(after.iter().all(|choice| choice.task() != a.task()));
    assert_eq!(lab.step_choice(again[0]), stale(again[0], &lab));
    assert_eq!(*log.lock(), ["a", "a"], "b has not run, and a has ended");
}

#[test]
fn a_task_that_changes_its_lane_is_listed_and_accepted_only_there() {
    let log = Log::default();
    let mut lab = two_children(Arc::clone(&log));
    let root = open(&mut lab)[0];
    lab.step_choice(root).expect("the root task runs");
    let a = open(&mut lab)[0];
    assert_eq!(a.lane(), DispatchLane::Ready);

    lab.scheduler.lock().schedule_cancel(a.task(), 0);
    let refused = Err(HostStepError::NotReady { task: a.task() });
    assert_eq!(lab.step_choice(a), refused);
    assert!(log.lock().is_empty(), "a refused choice polls nothing");
    let listed = lab.ready_choices(8).expect("the step is still open");
    assert_eq!(listed.len(), 1, "the cancel lane goes first: {listed:?}");
    assert_eq!(listed[0].task(), a.task());
    assert_eq!(listed[0].lane(), DispatchLane::Cancel);
    assert_eq!(listed[0].step(), a.step());
    lab.step_choice(listed[0]).expect("the new choice runs");
    assert_eq!(*log.lock(), ["a"]);
}

#[test]
fn the_list_is_complete_or_an_error() {
    const TASKS: usize = 600;
    let mut lab = LabRuntime::new(LabConfig::new(1));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let mut tasks = Vec::new();
    for _ in 0..TASKS {
        let (task, _handle) = lab
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("create a task");
        lab.scheduler.lock().schedule(task, 0);
        tasks.push(task);
    }
    assert_eq!(lab.open_step(), Ok(StepOpening::Open));
    assert_eq!(
        lab.ready_choices(TASKS - 1),
        Err(HostStepError::TooManyChoices {
            found: TASKS,
            max_entries: TASKS - 1,
        })
    );
    let listed = lab.ready_choices(TASKS).expect("all of them");
    tasks.sort_unstable();
    let listed_tasks: Vec<_> = listed.iter().map(ReadyChoice::task).collect();
    assert_eq!(listed_tasks, tasks);
    lab.step_choice(listed[TASKS - 1])
        .expect("the last one runs");
}

#[test]
fn a_cancelled_region_shows_before_its_task_is_polled() {
    let log = Log::default();
    let of_root = Arc::clone(&log);
    let (mut lab, root) = lab_with(async move {
        let cx = Cx::current().expect("a lab task has a context");
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("open a region");
        let of_worker = Arc::clone(&of_root);
        let _worker = child
            .cx()
            .spawn(move |cx| async move {
                of_worker.lock().push("started");
                while cx.checkpoint().is_ok() {
                    yield_now().await;
                }
                of_worker.lock().push("cancelled");
            })
            .expect("spawn into the region");
        yield_now().await;
        child
            .cancel(CancelReason::user("enough"))
            .expect("cancel the region");
        of_root.lock().push("requested");
        child.close().await.expect("the region closes");
    });

    for _ in 0..2 {
        let choice = open(&mut lab)[0];
        assert_eq!(choice.task(), root);
        lab.step_choice(choice).expect("the root task runs");
    }
    let both = open(&mut lab);
    assert_eq!(both.len(), 2, "the root task and the worker: {both:?}");
    let worker = both[1];
    lab.step_choice(worker).expect("the worker starts");
    let root_again = open(&mut lab)[0];
    assert_eq!(root_again.task(), root);
    lab.step_choice(root_again)
        .expect("the root task cancels the region");
    assert_eq!(*log.lock(), ["started", "requested"]);

    let pending = lab.pending_cancellations();
    assert!(pending.region_commands > 0, "it can be seen: {pending:?}");
    let choices = open(&mut lab);
    let seen: Vec<_> = choices
        .iter()
        .map(|choice| (choice.task(), choice.lane()))
        .collect();
    assert_eq!(seen, [(worker.task(), DispatchLane::Cancel)]);
    assert!(lab.pending_cancellations().is_empty(), "it is handed out");
    assert_eq!(*log.lock(), ["started", "requested"], "and not acted on");

    lab.step_choice(choices[0])
        .expect("the worker sees its cancellation");
    assert_eq!(*log.lock(), ["started", "requested", "cancelled"]);
    drive(&mut lab, |_| 0);
    assert!(lab.is_quiescent());
}

#[test]
fn a_wake_is_reported_on_the_thread_that_wakes() {
    let parked: Arc<Mutex<Option<Waker>>> = Arc::default();
    let slot = Arc::clone(&parked);
    let mut polled = false;
    let (mut lab, task) = lab_with(poll_fn(move |context| {
        if polled {
            return Poll::Ready(());
        }
        polled = true;
        *slot.lock() = Some(context.waker().clone());
        Poll::Pending
    }));
    drive(&mut lab, |_| 0);
    assert!(!lab.is_quiescent(), "the task is parked");

    // The callback uses the scheduler, so its lock has to be free.
    let scheduler = Arc::downgrade(&lab.scheduler);
    let entries = Arc::new(Mutex::new(Vec::new()));
    let reported = Arc::clone(&entries);
    lab.on_schedule(move |entry| {
        let scheduler = scheduler.upgrade().expect("the lab is alive");
        let unlocked = scheduler.try_lock().is_some();
        let thread = thread::current().id();
        reported
            .lock()
            .push((entry.task, entry.lane, thread, unlocked));
    });
    let steps = lab.steps();
    assert_eq!(lab.open_step(), Ok(StepOpening::Idle));
    assert_eq!(lab.steps(), steps, "an idle runtime counts no step");

    let waker = parked.lock().take().expect("the waker of the parked task");
    let waking = thread::spawn(move || {
        waker.wake_by_ref();
        // The task is scheduled already, so this one enters nothing.
        waker.wake();
        thread::current().id()
    })
    .join()
    .expect("the other thread ends");
    assert_eq!(*entries.lock(), [(task, DispatchLane::Ready, waking, true)]);

    drive(&mut lab, |_| 0);
    assert!(lab.is_quiescent(), "the host noticed that it had to go on");
}

#[test]
fn the_step_reports_what_the_runtime_schedules_itself() {
    let mut lab = two_children(Log::default());
    let entries = Arc::new(Mutex::new(Vec::new()));
    let reported = Arc::clone(&entries);
    lab.on_schedule(move |entry| {
        reported
            .lock()
            .push((entry.task, entry.lane, thread::current().id()));
    });
    let root = open(&mut lab)[0];
    lab.step_choice(root).expect("the root task runs");
    let children = open(&mut lab);
    let expected: Vec<_> = children
        .iter()
        .map(|choice| (choice.task(), DispatchLane::Ready, thread::current().id()))
        .collect();
    assert_eq!(expected.len(), 2);
    assert_eq!(*entries.lock(), expected, "each spawned task, once");
}

/// "early" ends and leaves its waker behind. "late" uses it after that, and the
/// second copy stays in `kept` for the test.
fn late_wake(log: Log, kept: Arc<Mutex<Option<Waker>>>) -> LabRuntime {
    let root = async move {
        let cx = Cx::current().expect("a lab task has a context");
        let of_early = (Arc::clone(&log), Arc::clone(&kept));
        let mut early = cx
            .spawn(move |_cx| {
                poll_fn(move |context| {
                    *of_early.1.lock() = Some(context.waker().clone());
                    of_early.0.lock().push("early");
                    Poll::Ready(())
                })
            })
            .expect("spawn the early task");
        let mut late = cx
            .spawn(move |_cx| async move {
                kept.lock()
                    .as_ref()
                    .expect("the early task has run")
                    .wake_by_ref();
                log.lock().push("late");
            })
            .expect("spawn the late task");
        early.join(&cx).await.expect("the early task ends");
        late.join(&cx).await.expect("the late task ends");
    };
    lab_with(root).0
}

#[test]
fn a_late_wake_of_an_ended_task_is_used_up_and_never_a_choice() {
    let log = Log::default();
    let kept = Arc::default();
    let mut lab = late_wake(Arc::clone(&log), Arc::clone(&kept));
    while log.lock().last() != Some(&"late") {
        let choice = open(&mut lab)[0];
        lab.step_choice(choice).expect("a listed choice is valid");
    }
    assert_eq!(lab.open_step(), Ok(StepOpening::Spent));
    let choices = open(&mut lab);
    assert_eq!(choices.len(), 1, "only the root task: {choices:?}");

    // One more arrives in the open step.
    kept.lock().as_ref().expect("the waker").wake_by_ref();
    let error = lab.ready_choices(8).expect_err("the list is not clean");
    assert!(matches!(error, HostStepError::TaskEnded { .. }), "{error}");
    assert_eq!(lab.open_step(), Ok(StepOpening::Spent));
    drive(&mut lab, |_| 0);
    assert!(lab.is_quiescent());

    let run = record_and_replay(|log| late_wake(log, Arc::default()), |_| 0);
    assert_eq!(run, ["early", "late"]);
}

#[test]
fn a_host_that_leaves_every_choice_to_the_runtime_changes_nothing() {
    let ordinary_log = Log::default();
    let mut ordinary = two_children(Arc::clone(&ordinary_log));
    let expected = ordinary.run_until_quiescent_with_report();
    assert!(expected.quiescent);

    let log = Log::default();
    let mut hosted = two_children(Arc::clone(&log));
    for _ in 0..64 {
        if hosted.is_quiescent() {
            break;
        }
        if hosted.open_step() == Ok(StepOpening::Open) {
            let listed = hosted.ready_choices(8).expect("a complete list");
            assert!(!listed.is_empty());
            hosted.step_for_test();
        }
    }
    let report = hosted.report();
    assert!(report.quiescent);
    assert_eq!(report.steps_total, expected.steps_total);
    assert_eq!(report.trace_certificate, expected.trace_certificate);
    assert_eq!(report.trace_fingerprint, expected.trace_fingerprint);
    assert_eq!(*log.lock(), *ordinary_log.lock());
}

#[test]
fn a_runtime_without_exact_choices_is_refused_before_it_steps() {
    for config in [
        LabConfig::new(1).worker_count(2),
        LabConfig::new(1).with_light_chaos(),
    ] {
        let mut lab = LabRuntime::new(config);
        let refused = lab.open_step();
        assert!(
            matches!(refused, Err(HostStepError::Unsupported { .. })),
            "{refused:?}"
        );
        assert_eq!(lab.steps(), 0);
    }
}
