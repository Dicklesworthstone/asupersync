//! Real native parked-task capture, checked projection, and strict Lab replay.
#![cfg(not(target_arch = "wasm32"))]

use asupersync::Cx;
use asupersync::channel::mpsc as ring;
use asupersync::channel::oneshot;
use asupersync::lab::runtime::ReplayDivergenceReason;
use asupersync::lab::runtime::production_strict::{
    StrictProductionReplayError, StrictProductionReplayLimits, StrictProductionReplayReport,
    StrictProductionReplayTermination,
};
use asupersync::lab::{
    LabConfig, LabRuntime, NativeArchiveReplayError, NativeTraceAnalysisError,
    NativeTraceAnalysisLimits,
};
use asupersync::runtime::{
    BrowserHostServices, JoinError, RootDrainOutcome, Runtime, RuntimeBuilder, TaskHandle,
};
use asupersync::time::{TimerDriverHandle, VirtualClock};
use asupersync::trace::capture::{ScheduleCaptureArchiveError, ScheduleCaptureArchiveLimits};
use asupersync::trace::replay::ProductionCancellationPhase;
use asupersync::trace::{
    CompactTaskId, ProductionSchedule, ProjectionError, ProjectionOptions, ScheduleCaptureError,
    ScheduleCaptureSnapshot, TraceData, TraceEvent, TraceEventKind,
};
use asupersync::types::{Budget, CancelKind, CancelReason, Severity, TaskId, Time};
use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const WATCHDOG: Duration = Duration::from_secs(10);

fn join_native<F: Future>(runtime: &Runtime, future: F) -> F::Output {
    runtime.block_on(async {
        let cx = Cx::current().expect("caller watchdog has runtime drivers");
        asupersync::time::timeout(cx.now(), WATCHDOG, future)
            .await
            .expect("native capture workload completed before watchdog")
    })
}

fn completed_capture(runtime: &Runtime) -> ScheduleCaptureSnapshot {
    let deadline = Instant::now() + WATCHDOG;
    loop {
        let snapshot = runtime
            .schedule_capture_snapshot()
            .expect("capture enabled");
        match snapshot.production_schedule() {
            Ok(_) => return snapshot,
            Err(ScheduleCaptureError::UnfinishedTasks { .. }) if Instant::now() < deadline => {
                // Join publication can precede the worker's Complete event.
                std::thread::yield_now();
            }
            Err(error) => panic!("capture did not reach a complete boundary: {error:?}"),
        }
    }
}

/// Saves all native capture evidence, opens an independent file handle, and
/// reconstructs a snapshot before a fresh Lab consumes it. The same bounded
/// codec must preserve diagnostic refusals as well as replayable workloads.
fn archive_roundtrip(snapshot: &ScheduleCaptureSnapshot) -> ScheduleCaptureSnapshot {
    let limits = ScheduleCaptureArchiveLimits::default();
    let encoded = snapshot.to_bytes(limits).expect("encode native capture");
    let mut file = tempfile::NamedTempFile::new().expect("native capture archive");
    snapshot
        .write_to(file.as_file_mut(), limits)
        .expect("persist native capture");
    file.as_file_mut()
        .sync_all()
        .expect("flush native capture archive");
    let mut reopened = file.reopen().expect("reopen native capture archive");
    let restored = ScheduleCaptureSnapshot::read_from(&mut reopened, limits)
        .expect("decode native capture from independent file handle");

    assert_eq!(restored.events(), snapshot.events());
    assert_eq!(restored.contexts(), snapshot.contexts());
    assert_eq!(restored.caller_tasks(), snapshot.caller_tasks());
    assert_eq!(restored.terminal_outcomes(), snapshot.terminal_outcomes());
    assert_eq!(restored.total_events(), snapshot.total_events());
    assert_eq!(restored.dropped_events(), snapshot.dropped_events());
    assert_eq!(restored.capacity(), snapshot.capacity());
    assert_eq!(restored.worker_count(), snapshot.worker_count());
    assert_eq!(
        restored.to_bytes(limits).unwrap().as_bytes(),
        encoded.as_bytes(),
        "reopening must preserve the complete canonical archive"
    );
    restored
}

/// Each `join_native` call runs one `block_on`, whose caller-polled root is
/// registered as a task. The capture must report exactly those tasks, none of
/// which a worker ever polled, and leave them out of the projection.
fn assert_caller_tasks_left_out(snapshot: &ScheduleCaptureSnapshot, block_on_calls: usize) {
    let callers = snapshot.caller_tasks();
    assert_eq!(
        callers.len(),
        block_on_calls,
        "one caller task per block_on"
    );
    for caller in callers {
        let spawned = snapshot.events().iter().any(|event| {
            event.kind == TraceEventKind::Spawn
                && matches!(event.data, TraceData::Task { task, .. } if task == *caller)
        });
        let polled = snapshot.events().iter().any(|event| {
            event.kind == TraceEventKind::Poll
                && matches!(event.data, TraceData::Task { task, .. } if task == *caller)
        });
        assert!(
            spawned,
            "caller task {caller:?} has its Spawn in the capture"
        );
        assert!(!polled, "no worker polled caller task {caller:?}");
    }
}

async fn receive_input(
    mut receiver: oneshot::Receiver<u32>,
    parked: Option<mpsc::Sender<TaskId>>,
    replay_input: Option<(oneshot::Sender<u32>, u32)>,
) -> u32 {
    let cx = Cx::current().expect("actual admitted task context");
    let mut parked = parked;
    let mut replay_input = replay_input;
    let mut receive = std::pin::pin!(receiver.recv(&cx));
    poll_fn(|task| {
        let result = receive.as_mut().poll(task);
        if result.is_pending() {
            if let Some(parked) = parked.take() {
                parked
                    .send(cx.task_id())
                    .expect("publish real Pending witness");
            }
            // The Lab reconstructs the externally supplied input at the first
            // witnessed receive registration. Strict replay still controls
            // when this now-runnable task may be polled again.
            if let Some((sender, value)) = replay_input.take() {
                sender.send_blocking(value).expect("inject captured input");
            }
        }
        result
    })
    .await
    .expect("external input received")
}

#[test]
fn native_parked_wakes_replay_with_identical_terminal_values() {
    for workers in [1, 2] {
        for sharded in [false, true] {
            let runtime = RuntimeBuilder::new()
                .worker_threads(workers)
                .with_sharded_state(sharded)
                .capture_schedules(true)
                .build()
                .unwrap();
            let (parked_tx, parked_rx) = mpsc::channel();
            let values = [17, 29];
            let mut joins = Vec::new();
            let mut inputs = Vec::new();
            for value in values {
                let (sender, receiver) = oneshot::channel();
                inputs.push((sender, value));
                joins.push(runtime.handle().spawn(receive_input(
                    receiver,
                    Some(parked_tx.clone()),
                    None,
                )));
            }
            drop(parked_tx);
            // Both tasks genuinely park before any sender supplies a value.
            let first = parked_rx.recv_timeout(WATCHDOG).expect("first task parked");
            let second = parked_rx
                .recv_timeout(WATCHDOG)
                .expect("second task parked");
            assert_ne!(first, second);
            for (sender, value) in inputs {
                sender.send_blocking(value).unwrap();
            }
            let native: Vec<_> = joins
                .into_iter()
                .map(|join| join_native(&runtime, join))
                .collect();
            assert_eq!(native, values);
            let snapshot = completed_capture(&runtime);
            assert_eq!(snapshot.dropped_events(), 0);
            assert_eq!(snapshot.worker_count(), workers);
            assert_caller_tasks_left_out(&snapshot, values.len());
            assert_eq!(
                snapshot.terminal_outcomes(),
                &[
                    (first.min(second), Severity::Ok),
                    (first.max(second), Severity::Ok)
                ]
            );
            assert!(snapshot.production_schedule().unwrap().carries_outcomes());
            let snapshot = archive_roundtrip(&snapshot);
            let schedule = snapshot.production_schedule().unwrap();
            assert!(schedule.carries_outcomes());
            assert_eq!(schedule.summary().spawned, 2);
            assert!(schedule.summary().steps >= 4);
            let mut polls = BTreeMap::new();
            for event in snapshot.events() {
                if event.kind == TraceEventKind::Poll
                    && let TraceData::Task { task, .. } = &event.data
                {
                    *polls.entry(*task).or_insert(0usize) += 1;
                    let context = snapshot
                        .contexts()
                        .iter()
                        .find(|context| context.event_sequence == event.seq)
                        .unwrap();
                    assert!(context.worker_id.is_some_and(|worker| worker < workers));
                }
            }
            assert!(polls.get(&first).is_some_and(|count| *count >= 2));
            assert!(polls.get(&second).is_some_and(|count| *count >= 2));
            for task in [first, second] {
                assert!(snapshot.events().iter().any(|event| {
                    event.kind == TraceEventKind::Wake
                        && matches!(event.data, TraceData::Task { task: observed, .. } if observed == task)
                }));
            }

            let mut lab = LabRuntime::new(LabConfig::new(95).max_steps(128));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let observed = Arc::new(Mutex::new(vec![None; values.len()]));
            let mut lab_joins = Vec::new();
            for (index, value) in values.into_iter().enumerate() {
                let (sender, receiver) = oneshot::channel();
                let observed = Arc::clone(&observed);
                let (task, join) = lab
                    .state
                    .create_task(region, Budget::INFINITE, async move {
                        let value = receive_input(receiver, None, Some((sender, value))).await;
                        observed.lock().unwrap()[index] = Some(value);
                    })
                    .unwrap();
                lab.scheduler.lock().schedule(task, 0);
                lab_joins.push(join);
            }
            let report = lab
                .run_production_schedule_strict(
                    &schedule,
                    StrictProductionReplayLimits::new(512, 8, 128, 128, 8),
                )
                .unwrap();
            eprintln!(
                "{}",
                serde_json::json!({
                    "bead": "asupersync-bi2462.95",
                    "workers": workers,
                    "sharded": sharded,
                    "native_polls": format!("{polls:?}"),
                    "events": snapshot.total_events(),
                    "dropped_events": snapshot.dropped_events(),
                    "replay": format!("{report:?}"),
                    "native_values": native,
                    "lab_values": *observed.lock().unwrap(),
                })
            );
            assert_eq!(
                report.termination,
                StrictProductionReplayTermination::Matched
            );
            assert!(report.passed());
            assert_eq!(*observed.lock().unwrap(), [Some(17), Some(29)]);
            assert!(
                lab_joins
                    .iter()
                    .all(asupersync::runtime::TaskHandle::is_finished)
            );
            assert!(runtime.shutdown_timeout(WATCHDOG));
        }
    }
}

/// br-asupersync-bi2462.8: the capture keeps each task's terminal outcome, and
/// a strict replay in which a task ends differently is refused. Natively both
/// tasks return their input. The Lab task that finishes first panics instead;
/// its sibling's later completion must stay parked until explicit cleanup.
#[test]
fn native_capture_outcomes_refuse_terminal_outcome_drift() {
    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .capture_schedules(true)
        .build()
        .unwrap();
    let (parked_tx, parked_rx) = mpsc::channel();
    let values = [17, 29];
    let mut joins = Vec::new();
    let mut inputs = Vec::new();
    for value in values {
        let (sender, receiver) = oneshot::channel();
        inputs.push((sender, value));
        joins.push(
            runtime
                .handle()
                .spawn(receive_input(receiver, Some(parked_tx.clone()), None)),
        );
    }
    drop(parked_tx);
    parked_rx.recv_timeout(WATCHDOG).expect("first task parked");
    parked_rx
        .recv_timeout(WATCHDOG)
        .expect("second task parked");
    for (sender, value) in inputs {
        sender.send_blocking(value).unwrap();
    }
    let native: Vec<_> = joins
        .into_iter()
        .map(|join| join_native(&runtime, join))
        .collect();
    assert_eq!(native, values);

    let snapshot = completed_capture(&runtime);
    let outcomes: Vec<_> = snapshot
        .terminal_outcomes()
        .iter()
        .map(|(_, outcome)| *outcome)
        .collect();
    assert_eq!(outcomes, [Severity::Ok, Severity::Ok]);
    let snapshot = archive_roundtrip(&snapshot);
    let schedule = snapshot.production_schedule().unwrap();
    assert!(schedule.carries_outcomes());
    let by_ordinal: Vec<_> = schedule
        .spawn_order()
        .iter()
        .map(|task| schedule.captured_outcome(*task))
        .collect();
    assert_eq!(by_ordinal, [Some(Severity::Ok), Some(Severity::Ok)]);

    let last_ordinal = schedule.steps().last().unwrap().0;
    let divergent = 1 - last_ordinal;
    let mut lab = LabRuntime::new(LabConfig::new(95).max_steps(128));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let mut lab_joins = Vec::new();
    for (ordinal, value) in values.into_iter().enumerate() {
        let (sender, receiver) = oneshot::channel();
        let (task, join) = lab
            .state
            .create_task(region, Budget::INFINITE, async move {
                let received = receive_input(receiver, None, Some((sender, value))).await;
                assert_ne!(ordinal, divergent, "the reconstructed task panicked");
                received
            })
            .unwrap();
        lab.scheduler.lock().schedule(task, 0);
        lab_joins.push(join);
    }
    let report = lab
        .run_production_schedule_strict(
            &schedule,
            StrictProductionReplayLimits::new(512, 8, 128, 128, 8),
        )
        .unwrap();
    eprintln!(
        "{}",
        serde_json::json!({
            "bead": "asupersync-bi2462.8",
            "case": "terminal_outcome_drift",
            "captured": format!("{by_ordinal:?}"),
            "replay": format!("{report:?}"),
        })
    );
    assert!(report.replay.steps_matched < report.replay.steps_total);
    assert_eq!(
        report.termination,
        StrictProductionReplayTermination::OutcomeMismatch {
            ordinal: divergent,
            expected: Severity::Ok,
            observed: Some(Severity::Panicked),
        }
    );
    assert!(!report.passed());
    assert!(lab_joins[divergent].is_finished());
    assert!(!lab_joins[last_ordinal].is_finished());
    let _ = lab.discard_production_replay();
    lab.run_until_quiescent();
    assert!(
        lab_joins
            .iter()
            .all(asupersync::runtime::TaskHandle::is_finished)
    );
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

/// Test input that can wake cancelled cleanup without consulting its Cx.
#[derive(Default)]
struct CancellationCleanupGate {
    open: AtomicBool,
    waker: Mutex<Option<std::task::Waker>>,
}

impl CancellationCleanupGate {
    fn release(&self) {
        self.open.store(true, Ordering::Release);
        let waker = self.waker.lock().unwrap().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn poll(&self, task: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if self.open.load(Ordering::Acquire) {
            return std::task::Poll::Ready(());
        }
        let waker = task.waker().clone();
        let retired = self.waker.lock().unwrap().replace(waker);
        drop(retired);
        if self.open.load(Ordering::Acquire) {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }
}

/// The same cancel-aware task body runs on the native runtime and in the Lab.
/// The Lab input opens cleanup at its captured poll, including any native polls
/// that occurred while the controller was observing the first acknowledgement.
async fn cancellation_receiver(
    mut receiver: oneshot::Receiver<()>,
    parked: Option<mpsc::Sender<Cx>>,
    observed: Arc<Mutex<Vec<CancelReason>>>,
    cleanup: Arc<CancellationCleanupGate>,
    replay_cleanup_ready_poll: Option<usize>,
) -> CancelReason {
    let cx = Cx::current().expect("admitted task context");
    let mut parked = parked;
    let mut receive = std::pin::pin!(receiver.recv(&cx));
    let result = poll_fn(|task| {
        let result = receive.as_mut().poll(task);
        if result.is_pending()
            && let Some(sender) = parked.take()
        {
            sender.send(cx.clone()).unwrap();
        }
        result
    })
    .await;
    assert!(matches!(result, Err(oneshot::RecvError::Cancelled)));
    assert!(cx.checkpoint().is_err());
    let reason = cx.cancel_reason().expect("attributed cancellation");
    observed.lock().unwrap().push(reason.clone());

    let mut cleanup_polls = 0;
    poll_fn(|task| {
        cleanup_polls += 1;
        if let Some(ready_poll) = replay_cleanup_ready_poll {
            if cleanup_polls == ready_poll {
                cleanup.release();
            } else if cleanup_polls < ready_poll {
                task.waker().wake_by_ref();
            }
        }
        cleanup.poll(task)
    })
    .await;

    assert!(cx.checkpoint().is_err());
    let final_reason = cx.cancel_reason().expect("cleanup retains cancellation");
    assert_eq!(final_reason, reason);
    observed.lock().unwrap().push(final_reason.clone());
    final_reason
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_region_cancellation_replays_request_and_cleanup_acknowledgements() {
    for workers in [1, 2] {
        for sharded in [false, true] {
            let runtime = RuntimeBuilder::new()
                .worker_threads(workers)
                .with_sharded_state(sharded)
                .capture_schedules(true)
                .build()
                .unwrap();
            let (sender, receiver) = oneshot::channel::<()>();
            let (parked_tx, parked_rx) = mpsc::channel();
            let cleanup = Arc::new(CancellationCleanupGate::default());
            let native_observed = Arc::new(Mutex::new(Vec::new()));
            let native_join = runtime.handle().spawn(cancellation_receiver(
                receiver,
                Some(parked_tx),
                Arc::clone(&native_observed),
                Arc::clone(&cleanup),
                None,
            ));
            let task = parked_rx
                .recv_timeout(WATCHDOG)
                .expect("native receiver registered its Pending operation")
                .task_id();
            // The message above is sent inside poll. Wait for the worker's
            // Yield too, so cancellation is provably between actual polls.
            let deadline = Instant::now() + WATCHDOG;
            let yield_sequence = loop {
                let snapshot = runtime.schedule_capture_snapshot().unwrap();
                if let Some(event) = snapshot.events().iter().find(|event| {
                    event.kind == TraceEventKind::Yield
                        && matches!(event.data, TraceData::Task { task: observed, .. }
                            if observed == task)
                }) {
                    break event.seq;
                }
                assert!(Instant::now() < deadline, "native task never yielded");
                std::thread::yield_now();
            };

            // Retain the sender: only region cancellation can release recv.
            // The external drain keeps progressing while cleanup is parked.
            let drain_handle = runtime.handle();
            let drain_thread =
                std::thread::spawn(move || drain_handle.shutdown_drained(WATCHDOG).unwrap());
            let deadline = Instant::now() + WATCHDOG;
            loop {
                let snapshot = runtime.schedule_capture_snapshot().unwrap();
                if snapshot.events().iter().any(|event| {
                    event.kind == TraceEventKind::CancelAck
                        && matches!(event.data, TraceData::Cancel { task: observed, .. }
                            if observed == task)
                }) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "native cleanup never acknowledged"
                );
                std::thread::yield_now();
            }
            // Pending bookkeeping can publish ACK after restoring the future.
            // Opening only after that evidence prevents reversed cleanup ACKs
            // when another worker has already polled the still-closed gate.
            cleanup.release();
            let drain = drain_thread.join().expect("root drain thread");
            assert_eq!(drain.outcome, RootDrainOutcome::Quiescent, "{drain:?}");
            assert_eq!(drain.live_tasks, 0);
            assert_eq!(drain.pending_obligations, 0);
            assert_eq!(drain.live_regions, 0);
            assert_eq!(drain.queued_finalizers, 0);
            assert_eq!(drain.pending_spawns, 0);
            assert!(!drain.has_pending_obligation_posts);
            assert!(runtime.is_quiescent());

            // Do not admit a block_on caller into the root that just closed.
            let mut native_join = std::pin::pin!(native_join);
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            let std::task::Poll::Ready(native_reason) = native_join.as_mut().poll(&mut context)
            else {
                panic!("drained native task did not publish its result");
            };
            assert_eq!(native_reason.kind, CancelKind::Shutdown);
            assert_eq!(
                *native_observed.lock().unwrap(),
                vec![native_reason.clone(), native_reason.clone()]
            );

            let snapshot = completed_capture(&runtime);
            assert_eq!(snapshot.dropped_events(), 0);
            assert!(snapshot.caller_tasks().is_empty());
            assert_eq!(snapshot.terminal_outcomes(), &[(task, Severity::Cancelled)]);
            let legacy = snapshot.production_schedule().unwrap();
            assert!(legacy.cancellation_events().is_none());
            assert_eq!(legacy.summary().spawned, 1);

            assert_eq!(
                snapshot
                    .production_schedule_with_cancellation()
                    .unwrap()
                    .cancellation_events()
                    .unwrap()
                    .len(),
                3
            );
            // Reconstruct from disk before injecting the request into a new
            // Lab: the private reason/budget/publication/terminal witnesses
            // must survive independently of the original native runtime.
            let snapshot = archive_roundtrip(&snapshot);
            let schedule = snapshot.production_schedule_with_cancellation().unwrap();
            assert!(schedule.carries_outcomes());
            assert_eq!(schedule.summary().spawned, 1);
            let dispatches = schedule.summary().steps;
            assert!((3..=128).contains(&dispatches), "{schedule:?}");
            assert_eq!(legacy.summary().steps, dispatches);
            let events = schedule.cancellation_events().unwrap();
            assert_eq!(events.len(), 3);
            assert_eq!(events[0].phase(), ProductionCancellationPhase::Request);
            assert_eq!(
                events[1].phase(),
                ProductionCancellationPhase::Acknowledgement
            );
            assert_eq!(
                events[2].phase(),
                ProductionCancellationPhase::Acknowledgement
            );
            assert_eq!(events[0].after_dispatches(), 1);
            assert_eq!(events[0].task_poll_ordinal(), 1);
            assert_eq!(events[1].task_poll_ordinal(), 2);
            assert_eq!(events[2].task_poll_ordinal(), dispatches);
            for event in events {
                assert_eq!(event.task(), CompactTaskId::from(task));
                assert_eq!(event.reason(), &native_reason);
                assert_eq!(event.cleanup_budget(), native_reason.cleanup_budget());
                assert!(event.after_dispatches() >= event.task_poll_ordinal());
                assert!(event.after_dispatches() <= dispatches);
                assert!(event.source_sequence() > yield_sequence);
            }

            let mut lab = LabRuntime::new(LabConfig::new(108).max_steps(128));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let (lab_sender, receiver) = oneshot::channel::<()>();
            let lab_observed = Arc::new(Mutex::new(Vec::new()));
            let (lab_task, mut lab_join) = lab
                .state
                .create_task(
                    region,
                    Budget::new(),
                    cancellation_receiver(
                        receiver,
                        None,
                        Arc::clone(&lab_observed),
                        Arc::new(CancellationCleanupGate::default()),
                        Some(events[2].task_poll_ordinal() - 1),
                    ),
                )
                .unwrap();
            lab.scheduler.lock().schedule(lab_task, 0);
            let report = lab
                .run_production_schedule_strict(
                    &schedule,
                    StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
                )
                .unwrap();
            assert_eq!(
                report.termination,
                StrictProductionReplayTermination::Matched,
                "{report:?}"
            );
            assert_eq!(report.replay.steps_total, dispatches);
            assert_eq!(report.replay.steps_matched, dispatches);
            assert_eq!(report.observed_spawns, 1);
            assert!(report.passed(), "{report:?}");
            assert_eq!(
                *lab_observed.lock().unwrap(),
                *native_observed.lock().unwrap()
            );
            assert!(lab.is_quiescent());
            assert!(lab.scheduler.lock().is_empty());
            assert!(lab_join.is_finished());
            match lab_join.try_join() {
                Err(asupersync::runtime::JoinError::Cancelled(reason)) => {
                    assert_eq!(reason, native_reason);
                }
                other => panic!("state-task join must retain cancellation attribution: {other:?}"),
            }
            eprintln!(
                "{}",
                serde_json::json!({
                    "bead": "asupersync-bi2462.8",
                    "case": "region_cancellation_replay",
                    "workers": workers,
                    "sharded": sharded,
                    "cancellation_events": format!("{events:?}"),
                    "replay": format!("{report:?}"),
                })
            );
            drop(sender);
            drop(lab_sender);
            assert!(runtime.shutdown_timeout(WATCHDOG));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_direct_cx_cancellation_replays_request_and_cleanup_acknowledgements() {
    for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
        for explicit_reason in [false, true] {
            let runtime = RuntimeBuilder::new()
                .worker_threads(workers)
                .with_sharded_state(sharded)
                .capture_schedules(true)
                .build()
                .unwrap();
            let (sender, receiver) = oneshot::channel::<()>();
            let (parked_tx, parked_rx) = mpsc::channel();
            let cleanup = Arc::new(CancellationCleanupGate::default());
            let native_observed = Arc::new(Mutex::new(Vec::new()));
            let join = runtime.handle().spawn(cancellation_receiver(
                receiver,
                Some(parked_tx),
                Arc::clone(&native_observed),
                Arc::clone(&cleanup),
                None,
            ));
            let owner = parked_rx
                .recv_timeout(WATCHDOG)
                .expect("task parked on live oneshot");
            let task = owner.task_id();
            // The Pending witness is sent inside poll. Only the worker's Yield
            // establishes a serializable boundary for the external request.
            let deadline = Instant::now() + WATCHDOG;
            loop {
                let snapshot = runtime.schedule_capture_snapshot().unwrap();
                if snapshot.events().iter().any(|event| {
                    event.kind == TraceEventKind::Yield
                        && matches!(event.data, TraceData::Task { task: observed, .. }
                            if observed == task)
                }) {
                    break;
                }
                assert!(Instant::now() < deadline, "native task never yielded");
                std::thread::yield_now();
            }

            let supplied_reason = explicit_reason.then(|| {
                CancelReason::with_origin(CancelKind::User, owner.region_id(), owner.now())
                    .with_task(task)
                    .with_message("direct capture cancellation")
                    .with_cause(CancelReason::user("external controller input"))
            });
            if let Some(reason) = supplied_reason.as_ref() {
                owner.cancel_with_reason(reason.clone());
            } else {
                owner.cancel_with(CancelKind::User, Some("direct capture cancellation"));
            }
            let deadline = Instant::now() + WATCHDOG;
            loop {
                let snapshot = runtime.schedule_capture_snapshot().unwrap();
                if snapshot.events().iter().any(|event| {
                    event.kind == TraceEventKind::CancelAck
                        && matches!(event.data, TraceData::Cancel { task: observed, .. }
                            if observed == task)
                }) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "native cleanup never acknowledged"
                );
                std::thread::yield_now();
            }
            assert!(
                !join.is_finished(),
                "cancelled cleanup still awaits its external input"
            );
            // The original oneshot sender remains live: cancellation released
            // recv, and this separate real wake releases the cleanup future.
            cleanup.release();
            let reason = join_native(&runtime, join);
            assert_eq!(reason.kind, CancelKind::User);
            if let Some(supplied) = supplied_reason {
                assert_eq!(reason, supplied);
            }
            assert_eq!(
                *native_observed.lock().unwrap(),
                vec![reason.clone(), reason.clone()]
            );
            let snapshot = completed_capture(&runtime);
            assert_eq!(snapshot.dropped_events(), 0);
            assert_caller_tasks_left_out(&snapshot, 1);
            let snapshot = archive_roundtrip(&snapshot);
            assert!(
                snapshot
                    .production_schedule()
                    .unwrap()
                    .cancellation_events()
                    .is_none()
            );
            let schedule = snapshot.production_schedule_with_cancellation().unwrap();
            let dispatches = schedule.summary().steps;
            assert!((3..=128).contains(&dispatches), "{schedule:?}");
            let events = schedule.cancellation_events().unwrap();
            assert_eq!(
                events.len(),
                3,
                "one request and two actual checkpoint polls"
            );
            assert_eq!(events[0].phase(), ProductionCancellationPhase::Request);
            assert_eq!(events[0].after_dispatches(), 1);
            assert_eq!(events[0].task_poll_ordinal(), 1);
            assert_eq!(
                events[1].phase(),
                ProductionCancellationPhase::Acknowledgement
            );
            assert_eq!(events[1].task_poll_ordinal(), 2);
            assert_eq!(
                events[2].phase(),
                ProductionCancellationPhase::Acknowledgement
            );
            assert_eq!(events[2].task_poll_ordinal(), dispatches);
            for event in events {
                assert_eq!(event.task(), CompactTaskId::from(task));
                assert_eq!(event.reason(), &reason);
                assert_eq!(event.cleanup_budget(), reason.cleanup_budget());
            }
            assert!(
                snapshot
                    .terminal_outcomes()
                    .contains(&(task, Severity::Cancelled))
            );

            let mut lab = LabRuntime::new(LabConfig::new(109).max_steps(128));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let (lab_sender, receiver) = oneshot::channel::<()>();
            let lab_observed = Arc::new(Mutex::new(Vec::new()));
            let (lab_task, mut lab_join) = lab
                .state
                .create_task(
                    region,
                    Budget::new(),
                    cancellation_receiver(
                        receiver,
                        None,
                        Arc::clone(&lab_observed),
                        Arc::new(CancellationCleanupGate::default()),
                        Some(events[2].task_poll_ordinal() - 1),
                    ),
                )
                .unwrap();
            lab.scheduler.lock().schedule(lab_task, 0);
            let report = lab
                .run_production_schedule_strict(
                    &schedule,
                    StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
                )
                .unwrap();
            assert_eq!(
                report.termination,
                StrictProductionReplayTermination::Matched,
                "{report:?}"
            );
            assert_eq!(report.replay.steps_matched, dispatches);
            assert!(report.passed(), "{report:?}");
            assert_eq!(
                *lab_observed.lock().unwrap(),
                *native_observed.lock().unwrap()
            );
            assert!(lab.is_quiescent());
            assert!(lab.scheduler.lock().is_empty());
            assert!(lab_join.is_finished());
            match lab_join.try_join() {
                Err(asupersync::runtime::JoinError::Cancelled(observed)) => {
                    assert_eq!(observed, reason);
                }
                other => panic!("replayed cleanup must retain cancellation: {other:?}"),
            }
            eprintln!(
                "{}",
                serde_json::json!({
                    "bead": "asupersync-bi2462.8",
                    "case": "direct_cx_cancellation_replay",
                    "workers": workers,
                    "sharded": sharded,
                    "explicit_reason": explicit_reason,
                    "replay": format!("{report:?}"),
                })
            );
            drop(sender);
            drop(lab_sender);
            drop(owner);
            assert!(runtime.is_quiescent());
            assert!(runtime.shutdown_timeout(WATCHDOG));
        }
    }
}

/// A real native worker is caller-pumped so every escalation is provably
/// between polls. Background-worker timing cannot turn this positive case into
/// the intentionally unsupported overlapping-publication case.
#[test]
#[allow(clippy::too_many_lines)]
fn native_cancellation_escalation_before_repoll_survives_archive_and_strict_replay() {
    for sharded in [false, true] {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .blocking_threads(0, 0)
            .browser_host_services(Arc::new(BrowserHostServices::new()))
            .with_sharded_state(sharded)
            .capture_schedules(true)
            .build()
            .unwrap();
        let pump = runtime
            .browser_pump()
            .expect("caller owns the native worker");
        let drain = || {
            for _ in 0..128 {
                if !pump.step() {
                    return;
                }
            }
            panic!("native cancellation cleanup exceeded the pump work limit");
        };
        let (sender, receiver) = oneshot::channel::<()>();
        let (parked_tx, parked_rx) = mpsc::channel();
        let cleanup = Arc::new(CancellationCleanupGate::default());
        let native_observed = Arc::new(Mutex::new(Vec::new()));
        let join = runtime.handle().spawn(cancellation_receiver(
            receiver,
            Some(parked_tx),
            Arc::clone(&native_observed),
            Arc::clone(&cleanup),
            None,
        ));
        drain();
        let owner = parked_rx
            .try_recv()
            .expect("receive really returned Pending");
        let task = owner.task_id();
        assert!(!join.is_finished());
        assert!(native_observed.lock().unwrap().is_empty());
        let parked = runtime.schedule_capture_snapshot().unwrap();
        assert!(parked.events().iter().any(|event| {
            event.kind == TraceEventKind::Yield
                && matches!(event.data, TraceData::Task { task: observed, .. } if observed == task)
        }));

        owner.cancel_with(CancelKind::User, Some("graceful request"));
        let first = owner.cancel_reason().expect("first cancellation published");
        let timeout =
            CancelReason::with_origin(CancelKind::Timeout, owner.region_id(), owner.now())
                .with_task(task)
                .with_message("grace period expired")
                .with_cause(first.clone());
        owner.cancel_with_reason(timeout.clone());
        let shutdown =
            CancelReason::with_origin(CancelKind::Shutdown, owner.region_id(), owner.now())
                .with_task(task)
                .with_message("shutdown escalation")
                .with_cause(timeout.clone());
        owner.cancel_with_reason(shutdown.clone());
        // Idempotent and weaker repeats may wake the task but must neither
        // rewrite the final reason nor fabricate another effective request.
        owner.cancel_with_reason(shutdown.clone());
        owner.cancel_with_reason(first.clone());
        assert_eq!(owner.cancel_reason(), Some(shutdown.clone()));
        assert!(native_observed.lock().unwrap().is_empty());

        drain();
        assert_eq!(*native_observed.lock().unwrap(), vec![shutdown.clone()]);
        assert!(
            !join.is_finished(),
            "acknowledgement must retain async cleanup"
        );
        cleanup.release();
        drain();
        assert!(join.is_finished());
        assert_eq!(join_native(&runtime, join), shutdown);
        assert_eq!(
            *native_observed.lock().unwrap(),
            vec![shutdown.clone(), shutdown.clone()]
        );

        let snapshot = completed_capture(&runtime);
        assert_caller_tasks_left_out(&snapshot, 1);
        assert_eq!(snapshot.dropped_events(), 0);
        let snapshot = archive_roundtrip(&snapshot);
        let schedule = snapshot.production_schedule_with_cancellation().unwrap();
        let events = schedule.cancellation_events().unwrap();
        assert_eq!(events.len(), 5, "three requests and two checkpoint polls");
        for (event, expected) in events[..3].iter().zip([&first, &timeout, &shutdown]) {
            assert_eq!(event.phase(), ProductionCancellationPhase::Request);
            assert_eq!(event.task(), CompactTaskId::from(task));
            assert_eq!(event.after_dispatches(), 1);
            assert_eq!(event.task_poll_ordinal(), 1);
            assert_eq!(event.reason(), expected);
            assert_eq!(event.cleanup_budget(), expected.cleanup_budget());
        }
        for event in &events[3..] {
            assert_eq!(event.phase(), ProductionCancellationPhase::Acknowledgement);
            assert_eq!(event.reason(), &shutdown);
            assert_eq!(event.cleanup_budget(), shutdown.cleanup_budget());
        }
        assert_eq!(events[3].task_poll_ordinal(), 2);
        let dispatches = schedule.summary().steps;
        assert_eq!(events[4].task_poll_ordinal(), dispatches);
        assert_eq!(snapshot.terminal_outcomes(), &[(task, Severity::Cancelled)]);

        let mut lab = LabRuntime::new(LabConfig::new(0xCA11).max_steps(128));
        let region = lab.state.create_root_region(Budget::INFINITE);
        let (lab_sender, receiver) = oneshot::channel::<()>();
        let lab_observed = Arc::new(Mutex::new(Vec::new()));
        let (lab_task, mut lab_join) = lab
            .state
            .create_task(
                region,
                Budget::new(),
                cancellation_receiver(
                    receiver,
                    None,
                    Arc::clone(&lab_observed),
                    Arc::new(CancellationCleanupGate::default()),
                    Some(events[4].task_poll_ordinal() - 1),
                ),
            )
            .unwrap();
        lab.scheduler.lock().schedule(lab_task, 0);
        let report = lab
            .run_production_schedule_strict(
                &schedule,
                StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
            )
            .unwrap();
        assert_eq!(
            report.termination,
            StrictProductionReplayTermination::Matched,
            "{report:?}"
        );
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.replay.steps_matched, dispatches);
        assert_eq!(
            *lab_observed.lock().unwrap(),
            *native_observed.lock().unwrap()
        );
        assert!(lab.is_quiescent());
        assert!(lab.scheduler.lock().is_empty());
        match lab_join.try_join() {
            Err(JoinError::Cancelled(reason)) => assert_eq!(reason, shutdown),
            other => panic!("replayed task must retain strongest cancellation: {other:?}"),
        }
        assert_archived_cancellation_replay(&snapshot, &shutdown, dispatches);
        eprintln!(
            "{}",
            serde_json::json!({
                "bead": "asupersync-bi2462.8",
                "case": "native_cancellation_escalation_before_repoll",
                "sharded": sharded,
                "requests": 3,
                "acknowledgements": 2,
                "replay": format!("{report:?}"),
            })
        );
        drop(sender);
        drop(lab_sender);
        drop(owner);
        assert!(runtime.is_quiescent());
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

fn assert_archived_cancellation_replay(
    snapshot: &ScheduleCaptureSnapshot,
    expected: &CancelReason,
    dispatches: usize,
) {
    use sha2::{Digest, Sha256};

    let archive_limits = ScheduleCaptureArchiveLimits::default();
    let archive = snapshot.to_bytes(archive_limits).unwrap();
    let limits = NativeTraceAnalysisLimits::default();
    let memory = LabRuntime::analyze_native_capture_with_cancellation(snapshot, limits).unwrap();
    let reopened = LabRuntime::analyze_native_capture_archive_with_cancellation(
        archive.as_bytes(),
        archive_limits,
        limits,
    )
    .unwrap();
    assert_eq!(reopened.source_events(), snapshot.events());
    assert_eq!(reopened.fingerprint(), memory.fingerprint());
    let events = reopened
        .production_schedule()
        .cancellation_events()
        .unwrap();
    assert_eq!(events.len(), 5);
    assert_eq!(
        Some(events),
        memory.production_schedule().cancellation_events()
    );
    assert_eq!(events[4].reason(), expected);
    assert_eq!(events[4].task_poll_ordinal(), dispatches);
    assert_eq!(events[4].cleanup_budget(), expected.cleanup_budget());

    let mut lab = LabRuntime::new(LabConfig::new(0xCA12).max_steps(128));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let (sender, receiver) = oneshot::channel::<()>();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let (task, mut join) = lab
        .state
        .create_task(
            region,
            Budget::new(),
            cancellation_receiver(
                receiver,
                None,
                Arc::clone(&observed),
                Arc::new(CancellationCleanupGate::default()),
                Some(dispatches - 1),
            ),
        )
        .unwrap();
    lab.scheduler.lock().schedule(task, 0);
    let receipt = lab
        .run_native_capture_archive_strict(
            archive.as_bytes(),
            archive_limits,
            StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
        )
        .unwrap();
    let digest: [u8; 32] = Sha256::digest(archive.as_bytes()).into();
    assert_eq!(receipt.archive_sha256, digest);
    assert_eq!(receipt.source_workers, snapshot.worker_count());
    assert_eq!(receipt.source_events, snapshot.events().len());
    assert_eq!(receipt.cancellation_requests, 3);
    assert_eq!(receipt.cancellation_acknowledgements, 2);
    assert_eq!(receipt.report.replay.steps_matched, dispatches);
    assert!(receipt.passed(), "{receipt:?}");
    assert_eq!(*observed.lock().unwrap(), vec![expected.clone(); 2]);
    assert!(matches!(join.try_join(), Err(JoinError::Cancelled(reason)) if &reason == expected));
    assert!(lab.is_quiescent());
    assert!(lab.scheduler.lock().is_empty());
    drop(sender);
}

fn wait_native_task_event(runtime: &Runtime, task: TaskId, kind: TraceEventKind) -> u64 {
    let deadline = Instant::now() + WATCHDOG;
    loop {
        let snapshot = runtime.schedule_capture_snapshot().unwrap();
        if let Some(event) = snapshot.events().iter().find(|event| {
            event.kind == kind
                && matches!(
                    event.data,
                    TraceData::Task { task: observed, .. }
                        | TraceData::Cancel { task: observed, .. } if observed == task
                )
        }) {
            return event.seq;
        }
        assert!(
            Instant::now() < deadline,
            "native task {task:?} never recorded {kind:?}"
        );
        std::thread::yield_now();
    }
}

fn wait_native_task_result<T>(handle: &mut TaskHandle<T>) -> Result<T, JoinError> {
    let deadline = Instant::now() + WATCHDOG;
    loop {
        match handle.try_join() {
            Ok(Some(value)) => return Ok(value),
            Err(error) => return Err(error),
            Ok(None) => {
                assert!(
                    Instant::now() < deadline,
                    "native task {:?} never retired",
                    handle.task_id()
                );
                std::thread::yield_now();
            }
        }
    }
}

fn assert_native_root_drained(runtime: &Runtime) {
    let drain = runtime.shutdown_drained(WATCHDOG);
    assert_eq!(drain.outcome, RootDrainOutcome::Quiescent, "{drain:?}");
    assert_eq!(drain.live_tasks, 0);
    assert_eq!(drain.live_regions, 0);
    assert_eq!(drain.pending_obligations, 0);
    assert_eq!(drain.pending_spawns, 0);
    assert_eq!(drain.queued_finalizers, 0);
    assert!(!drain.has_pending_obligation_posts);
    assert!(runtime.is_quiescent());
}

#[derive(Clone, Copy, Debug)]
enum HandleCancellationPath {
    Abort,
    AbortWithReason,
    DropJoin,
    DropJoinWithReason,
}

impl HandleCancellationPath {
    fn reason(self, owner: &Cx) -> CancelReason {
        match self {
            Self::Abort | Self::DropJoin => CancelReason::user("abort"),
            Self::AbortWithReason | Self::DropJoinWithReason => {
                CancelReason::with_origin(CancelKind::RaceLost, owner.region_id(), owner.now())
                    .with_task(owner.task_id())
                    .with_message("handle capture cancellation")
                    .with_cause(CancelReason::user("external winner selected"))
            }
        }
    }

    fn request<T>(self, handle: &mut TaskHandle<T>, observer: &Cx, reason: &CancelReason) {
        match self {
            Self::Abort => handle.abort(),
            Self::AbortWithReason => handle.abort_with_reason(reason.clone()),
            Self::DropJoin | Self::DropJoinWithReason => {
                let waiting = if matches!(self, Self::DropJoinWithReason) {
                    handle.join_with_drop_reason(observer, reason.clone())
                } else {
                    handle.join(observer)
                };
                let mut waiting = Box::pin(waiting);
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(
                    waiting.as_mut().poll(&mut context).is_pending(),
                    "drop must cancel a genuinely pending join, not an already finished task"
                );
                drop(waiting);
            }
        }
    }
}

/// br-asupersync-bi2462.8: an external handle request must witness the flag
/// publication itself, before its deferred command reaches a runtime worker.
/// Without that witness these native captures reached an Ack or terminal with
/// no supported Request and could not authorize cancellation replay.
#[test]
#[allow(clippy::too_many_lines)]
fn native_task_handle_cancellation_replays_request_and_cleanup_acknowledgements() {
    for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
        for path in [
            HandleCancellationPath::Abort,
            HandleCancellationPath::AbortWithReason,
            HandleCancellationPath::DropJoin,
            HandleCancellationPath::DropJoinWithReason,
        ] {
            let runtime = RuntimeBuilder::new()
                .worker_threads(workers)
                .with_sharded_state(sharded)
                .capture_schedules(true)
                .build()
                .unwrap();
            // This public external-consumer context has real native authority,
            // but is not an extra worker-polled task in the captured workload.
            let controller = runtime.request_cx_with_budget(Budget::INFINITE);
            let (sender, receiver) = oneshot::channel::<()>();
            let (parked_tx, parked_rx) = mpsc::channel();
            let cleanup = Arc::new(CancellationCleanupGate::default());
            let native_observed = Arc::new(Mutex::new(Vec::new()));
            let task_cleanup = Arc::clone(&cleanup);
            let task_observed = Arc::clone(&native_observed);
            let mut handle = controller
                .spawn(move |_| {
                    cancellation_receiver(
                        receiver,
                        Some(parked_tx),
                        task_observed,
                        task_cleanup,
                        None,
                    )
                })
                .expect("admit a real native TaskHandle");
            let owner = parked_rx
                .recv_timeout(WATCHDOG)
                .expect("child registered its actual oneshot receive");
            let task = owner.task_id();
            assert_eq!(handle.task_id(), task);
            let yield_sequence = wait_native_task_event(&runtime, task, TraceEventKind::Yield);
            let reason = path.reason(&owner);

            path.request(&mut handle, &controller, &reason);
            assert!(owner.is_cancel_requested());
            wait_native_task_event(&runtime, task, TraceEventKind::CancelAck);
            assert!(
                !handle.is_finished(),
                "{path:?}: acknowledged cancellation cannot skip pending async cleanup"
            );
            // Keep the original oneshot sender alive. Cancellation alone must
            // release that receive, and this separate wake finishes cleanup.
            cleanup.release();
            assert_eq!(
                wait_native_task_result(&mut handle),
                Ok(reason.clone()),
                "{path:?}: ordinary Cx::spawn preserves the acknowledged application result"
            );
            assert_eq!(
                *native_observed.lock().unwrap(),
                vec![reason.clone(), reason.clone()]
            );

            let snapshot = completed_capture(&runtime);
            assert_eq!(snapshot.dropped_events(), 0);
            assert!(snapshot.caller_tasks().is_empty());
            assert_eq!(snapshot.terminal_outcomes(), &[(task, Severity::Cancelled)]);
            assert!(
                snapshot
                    .production_schedule()
                    .unwrap()
                    .cancellation_events()
                    .is_none(),
                "the legacy task-order-only projection keeps its contract"
            );
            let snapshot = archive_roundtrip(&snapshot);
            let schedule = snapshot.production_schedule_with_cancellation().unwrap();
            let dispatches = schedule.summary().steps;
            assert_eq!(schedule.summary().spawned, 1);
            assert!((3..=128).contains(&dispatches), "{schedule:?}");
            let events = schedule.cancellation_events().unwrap();
            assert_eq!(
                events.len(),
                3,
                "{path:?}: one request, two checkpoint polls"
            );
            assert_eq!(events[0].phase(), ProductionCancellationPhase::Request);
            assert_eq!(events[0].after_dispatches(), 1);
            assert_eq!(events[0].task_poll_ordinal(), 1);
            assert_eq!(
                events[1].phase(),
                ProductionCancellationPhase::Acknowledgement
            );
            assert_eq!(events[1].task_poll_ordinal(), 2);
            assert_eq!(
                events[2].phase(),
                ProductionCancellationPhase::Acknowledgement
            );
            assert_eq!(events[2].task_poll_ordinal(), dispatches);
            for event in events {
                assert_eq!(event.task(), CompactTaskId::from(task));
                assert_eq!(event.reason(), &reason);
                assert_eq!(event.cleanup_budget(), reason.cleanup_budget());
                assert!(event.source_sequence() > yield_sequence);
            }

            let mut lab = LabRuntime::new(LabConfig::new(110).max_steps(128));
            let region = lab.state.create_root_region(Budget::INFINITE);
            let (lab_sender, receiver) = oneshot::channel::<()>();
            let lab_observed = Arc::new(Mutex::new(Vec::new()));
            let (lab_task, mut lab_join) = lab
                .state
                .create_task(
                    region,
                    Budget::new(),
                    cancellation_receiver(
                        receiver,
                        None,
                        Arc::clone(&lab_observed),
                        Arc::new(CancellationCleanupGate::default()),
                        Some(events[2].task_poll_ordinal() - 1),
                    ),
                )
                .unwrap();
            lab.scheduler.lock().schedule(lab_task, 0);
            let report = lab
                .run_production_schedule_strict(
                    &schedule,
                    StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
                )
                .unwrap();
            assert_eq!(
                report.termination,
                StrictProductionReplayTermination::Matched,
                "{report:?}"
            );
            assert_eq!(report.replay.steps_total, dispatches);
            assert_eq!(report.replay.steps_matched, dispatches);
            assert_eq!(report.observed_spawns, 1);
            assert!(report.passed(), "{report:?}");
            assert_eq!(
                *lab_observed.lock().unwrap(),
                *native_observed.lock().unwrap()
            );
            assert!(lab.is_quiescent());
            assert!(lab.scheduler.lock().is_empty());
            // State-created Lab tasks intentionally keep their lower-level
            // cancellation-dominant join policy; the application body and the
            // captured terminal classification are nevertheless identical.
            assert_eq!(
                lab_join.try_join(),
                Err(JoinError::Cancelled(reason.clone()))
            );
            assert_native_root_drained(&runtime);
            eprintln!(
                "{}",
                serde_json::json!({
                    "bead": "asupersync-bi2462.8",
                    "case": "task_handle_cancellation_replay",
                    "workers": workers,
                    "sharded": sharded,
                    "path": format!("{path:?}"),
                    "task": format!("{task:?}"),
                    "reason": format!("{reason:?}"),
                    "cleanup_budget": format!("{:?}", reason.cleanup_budget()),
                    "cancellation_events": format!("{events:?}"),
                    "replay": format!("{report:?}"),
                })
            );
            drop(sender);
            drop(lab_sender);
            assert!(runtime.shutdown_timeout(WATCHDOG));
        }
    }
}

#[test]
fn native_handle_abort_inside_trace_builder_preserves_cancellation_and_refuses_replay() {
    let (sent, received) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for sharded in [false, true] {
                let runtime = RuntimeBuilder::new()
                    .worker_threads(2)
                    .with_sharded_state(sharded)
                    .capture_schedules(true)
                    .build()
                    .unwrap();
                let controller = runtime.request_cx_with_budget(Budget::INFINITE);
                let (sender, receiver) = oneshot::channel::<()>();
                let (parked_tx, parked_rx) = mpsc::channel();
                let cleanup = Arc::new(CancellationCleanupGate::default());
                let observed = Arc::new(Mutex::new(Vec::new()));
                let task_cleanup = Arc::clone(&cleanup);
                let task_observed = Arc::clone(&observed);
                let mut handle = controller
                    .spawn(move |_| {
                        cancellation_receiver(
                            receiver,
                            Some(parked_tx),
                            task_observed,
                            task_cleanup,
                            None,
                        )
                    })
                    .unwrap();
                let owner = parked_rx
                    .recv_timeout(WATCHDOG)
                    .expect("native receive parked");
                wait_native_task_event(&runtime, owner.task_id(), TraceEventKind::Yield);
                let trace = owner.trace_buffer().expect("native capture trace buffer");
                let timestamp = owner.now();
                // record_event holds the real trace mutex while invoking its builder.
                // Handle cancellation must neither wait on that mutex nor execute a
                // captured user Waker here; a lost witness must poison strict capture.
                trace.record_event(|seq| {
                    handle.abort();
                    TraceEvent::user_trace(seq, timestamp, "abort inside native trace builder")
                });
                assert!(owner.is_cancel_requested());
                wait_native_task_event(&runtime, owner.task_id(), TraceEventKind::CancelAck);
                cleanup.release();
                let reason = CancelReason::user("abort");
                assert_eq!(wait_native_task_result(&mut handle), Ok(reason.clone()));
                assert_eq!(*observed.lock().unwrap(), vec![reason.clone(), reason]);
                let snapshot = completed_capture(&runtime);
                assert_eq!(snapshot.dropped_events(), 0);
                assert!(snapshot.production_schedule().is_ok());
                assert!(matches!(
                    snapshot.production_schedule_with_cancellation(),
                    Err(ScheduleCaptureError::CancellationWitnessesTruncated { dropped_spans })
                        if dropped_spans > 0
                ));
                let restored = archive_roundtrip(&snapshot);
                assert_eq!(
                    restored
                        .production_schedule_with_cancellation()
                        .unwrap_err(),
                    snapshot
                        .production_schedule_with_cancellation()
                        .unwrap_err(),
                    "persisting a contended publication cannot restore missing authority"
                );
                assert_lost_witness_never_replays_as_task_order(&restored);
                assert_native_root_drained(&runtime);
                drop(sender);
                assert!(runtime.shutdown_timeout(WATCHDOG));
            }
        }));
        let _ = sent.send(result);
    });
    // The synchronous trace builder is the precise lock-ownership witness.
    // Keep its runtime inside the worker so a regressed recursive lock cannot
    // also block the watchdog thread while it destroys that runtime.
    let result = received
        .recv_timeout(WATCHDOG.saturating_mul(3))
        .expect("native abort must return while its caller owns the trace mutex");
    worker.join().expect("native reentrant cancellation worker");
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn assert_lost_witness_never_replays_as_task_order(snapshot: &ScheduleCaptureSnapshot) {
    let archive_limits = ScheduleCaptureArchiveLimits::default();
    let archive = snapshot.to_bytes(archive_limits).unwrap();
    let expected = snapshot
        .production_schedule_with_cancellation()
        .unwrap_err();
    let analysis_limits = NativeTraceAnalysisLimits::default();
    // The same capture remains admissible for the legacy diagnostic path.
    let diagnostic = LabRuntime::analyze_native_capture(snapshot, analysis_limits).unwrap();
    assert!(
        diagnostic
            .production_schedule()
            .cancellation_events()
            .is_none()
    );
    assert_eq!(
        LabRuntime::analyze_native_capture_archive_with_cancellation(
            archive.as_bytes(),
            archive_limits,
            analysis_limits,
        )
        .unwrap_err(),
        NativeTraceAnalysisError::Capture(expected.clone()),
    );
    let mut lab = LabRuntime::new(LabConfig::new(77));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let (task, join) = lab
        .state
        .create_task(region, Budget::INFINITE, async {})
        .unwrap();
    lab.scheduler.lock().schedule(task, 0);
    assert_eq!(
        lab.run_native_capture_archive_strict(
            archive.as_bytes(),
            archive_limits,
            StrictProductionReplayLimits::new(4096, 8, 1024, 4096, 8),
        )
        .unwrap_err(),
        NativeArchiveReplayError::Capture(expected),
    );
    assert_eq!(lab.steps(), 0);
    assert!(lab.production_replay_boundary().is_none());
    assert!(!join.is_finished());
    lab.run_until_quiescent();
    assert!(join.is_finished());
    assert!(lab.is_quiescent());
}

async fn cancellation_blind_handle_value(
    parked: Option<mpsc::Sender<Cx>>,
    gate: Arc<CancellationCleanupGate>,
    replay_ready_poll: Option<usize>,
    returned: Arc<Mutex<Option<(u32, CancelReason)>>>,
) -> u32 {
    let cx = Cx::current().expect("actual worker-polled context");
    let mut parked = parked;
    let mut polls = 0;
    poll_fn(|task| {
        polls += 1;
        if let Some(ready_poll) = replay_ready_poll {
            if polls == ready_poll {
                gate.release();
            } else if polls < ready_poll {
                task.waker().wake_by_ref();
            }
        }
        let result = gate.poll(task);
        if result.is_pending()
            && let Some(sender) = parked.take()
        {
            sender.send(cx.clone()).unwrap();
        }
        result
    })
    .await;
    // These read-only observations do not acknowledge cancellation. The
    // ordinary spawn wrapper must suppress this late application value.
    assert!(cx.is_cancel_requested());
    let reason = cx.cancel_reason().expect("abort attribution survives");
    *returned.lock().unwrap() = Some((42, reason));
    42
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_handle_cancellation_without_checkpoint_replays_the_terminal_request() {
    for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
        let runtime = RuntimeBuilder::new()
            .worker_threads(workers)
            .with_sharded_state(sharded)
            .capture_schedules(true)
            .build()
            .unwrap();
        let controller = runtime.request_cx_with_budget(Budget::INFINITE);
        let (parked_tx, parked_rx) = mpsc::channel();
        let gate = Arc::new(CancellationCleanupGate::default());
        let returned = Arc::new(Mutex::new(None));
        let task_gate = Arc::clone(&gate);
        let task_returned = Arc::clone(&returned);
        let mut handle = controller
            .spawn(move |_| {
                cancellation_blind_handle_value(Some(parked_tx), task_gate, None, task_returned)
            })
            .unwrap();
        let owner = parked_rx
            .recv_timeout(WATCHDOG)
            .expect("native task parked");
        let task = owner.task_id();
        wait_native_task_event(&runtime, task, TraceEventKind::Yield);
        handle.abort();
        gate.release();
        let reason = CancelReason::user("abort");
        assert_eq!(
            wait_native_task_result(&mut handle),
            Err(JoinError::Cancelled(reason.clone())),
            "a read-only cancellation observation cannot preserve a late value"
        );
        assert_eq!(*returned.lock().unwrap(), Some((42, reason.clone())));
        let snapshot = completed_capture(&runtime);
        assert_eq!(snapshot.terminal_outcomes(), &[(task, Severity::Cancelled)]);
        assert!(!snapshot.events().iter().any(|event| {
            event.kind == TraceEventKind::CancelAck
                && matches!(event.data, TraceData::Cancel { task: observed, .. } if observed == task)
        }));
        let snapshot = archive_roundtrip(&snapshot);
        let schedule = snapshot.production_schedule_with_cancellation().unwrap();
        let events = schedule.cancellation_events().unwrap();
        assert_eq!(events.len(), 1, "a checkpoint ACK must not be fabricated");
        assert_eq!(events[0].phase(), ProductionCancellationPhase::Request);
        assert_eq!(events[0].after_dispatches(), 1);
        assert_eq!(events[0].reason(), &reason);
        assert_eq!(events[0].cleanup_budget(), reason.cleanup_budget());
        let dispatches = schedule.summary().steps;
        assert!((2..=128).contains(&dispatches), "{schedule:?}");

        let mut lab = LabRuntime::new(LabConfig::new(111).max_steps(128));
        let region = lab.state.create_root_region(Budget::INFINITE);
        let lab_returned = Arc::new(Mutex::new(None));
        let (lab_task, mut lab_join) = lab
            .state
            .create_task(
                region,
                Budget::INFINITE,
                cancellation_blind_handle_value(
                    None,
                    Arc::new(CancellationCleanupGate::default()),
                    Some(dispatches),
                    Arc::clone(&lab_returned),
                ),
            )
            .unwrap();
        lab.scheduler.lock().schedule(lab_task, 0);
        let report = lab
            .run_production_schedule_strict(
                &schedule,
                StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
            )
            .unwrap();
        assert_eq!(
            report.termination,
            StrictProductionReplayTermination::Matched,
            "{report:?}"
        );
        assert_eq!(report.replay.steps_total, dispatches);
        assert_eq!(report.replay.steps_matched, dispatches);
        assert!(report.passed(), "{report:?}");
        assert_eq!(*lab_returned.lock().unwrap(), *returned.lock().unwrap());
        assert_eq!(lab_join.try_join(), Err(JoinError::Cancelled(reason)));
        assert!(lab.is_quiescent());
        assert!(lab.scheduler.lock().is_empty());
        assert_native_root_drained(&runtime);
        eprintln!(
            "{}",
            serde_json::json!({
                "bead": "asupersync-bi2462.8",
                "case": "handle_cancellation_without_checkpoint",
                "workers": workers,
                "sharded": sharded,
                "application_value": 42,
                "native_join": "Cancelled",
                "acknowledgements": 0,
                "replay": format!("{report:?}"),
            })
        );
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

/// The deadline timer, rather than a checkpoint or an explicit cancel call,
/// publishes the first request while the native task is genuinely parked.
#[test]
#[allow(clippy::too_many_lines)]
fn native_budget_deadline_replays_request_and_cleanup_acknowledgements() {
    for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
        let initial_time = Time::from_millis(5_000);
        let deadline = Time::from_millis(5_050);
        let clock = Arc::new(VirtualClock::starting_at(initial_time));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let runtime = RuntimeBuilder::new()
            .worker_threads(workers)
            .with_sharded_state(sharded)
            .with_timer_driver(timer.clone())
            .capture_schedules(true)
            .build()
            .unwrap();
        let budget = Budget::INFINITE.with_deadline(deadline);
        let controller = runtime.request_cx_with_budget(budget);
        assert_eq!(timer.pending_count(), 0, "request construction stays lazy");
        let (sender, receiver) = oneshot::channel::<()>();
        let (parked_tx, parked_rx) = mpsc::channel();
        let cleanup = Arc::new(CancellationCleanupGate::default());
        let native_observed = Arc::new(Mutex::new(Vec::new()));
        let task_cleanup = Arc::clone(&cleanup);
        let task_observed = Arc::clone(&native_observed);
        let mut handle = controller
            .spawn(move |_| {
                cancellation_receiver(receiver, Some(parked_tx), task_observed, task_cleanup, None)
            })
            .unwrap();
        let owner = parked_rx
            .recv_timeout(WATCHDOG)
            .expect("native deadline task registered its oneshot receive");
        let task = owner.task_id();
        let yield_sequence = wait_native_task_event(&runtime, task, TraceEventKind::Yield);
        assert_eq!(owner.budget().deadline, Some(deadline));
        assert_eq!(owner.now(), initial_time);
        assert!(!owner.is_cancel_requested());
        assert_eq!(
            timer.pending_count(),
            1,
            "admission armed one task deadline"
        );

        // Only advance the clock. The real native worker must process its
        // timer wheel, publish the first Deadline, and wake the parked receive.
        // The test does not call process_timers or any cancellation API.
        clock.advance_to(deadline);
        // Do not take capture snapshots while the timer's nonblocking witness
        // is being recorded. Its publication finishes before waking the task,
        // so this application observation proves that window has ended without
        // contending for either trace lock.
        let observation_deadline = Instant::now() + WATCHDOG;
        while native_observed.lock().unwrap().is_empty() {
            assert!(
                Instant::now() < observation_deadline,
                "native deadline did not wake the parked application"
            );
            std::thread::yield_now();
        }
        wait_native_task_event(&runtime, task, TraceEventKind::CancelAck);
        assert!(
            !handle.is_finished(),
            "deadline cleanup still owns its work"
        );
        assert_eq!(timer.pending_count(), 0, "the deadline actually fired");
        let reason = CancelReason::with_origin(CancelKind::Deadline, owner.region_id(), deadline)
            .with_task(task);
        assert_eq!(owner.cancel_reason(), Some(reason.clone()));
        assert!(
            !controller.is_cancel_requested(),
            "deadline remains task scoped"
        );
        cleanup.release();
        assert_eq!(wait_native_task_result(&mut handle), Ok(reason.clone()));
        assert_eq!(
            *native_observed.lock().unwrap(),
            vec![reason.clone(), reason.clone()]
        );

        let snapshot = completed_capture(&runtime);
        assert_eq!(snapshot.dropped_events(), 0);
        assert!(snapshot.caller_tasks().is_empty());
        assert_eq!(snapshot.terminal_outcomes(), &[(task, Severity::Cancelled)]);
        let snapshot = archive_roundtrip(&snapshot);
        let schedule = snapshot.production_schedule_with_cancellation().unwrap();
        assert_eq!(schedule.summary().spawned, 1);
        let dispatches = schedule.summary().steps;
        assert!((3..=128).contains(&dispatches), "{schedule:?}");
        let events = schedule.cancellation_events().unwrap();
        assert_eq!(
            events.len(),
            3,
            "one timer request and two cleanup acknowledgements"
        );
        assert_eq!(events[0].phase(), ProductionCancellationPhase::Request);
        assert_eq!(events[0].after_dispatches(), 1);
        assert_eq!(events[0].task_poll_ordinal(), 1);
        assert_eq!(
            events[1].phase(),
            ProductionCancellationPhase::Acknowledgement
        );
        assert_eq!(events[1].task_poll_ordinal(), 2);
        assert_eq!(
            events[2].phase(),
            ProductionCancellationPhase::Acknowledgement
        );
        assert_eq!(events[2].task_poll_ordinal(), dispatches);
        for event in events {
            assert_eq!(event.task(), CompactTaskId::from(task));
            assert_eq!(event.reason(), &reason);
            assert_eq!(event.cleanup_budget(), reason.cleanup_budget());
            assert!(event.source_sequence() > yield_sequence);
        }
        assert_eq!(events[0].cleanup_budget().poll_quota, 500);
        assert_eq!(events[0].cleanup_budget().priority, 210);
        assert_eq!(events[0].cleanup_budget().deadline, None);

        let mut lab = LabRuntime::new(LabConfig::new(112).max_steps(128));
        lab.advance_time_to(initial_time);
        let region = lab.state.create_root_region(Budget::INFINITE);
        let (lab_sender, receiver) = oneshot::channel::<()>();
        let lab_observed = Arc::new(Mutex::new(Vec::new()));
        let (lab_task, mut lab_join) = lab
            .state
            .create_task(
                region,
                budget,
                cancellation_receiver(
                    receiver,
                    None,
                    Arc::clone(&lab_observed),
                    Arc::new(CancellationCleanupGate::default()),
                    Some(events[2].task_poll_ordinal() - 1),
                ),
            )
            .unwrap();
        lab.scheduler.lock().schedule(lab_task, 0);
        assert_eq!(lab.pending_timer_count(), 1);
        // Strict replay injects the captured cancellation boundary, not elapsed
        // time. Keep the Lab clock before the deadline so its own timer cannot
        // manufacture the request. Native deadline provenance stays exact in
        // the injected reason, while the original budget and task body match.
        let report = lab
            .run_production_schedule_strict(
                &schedule,
                StrictProductionReplayLimits::new(512, 8, 128, 256, 0),
            )
            .unwrap();
        assert_eq!(
            report.termination,
            StrictProductionReplayTermination::Matched,
            "{report:?}"
        );
        assert_eq!(report.replay.steps_total, dispatches);
        assert_eq!(report.replay.steps_matched, dispatches);
        assert_eq!(report.observed_spawns, 1);
        assert!(report.passed(), "{report:?}");
        assert_eq!(
            *lab_observed.lock().unwrap(),
            *native_observed.lock().unwrap()
        );
        assert_eq!(
            lab_join.try_join(),
            Err(JoinError::Cancelled(reason.clone()))
        );
        assert_eq!(
            lab.now(),
            initial_time,
            "this projection does not replay clock advances"
        );
        assert_eq!(
            lab.pending_timer_count(),
            0,
            "retirement removes the unfired Lab timer"
        );
        assert!(lab.is_quiescent());
        assert!(lab.scheduler.lock().is_empty());
        assert_native_root_drained(&runtime);
        assert_eq!(timer.pending_count(), 0);
        eprintln!(
            "{}",
            serde_json::json!({
                "bead": "asupersync-bi2462.8",
                "case": "native_budget_deadline_replay",
                "workers": workers,
                "sharded": sharded,
                "native_deadline_ns": deadline.as_nanos(),
                "lab_time_ns": lab.now().as_nanos(),
                "reason": format!("{reason:?}"),
                "cleanup_budget": format!("{:?}", reason.cleanup_budget()),
                "replay": format!("{report:?}"),
            })
        );
        drop(sender);
        drop(lab_sender);
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn native_checkpoint_discovered_deadline_still_refuses_cancellation_replay() {
    for sharded in [false, true] {
        let initial_time = Time::from_millis(7_000);
        let deadline = Time::from_millis(7_050);
        let clock = Arc::new(VirtualClock::starting_at(initial_time));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        // The only worker cannot process a newly due timer while it is still
        // executing this task's first poll. That makes checkpoint publication
        // inside the poll the actual first cause, without racing a second worker.
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .with_sharded_state(sharded)
            .with_timer_driver(timer.clone())
            .capture_schedules(true)
            .build()
            .unwrap();
        let controller = runtime.request_cx_with_budget(Budget::INFINITE.with_deadline(deadline));
        let task_timer = timer.clone();
        let mut handle = controller
            .spawn(move |cx| async move {
                assert_eq!(task_timer.pending_count(), 1);
                assert!(!cx.is_cancel_requested());
                clock.advance_to(deadline);
                assert!(
                    !cx.is_cancel_requested(),
                    "the single worker has not returned to its timer driver"
                );
                assert!(cx.checkpoint().is_err());
                let reason = cx.cancel_reason().expect("checkpoint discovered deadline");
                assert_eq!(reason.kind, CancelKind::Deadline);
                assert_eq!(reason.timestamp, deadline);
                reason
            })
            .unwrap();
        let reason = wait_native_task_result(&mut handle).expect("acknowledged deadline result");
        let snapshot = completed_capture(&runtime);
        let task = handle.task_id();
        assert_eq!(snapshot.terminal_outcomes(), &[(task, Severity::Cancelled)]);
        assert!(snapshot.events().iter().any(|event| {
            event.kind == TraceEventKind::CancelAck
                && matches!(&event.data, TraceData::Cancel { task: observed, reason: actual, .. }
                    if *observed == task && actual == &reason)
        }));
        assert!(matches!(
            snapshot.production_schedule_with_cancellation(),
            Err(ScheduleCaptureError::MissingCancellationRequest { task: observed, .. })
                if observed == task
        ));
        let restored = archive_roundtrip(&snapshot);
        assert_eq!(
            restored
                .production_schedule_with_cancellation()
                .unwrap_err(),
            snapshot
                .production_schedule_with_cancellation()
                .unwrap_err(),
            "archiving cannot certify an in-poll deadline publication"
        );
        assert_native_root_drained(&runtime);
        assert_eq!(timer.pending_count(), 0);
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

const PANIC_WITNESS: &str = "6hewgp handle-spawned panic";

fn panic_on_purpose() -> u32 {
    panic!("{PANIC_WITNESS}")
}

/// Resolves to `Err(payload)` when awaiting `join` re-raises its task's panic.
async fn catch_join<F: Future>(join: F) -> std::thread::Result<F::Output> {
    let mut join = std::pin::pin!(join);
    poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| join.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Ok),
            Err(payload) => std::task::Poll::Ready(Err(payload)),
        }
    })
    .await
}

/// asupersync-6hewgp: a task spawned through `RuntimeHandle` whose future
/// panics re-raises the payload on its join handle and is recorded Panicked,
/// as `Cx::spawn` and state tasks are. The record used to say Ok, so metrics,
/// the root region's close outcome and this capture all reported a success.
/// Covers both spawn admission modes and the owner-thread local lane.
#[test]
fn native_handle_spawned_panic_is_recorded_panicked() {
    use asupersync::runtime::JoinError;
    use asupersync::runtime::config::SpawnAdmissionMode;
    // Every variant is observed before one comparison, so a failure names
    // each spawn path that still records the wrong outcome.
    let mut observed = Vec::new();
    for mode in [SpawnAdmissionMode::Direct, SpawnAdmissionMode::Mailbox] {
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .spawn_admission(mode)
            .capture_schedules(true)
            .build()
            .unwrap();
        let ok = runtime.handle().spawn_checked(async {
            asupersync::runtime::yield_now().await;
            7_u32
        });
        let panicking = runtime.handle().spawn_checked(async {
            asupersync::runtime::yield_now().await;
            panic_on_purpose()
        });
        assert_eq!(join_native(&runtime, ok).ok(), Some(7), "{mode:?}");
        match join_native(&runtime, panicking) {
            Err(JoinError::Panicked(payload)) => {
                assert_eq!(payload.message(), PANIC_WITNESS, "{mode:?}");
            }
            other => panic!("{mode:?}: the panicking task joined as {other:?}"),
        }
        let snapshot = completed_capture(&runtime);
        let mut outcomes: Vec<_> = snapshot
            .terminal_outcomes()
            .iter()
            .map(|(_, outcome)| *outcome)
            .collect();
        outcomes.sort();
        observed.push((format!("{mode:?}"), outcomes));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }

    let runtime = RuntimeBuilder::current_thread()
        .capture_schedules(true)
        .build()
        .unwrap();
    let handle = runtime.handle();
    let joined = runtime.block_on(async move {
        let join = handle.spawn_local(async {
            asupersync::runtime::yield_now().await;
            panic_on_purpose()
        });
        catch_join(join).await
    });
    let payload = joined.expect_err("the local join re-raises its task's panic");
    assert_eq!(
        payload.downcast_ref::<String>().map(String::as_str),
        Some(PANIC_WITNESS)
    );
    let snapshot = completed_capture(&runtime);
    // The current-thread capture also lists an Ok task besides the local
    // one, so only the panicking task's outcome is compared here.
    let outcomes: Vec<_> = snapshot
        .terminal_outcomes()
        .iter()
        .map(|(_, outcome)| *outcome)
        .filter(|outcome| *outcome != Severity::Ok)
        .collect();
    observed.push(("local lane".to_string(), outcomes));
    assert!(runtime.shutdown_timeout(WATCHDOG));

    let expected = [
        ("Direct", vec![Severity::Ok, Severity::Panicked]),
        ("Mailbox", vec![Severity::Ok, Severity::Panicked]),
        ("local lane", vec![Severity::Panicked]),
    ]
    .map(|(label, outcomes)| (label.to_string(), outcomes));
    assert_eq!(observed, expected);
}

#[test]
fn disabled_capture_emits_no_scheduler_observations() {
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    join_native(
        &runtime,
        runtime.handle().spawn(async {
            asupersync::runtime::yield_now().await;
        }),
    );
    assert!(runtime.schedule_capture_snapshot().is_none());
    assert!(!runtime.trace_snapshot().iter().any(|event| matches!(
        event.kind,
        TraceEventKind::Schedule
            | TraceEventKind::Poll
            | TraceEventKind::Wake
            | TraceEventKind::Yield
            | TraceEventKind::CancelAck
    )));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn native_capture_overflow_is_bounded_and_rejected() {
    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .capture_schedules(true)
        .build()
        .unwrap();
    join_native(
        &runtime,
        runtime.handle().spawn(async {
            for _ in 0..2_048 {
                asupersync::runtime::yield_now().await;
            }
        }),
    );
    let snapshot = runtime.schedule_capture_snapshot().unwrap();
    assert!(snapshot.dropped_events() > 0);
    assert!(snapshot.events().len() <= snapshot.capacity());
    assert!(snapshot.contexts().len() <= snapshot.capacity());
    assert!(matches!(
        snapshot.production_schedule(),
        Err(ScheduleCaptureError::Truncated { .. })
    ));
    let snapshot = archive_roundtrip(&snapshot);
    assert!(matches!(
        snapshot.production_schedule(),
        Err(ScheduleCaptureError::Truncated { .. })
    ));
    assert!(
        snapshot.production_schedule_with_cancellation().is_err(),
        "saving an evicted trace cannot make it a complete cancellation source"
    );
    eprintln!(
        "{}",
        serde_json::json!({"bead": "asupersync-bi2462.95", "case": "overflow", "total": snapshot.total_events(), "dropped": snapshot.dropped_events(), "capacity": snapshot.capacity()})
    );
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

/// Stages in the token ring, the hops its single token travels, and the
/// external value that starts it.
const RING_STAGES: usize = 4;
const RING_HOPS: u64 = 12;
const RING_KICK: u32 = 7;

/// A ring token: (hop, payload).
type Token = (u64, u64);

/// What each ring stage received in the Lab, indexed by spawn order.
type RingValues = Vec<Option<Vec<Token>>>;

/// Receives the next ring token, publishing `parked` the first time the
/// receive returns Pending: a real parked-state witness, not a sleep.
async fn next_token(
    cx: &Cx,
    inbox: &mut ring::Receiver<Token>,
    parked: &mut Option<mpsc::Sender<TaskId>>,
) -> Option<Token> {
    let mut receive = std::pin::pin!(inbox.recv(cx));
    poll_fn(|task| {
        let result = receive.as_mut().poll(task);
        if result.is_pending()
            && let Some(parked) = parked.take()
        {
            parked
                .send(cx.task_id())
                .expect("publish real Pending witness");
        }
        result
    })
    .await
    .ok()
}

/// One stage of the token ring. Stage 0 takes the first token from an
/// external oneshot kick. Every stage records each token it receives, yields
/// once, and forwards the next token until the final hop; then it drops its
/// sender, so the other stages see the ring close one after another. Only
/// the token holder is runnable, so the poll order depends on the data, and
/// no two polls can race on the same channel, even on two workers.
async fn ring_stage(
    stage: u64,
    kick: Option<(oneshot::Receiver<u32>, Option<(oneshot::Sender<u32>, u32)>)>,
    mut inbox: ring::Receiver<Token>,
    next: ring::Sender<Token>,
    parked: Option<mpsc::Sender<TaskId>>,
) -> Vec<Token> {
    let cx = Cx::current().expect("actual admitted task context");
    let mut parked = parked;
    let mut token = match kick {
        Some((receiver, replay_input)) => Some((
            0,
            u64::from(receive_input(receiver, parked.take(), replay_input).await),
        )),
        None => next_token(&cx, &mut inbox, &mut parked).await,
    };
    let mut seen = Vec::new();
    while let Some((hop, payload)) = token {
        seen.push((hop, payload));
        if hop == RING_HOPS {
            break;
        }
        asupersync::runtime::yield_now().await;
        next.send(&cx, (hop + 1, payload.wrapping_mul(31).wrapping_add(stage)))
            .await
            .expect("ring successor is parked on its inbox");
        token = next_token(&cx, &mut inbox, &mut parked).await;
    }
    drop(next);
    seen
}

/// One capacity-1 channel per stage: stage `i` reads inbox `i` and forwards
/// into inbox `i + 1`, wrapping around.
fn ring_links() -> Vec<(ring::Receiver<Token>, ring::Sender<Token>)> {
    let (mut senders, receivers): (Vec<_>, Vec<_>) =
        (0..RING_STAGES).map(|_| ring::channel::<Token>(1)).unzip();
    senders.rotate_left(1);
    receivers.into_iter().zip(senders).collect()
}

/// The tokens each stage must receive, computed without any runtime.
fn expected_ring_tokens(kick: u32) -> Vec<Vec<Token>> {
    let mut seen = vec![Vec::new(); RING_STAGES];
    let mut payload = u64::from(kick);
    for (hop, stage) in (0..=RING_HOPS).zip((0..RING_STAGES).cycle()) {
        seen[stage].push((hop, payload));
        payload = payload.wrapping_mul(31).wrapping_add(stage as u64);
    }
    seen
}

/// Runs the ring on a native runtime with schedule capture on. Every stage
/// genuinely parks before the main thread sends the kick.
fn capture_ring(workers: usize, sharded: bool) -> (ScheduleCaptureSnapshot, Vec<Vec<Token>>) {
    let runtime = RuntimeBuilder::new()
        .worker_threads(workers)
        .with_sharded_state(sharded)
        .capture_schedules(true)
        .build()
        .unwrap();
    let (parked_tx, parked_rx) = mpsc::channel();
    let (kick_tx, kick_rx) = oneshot::channel();
    let mut kick_rx = Some(kick_rx);
    let joins: Vec<_> = ring_links()
        .into_iter()
        .enumerate()
        .map(|(stage, (inbox, next))| {
            let kick = (stage == 0).then(|| (kick_rx.take().expect("one kick receiver"), None));
            runtime.handle().spawn(ring_stage(
                stage as u64,
                kick,
                inbox,
                next,
                Some(parked_tx.clone()),
            ))
        })
        .collect();
    drop(parked_tx);
    let parked: BTreeSet<_> = (0..RING_STAGES)
        .map(|_| {
            parked_rx
                .recv_timeout(WATCHDOG)
                .expect("ring stage parked before the kick")
        })
        .collect();
    assert_eq!(parked.len(), RING_STAGES);
    kick_tx.send_blocking(RING_KICK).expect("kick the ring");
    let native: Vec<_> = joins
        .into_iter()
        .map(|join| join_native(&runtime, join))
        .collect();
    let snapshot = completed_capture(&runtime);
    assert_caller_tasks_left_out(&snapshot, RING_STAGES);
    assert!(runtime.shutdown_timeout(WATCHDOG));
    (snapshot, native)
}

/// Rebuilds the ring in a fresh Lab, with the same stage bodies in the same
/// spawn order, and drives it strictly by `schedule`. Stage 0 injects the
/// kick when it first parks, as the native main thread did once every stage
/// had parked. The schedule still decides when stage 0 runs again.
/// `extra_task` admits one task that the capture never saw, after the ring.
fn replay_ring(
    schedule: &ProductionSchedule,
    kick: u32,
    extra_task: bool,
) -> (
    Result<StrictProductionReplayReport, StrictProductionReplayError>,
    RingValues,
    Vec<bool>,
) {
    let mut lab = LabRuntime::new(LabConfig::new(0x80B3).max_steps(4_096));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let observed = Arc::new(Mutex::new(vec![None; RING_STAGES]));
    let (kick_tx, kick_rx) = oneshot::channel();
    let mut kick_input = Some((kick_rx, Some((kick_tx, kick))));
    let mut joins = Vec::new();
    for (stage, (inbox, next)) in ring_links().into_iter().enumerate() {
        let stage_kick = if stage == 0 { kick_input.take() } else { None };
        let observed = Arc::clone(&observed);
        let (task, join) = lab
            .state
            .create_task(region, Budget::INFINITE, async move {
                let seen = ring_stage(stage as u64, stage_kick, inbox, next, None).await;
                observed.lock().unwrap()[stage] = Some(seen);
            })
            .unwrap();
        lab.scheduler.lock().schedule(task, 0);
        joins.push(join);
    }
    if extra_task {
        let (task, join) = lab
            .state
            .create_task(region, Budget::INFINITE, async {})
            .unwrap();
        lab.scheduler.lock().schedule(task, 0);
        joins.push(join);
    }
    let report = lab.run_production_schedule_strict(
        schedule,
        StrictProductionReplayLimits::new(4_096, 8, 1_024, 4_096, 8),
    );
    let finished = joins
        .iter()
        .map(asupersync::runtime::TaskHandle::is_finished)
        .collect();
    let values = observed.lock().unwrap().clone();
    // The observations above are the replay boundary. Then leave replay mode
    // and let ordinary scheduling finish what the replay retained, so no case
    // abandons live work.
    let _ = lab.discard_production_replay();
    lab.run_until_quiescent();
    assert!(
        lab.is_quiescent(),
        "the Lab drains what the replay retained"
    );
    (report, values, finished)
}

fn spawned_tasks(events: &[TraceEvent]) -> Vec<TaskId> {
    events
        .iter()
        .filter_map(|event| match (&event.kind, &event.data) {
            (TraceEventKind::Spawn, TraceData::Task { task, .. }) => Some(*task),
            _ => None,
        })
        .collect()
}

fn poll_positions(events: &[TraceEvent], task: Option<TaskId>) -> Vec<usize> {
    events
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            event.kind == TraceEventKind::Poll
                && matches!(event.data, TraceData::Task { task: polled, .. }
                    if task.is_none_or(|task| task == polled))
        })
        .map(|(position, _)| position)
        .collect()
}

/// Asserts that a refused or stopped replay ran no stage to completion.
fn assert_no_stage_completed(case: &str, values: &RingValues, finished: &[bool]) {
    assert!(
        values.iter().all(Option::is_none),
        "{case}: no stage may complete, got {values:?}"
    );
    assert!(
        finished.iter().all(|done| !*done),
        "{case}: no task may finish, got {finished:?}"
    );
}

/// br-asupersync-bi2462.8: a real multi-task capture from the production
/// scheduler replays in the Lab with the recorded poll order, the same
/// channel values in every task, and every task finished. Four stages pass
/// one token around a ring of capacity-1 channels, so each stage's polls
/// depend on its neighbours' progress. Runs on one and two workers, with
/// and without sharded state.
#[test]
fn native_ring_capture_replays_poll_order_and_channel_values() {
    let expected = expected_ring_tokens(RING_KICK);
    for workers in [1, 2] {
        for sharded in [false, true] {
            let (snapshot, native) = capture_ring(workers, sharded);
            assert_eq!(native, expected, "native stages received the ring tokens");
            assert_eq!(snapshot.dropped_events(), 0);
            assert_eq!(snapshot.worker_count(), workers);
            let schedule = snapshot.production_schedule().unwrap();
            assert_eq!(schedule.summary().spawned, RING_STAGES);
            // Every stage parks once before the kick, and each forwarded hop
            // takes two polls: receive then yield, forward then park.
            assert!(schedule.summary().steps >= RING_STAGES + 2 * RING_HOPS as usize);
            let (report, lab, finished) = replay_ring(&schedule, RING_KICK, false);
            let report = report.expect("the real capture is admitted");
            eprintln!(
                "{}",
                serde_json::json!({
                    "bead": "asupersync-bi2462.8",
                    "case": "ring_replay",
                    "workers": workers,
                    "sharded": sharded,
                    "events": snapshot.total_events(),
                    "steps": schedule.summary().steps,
                    "replay": format!("{report:?}"),
                    "native": format!("{native:?}"),
                    "lab": format!("{lab:?}"),
                })
            );
            assert_eq!(
                report.termination,
                StrictProductionReplayTermination::Matched
            );
            assert!(report.passed());
            assert_eq!(report.observed_spawns, RING_STAGES);
            assert_eq!(report.replay.steps_matched, schedule.summary().steps);
            assert!(finished.iter().all(|done| *done), "every Lab task finished");
            let lab: Vec<_> = lab
                .into_iter()
                .map(|seen| seen.expect("Lab stage completed"))
                .collect();
            assert_eq!(lab, native, "Lab replay reproduces every stage's values");
        }
    }
}

#[test]
fn native_archive_replay_refuses_before_installation_then_reports_the_first_divergence() {
    let (snapshot, _) = capture_ring(2, false);
    let limits = ScheduleCaptureArchiveLimits::default();
    let archive = snapshot.to_bytes(limits).unwrap();
    let bytes = archive.as_bytes();
    let schedule = snapshot.production_schedule_with_cancellation().unwrap();
    assert!(schedule.cancellation_events().unwrap().is_empty());
    let first = schedule.steps().next().unwrap().0;
    let replay = StrictProductionReplayLimits::new(4_096, 8, 1_024, 4_096, 8);
    let mut lab = LabRuntime::new(LabConfig::new(96).max_steps(128));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let mut handles = Vec::new();
    for _ in 0..RING_STAGES {
        let (task, handle) = lab
            .state
            .create_task(region, Budget::INFINITE, async {})
            .unwrap();
        lab.scheduler.lock().schedule(task, 0);
        handles.push(handle);
    }
    let mut corrupt = bytes.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_eq!(
        lab.run_native_capture_archive_strict(&corrupt, limits, replay)
            .unwrap_err(),
        NativeArchiveReplayError::Archive(ScheduleCaptureArchiveError::Integrity),
    );
    let mut short = limits;
    short.max_bytes = bytes.len() - 1;
    assert_eq!(
        lab.run_native_capture_archive_strict(bytes, short, replay)
            .unwrap_err(),
        NativeArchiveReplayError::Archive(ScheduleCaptureArchiveError::Limit("bytes")),
    );
    let mut no_dispatches = replay;
    no_dispatches.max_dispatches = 0;
    assert!(matches!(
        lab.run_native_capture_archive_strict(bytes, limits, no_dispatches),
        Err(NativeArchiveReplayError::Admission(
            StrictProductionReplayError::SourceLimit { resource: "dispatches", found, limit: 0 }
        )) if found == schedule.summary().steps
    ));
    assert_eq!(lab.steps(), 0);
    assert!(lab.production_replay_boundary().is_none());
    assert!(handles.iter().all(|handle| !handle.is_finished()));
    // All three refusals left this same Lab reusable. The replacement bodies
    // now complete too early, so dispatch must pause before any sibling runs.
    let receipt = lab
        .run_native_capture_archive_strict(bytes, limits, replay)
        .unwrap();
    assert!(!receipt.passed());
    assert_eq!(receipt.cancellation_requests, 0);
    assert_eq!(receipt.cancellation_acknowledgements, 0);
    assert_eq!(
        receipt.report.termination,
        StrictProductionReplayTermination::PollCompletionMismatch {
            ordinal: first,
            dispatch_index: 0,
            expected_ready: false,
        },
    );
    assert_eq!(receipt.report.replay.steps_matched, 1);
    for (ordinal, handle) in handles.iter().enumerate() {
        assert_eq!(handle.is_finished(), ordinal == first);
    }
    let _ = lab.discard_production_replay();
    lab.run_until_quiescent();
    assert!(lab.is_quiescent());
}

/// A captured ring participant parked on its first poll. Reconstructing the
/// tasks as immediately ready must stop before any sibling runs its body,
/// even though all recorded and reconstructed terminal outcomes are Ok.
#[test]
fn checked_native_ring_detects_early_completion_before_a_sibling_poll() {
    let (snapshot, _) = capture_ring(2, false);
    let schedule = snapshot.production_schedule().unwrap();
    let first = schedule.steps().next().unwrap().0;
    let mut lab = LabRuntime::new(LabConfig::new(95).max_steps(128));
    let region = lab.state.create_root_region(Budget::INFINITE);
    let mut handles = Vec::new();
    for _ in 0..RING_STAGES {
        let (task, handle) = lab
            .state
            .create_task(region, Budget::INFINITE, async {})
            .unwrap();
        lab.scheduler.lock().schedule(task, 0);
        handles.push(handle);
    }
    let report = lab
        .run_production_schedule_strict(
            &schedule,
            StrictProductionReplayLimits::new(4_096, 8, 1_024, 4_096, 8),
        )
        .unwrap();
    assert_eq!(
        report.termination,
        StrictProductionReplayTermination::PollCompletionMismatch {
            ordinal: first,
            dispatch_index: 0,
            expected_ready: false,
        }
    );
    assert_eq!(report.replay.steps_matched, 1);
    for (ordinal, handle) in handles.iter().enumerate() {
        assert_eq!(handle.is_finished(), ordinal == first);
    }
    let _ = lab.discard_production_replay();
    lab.run_until_quiescent();
    assert!(lab.is_quiescent());
}

/// br-asupersync-bi2462.8: copies of a real capture, each with one defect,
/// are refused before the Lab runs work the capture did not record. Only
/// the lost-interior-poll copy runs any recorded polls, and it stops at the
/// first recorded choice it cannot honour.
#[test]
fn real_ring_capture_copies_with_defects_are_refused() {
    let (snapshot, native) = capture_ring(1, false);
    // The scheduled observations, as production_schedule() projects them:
    // the block_on callers' own events are left out.
    let callers = snapshot.caller_tasks();
    let events: Vec<TraceEvent> = snapshot
        .events()
        .iter()
        .filter(
            |event| !matches!(event.data, TraceData::Task { task, .. } if callers.contains(&task)),
        )
        .cloned()
        .collect();
    let spawns = spawned_tasks(&events);
    assert_eq!(spawns.len(), RING_STAGES);
    let log = |case: &str, detail: String| {
        eprintln!(
            "{}",
            serde_json::json!({"bead": "asupersync-bi2462.8", "case": case, "detail": detail})
        );
    };

    // Control: the unmodified copy replays completely.
    let schedule = ProductionSchedule::from_runtime_trace(&events).unwrap();
    let (report, values, finished) = replay_ring(&schedule, RING_KICK, false);
    let report = report.expect("the unmodified copy is admitted");
    log("unmodified", format!("{report:?}"));
    assert!(report.passed());
    assert!(finished.iter().all(|done| *done));
    assert_eq!(
        values.into_iter().map(Option::unwrap).collect::<Vec<_>>(),
        native
    );

    // Stage 2's first poll after it parked: the one that takes its first token.
    let stage2_polls = poll_positions(&events, Some(spawns[2]));
    let taking = stage2_polls[1];

    // Missing birth: stage 0's spawn is gone. Strict projection refuses it;
    // admitted as an orphan, the strict driver still refuses it.
    let mut unborn = events.clone();
    let birth = unborn
        .iter()
        .position(|event| event.kind == TraceEventKind::Spawn)
        .unwrap();
    unborn.remove(birth);
    let projected = ProductionSchedule::from_runtime_trace(&unborn);
    log("missing_birth", format!("{:?}", projected.as_ref().err()));
    assert!(matches!(
        projected,
        Err(ProjectionError::MissingSpawn { task, .. }) if task == CompactTaskId::from(spawns[0])
    ));
    let orphaned = ProductionSchedule::from_runtime_trace_with(
        &unborn,
        ProjectionOptions {
            allow_orphans: true,
        },
    )
    .unwrap();
    let (report, values, finished) = replay_ring(&orphaned, RING_KICK, false);
    log("orphan_birth", format!("{report:?}"));
    assert!(matches!(
        report,
        Err(StrictProductionReplayError::OrphanSpawns { count: 1 })
    ));
    assert_no_stage_completed("orphan_birth", &values, &finished);

    // Altered generation: one poll names a task identity that was never born.
    let mut altered = events.clone();
    if let TraceData::Task { task, .. } = &mut altered[taking].data {
        let mut id = serde_json::to_value(*task).unwrap();
        id["generation"] = serde_json::json!(id["generation"].as_u64().unwrap() + 1);
        *task = serde_json::from_value(id).unwrap();
    }
    let projected = ProductionSchedule::from_runtime_trace(&altered);
    log(
        "altered_generation",
        format!("{:?}", projected.as_ref().err()),
    );
    assert!(matches!(
        projected,
        Err(ProjectionError::MissingSpawn { seq, kind: TraceEventKind::Poll, .. })
            if seq == events[taking].seq
    ));

    // Duplicated observation: the same poll recorded twice.
    let mut duplicated = events.clone();
    duplicated.insert(taking + 1, events[taking].clone());
    let (report, values, finished) = replay_ring(
        &ProductionSchedule::from_runtime_trace(&duplicated).unwrap(),
        RING_KICK,
        false,
    );
    log("duplicated_poll", format!("{report:?}"));
    let seq = events[taking].seq;
    assert!(matches!(
        report,
        Err(StrictProductionReplayError::SourceOrder { previous, next })
            if previous == seq && next == seq
    ));
    assert_no_stage_completed("duplicated_poll", &values, &finished);

    // Reordered observations: that poll swapped with the event after it.
    let mut reordered = events.clone();
    reordered.swap(taking, taking + 1);
    let (report, values, finished) = replay_ring(
        &ProductionSchedule::from_runtime_trace(&reordered).unwrap(),
        RING_KICK,
        false,
    );
    log("reordered_events", format!("{report:?}"));
    assert!(matches!(
        report,
        Err(StrictProductionReplayError::SourceOrder { previous, next })
            if previous == events[taking + 1].seq && next == seq
    ));
    assert_no_stage_completed("reordered_events", &values, &finished);

    // Interior poll loss: that poll is missing. The Lab spends stage 2's next
    // recorded poll on the receive, and then stage 3, the recorded next
    // task, cannot run without an unrecorded poll of stage 2. The replay
    // stops there.
    let mut lost = events.clone();
    lost.remove(taking);
    let (report, values, finished) = replay_ring(
        &ProductionSchedule::from_runtime_trace(&lost).unwrap(),
        RING_KICK,
        false,
    );
    let report = report.expect("a copy with a lost poll is admitted");
    log("interior_poll_loss", format!("{report:?}"));
    assert_eq!(
        report.termination,
        StrictProductionReplayTermination::Diverged
    );
    let divergence = report
        .replay
        .divergence
        .as_ref()
        .expect("the divergence is named");
    assert_eq!(divergence.expected_ordinal, 3);
    assert!(matches!(
        divergence.reason,
        ReplayDivergenceReason::TaskNotRunnable { .. }
    ));
    assert!(!report.passed());
    assert_no_stage_completed("interior_poll_loss", &values, &finished);

    // Suffix loss after every birth: the copy ends halfway through the polls.
    // The Lab consumes exactly the retained choices and reports the live
    // remainder instead of scheduling it.
    let all_polls = poll_positions(&events, None);
    let suffix_lost = events[..all_polls[all_polls.len() / 2]].to_vec();
    assert_eq!(spawned_tasks(&suffix_lost).len(), RING_STAGES);
    let truncated = ProductionSchedule::from_runtime_trace(&suffix_lost).unwrap();
    let (report, values, finished) = replay_ring(&truncated, RING_KICK, false);
    let report = report.expect("a truncated copy is admitted");
    log("suffix_loss", format!("{report:?}"));
    assert_eq!(
        report.termination,
        StrictProductionReplayTermination::SourceExhausted
    );
    assert_eq!(report.replay.steps_matched, truncated.summary().steps);
    assert!(report.replay.divergence.is_none());
    assert!(!report.passed());
    assert_no_stage_completed("suffix_loss", &values, &finished);

    // Extra replay work: the Lab admits a task that the capture never saw.
    // The strict driver refuses it before its first step.
    let (report, values, finished) = replay_ring(&schedule, RING_KICK, true);
    let report = report.expect("the schedule is admitted");
    log("extra_task", format!("{report:?}"));
    assert_eq!(
        report.termination,
        StrictProductionReplayTermination::SpawnCountMismatch {
            expected: RING_STAGES,
            observed: RING_STAGES + 1,
        }
    );
    assert_eq!(report.work_units, 0);
    assert_no_stage_completed("extra_task", &values, &finished);

    // Value drift is outside the strict receipt. The projection records task
    // order and terminal outcomes, not the values tasks return. The same
    // schedule drives a ring kicked with a different value to a Matched
    // receipt, because every stage still ends Ok, so comparing the values,
    // as the tests above do, is the harness's oracle for values. Outcome
    // drift is refused by the driver itself; see
    // native_capture_outcomes_refuse_terminal_outcome_drift.
    let (report, values, _) = replay_ring(&schedule, RING_KICK + 1, false);
    let report = report.expect("the schedule is admitted");
    log("outcome_drift", format!("{report:?}"));
    assert!(report.passed());
    let drifted: Vec<_> = values.into_iter().map(Option::unwrap).collect();
    assert_ne!(drifted, native);
    assert_eq!(drifted, expected_ring_tokens(RING_KICK + 1));
}
