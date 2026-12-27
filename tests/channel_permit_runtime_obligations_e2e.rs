//! Behavioral proof that the stock permits are runtime-visible obligations
//! (br-asupersync-gap-permits-as-obligations-cv5sqe).
//!
//! The README promises that a reserved `mpsc` / `oneshot` / `broadcast`
//! permit and a `Semaphore` permit are tracked obligations: the lab's
//! obligation-leak oracle names a leaked permit by kind, and futurelock
//! detection fires for a task that stops being polled while holding one.
//! Every scenario below goes through the public reserve/acquire API from
//! inside a real lab task, so the mailbox admission, the runtime's
//! completion-time leak sweep, and the oracle report are all exercised on
//! the same path user code takes. Nothing is created by hand with
//! `RuntimeState::create_obligation`.
//!
//! Leak scenarios `mem::forget` the permit: that is the one way a permit can
//! outlive its holder without resolving. Ordinary drop is a supported abort
//! path (asserted by the controls), not a leak.
//!
//! The `native_*` tests repeat the core claims on the production runtime,
//! current-thread and two workers, through `Runtime::diagnostics()`. A
//! reserved permit is a live obligation of its kind, held by the reserving
//! task in its region. Send or drop resolves it. A forgotten permit becomes
//! a confirmed leak once its holder finishes. A task cancelled while it
//! holds a permit, or ended by its region's close, aborts the permit
//! instead of leaking it.
//!
//! The generated programs at the end mix all of these ends with limits,
//! waiting, cancellation and early closes, and compare the runtime's online
//! conservation report with what the tasks themselves saw.
//!
//! No-claim: `Mutex` / `RwLock` guards are not obligations and are not
//! covered here. Futurelock detection is a lab facility and is proved only
//! on the lab.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use asupersync::Cx;
use asupersync::channel::{broadcast, mpsc, oneshot};
use asupersync::cx::ChildRegionSpec;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::observability::{Diagnostics, ObligationLeak};
use asupersync::record::{ObligationAbortReason, ObligationKind, RegionLimits};
use asupersync::runtime::config::ObligationLeakResponse;
use asupersync::runtime::obligation_conservation::ObligationConservationReport;
use asupersync::runtime::obligation_mailbox::ObligationToken;
use asupersync::runtime::{Runtime, RuntimeBuilder, yield_now};
use asupersync::sync::{Semaphore, SemaphorePermit};
use asupersync::trace::{TraceData, TraceEvent, TraceEventKind};
use asupersync::types::{Budget, CancelReason, RegionId, TaskId};
use proptest::prelude::{
    Just, ProptestConfig, Strategy, any, prop_assert, prop_assert_eq, prop_oneof,
};
use proptest::test_runner::{RngSeed, TestCaseError, TestRunner};

fn lab(seed: u64) -> LabRuntime {
    LabRuntime::new(LabConfig::new(seed).max_steps(10_000).panic_on_leak(false))
}

/// Spawn `body` as a real lab task under a fresh root region and run the lab
/// to quiescence. The join handle is kept alive until the run finishes so the
/// task cannot be torn down early.
fn run_task<F>(lab: &mut LabRuntime, body: F) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (task, handle) = lab
        .state
        .create_task(root, Budget::INFINITE, body)
        .expect("create lab task");
    lab.scheduler.lock().schedule(task, 0);
    lab.run_until_quiescent();
    drop(handle);
    task
}

fn mailbox_stats(
    lab: &LabRuntime,
) -> asupersync::runtime::obligation_mailbox::ObligationMailboxStats {
    lab.state
        .obligation_gateway()
        .expect("lab runtime installs an obligation gateway")
        .mailbox()
        .stats()
}

fn leak_events(lab: &LabRuntime) -> Vec<TraceEvent> {
    lab.trace()
        .snapshot()
        .into_iter()
        .filter(|event| event.kind == TraceEventKind::ObligationLeak)
        .collect()
}

fn futurelock_events(lab: &LabRuntime) -> Vec<TraceEvent> {
    lab.trace()
        .snapshot()
        .into_iter()
        .filter(|event| event.kind == TraceEventKind::FuturelockDetected)
        .collect()
}

/// Shared assertions for "one permit of `kind` was forgotten by `holder`".
fn assert_single_leak(lab: &mut LabRuntime, holder: TaskId, kind: ObligationKind) {
    let stats = mailbox_stats(lab);
    assert_eq!(stats.reserved, 1, "one reservation was posted: {stats:?}");
    assert_eq!(stats.committed, 0, "{stats:?}");
    assert_eq!(stats.aborted, 0, "{stats:?}");
    assert_eq!(
        stats.leaked, 0,
        "the token was forgotten, never dropped, so the mailbox saw no Leak post: {stats:?}"
    );

    assert_eq!(
        lab.state.leak_count(),
        1,
        "the runtime's completion-time sweep diagnosed the forgotten permit"
    );
    assert_eq!(
        lab.state.pending_obligation_count(),
        0,
        "a diagnosed leak is no longer pending"
    );

    let events = leak_events(lab);
    assert_eq!(
        events.len(),
        1,
        "exactly one ObligationLeak event: {events:?}"
    );
    match &events[0].data {
        TraceData::Obligation {
            task,
            kind: leaked_kind,
            ..
        } => {
            assert_eq!(*task, holder, "the leak names the forgetting task");
            assert_eq!(*leaked_kind, kind, "the leak names the permit kind");
        }
        other => panic!("ObligationLeak carries obligation data, got {other:?}"),
    }

    let report = lab.report();
    let entry = report
        .oracle_report
        .entry("obligation_leak")
        .expect("obligation leak oracle is registered");
    assert!(
        !entry.passed,
        "the obligation-leak oracle must report the forgotten permit: {entry:?}"
    );
    let violation = entry
        .violation
        .as_deref()
        .expect("a failed oracle entry carries its violation text");
    let expected_kind = format!("{kind:?}");
    assert!(
        violation.contains(&expected_kind),
        "the oracle names the permit kind {expected_kind}: {violation}"
    );
    assert!(
        report
            .invariant_violations
            .iter()
            .any(|line| line == "oracle:obligation_leak"),
        "the aggregate report mirrors the failed oracle: {:?}",
        report.invariant_violations
    );
}

/// Shared assertions for "every permit was sent, aborted or dropped".
fn assert_clean(lab: &mut LabRuntime, reserved: u64, committed: u64, aborted: u64) {
    let stats = mailbox_stats(lab);
    assert_eq!(stats.reserved, reserved, "{stats:?}");
    assert_eq!(stats.committed, committed, "{stats:?}");
    assert_eq!(stats.aborted, aborted, "{stats:?}");
    assert_eq!(stats.leaked, 0, "{stats:?}");
    assert_eq!(stats.refused, 0, "{stats:?}");
    assert_eq!(lab.state.leak_count(), 0);
    assert_eq!(lab.state.pending_obligation_count(), 0);
    assert!(leak_events(lab).is_empty());
    assert!(lab.is_quiescent());

    let report = lab.report();
    let entry = report
        .oracle_report
        .entry("obligation_leak")
        .expect("obligation leak oracle is registered");
    assert!(entry.passed, "no leak may be reported: {entry:?}");
}

// ---------------------------------------------------------------------------
// mpsc
// ---------------------------------------------------------------------------

#[test]
fn mpsc_permit_forgotten_at_task_completion_is_a_send_permit_leak() {
    let mut lab = lab(0xC5_0001);
    let holder = run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let (tx, _rx) = mpsc::channel::<u8>(1);
        let permit = tx.reserve(&cx).await.expect("reserve capacity");
        // The leak: the permit escapes without send() or abort().
        std::mem::forget(permit);
    });
    assert_single_leak(&mut lab, holder, ObligationKind::SendPermit);
}

#[test]
fn mpsc_permit_sent_or_dropped_is_resolved_not_leaked() {
    let mut lab = lab(0xC5_0002);
    run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let (tx, mut rx) = mpsc::channel::<u8>(2);

        // Commit path.
        let permit = tx.reserve(&cx).await.expect("reserve capacity");
        permit.try_send(7).expect("receiver is live");
        assert_eq!(rx.recv(&cx).await.expect("receive"), 7);

        // Explicit abort path.
        let permit = tx.reserve(&cx).await.expect("reserve capacity");
        permit.abort();

        // Implicit abort path: an unsent permit is dropped.
        {
            let _permit = tx.reserve(&cx).await.expect("reserve capacity");
        }
    });
    assert_clean(&mut lab, 3, 1, 2);
}

/// The one-call `Sender::send` commits its internal permit in the same poll
/// that reserves it, so it posts no obligation at all; an explicit
/// `reserve` still posts its reservation and commit. Both paths deliver
/// (br-asupersync-issue65-criticisms-kpmoy5.1.16).
#[test]
fn mpsc_one_call_send_posts_no_transient_obligation_but_reserve_still_does() {
    let mut lab = lab(0xC5_0010);
    run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let (tx, mut rx) = mpsc::channel::<u8>(4);

        tx.send(&cx, 1).await.expect("one-call send");
        tx.send(&cx, 2).await.expect("one-call send");
        let permit = tx.reserve(&cx).await.expect("reserve capacity");
        permit.try_send(3).expect("receiver is live");

        for expected in 1..=3 {
            assert_eq!(rx.recv(&cx).await.expect("receive"), expected);
        }
    });
    assert_clean(&mut lab, 1, 1, 0);
}

// ---------------------------------------------------------------------------
// oneshot
// ---------------------------------------------------------------------------

#[test]
fn oneshot_permit_forgotten_at_task_completion_is_a_send_permit_leak() {
    let mut lab = lab(0xC5_0003);
    let holder = run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let (tx, _rx) = oneshot::channel::<u8>();
        let permit = tx.reserve(&cx).expect("reserve oneshot");
        std::mem::forget(permit);
    });
    assert_single_leak(&mut lab, holder, ObligationKind::SendPermit);
}

#[test]
fn oneshot_permit_sent_or_dropped_is_resolved_not_leaked() {
    let mut lab = lab(0xC5_0004);
    run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");

        let (tx, mut rx) = oneshot::channel::<u8>();
        let permit = tx.reserve(&cx).expect("reserve oneshot");
        permit.send(9).expect("receiver is live");
        assert_eq!(rx.try_recv().ok(), Some(9));

        let (tx, _rx) = oneshot::channel::<u8>();
        let permit = tx.reserve(&cx).expect("reserve oneshot");
        permit.abort();

        let (tx, _rx) = oneshot::channel::<u8>();
        {
            let _permit = tx.reserve(&cx).expect("reserve oneshot");
        }
    });
    assert_clean(&mut lab, 3, 1, 2);
}

// ---------------------------------------------------------------------------
// broadcast
// ---------------------------------------------------------------------------

#[test]
fn broadcast_permit_forgotten_at_task_completion_is_a_send_permit_leak() {
    let mut lab = lab(0xC5_0005);
    let holder = run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let (tx, _rx) = broadcast::channel::<u8>(4);
        let permit = tx.reserve(&cx).expect("reserve broadcast");
        std::mem::forget(permit);
    });
    assert_single_leak(&mut lab, holder, ObligationKind::SendPermit);
}

#[test]
fn broadcast_permit_sent_or_dropped_is_resolved_not_leaked() {
    let mut lab = lab(0xC5_0006);
    run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let (tx, mut rx) = broadcast::channel::<u8>(4);

        let permit = tx.reserve(&cx).expect("reserve broadcast");
        assert_eq!(permit.send(3), 1, "one live receiver");
        assert_eq!(rx.try_recv().ok(), Some(3));

        {
            let _permit = tx.reserve(&cx).expect("reserve broadcast");
        }
    });
    assert_clean(&mut lab, 2, 1, 1);
}

// ---------------------------------------------------------------------------
// semaphore
// ---------------------------------------------------------------------------

#[test]
fn semaphore_permit_forgotten_at_task_completion_is_a_semaphore_permit_leak() {
    let mut lab = lab(0xC5_0007);
    let holder = run_task(&mut lab, async {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let sem = Semaphore::new(1);
        let permit = sem.acquire(&cx, 1).await.expect("acquire permit");
        std::mem::forget(permit);
    });
    assert_single_leak(&mut lab, holder, ObligationKind::SemaphorePermit);
}

/// Drive a task that acquires one semaphore permit, optionally releases it,
/// then parks forever. Returns the task id and the futurelock events the lab
/// emitted after `steps` further steps.
fn park_holding_semaphore(
    seed: u64,
    release_before_parking: bool,
    steps: usize,
) -> (TaskId, Vec<TraceEvent>) {
    let mut lab = LabRuntime::new(
        LabConfig::new(seed)
            .max_steps(10_000)
            .panic_on_leak(false)
            .futurelock_max_idle_steps(3)
            .panic_on_futurelock(false),
    );
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task installs a current Cx");
            let sem = Semaphore::new(1);
            let permit = sem.acquire(&cx, 1).await.expect("acquire permit");
            if release_before_parking {
                drop(permit);
                std::future::pending::<()>().await;
            } else {
                // Hold the permit while never being polled again.
                std::future::pending::<()>().await;
                drop(permit);
            }
        })
        .expect("create lab task");
    lab.scheduler.lock().schedule(task, 0);
    for _ in 0..steps {
        lab.step_for_test();
    }
    let events = futurelock_events(&lab);
    (task, events)
}

#[test]
fn semaphore_permit_held_by_an_unpolled_task_triggers_futurelock() {
    let (task, events) = park_holding_semaphore(0xC5_0008, false, 8);
    let event = events
        .first()
        .expect("a parked task holding a semaphore permit is a futurelock");
    match &event.data {
        TraceData::Futurelock {
            task: reported,
            idle_steps,
            held,
            ..
        } => {
            assert_eq!(*reported, task, "the futurelock names the holder");
            assert!(
                *idle_steps > 3,
                "idle for longer than the threshold: {idle_steps}"
            );
            assert!(
                held.iter()
                    .any(|(_, kind)| *kind == ObligationKind::SemaphorePermit),
                "the futurelock names the semaphore permit: {held:?}"
            );
        }
        other => panic!("FuturelockDetected carries futurelock data, got {other:?}"),
    }
}

#[test]
fn semaphore_permit_released_before_parking_is_not_a_futurelock() {
    let (_task, events) = park_holding_semaphore(0xC5_0009, true, 8);
    assert!(
        events.is_empty(),
        "a parked task holding nothing is not a futurelock: {events:?}"
    );
}

// ---------------------------------------------------------------------------
// Native runtime: the same obligations on the production runtime
// ---------------------------------------------------------------------------

const MAX_YIELDS: usize = 10_000;

/// The production runtime in both shapes. A leak is logged rather than
/// panicking, so the leak scenarios can observe it.
fn native_runtimes() -> Vec<(&'static str, Runtime)> {
    [
        ("current-thread", RuntimeBuilder::current_thread()),
        (
            "two-workers",
            RuntimeBuilder::multi_thread().worker_threads(2),
        ),
    ]
    .into_iter()
    .map(|(flavor, builder)| {
        let runtime = builder
            .obligation_leak_response(ObligationLeakResponse::Log)
            .build()
            .expect("build native runtime");
        (flavor, runtime)
    })
    .collect()
}

/// Yield to the runtime until `probe` holds; the mailbox resolves
/// obligations asynchronously, so a state change needs a few polls to show.
async fn yield_until(mut probe: impl FnMut() -> bool) -> bool {
    for _ in 0..MAX_YIELDS {
        if probe() {
            return true;
        }
        yield_now().await;
    }
    probe()
}

/// Live (reserved, holder still running) obligations of `kind` held by `holder`.
fn live(diagnostics: &Diagnostics, holder: TaskId, kind: ObligationKind) -> Vec<ObligationLeak> {
    let kind = format!("{kind:?}");
    diagnostics
        .find_leaked_obligations()
        .into_iter()
        .filter(|record| record.holder_task == Some(holder) && record.obligation_type == kind)
        .collect()
}

/// Confirmed leaks of `kind` held by `holder`.
fn confirmed(
    diagnostics: &Diagnostics,
    holder: TaskId,
    kind: ObligationKind,
) -> Vec<ObligationLeak> {
    let kind = format!("{kind:?}");
    diagnostics
        .find_confirmed_obligation_leaks()
        .into_iter()
        .filter(|record| record.holder_task == Some(holder) && record.obligation_type == kind)
        .collect()
}

#[test]
fn native_permits_are_live_obligations_until_sent_or_dropped() {
    for (flavor, runtime) in native_runtimes() {
        let diagnostics = runtime.diagnostics();
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a root Cx");
            let holder = cx.task_id();
            let (tx, mut rx) = mpsc::channel::<u8>(2);

            // mpsc: reserve, observe the live SendPermit, then commit it.
            let permit = tx.reserve(&cx).await.expect("reserve capacity");
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).len() == 1)
                    .await,
                "{flavor}: a reserved permit is one live SendPermit obligation"
            );
            let record = live(&diagnostics, holder, ObligationKind::SendPermit)
                .pop()
                .expect("live SendPermit record");
            assert_eq!(
                record.region_id,
                cx.region_id(),
                "{flavor}: held in the holder's region"
            );
            permit.try_send(7).expect("receiver is live");
            assert_eq!(rx.recv(&cx).await.expect("receive"), 7);
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).is_empty())
                    .await,
                "{flavor}: a sent permit resolves its obligation"
            );

            // mpsc: an unsent permit dropped aborts its obligation.
            let permit = tx.reserve(&cx).await.expect("reserve capacity");
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).len() == 1)
                    .await,
                "{flavor}: the second reservation is live"
            );
            drop(permit);
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).is_empty())
                    .await,
                "{flavor}: a dropped permit aborts its obligation"
            );

            // Semaphore: an acquired permit is live until released.
            let semaphore = Semaphore::new(1);
            let permit = semaphore.acquire(&cx, 1).await.expect("acquire permit");
            assert!(
                yield_until(|| {
                    live(&diagnostics, holder, ObligationKind::SemaphorePermit).len() == 1
                })
                .await,
                "{flavor}: an acquired permit is one live SemaphorePermit obligation"
            );
            drop(permit);
            assert!(
                yield_until(|| {
                    live(&diagnostics, holder, ObligationKind::SemaphorePermit).is_empty()
                })
                .await,
                "{flavor}: a released permit discharges its obligation"
            );

            assert!(
                confirmed(&diagnostics, holder, ObligationKind::SendPermit).is_empty()
                    && confirmed(&diagnostics, holder, ObligationKind::SemaphorePermit).is_empty(),
                "{flavor}: resolved permits are never confirmed leaks"
            );
        });
    }
}

#[test]
fn native_permits_forgotten_by_a_finished_task_are_confirmed_leaks_of_their_kind() {
    for (flavor, runtime) in native_runtimes() {
        let diagnostics = runtime.diagnostics();
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a root Cx");
            let mut handle = cx
                .spawn(|task_cx| async move {
                    let (tx, _rx) = mpsc::channel::<u8>(1);
                    let permit = tx.reserve(&task_cx).await.expect("reserve capacity");
                    let semaphore = Semaphore::new(1);
                    let held = semaphore.acquire(&task_cx, 1).await.expect("acquire permit");
                    // The leaks: both permits escape without being resolved.
                    std::mem::forget(permit);
                    std::mem::forget(held);
                    (task_cx.task_id(), task_cx.region_id())
                })
                .expect("spawn leaking task");
            let (holder, region) = handle.join(&cx).await.expect("join leaking task");

            assert!(
                yield_until(|| {
                    confirmed(&diagnostics, holder, ObligationKind::SendPermit).len() == 1
                        && confirmed(&diagnostics, holder, ObligationKind::SemaphorePermit).len()
                            == 1
                })
                .await,
                "{flavor}: each forgotten permit is one confirmed leak of its kind; confirmed = {:?}",
                diagnostics.find_confirmed_obligation_leaks()
            );
            for kind in [ObligationKind::SendPermit, ObligationKind::SemaphorePermit] {
                let leak = confirmed(&diagnostics, holder, kind)
                    .pop()
                    .expect("confirmed leak record");
                assert_eq!(leak.region_id, region, "{flavor}: {kind:?} leak names the holder's region");
            }
        });
    }
}

#[test]
fn native_task_cancelled_while_holding_a_permit_aborts_it_without_a_leak() {
    for (flavor, runtime) in native_runtimes() {
        let diagnostics = runtime.diagnostics();
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a root Cx");
            let holder_slot = Arc::new(Mutex::new(None));
            let slot = Arc::clone(&holder_slot);
            let handle = cx
                .spawn(move |task_cx| async move {
                    let (tx, _rx) = mpsc::channel::<u8>(1);
                    let _permit = tx.reserve(&task_cx).await.expect("reserve capacity");
                    *slot.lock().expect("holder slot") = Some(task_cx.task_id());
                    // Hold the permit until cancellation is observed; returning
                    // then drops it on the cancellation path.
                    while task_cx.checkpoint().is_ok() {
                        yield_now().await;
                    }
                })
                .expect("spawn holding task");

            assert!(
                yield_until(|| holder_slot.lock().expect("holder slot").is_some()).await,
                "{flavor}: the task reserved its permit"
            );
            let holder = holder_slot.lock().expect("holder slot").expect("holder id");
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).len() == 1)
                    .await,
                "{flavor}: the permit is live before cancellation (state witness)"
            );

            handle.abort_with_reason(CancelReason::user("cv5sqe native cancel"));
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).is_empty())
                    .await,
                "{flavor}: cancellation aborts the held permit's obligation"
            );
            assert!(
                confirmed(&diagnostics, holder, ObligationKind::SendPermit).is_empty(),
                "{flavor}: a permit dropped on the cancellation path is not a leak; confirmed = {:?}",
                diagnostics.find_confirmed_obligation_leaks()
            );
        });
    }
}

#[test]
fn native_region_close_aborts_a_permit_held_by_a_task_inside_it() {
    for (flavor, runtime) in native_runtimes() {
        let diagnostics = runtime.diagnostics();
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a root Cx");
            let child = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("open a child region");
            let child_region = child.region_id();
            let holder_slot = Arc::new(Mutex::new(None));
            let slot = Arc::clone(&holder_slot);
            // The task waits on a cancel-aware receive that nothing will
            // satisfy, so only the region's close can end it. The sender stays
            // alive until after the close.
            let (_gate_tx, mut gate_rx) = mpsc::channel::<u8>(1);
            let _handle = child
                .cx()
                .spawn(move |task_cx| async move {
                    let (tx, _rx) = mpsc::channel::<u8>(1);
                    let _permit = tx.reserve(&task_cx).await.expect("reserve capacity");
                    *slot.lock().expect("holder slot") = Some(task_cx.task_id());
                    let _ = gate_rx.recv(&task_cx).await;
                })
                .expect("spawn inside the child region");

            assert!(
                yield_until(|| holder_slot.lock().expect("holder slot").is_some()).await,
                "{flavor}: the task reserved its permit"
            );
            let holder = holder_slot.lock().expect("holder slot").expect("holder id");
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).len() == 1)
                    .await,
                "{flavor}: the permit is live before the close (state witness)"
            );
            let record = live(&diagnostics, holder, ObligationKind::SendPermit)
                .pop()
                .expect("live SendPermit record");
            assert_eq!(
                record.region_id, child_region,
                "{flavor}: the permit is held in the child region"
            );

            child.close().await.expect("close the child region");
            assert!(
                yield_until(|| live(&diagnostics, holder, ObligationKind::SendPermit).is_empty())
                    .await,
                "{flavor}: closing the region aborts the held permit's obligation"
            );
            assert!(
                confirmed(&diagnostics, holder, ObligationKind::SendPermit).is_empty(),
                "{flavor}: a permit dropped when its region closes is not a leak; confirmed = {:?}",
                diagnostics.find_confirmed_obligation_leaks()
            );
        });
    }
}

/// Workers check the obligation mailbox with a lock-free emptiness test
/// instead of locking RuntimeState on every dispatch
/// (br-asupersync-issue65-criticisms-kpmoy5.1.2). A post that races the check
/// must still be applied on a later dispatch. Eight producers on four workers
/// reserve, commit and abort concurrently while spinner tasks keep the other
/// workers dispatching. Every reservation must be resolved (none live, none a
/// confirmed leak once its holder finished), and each producer's committed
/// messages must arrive complete and in order.
#[test]
fn native_four_workers_concurrent_permits_all_resolve() {
    const PRODUCERS: usize = 8;
    const ROUNDS: u64 = 200;
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(4)
        .obligation_leak_response(ObligationLeakResponse::Log)
        .build()
        .expect("build four-worker runtime");
    let diagnostics = runtime.diagnostics();
    let (received, holders, settled) = runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a root Cx");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut spinners = Vec::new();
        for _ in 0..4 {
            let stop = Arc::clone(&stop);
            spinners.push(
                cx.spawn(move |_| async move {
                    while !stop.load(std::sync::atomic::Ordering::Acquire) {
                        yield_now().await;
                    }
                })
                .expect("spawn spinner"),
            );
        }
        let (tx, mut rx) = mpsc::channel::<(usize, u64)>(64);
        let mut producers = Vec::new();
        for producer in 0..PRODUCERS {
            let tx = tx.clone();
            producers.push(
                cx.spawn(move |task_cx| async move {
                    for round in 0..ROUNDS {
                        let permit = tx.reserve(&task_cx).await.expect("reserve capacity");
                        if round % 3 == 2 {
                            drop(permit); // abort
                        } else {
                            permit
                                .try_send((producer, round))
                                .expect("receiver is live");
                        }
                        if round % 7 == 0 {
                            yield_now().await;
                        }
                    }
                    task_cx.task_id()
                })
                .expect("spawn producer"),
            );
        }
        drop(tx);
        let mut received = Vec::new();
        while let Ok(message) = rx.recv(&cx).await {
            received.push(message);
        }
        let mut holders = Vec::new();
        for mut producer in producers {
            holders.push(producer.join(&cx).await.expect("producer finishes"));
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        for mut spinner in spinners {
            spinner.join(&cx).await.expect("spinner finishes");
        }
        let settled = yield_until(|| {
            holders
                .iter()
                .all(|holder| live(&diagnostics, *holder, ObligationKind::SendPermit).is_empty())
        })
        .await;
        (received, holders, settled)
    });

    assert!(settled, "every reservation's obligation is resolved");
    for holder in &holders {
        assert!(
            confirmed(&diagnostics, *holder, ObligationKind::SendPermit).is_empty(),
            "no producer leaks a permit; confirmed = {:?}",
            diagnostics.find_confirmed_obligation_leaks()
        );
    }
    let committed_per_producer = (0..ROUNDS).filter(|round| round % 3 != 2).count();
    assert_eq!(received.len(), PRODUCERS * committed_per_producer);
    for producer in 0..PRODUCERS {
        let rounds: Vec<u64> = received
            .iter()
            .filter(|(p, _)| *p == producer)
            .map(|(_, round)| *round)
            .collect();
        let expected: Vec<u64> = (0..ROUNDS).filter(|round| round % 3 != 2).collect();
        assert_eq!(
            rounds, expected,
            "producer {producer}: every committed message, in order"
        );
    }
}

#[test]
fn native_recoverable_oneshot_reservation_preserves_a_parked_receiver_until_quota_returns() {
    use asupersync::record::region::RegionLimits;
    use asupersync::runtime::obligation_mailbox::ObligationAdmissionError;
    use std::time::Duration;

    for (flavor, builder) in [
        ("current-thread", RuntimeBuilder::current_thread()),
        (
            "two-workers",
            RuntimeBuilder::multi_thread().worker_threads(2),
        ),
    ] {
        let runtime = builder
            .root_region_limits(RegionLimits {
                max_obligations: Some(1),
                ..RegionLimits::UNLIMITED
            })
            .build()
            .expect("build quota-limited native runtime");
        let diagnostics = runtime.diagnostics();
        runtime.block_on(async {
            let cx = Cx::current().expect("native root context");
            asupersync::time::timeout(cx.now(), Duration::from_secs(10), async {
                let (blocker, _blocker_rx) = oneshot::channel::<u32>();
                let blocker = blocker
                    .reserve_checked(&cx)
                    .expect("occupy the only credit");
                let (mut sender, mut receiver) = oneshot::channel::<u32>();
                let (parked, mut witness) = oneshot::channel();
                let mut receiving = cx
                    .spawn(move |child| async move {
                        let mut receive = Box::pin(receiver.recv(&child));
                        let mut parked = Some(parked);
                        std::future::poll_fn(|task| {
                            let result = receive.as_mut().poll(task);
                            if result.is_pending() {
                                if let Some(parked) = parked.take() {
                                    parked.send_blocking(()).expect("receiver witness");
                                }
                            }
                            result
                        })
                        .await
                    })
                    .expect("spawn receiver");
                // Publication occurs only after the real receive registered
                // its waiter and returned Pending.
                witness.recv(&cx).await.expect("receiver is parked");
                let before = sender.telemetry_snapshot(1);
                assert_eq!(before.recv_waiter_count, 1, "{flavor}");
                assert!(!before.closed, "{flavor}");

                for _ in 0..3 {
                    sender = match sender.reserve_checked_recover(&cx) {
                        Err(oneshot::CheckedSendError::Admission {
                            error: ObligationAdmissionError::LimitReached { limit: 1, live: 1 },
                            value,
                        }) => value,
                        other => panic!("{flavor}: exact quota refusal required, got {other:?}"),
                    };
                    assert_eq!(sender.telemetry_snapshot(1), before, "{flavor}");
                }
                assert!(
                    receiving
                        .try_join()
                        .expect("receiver remains alive")
                        .is_none(),
                    "{flavor}: a refused reservation must not close the receiver"
                );

                // Terminal settlement returns admission credit immediately.
                // The recovered sender is retried without a scheduler yield.
                blocker.send(11).expect("release occupied credit");
                sender
                    .reserve_checked_recover(&cx)
                    .expect("reuse returned quota")
                    .send(1729)
                    .expect("publish exactly once");
                assert_eq!(
                    receiving.join(&cx).await.expect("join parked receiver"),
                    Ok(1729),
                    "{flavor}"
                );
                assert!(
                    yield_until(
                        || live(&diagnostics, cx.task_id(), ObligationKind::SendPermit).is_empty()
                    )
                    .await,
                    "{flavor}: every admitted permit settles"
                );
                assert!(
                    confirmed(&diagnostics, cx.task_id(), ObligationKind::SendPermit).is_empty(),
                    "{flavor}: no obligation leaks"
                );
            })
            .await
            .expect("native recovery journey must finish");
        });
        assert!(
            runtime.is_quiescent(),
            "{flavor}: no retained task or obligation"
        );
    }
}

#[test]
fn native_cancelled_oneshot_owner_returns_sender_for_a_live_owner_to_retry() {
    use std::time::Duration;

    for (flavor, runtime) in native_runtimes() {
        let diagnostics = runtime.diagnostics();
        runtime.block_on(async {
            let cx = Cx::current().expect("native root context");
            asupersync::time::timeout(cx.now(), Duration::from_secs(10), async {
                let (sender, mut receiver) = oneshot::channel::<u32>();
                let (_gate, mut gate) = oneshot::channel::<()>();
                let (parked, mut witness) = oneshot::channel();
                let mut owner = cx
                    .spawn(move |child| async move {
                        let mut wait = Box::pin(gate.recv(&child));
                        let mut parked = Some(parked);
                        let cancelled = std::future::poll_fn(|task| {
                            let result = wait.as_mut().poll(task);
                            if result.is_pending() {
                                if let Some(parked) = parked.take() {
                                    parked
                                        .send_blocking(child.task_id())
                                        .expect("owner witness");
                                }
                            }
                            result
                        })
                        .await;
                        assert_eq!(cancelled, Err(oneshot::RecvError::Cancelled));
                        match sender.reserve_checked_recover(&child) {
                            Err(oneshot::CheckedSendError::Channel(
                                oneshot::SendError::Cancelled(sender),
                            )) => sender,
                            other => panic!("cancelled owner must retain its sender: {other:?}"),
                        }
                    })
                    .expect("spawn original sender owner");
                let holder = witness.recv(&cx).await.expect("owner is parked");
                owner.abort_with_reason(CancelReason::user("recover sender ownership"));
                let sender = owner
                    .join(&cx)
                    .await
                    .expect("acknowledged cancellation preserves the returned sender");
                assert_eq!(receiver.try_recv(), Err(oneshot::TryRecvError::Empty));
                assert!(!sender.telemetry_snapshot(2).closed, "{flavor}");
                assert!(live(&diagnostics, holder, ObligationKind::SendPermit).is_empty());
                assert!(confirmed(&diagnostics, holder, ObligationKind::SendPermit).is_empty());

                sender
                    .reserve_checked_recover(&cx)
                    .expect("a live owner can admit the same sender")
                    .send(2718)
                    .expect("publish after handoff");
                assert_eq!(receiver.recv(&cx).await, Ok(2718), "{flavor}");
                assert!(
                    yield_until(
                        || live(&diagnostics, cx.task_id(), ObligationKind::SendPermit).is_empty()
                    )
                    .await,
                    "{flavor}: retry's obligation settles"
                );
                assert!(
                    confirmed(&diagnostics, cx.task_id(), ObligationKind::SendPermit).is_empty()
                );
            })
            .await
            .expect("native cancelled-owner journey must finish");
        });
        assert!(
            runtime.is_quiescent(),
            "{flavor}: no retained task or obligation"
        );
    }
}

// ---------------------------------------------------------------------------
// Generated programs: every permit stays accounted for (br-asupersync-bi2462.152)
// ---------------------------------------------------------------------------
//
// One generated program runs unchanged on the lab and on the native
// current-thread runtime with the online conservation checks on. Its tasks
// keep books of every permit they were handed and of how each one ended. The
// runtime's report must agree with them, kind by kind:
//
//     permits handed out = reservations on record + untracked permits
//
// The untracked ones are the permits a default call returned before the
// runtime refused the reservation. The books come from what the tasks saw at
// the public API, never from the runtime's own counters.

/// Programs per run. Each one runs on both runtimes.
const PERMIT_PROGRAMS: u32 = 1_024;

#[derive(Debug, Clone, Copy)]
enum Settlement {
    Commit,
    Abort,
    Drop,
    Forget,
}

#[derive(Debug, Clone, Copy)]
enum PermitStep {
    /// Reserve a channel slot, waiting for room.
    Reserve {
        checked: bool,
    },
    /// Acquire a semaphore unit, waiting for one.
    Acquire {
        checked: bool,
    },
    /// Take a semaphore unit without a context or a cancellation check, as
    /// cleanup code may do while its region closes.
    TryAcquire,
    /// Take a lease token, which has no primitive behind it.
    Lease,
    /// End one of the permits in hand; `pick` chooses it.
    Settle {
        pick: usize,
        how: Settlement,
    },
    Yield,
}

#[derive(Debug, Clone, Copy)]
enum OwnerStep {
    Yield,
    Receive,
    CancelTask { pick: usize },
    CancelRegion,
}

#[derive(Debug, Clone)]
struct PermitProgram {
    lab_seed: u64,
    /// The region's obligation limit.
    limit: Option<usize>,
    tasks: Vec<Vec<PermitStep>>,
    /// What the owner does before it closes the region on its tasks. `None`:
    /// it leaves them alone and joins them first.
    interference: Option<Vec<OwnerStep>>,
}

fn permit_step() -> impl Strategy<Value = PermitStep> {
    let settlement = prop_oneof![
        3 => Just(Settlement::Commit),
        2 => Just(Settlement::Abort),
        2 => Just(Settlement::Drop),
        1 => Just(Settlement::Forget),
    ];
    prop_oneof![
        3 => any::<bool>().prop_map(|checked| PermitStep::Reserve { checked }),
        3 => any::<bool>().prop_map(|checked| PermitStep::Acquire { checked }),
        1 => Just(PermitStep::TryAcquire),
        1 => Just(PermitStep::Lease),
        4 => (any::<usize>(), settlement)
            .prop_map(|(pick, how)| PermitStep::Settle { pick, how }),
        3 => Just(PermitStep::Yield),
    ]
}

fn owner_step() -> impl Strategy<Value = OwnerStep> {
    prop_oneof![
        6 => Just(OwnerStep::Yield),
        2 => Just(OwnerStep::Receive),
        2 => any::<usize>().prop_map(|pick| OwnerStep::CancelTask { pick }),
        1 => Just(OwnerStep::CancelRegion),
    ]
}

fn permit_program() -> impl Strategy<Value = PermitProgram> {
    (
        any::<u64>(),
        proptest::option::of(0_usize..5),
        proptest::collection::vec(proptest::collection::vec(permit_step(), 1..12), 1..5),
        proptest::option::weighted(0.7, proptest::collection::vec(owner_step(), 0..12)),
    )
        .prop_map(|(lab_seed, limit, tasks, interference)| PermitProgram {
            lab_seed,
            limit,
            tasks,
            interference,
        })
}

/// What the tasks of one program did with their permits of one kind.
#[derive(Debug, Clone, Copy, Default)]
struct KindBooks {
    from_default_calls: u64,
    from_checked_calls: u64,
    committed: u64,
    aborted: u64,
    leaked: u64,
    /// Never settled at all. The runtime ends these with their task: as leaks,
    /// or as aborts when the task ends cancelled.
    forgotten: u64,
}

type PermitBooks = BTreeMap<ObligationKind, KindBooks>;

enum Permit<'a> {
    Slot(mpsc::SendPermit<'a, u8>),
    Unit(SemaphorePermit<'a>),
    Lease(ObligationToken),
}

impl Permit<'_> {
    const fn kind(&self) -> ObligationKind {
        match self {
            Self::Slot(_) => ObligationKind::SendPermit,
            Self::Unit(_) => ObligationKind::SemaphorePermit,
            Self::Lease(_) => ObligationKind::Lease,
        }
    }

    /// Ends the permit through its own API and books the end that this has to
    /// put on record.
    fn settle(self, how: Settlement, books: &mut KindBooks) {
        let end = match (self, how) {
            (permit, Settlement::Forget) => {
                std::mem::forget(permit);
                &mut books.forgotten
            }
            (Self::Slot(slot), Settlement::Commit) => {
                slot.try_send(0).expect("the receiver outlives the region");
                &mut books.committed
            }
            (Self::Slot(slot), Settlement::Abort) => {
                slot.abort();
                &mut books.aborted
            }
            (Self::Slot(slot), Settlement::Drop) => {
                drop(slot);
                &mut books.aborted
            }
            // Dropping a semaphore permit gives its unit back: that is its commit.
            (Self::Unit(unit), Settlement::Commit | Settlement::Drop) => {
                drop(unit);
                &mut books.committed
            }
            (Self::Unit(unit), Settlement::Abort) => {
                unit.forget();
                &mut books.aborted
            }
            (Self::Lease(token), Settlement::Commit) => {
                assert!(token.commit(), "a live holder's commit wins");
                &mut books.committed
            }
            (Self::Lease(token), Settlement::Abort) => {
                assert!(
                    token.abort(ObligationAbortReason::Explicit),
                    "a live holder's abort wins"
                );
                &mut books.aborted
            }
            // A token has no default end: dropping it unsettled is the leak.
            (Self::Lease(token), Settlement::Drop) => {
                drop(token);
                &mut books.leaked
            }
        };
        *end += 1;
    }
}

/// The permits a task holds. What is left when the task ends, by itself or by
/// cancellation, is dropped, and booked as dropped.
struct Hand<'a> {
    permits: Vec<Permit<'a>>,
    books: &'a Mutex<PermitBooks>,
}

impl<'a> Hand<'a> {
    fn take(&mut self, permit: Permit<'a>, checked: bool) {
        {
            let mut books = self.books.lock().expect("permit books");
            let entry = books.entry(permit.kind()).or_default();
            if checked {
                entry.from_checked_calls += 1;
            } else {
                entry.from_default_calls += 1;
            }
        }
        self.permits.push(permit);
    }

    fn settle(&mut self, pick: usize, how: Settlement) {
        if self.permits.is_empty() {
            return;
        }
        let permit = self.permits.swap_remove(pick % self.permits.len());
        let mut books = self.books.lock().expect("permit books");
        let entry = books.entry(permit.kind()).or_default();
        permit.settle(how, entry);
    }
}

impl Drop for Hand<'_> {
    fn drop(&mut self) {
        while !self.permits.is_empty() {
            self.settle(0, Settlement::Drop);
        }
    }
}

/// One generated task. A refusal or a cancellation hands out nothing, and the
/// task goes on, so it can still settle what it holds and try again.
async fn run_permit_steps(
    cx: Cx,
    slots: mpsc::Sender<u8>,
    units: Arc<Semaphore>,
    steps: Vec<PermitStep>,
    books: Arc<Mutex<PermitBooks>>,
) {
    let mut hand = Hand {
        permits: Vec::new(),
        books: &books,
    };
    for step in steps {
        match step {
            PermitStep::Reserve { checked: false } => {
                if let Ok(slot) = slots.reserve(&cx).await {
                    hand.take(Permit::Slot(slot), false);
                }
            }
            PermitStep::Reserve { checked: true } => {
                if let Ok(slot) = slots.reserve_checked(&cx).await {
                    hand.take(Permit::Slot(slot), true);
                }
            }
            PermitStep::Acquire { checked: false } => {
                if let Ok(unit) = units.acquire(&cx, 1).await {
                    hand.take(Permit::Unit(unit), false);
                }
            }
            PermitStep::Acquire { checked: true } => {
                if let Ok(unit) = units.acquire_checked(&cx, 1).await {
                    hand.take(Permit::Unit(unit), true);
                }
            }
            PermitStep::TryAcquire => {
                if let Ok(unit) = units.try_acquire(1) {
                    hand.take(Permit::Unit(unit), false);
                }
            }
            PermitStep::Lease => {
                if let Ok(Some(token)) =
                    cx.try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                {
                    hand.take(Permit::Lease(token), true);
                }
            }
            PermitStep::Settle { pick, how } => hand.settle(pick, how),
            PermitStep::Yield => yield_now().await,
        }
    }
}

/// Runs the tasks in a region of their own, closes it, and returns their books.
async fn run_permit_program(cx: Cx, program: PermitProgram) -> PermitBooks {
    // Tasks left alone must never wait for room that nobody makes.
    let room = if program.interference.is_none() {
        64
    } else {
        3
    };
    let region = cx
        .open_child_region_with_limits(
            ChildRegionSpec::inherit(),
            RegionLimits {
                max_obligations: program.limit,
                ..RegionLimits::UNLIMITED
            },
        )
        .await
        .expect("open the program's region");
    let (slots, mut arrivals) = mpsc::channel::<u8>(room);
    let units = Arc::new(Semaphore::new(room));
    let books = Arc::new(Mutex::new(PermitBooks::new()));
    let mut tasks = Vec::new();
    for steps in program.tasks {
        let (slots, units, books) = (slots.clone(), Arc::clone(&units), Arc::clone(&books));
        let task = region
            .cx()
            .spawn(move |task_cx| run_permit_steps(task_cx, slots, units, steps, books))
            .expect("spawn into the program's region");
        tasks.push(task);
    }

    if let Some(steps) = program.interference {
        for step in steps {
            match step {
                OwnerStep::Yield => yield_now().await,
                OwnerStep::Receive => {
                    let _ = arrivals.try_recv();
                }
                OwnerStep::CancelTask { pick } => {
                    tasks[pick % tasks.len()].abort_with_reason(CancelReason::user("generated"));
                }
                OwnerStep::CancelRegion => region
                    .cancel(CancelReason::user("generated"))
                    .expect("the runtime takes the cancellation"),
            }
        }
    } else {
        for task in &mut tasks {
            task.join(&cx).await.expect("a task left alone returns");
        }
    }
    region.close().await.expect("close the program's region");
    drop(arrivals);
    books.lock().expect("permit books").clone()
}

/// Runs `body` as a lab task and returns its result with the lab's report.
fn conserved_on_lab<T, F, Fut>(seed: u64, body: F) -> (T, ObligationConservationReport)
where
    T: Send + 'static,
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let mut lab = lab(seed);
    let result = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&result);
    run_task(&mut lab, async move {
        let cx = Cx::current().expect("lab task installs a current Cx");
        let value = body(cx).await;
        *slot.lock().expect("result slot") = Some(value);
    });
    let value = result
        .lock()
        .expect("result slot")
        .take()
        .expect("the lab runs the body to its end");
    (value, lab.state.check_obligation_conservation())
}

/// Runs `body` on the native current-thread runtime with the opt-in checks.
fn conserved_on_native<T, F, Fut>(body: F) -> (T, ObligationConservationReport)
where
    F: FnOnce(Cx) -> Fut,
    Fut: Future<Output = T>,
{
    let runtime = RuntimeBuilder::current_thread()
        .obligation_leak_response(ObligationLeakResponse::Silent)
        .build()
        .expect("build native runtime");
    runtime.enable_obligation_conservation_checks();
    let value = runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a root Cx");
        let limit = std::time::Duration::from_secs(30);
        asupersync::time::timeout(cx.now(), limit, Box::pin(body(cx)))
            .await
            .expect("the body ends")
    });
    // Enabling twice keeps the ledger and the first fault, and inspects anew.
    runtime.enable_obligation_conservation_checks();
    let report = runtime
        .obligation_conservation_report()
        .expect("the checks are enabled");
    (value, report)
}

/// How often the generated programs reached each end, so that a green run
/// cannot come from programs that never got there.
#[derive(Debug, Default)]
struct Reached {
    committed: u128,
    aborted: u128,
    leaked: u128,
    untracked: u128,
}

fn check_permit_books(
    runtime: &str,
    program: &PermitProgram,
    books: &PermitBooks,
    report: &ObligationConservationReport,
    reached: &mut Reached,
) -> Result<(), TestCaseError> {
    prop_assert!(report.is_verified(), "{runtime}: {report:?}");
    let lifetime = report.lifetime.as_ref().expect("a lifetime ledger");
    for kind in [
        ObligationKind::SendPermit,
        ObligationKind::Ack,
        ObligationKind::Lease,
        ObligationKind::IoOp,
        ObligationKind::SemaphorePermit,
        ObligationKind::Transaction,
    ] {
        let mine = books.get(&kind).copied().unwrap_or_default();
        let record = lifetime
            .by_kind
            .iter()
            .find(|entry| entry.kind == kind)
            .map(|entry| entry.counts)
            .unwrap_or_default();
        let untracked = report
            .untracked
            .iter()
            .find(|entry| entry.kind == kind)
            .map_or(0, |entry| entry.count);
        let context = format!(
            "{runtime}, {kind:?}: tasks {mine:?}, record {record:?}, untracked {untracked}"
        );

        prop_assert_eq!(record.live, 0, "pending after the close: {}", &context);
        prop_assert!(untracked <= mine.from_default_calls, "{}", &context);
        let untracked = u128::from(untracked);
        prop_assert_eq!(
            u128::from(mine.from_default_calls + mine.from_checked_calls),
            record.reserved + untracked,
            "a permit is neither on record nor reported as untracked: {}",
            &context
        );
        prop_assert_eq!(
            u128::from(mine.committed + mine.aborted + mine.leaked + mine.forgotten),
            record.committed + record.aborted + record.leaked + untracked,
            "{}",
            &context
        );
        // Each end on record is the tasks' own count, less the permits that
        // have no record, plus the forgotten ones that ended this way.
        let forgotten_by_cancelled = if program.interference.is_some() {
            mine.forgotten
        } else {
            0
        };
        for (on_record, settled, forgotten) in [
            (record.committed, mine.committed, 0),
            (record.aborted, mine.aborted, forgotten_by_cancelled),
            (record.leaked, mine.leaked, mine.forgotten),
        ] {
            prop_assert!(
                on_record <= u128::from(settled + forgotten)
                    && on_record + untracked >= u128::from(settled),
                "a permit ended differently on record: {}",
                &context
            );
        }
        reached.committed += record.committed;
        reached.aborted += record.aborted;
        reached.leaked += record.leaked;
        reached.untracked += untracked;
    }
    if program.limit.is_none() && program.interference.is_none() {
        prop_assert!(
            report.untracked.is_empty(),
            "{runtime}: nothing refuses the reservations of a program left alone: {report:?}"
        );
    }
    Ok(())
}

#[test]
fn generated_permit_programs_stay_accounted_for_on_lab_and_native() {
    let mut config = ProptestConfig::with_cases(PERMIT_PROGRAMS);
    config.rng_seed = RngSeed::Fixed(0x2462_0152);
    config.failure_persistence = None;
    // A program that hangs costs its whole time limit in every shrink step.
    config.max_shrink_time = 120_000;
    let reached = RefCell::new([
        ("lab", Reached::default()),
        ("native current-thread", Reached::default()),
    ]);
    let result = TestRunner::new(config).run(&permit_program(), |program| {
        let (on_lab, on_native) = (program.clone(), program.clone());
        let runs = [
            conserved_on_lab(program.lab_seed, move |cx| run_permit_program(cx, on_lab)),
            conserved_on_native(move |cx| run_permit_program(cx, on_native)),
        ];
        let mut reached = reached.borrow_mut();
        for ((books, report), (runtime, reached)) in runs.iter().zip(reached.iter_mut()) {
            check_permit_books(runtime, &program, books, report, reached)?;
        }
        Ok(())
    });
    if let Err(failure) = result {
        panic!("{failure}");
    }
    for (runtime, reached) in reached.into_inner() {
        println!("{PERMIT_PROGRAMS} permit programs, {runtime}: {reached:?}");
        assert!(
            reached.committed > 0
                && reached.aborted > 0
                && reached.leaked > 0
                && reached.untracked > 0,
            "{runtime}: some end was never reached: {reached:?}"
        );
    }
}

/// The case that asked for the online check: a default call returns a permit,
/// the runtime refuses its reservation, and the message is delivered all the
/// same. It happens at a region's limit and in a region that is closing. The
/// permits keep working, and the report names them.
#[test]
fn a_default_permit_refused_afterwards_still_works_and_is_reported() {
    async fn body(cx: Cx) -> (TaskId, RegionId) {
        let region = cx
            .open_child_region_with_limits(
                ChildRegionSpec::inherit(),
                RegionLimits {
                    max_obligations: Some(1),
                    ..RegionLimits::UNLIMITED
                },
            )
            .await
            .expect("open a region for one obligation");
        let region_id = region.region_id();
        let (slots, mut arrivals) = mpsc::channel::<u8>(4);
        let (at_limit, mut reached_limit) = oneshot::channel::<()>();
        let mut task = region
            .cx()
            .spawn(move |task_cx| async move {
                // A checked call has its place when it returns, so the region is
                // at its limit from here until `first` is sent.
                let first = slots
                    .reserve_checked(&task_cx)
                    .await
                    .expect("the only place is free");
                assert!(
                    matches!(
                        slots.reserve_checked(&task_cx).await,
                        Err(mpsc::CheckedSendError::Admission { .. })
                    ),
                    "a checked call returns no permit at the limit"
                );
                let second = slots.reserve(&task_cx).await.expect("a default permit");
                second.try_send(2).expect("the untracked permit sends");
                at_limit.send_blocking(()).expect("the owner is waiting");

                while task_cx.checkpoint().is_ok() {
                    yield_now().await;
                }
                // The region is closing. Cleanup code still gets its unit.
                let units = Semaphore::new(1);
                drop(units.try_acquire(1).expect("the unit is free"));
                first.try_send(1).expect("the tracked permit sends");
                task_cx.task_id()
            })
            .expect("spawn into the region");
        reached_limit
            .recv(&cx)
            .await
            .expect("the task went past the limit");
        assert_eq!(arrivals.try_recv(), Ok(2));
        region.close().await.expect("close the region");
        assert_eq!(arrivals.try_recv(), Ok(1));
        let holder = task.join(&cx).await.expect("the task returns its id");
        (holder, region_id)
    }

    for (runtime, ((holder, region), report)) in [
        ("lab", conserved_on_lab(0xC5_0152, body)),
        ("native current-thread", conserved_on_native(body)),
    ] {
        assert!(report.is_verified(), "{runtime}: {report:?}");
        let untracked: Vec<_> = report
            .untracked
            .iter()
            .map(|entry| {
                (
                    entry.kind,
                    entry.count,
                    entry.first_region,
                    entry.first_holder,
                )
            })
            .collect();
        assert_eq!(
            untracked,
            [
                (ObligationKind::SendPermit, 1, region, holder),
                (ObligationKind::SemaphorePermit, 1, region, holder),
            ],
            "{runtime}: the second slot at the limit, the unit in the closing region"
        );
        let on_record = report.lifetime.expect("a lifetime ledger").by_kind;
        let sent = on_record
            .iter()
            .find(|entry| entry.kind == ObligationKind::SendPermit)
            .expect("the first slot is on record");
        assert_eq!(sent.counts.committed, 1, "{runtime}: {on_record:?}");
        assert_eq!(sent.counts.live, 0, "{runtime}: {on_record:?}");
        assert!(
            on_record
                .iter()
                .all(|entry| entry.kind != ObligationKind::SemaphorePermit),
            "{runtime}: the refused unit has no record: {on_record:?}"
        );
    }
}
