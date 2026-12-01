#![allow(clippy::pedantic, clippy::nursery, clippy::future_not_send)]

use super::*;
use crate::channel::mpsc;
use crate::lab::{LabConfig, LabRuntime};
use crate::runtime::RuntimeState;
use crate::supervision::{
    BackoffStrategy, ChildSpec, ManagedActivationError, ManagedChildBinding, ManagedChildControlError,
    ManagedChildFactory, ManagedChildFuture, ManagedChildState, ManagedGeneration, ManagedRestartMode,
    ManagedSnapshotError, RestartPolicy, SupervisionConfig, SupervisorBuilder,
};
use crate::types::{Budget, Outcome, TaskId};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

fn legacy_must_not_run(
    _: &crate::cx::Scope<'static, crate::types::policy::FailFast>,
    _: &mut RuntimeState,
    _: &Cx,
) -> Result<TaskId, SpawnError> {
    panic!("dynamic managed admission must not invoke legacy ChildStart")
}

fn managed<E: 'static>(
    factory: impl ManagedChildFactory<E>,
    mode: ManagedRestartMode,
) -> ManagedSupervisor<E> {
    SupervisorBuilder::new("dynamic-test-tree")
        .with_restart_policy(RestartPolicy::OneForOne)
        .child(ChildSpec::new("worker", legacy_must_not_run))
        .compile()
        .unwrap()
        .bind_managed(
            vec![ManagedChildBinding::new("worker", mode, factory)],
            SupervisionConfig::new(3, std::time::Duration::from_secs(60))
                .with_restart_policy(RestartPolicy::OneForOne)
                .with_backoff(BackoffStrategy::None),
        )
        .unwrap()
}

fn done() -> ManagedSupervisor<String> {
    managed(
        |_: Cx, _: ManagedGeneration| async { Outcome::Ok(()) },
        ManagedRestartMode::Temporary,
    )
}

fn parked(started: Arc<AtomicUsize>, stopped: Arc<AtomicUsize>) -> ManagedSupervisor<String> {
    managed(
        move |cx: Cx, _: ManagedGeneration| {
            let started = Arc::clone(&started);
            let stopped = Arc::clone(&stopped);
            async move {
                let (_keep_sender, mut receiver) = mpsc::channel::<()>(1);
                started.fetch_add(1, Ordering::SeqCst);
                let error = receiver
                    .recv(&cx)
                    .await
                    .expect_err("only cancellation ends this worker");
                assert!(matches!(error, mpsc::RecvError::Cancelled));
                stopped.fetch_add(1, Ordering::SeqCst);
                Outcome::Cancelled(cx.cancel_reason().expect("actual child cancellation"))
            }
        },
        ManagedRestartMode::Transient,
    )
}

fn clean(lab: &mut LabRuntime, root: RegionId) {
    assert_eq!(lab.state.live_task_count(), 0);
    assert_eq!(lab.state.pending_obligation_count(), 0);
    assert!(lab.run_until_quiescent_with_report().lab_test_passed());
    if lab.state.region(root).is_some() {
        let (tasks, wakes) = lab
            .state
            .cancel_request(root, &CancelReason::user("dynamic test finished"), None)
            .into_parts();
        assert!(tasks.is_empty());
        wakes.dispatch();
        lab.state.advance_region_state(root);
    }
    assert!(lab.state.region(root).is_none());
    assert!(lab.run_until_quiescent_with_report().lab_test_passed());
}

fn run_case<F, Fut, T>(factory: F) -> T
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut lab = LabRuntime::new(LabConfig::new(0xd1_0001).max_steps(16384));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (task, mut join) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            factory(Cx::current().expect("registered dynamic owner")).await
        })
        .unwrap();
    lab.scheduler.lock().schedule(task, 0);
    lab.run_until_idle();
    let result = join
        .try_join()
        .unwrap()
        .expect("dynamic owner completed within lab step bound");
    clean(&mut lab, root);
    result
}

async fn wait_count(counter: &AtomicUsize, expected: usize) {
    for _ in 0..512 {
        if counter.load(Ordering::SeqCst) == expected {
            return;
        }
        crate::runtime::yield_now().await;
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        expected,
        "worker must actually run"
    );
}

#[test]
fn owner_without_runtime_refuses_without_minting_a_fake_supervisor() {
    // This API requires Cx<All>; the test fixture has those type capabilities
    // but no runtime gateway that could mint a real child region.
    let cx = Cx::for_testing();
    let mut opening =
        std::pin::pin!(cx.open_dynamic_supervisor::<()>(DynamicSupervisorConfig::new(1)));
    let mut task_cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(opening.as_mut().poll(&mut task_cx),
        Poll::Ready(Err(DynamicSupervisorError::Region(error)))
            if matches!(&*error, ChildRegionError::NoRuntimeGateway)));
}

#[test]
fn zero_capacity_and_invalid_names_never_construct_a_worker() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(0))
            .await
            .unwrap();
        assert!(matches!(
            owner.start_child("x", done()).await,
            Err(DynamicSupervisorError::Capacity)
        ));
        assert!(matches!(
            owner.start_child("", done()).await,
            Err(DynamicSupervisorError::InvalidName)
        ));
        assert!(matches!(
            owner.start_child("x".repeat(256), done()).await,
            Err(DynamicSupervisorError::InvalidName)
        ));
        assert!(owner.is_empty());
        assert_eq!(owner.capacity(), 0);
        assert!(owner.next_completed().await.unwrap().is_none());
        let report = owner.shutdown().await;
        assert!(report.children.is_empty());
        assert!(report.close.is_ok());
    });
}

#[test]
fn independent_children_preserve_typed_errors_and_keep_siblings_running() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(2))
            .await
            .unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicUsize::new(0));
        let live = owner
            .start_child("live", parked(Arc::clone(&started), Arc::clone(&stopped)))
            .await
            .unwrap();
        wait_count(&started, 1).await;
        let failing = managed(
            |_: Cx, _: ManagedGeneration| async {
                Outcome::Err(String::from("exact application failure"))
            },
            ManagedRestartMode::Temporary,
        );
        let failed = owner.start_child("failed", failing).await.unwrap();
        assert_ne!(failed.region_id(), live.region_id());
        let completion = owner.wait_child(&failed).await.unwrap();
        assert!(completion.close.is_ok());
        let report = completion.supervisor.unwrap();
        assert!(matches!(&report.children[0].outcome,
            Outcome::Err(message) if message == "exact application failure"));
        assert_eq!(report.started, report.joined);
        assert_eq!(owner.len(), 1);
        assert_eq!(
            stopped.load(Ordering::SeqCst),
            0,
            "independent sibling remains live"
        );
        assert_eq!(owner.children()[0].id, live);
        assert_eq!(
            owner.children()[0].id,
            live,
            "inspection never consumes state"
        );
        let completion = owner.terminate_child(&live).await.unwrap();
        assert!(completion.stop_requested);
        assert!(completion.close.is_ok());
        assert_eq!(stopped.load(Ordering::SeqCst), 1);
        assert!(owner.shutdown().await.close.is_ok());
    });
}

#[test]
fn completed_unreaped_names_hold_capacity_and_stale_ids_cannot_stop_replacements() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let old = owner.start_child("service", done()).await.unwrap();
        for _ in 0..32 {
            crate::runtime::yield_now().await;
        }
        assert!(matches!(
            owner.start_child("service", done()).await,
            Err(DynamicSupervisorError::DuplicateName)
        ));
        assert!(matches!(
            owner.start_child("other", done()).await,
            Err(DynamicSupervisorError::Capacity)
        ));
        let first = owner.wait_child(&old).await.unwrap();
        assert_eq!(first.id, old);
        assert!(first.close.is_ok());
        assert!(matches!(
            owner.wait_child(&old).await,
            Err(DynamicSupervisorError::StaleChild)
        ));
        let replacement = owner.start_child("service", done()).await.unwrap();
        assert!(replacement.generation() > old.generation());
        assert_ne!(replacement.region_id(), old.region_id());
        assert!(matches!(
            owner.request_stop(&old),
            Err(DynamicSupervisorError::StaleChild)
        ));
        assert_eq!(owner.children()[0].state, DynamicChildState::Submitted);
        let mut foreign = cx
            .open_dynamic_supervisor::<String>(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        assert!(matches!(
            foreign.request_stop(&replacement),
            Err(DynamicSupervisorError::StaleChild)
        ));
        assert!(foreign.shutdown().await.close.is_ok());
        let completion = owner.wait_child(&replacement).await.unwrap();
        assert!(completion.close.is_ok());
        assert!(completion.supervisor.unwrap().outcome.is_ok());
        assert!(owner.shutdown().await.close.is_ok());
    });
}

#[test]
fn shutdown_seals_admission_and_stops_all_controllers_before_joining() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(3))
            .await
            .unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicUsize::new(0));
        for name in ["z", "a", "m"] {
            owner
                .start_child(name, parked(Arc::clone(&started), Arc::clone(&stopped)))
                .await
                .unwrap();
        }
        wait_count(&started, 3).await;
        owner.begin_shutdown();
        owner.begin_shutdown();
        assert!(owner.is_closing());
        assert!(
            owner
                .children()
                .iter()
                .all(|child| child.state == DynamicChildState::Stopping)
        );
        assert!(matches!(
            owner.start_child("new", done()).await,
            Err(DynamicSupervisorError::Closing)
        ));
        let report = owner.shutdown().await;
        assert_eq!(
            report
                .children
                .iter()
                .map(|child| child.id.name())
                .collect::<Vec<_>>(),
            ["a", "m", "z"]
        );
        assert_eq!(stopped.load(Ordering::SeqCst), 3);
        assert!(report.close.is_ok());
        for completion in report.children {
            assert!(completion.stop_requested);
            assert!(completion.close.is_ok());
            let managed = completion.supervisor.unwrap();
            assert_eq!(managed.started, 1);
            assert_eq!(managed.joined, 1);
            assert_eq!(
                managed.restart_batches, 0,
                "owner shutdown must not resurrect a transient worker"
            );
        }
    });
}

#[test]
fn dropping_an_owner_keeps_children_under_the_enclosing_region_barrier() {
    run_case(|cx| async move {
        let enclosing = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let mut owner = enclosing
            .cx()
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicUsize::new(0));
        owner
            .start_child("live", parked(Arc::clone(&started), Arc::clone(&stopped)))
            .await
            .unwrap();
        wait_count(&started, 1).await;
        drop(owner);
        enclosing.close().await.unwrap();
        assert_eq!(
            stopped.load(Ordering::SeqCst),
            1,
            "the parent barrier must drain the real worker"
        );
    });
}

/// A child whose boundary cleanup fails stays quarantined until shutdown.
/// next_completed reports that failure once and then waits for the other
/// children: it must not return the same failure on every call, which would
/// spin a log-and-continue loop and never reach a sibling.
#[test]
fn next_completed_reports_a_quarantined_child_once_then_moves_on() {
    let mut lab = LabRuntime::new(LabConfig::new(0xd1_0002).max_steps(16384));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let opened = Arc::new(crate::sync::pl::Mutex::new(None));
    let opened_slot = Arc::clone(&opened);
    let observed = Arc::new(crate::sync::pl::Mutex::new(None));
    let observed_slot = Arc::clone(&observed);
    let (release, mut released) = crate::channel::oneshot::channel::<()>();
    let (task, mut join) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("registered dynamic owner");
            let mut owner = cx
                .open_dynamic_supervisor(DynamicSupervisorConfig::new(2))
                .await
                .unwrap();
            let started = Arc::new(AtomicUsize::new(0));
            let stopped = Arc::new(AtomicUsize::new(0));
            let unclean = owner.start_child("a-unclean", done()).await.unwrap();
            let live = owner
                .start_child("b-live", parked(Arc::clone(&started), Arc::clone(&stopped)))
                .await
                .unwrap();
            wait_count(&started, 1).await;
            // The test registers a failing finalizer on the first child's boundary.
            *opened_slot.lock() = Some(unclean.region_id());
            released.recv(&cx).await.unwrap();
            let first = owner.next_completed().await;
            let live_reaped = owner.terminate_child(&live).await.is_ok();
            let second = owner.next_completed().await;
            let quarantined = owner.children().iter().any(|child| child.id == unclean);
            *observed_slot.lock() = Some((
                matches!(
                    first,
                    Err(DynamicSupervisorError::UncleanChild | DynamicSupervisorError::Region(_))
                ),
                live_reaped,
                matches!(second, Ok(None)),
                quarantined,
            ));
            drop(owner.shutdown().await);
        })
        .unwrap();
    lab.scheduler.lock().schedule(task, 0);
    for _ in 0..4096 {
        if opened.lock().is_some() {
            break;
        }
        lab.step_for_test();
    }
    let region = opened
        .lock()
        .expect("the first child's boundary region was opened");
    assert!(
        lab.state
            .register_sync_finalizer(region, || panic!("boundary cleanup fails"))
    );
    let owner_cx = lab.state.task(task).unwrap().cx.clone().unwrap();
    release.send(&owner_cx, ()).unwrap();
    lab.run_until_idle();
    assert!(
        join.try_join().unwrap().is_some(),
        "the owner finished within the step bound"
    );
    let (first_unclean, live_reaped, second_none, still_quarantined) = observed
        .lock()
        .take()
        .expect("the owner recorded its observations");
    assert!(
        first_unclean,
        "the first call reports the quarantined child's failure"
    );
    assert!(live_reaped, "the live sibling is reaped");
    assert!(
        second_none,
        "a reported quarantined child is not returned again"
    );
    assert!(
        still_quarantined,
        "the quarantined child stays reserved until shutdown"
    );
}

/// wait_child reports a quarantined child's failure, and next_completed does
/// not report it a second time (br-asupersync-25txip L1). Before, only
/// next_completed marked a failure as reported.
#[test]
fn a_quarantined_child_reported_by_wait_child_is_not_reported_again() {
    let mut lab = LabRuntime::new(LabConfig::new(0xd1_0003).max_steps(16384));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let opened = Arc::new(crate::sync::pl::Mutex::new(None));
    let opened_slot = Arc::clone(&opened);
    let observed = Arc::new(crate::sync::pl::Mutex::new(None));
    let observed_slot = Arc::clone(&observed);
    let (release, mut released) = crate::channel::oneshot::channel::<()>();
    let (task, mut join) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("registered dynamic owner");
            let mut owner = cx
                .open_dynamic_supervisor(DynamicSupervisorConfig::new(2))
                .await
                .unwrap();
            let started = Arc::new(AtomicUsize::new(0));
            let stopped = Arc::new(AtomicUsize::new(0));
            let unclean = owner.start_child("a-unclean", done()).await.unwrap();
            let live = owner
                .start_child("b-live", parked(Arc::clone(&started), Arc::clone(&stopped)))
                .await
                .unwrap();
            wait_count(&started, 1).await;
            // The test registers a failing finalizer on the first child's boundary.
            *opened_slot.lock() = Some(unclean.region_id());
            released.recv(&cx).await.unwrap();
            let first = owner.wait_child(&unclean).await;
            let live_reaped = owner.terminate_child(&live).await.is_ok();
            let second = owner.next_completed().await;
            *observed_slot.lock() = Some((
                matches!(
                    first,
                    Err(DynamicSupervisorError::UncleanChild | DynamicSupervisorError::Region(_))
                ),
                live_reaped,
                matches!(second, Ok(None)),
            ));
            drop(owner.shutdown().await);
        })
        .unwrap();
    lab.scheduler.lock().schedule(task, 0);
    for _ in 0..4096 {
        if opened.lock().is_some() {
            break;
        }
        lab.step_for_test();
    }
    let region = opened
        .lock()
        .expect("the first child's boundary region was opened");
    assert!(
        lab.state
            .register_sync_finalizer(region, || panic!("boundary cleanup fails"))
    );
    let owner_cx = lab.state.task(task).unwrap().cx.clone().unwrap();
    release.send(&owner_cx, ()).unwrap();
    lab.run_until_idle();
    assert!(
        join.try_join().unwrap().is_some(),
        "the owner finished within the step bound"
    );
    let (first_unclean, live_reaped, second_none) = observed
        .lock()
        .take()
        .expect("the owner recorded its observations");
    assert!(
        first_unclean,
        "wait_child reports the quarantined child's failure"
    );
    assert!(live_reaped, "the live sibling is reaped");
    assert!(
        second_none,
        "next_completed does not report the same failure again"
    );
}

#[test]
fn controller_panic_is_labeled_as_controller_panicked_and_quarantined() {
    let result = run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(2))
            .await
            .unwrap();

        let id = owner.start_child("panicked-worker", done()).await.unwrap();

        // Simulate a controller panic on the child
        let panic_msg = "internal controller invariant violated";
        owner.children.get_mut("panicked-worker").unwrap().joined = Some(Err(JoinError::Panicked(
            crate::types::PanicPayload::new(panic_msg),
        )));

        // Reaping the child via wait_child reports ControllerPanicked with the panic payload
        let outcome = owner.wait_child(&id).await;
        let is_controller_panicked = match outcome {
            Err(DynamicSupervisorError::ControllerPanicked(payload)) => {
                payload.message().contains(panic_msg)
            }
            _ => false,
        };
        assert!(
            is_controller_panicked,
            "wait_child must report ControllerPanicked error"
        );

        // The panicked child is quarantined, not removed, so its result remains inspectable
        let children = owner.children();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].state, DynamicChildState::Quarantined);

        // child_result preserves the panic
        let child_res = owner.child_result(&id).unwrap();
        assert!(matches!(child_res, Some(Err(JoinError::Panicked(_)))));

        // next_completed does not report the quarantined child again
        let next = owner.next_completed().await;
        assert!(matches!(next, Ok(None)));

        drop(owner.shutdown().await);
        true
    });
    assert!(result);
}

#[derive(Clone, Default)]
struct ControlledCounts {
    started: Arc<AtomicUsize>,
    stopped: Arc<AtomicUsize>,
    finalized: Arc<AtomicUsize>,
    retired: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

struct ControlledFinalizer(Arc<AtomicUsize>);

impl Drop for ControlledFinalizer {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct ControlledFactory(ControlledCounts);

impl ManagedChildFactory<String> for ControlledFactory {
    fn start(&self, cx: Cx, _: ManagedGeneration) -> ManagedChildFuture<String> {
        let counts = self.0.clone();
        Box::pin(async move {
            let descendant = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            descendant
                .retain_until_finalized(ControlledFinalizer(Arc::clone(&counts.finalized)))
                .await
                .unwrap();
            let (_sender, mut receiver) = mpsc::channel::<()>(1);
            counts.started.fetch_add(1, Ordering::SeqCst);
            assert!(matches!(
                receiver.recv(&cx).await,
                Err(mpsc::RecvError::Cancelled)
            ));
            counts.stopped.fetch_add(1, Ordering::SeqCst);
            drop(descendant);
            Outcome::Cancelled(cx.cancel_reason().expect("actual managed cancellation"))
        })
    }

    fn retired(&self) {
        self.0.retired.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for ControlledFactory {
    fn drop(&mut self) {
        self.0.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

fn deferred_tree(names: &[&str], counts: &ControlledCounts) -> ManagedSupervisor<String> {
    let mut builder = SupervisorBuilder::new("dynamic-controlled-tree")
        .with_restart_policy(RestartPolicy::OneForOne);
    let mut bindings = Vec::new();
    for &name in names {
        builder =
            builder.child(ChildSpec::new(name, legacy_must_not_run).with_start_immediately(false));
        bindings.push(ManagedChildBinding::new(
            name,
            ManagedRestartMode::Transient,
            ControlledFactory(counts.clone()),
        ));
    }
    builder
        .compile()
        .unwrap()
        .bind_managed(
            bindings,
            SupervisionConfig::new(3, std::time::Duration::from_secs(60))
                .with_restart_policy(RestartPolicy::OneForOne)
                .with_backoff(BackoffStrategy::None),
        )
        .unwrap()
}

#[test]
fn controlled_dynamic_tree_activates_restarts_and_drains_its_descendants() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let counts = ControlledCounts::default();
        let (id, control) = owner
            .start_controlled_child(
                "service",
                deferred_tree(&["worker", "unused"], &counts),
                NonZeroUsize::new(2).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner.children()[0].id, id);
        let dormant = control.which_children(&cx).await.unwrap();
        assert_eq!(dormant.len(), 2);
        assert!(
            dormant
                .iter()
                .all(|child| child.state == ManagedChildState::Dormant)
        );
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 0);

        let first = control.activate(&cx, "worker").await.unwrap();
        wait_count(&counts.started, 1).await;
        let second = control.restart_child(&cx, "worker", first).await.unwrap();
        wait_count(&counts.started, 2).await;
        assert!(second.number > first.number);
        assert_ne!(second.task, first.task);
        assert_ne!(second.region, first.region);
        assert_eq!(counts.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(counts.finalized.load(Ordering::SeqCst), 1);
        let active = control.which_children(&cx).await.unwrap();
        assert_eq!(
            active
                .iter()
                .find(|child| child.name == "worker")
                .unwrap()
                .state,
            ManagedChildState::Active { generation: second }
        );
        assert!(matches!(
            control.stop_child(&cx, "worker", first).await,
            Err(ManagedChildControlError::StaleGeneration { .. })
        ));
        assert_eq!(
            control.stop_child(&cx, "worker", second).await.unwrap(),
            second
        );
        assert_eq!(counts.stopped.load(Ordering::SeqCst), 2);
        assert_eq!(counts.finalized.load(Ordering::SeqCst), 2);

        // The unused deferred binding and retained control cannot keep shutdown open.
        let report = owner.shutdown().await;
        assert!(report.close.is_ok());
        assert_eq!(report.children.len(), 1);
        let managed = report.children[0].supervisor.as_ref().unwrap();
        assert_eq!(
            (managed.started, managed.joined, managed.restart_batches),
            (2, 2, 1)
        );
        assert!(report.children[0].close.is_ok());
        assert_eq!(counts.retired.load(Ordering::SeqCst), 2);
        assert_eq!(counts.dropped.load(Ordering::SeqCst), 2);
        assert!(matches!(
            control.which_children(&cx).await,
            Err(ManagedSnapshotError::Closed)
        ));
        assert!(matches!(
            control.activate(&cx, "unused").await,
            Err(ManagedActivationError::Closed)
        ));
    });
}

#[test]
fn controlled_dynamic_restarts_share_the_root_allowance() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor_with_shared_restarts(
                DynamicSupervisorConfig::new(2),
                SharedRestartConfig::new(1, std::time::Duration::from_secs(60)),
            )
            .await
            .unwrap();
        let first_counts = ControlledCounts::default();
        let second_counts = ControlledCounts::default();
        let (_, first) = owner
            .start_controlled_child(
                "first",
                deferred_tree(&["worker"], &first_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let (_, second) = owner
            .start_controlled_child(
                "second",
                deferred_tree(&["worker"], &second_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let original_first = first.activate(&cx, "worker").await.unwrap();
        let original_second = second.activate(&cx, "worker").await.unwrap();
        wait_count(&first_counts.started, 1).await;
        wait_count(&second_counts.started, 1).await;
        first
            .restart_child(&cx, "worker", original_first)
            .await
            .unwrap();
        wait_count(&first_counts.started, 2).await;
        assert_eq!(owner.shared_restart_status().unwrap().admitted, 1);
        assert!(matches!(
            second.restart_child(&cx, "worker", original_second).await,
            Err(ManagedChildControlError::RestartRefused {
                refusal: BudgetRefusal::WindowExhausted {
                    max_restarts: 1,
                    ..
                },
                ..
            })
        ));
        let status = owner.shared_restart_status().unwrap();
        assert_eq!(status.admitted, 1);
        assert!(status.refusal.is_some());
        assert!(matches!(
            owner
                .start_controlled_child("later", done(), NonZeroUsize::new(1).unwrap())
                .await,
            Err(DynamicSupervisorError::SharedRestartLimit(_))
        ));
        let report = owner.shutdown().await;
        assert_eq!(report.children.len(), 2);
        assert!(report.close.is_ok());
        assert!(report.children.iter().all(|child| child.close.is_ok()));
        assert_eq!(first_counts.started.load(Ordering::SeqCst), 2);
        assert_eq!(first_counts.stopped.load(Ordering::SeqCst), 2);
        assert_eq!(first_counts.finalized.load(Ordering::SeqCst), 2);
        assert_eq!(second_counts.started.load(Ordering::SeqCst), 1);
        assert_eq!(second_counts.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(second_counts.finalized.load(Ordering::SeqCst), 1);
        assert!(
            cx.checkpoint().is_ok(),
            "shared refusal stays inside the dynamic root"
        );
    });
}

#[test]
fn controlled_dynamic_admission_refusal_and_drop_retire_unstarted_factories() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let kept = ControlledCounts::default();
        let (_, control) = owner
            .start_controlled_child(
                "kept",
                deferred_tree(&["worker"], &kept),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            control.which_children(&cx).await.unwrap()[0].state,
            ManagedChildState::Dormant
        );
        let refused = ControlledCounts::default();
        assert!(matches!(
            owner
                .start_controlled_child(
                    "kept",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicSupervisorError::DuplicateName)
        ));
        assert!(matches!(
            owner
                .start_controlled_child(
                    "extra",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicSupervisorError::Capacity)
        ));
        drop(owner.start_controlled_child(
            "unpolled",
            deferred_tree(&["worker"], &refused),
            NonZeroUsize::new(1).unwrap(),
        ));
        owner.begin_shutdown();
        assert!(matches!(
            owner
                .start_controlled_child(
                    "closed",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicSupervisorError::Closing)
        ));
        assert_eq!(refused.started.load(Ordering::SeqCst), 0);
        assert_eq!(refused.retired.load(Ordering::SeqCst), 0);
        assert_eq!(refused.dropped.load(Ordering::SeqCst), 4);
        assert_eq!(owner.len(), 1);
        assert!(owner.shutdown().await.close.is_ok());
        assert_eq!(kept.retired.load(Ordering::SeqCst), 1);
        assert_eq!(kept.dropped.load(Ordering::SeqCst), 1);

        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let abandoned = ControlledCounts::default();
        {
            let mut admission = std::pin::pin!(owner.start_controlled_child(
                "abandoned",
                deferred_tree(&["worker"], &abandoned),
                NonZeroUsize::new(1).unwrap(),
            ));
            poll_fn(|task| {
                assert!(admission.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert!(owner.is_empty());
        assert_eq!(abandoned.started.load(Ordering::SeqCst), 0);
        assert_eq!(abandoned.retired.load(Ordering::SeqCst), 0);
        assert_eq!(abandoned.dropped.load(Ordering::SeqCst), 1);
        assert!(owner.shutdown().await.close.is_ok());
    });
}

#[test]
fn old_control_cannot_reach_a_replacement_dynamic_tree() {
    run_case(|cx| async move {
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let counts = ControlledCounts::default();
        let (old, control) = owner
            .start_controlled_child(
                "service",
                deferred_tree(&["worker"], &counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        control.activate(&cx, "worker").await.unwrap();
        wait_count(&counts.started, 1).await;
        let replacement = owner.replace_child(&old, done()).await.unwrap();
        assert_eq!(replacement.previous.id, old);
        assert!(replacement.previous.close.is_ok());
        assert_eq!(counts.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(counts.finalized.load(Ordering::SeqCst), 1);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 1);
        let new = replacement.replacement.unwrap();
        assert_eq!(new.name(), old.name());
        assert_ne!(new.region_id(), old.region_id());
        assert!(new.generation() > old.generation());
        assert!(matches!(
            control.which_children(&cx).await,
            Err(ManagedSnapshotError::Closed)
        ));
        assert!(matches!(
            control.activate(&cx, "worker").await,
            Err(ManagedActivationError::Closed)
        ));
        let completed = owner.wait_child(&new).await.unwrap();
        assert!(completed.close.is_ok());
        let managed = completed.supervisor.unwrap();
        assert_eq!((managed.started, managed.joined), (1, 1));
        assert!(managed.outcome.is_ok());
        assert!(owner.shutdown().await.close.is_ok());
    });
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn controlled_dynamic_cleanup_failure_quarantines_the_name() {
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let native = runtime.handle();
    runtime.block_on(async move {
        let cx = Cx::current().expect("native dynamic owner");
        let mut owner = cx
            .open_dynamic_supervisor(DynamicSupervisorConfig::new(1))
            .await
            .unwrap();
        let counts = ControlledCounts::default();
        let (id, control) = owner
            .start_controlled_child(
                "service",
                deferred_tree(&["worker"], &counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let generation = control.activate(&cx, "worker").await.unwrap();
        wait_count(&counts.started, 1).await;
        assert!(
            native.register_sync_finalizer_for_testing(generation.region, || {
                panic!("controlled dynamic cleanup failure");
            })
        );
        assert!(matches!(
            control.restart_child(&cx, "worker", generation).await,
            Err(ManagedChildControlError::RestartFailed { .. })
        ));
        assert!(matches!(
            owner.wait_child(&id).await,
            Err(DynamicSupervisorError::UncleanChild)
        ));
        assert_eq!(owner.children()[0].state, DynamicChildState::Quarantined);
        assert!(matches!(
            owner.start_child("service", done()).await,
            Err(DynamicSupervisorError::DuplicateName)
        ));
        assert_eq!(counts.started.load(Ordering::SeqCst), 1);
        assert_eq!(counts.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(counts.finalized.load(Ordering::SeqCst), 1);
        let report = owner.shutdown().await;
        assert_eq!(report.children.len(), 1);
        let managed = report.children[0].supervisor.as_ref().unwrap();
        assert!(managed.outcome.is_panicked());
        assert_eq!(
            (managed.started, managed.joined, managed.restart_batches),
            (1, 1, 0)
        );
        assert!(matches!(
            managed.children[0].cleanup_outcome,
            Some(Outcome::Panicked(_))
        ));
        assert_eq!(counts.retired.load(Ordering::SeqCst), 1);
        assert!(
            cx.checkpoint().is_ok(),
            "failed cleanup is isolated from the caller"
        );
    });
    assert!(runtime.shutdown_timeout(std::time::Duration::from_secs(5)));
}

#[path = "lifecycle_tests.rs"]
mod lifecycle;
