use super::*;
use crate::supervision::{
    ManagedActivationError, ManagedChildControlError, ManagedChildState, ManagedSnapshotError,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[derive(Clone, Default)]
pub(super) struct ControlledCounts {
    pub(super) started: Arc<AtomicUsize>,
    pub(super) entered: Arc<AtomicUsize>,
    pub(super) stopped: Arc<AtomicUsize>,
    pub(super) retired: Arc<AtomicUsize>,
    pub(super) dropped: Arc<AtomicUsize>,
}

struct ControlledFactory(ControlledCounts);

impl ManagedChildFactory<&'static str> for ControlledFactory {
    fn start(&self, cx: Cx, generation: ManagedGeneration) -> ManagedChildFuture<&'static str> {
        self.0.started.fetch_add(1, Ordering::SeqCst);
        let counts = self.0.clone();
        Box::pin(async move {
            counts.entered.fetch_add(1, Ordering::SeqCst);
            let outcome = parked(cx, generation).await;
            counts.stopped.fetch_add(1, Ordering::SeqCst);
            outcome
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

fn legacy_must_not_run(
    _: &crate::cx::Scope<'static, crate::types::policy::FailFast>,
    _: &mut crate::runtime::RuntimeState,
    _: &Cx,
) -> Result<TaskId, SpawnError> {
    panic!("controlled service admission must use its managed factory")
}

pub(super) fn deferred_tree(
    names: &[&str],
    counts: &ControlledCounts,
) -> ManagedSupervisor<&'static str> {
    let mut builder = SupervisorBuilder::new("controlled-service-tree")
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
            SupervisionConfig::new(3, Duration::from_secs(60))
                .with_restart_policy(RestartPolicy::OneForOne)
                .with_backoff(BackoffStrategy::None),
        )
        .unwrap()
}

#[test]
fn cloned_client_controls_deferred_generations_and_shutdown_owns_the_idle_tree() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 2))
            .unwrap();
        let client = service.client();
        client.ready(&cx).await.unwrap();
        let counts = ControlledCounts::default();
        let producer_client = client.clone();
        let producer_counts = counts.clone();
        let mut producer = cx
            .spawn(move |cx| async move {
                producer_client
                    .start_controlled_child(
                        &cx,
                        "service",
                        deferred_tree(&["worker", "unused"], &producer_counts),
                        NonZeroUsize::new(2).unwrap(),
                    )
                    .await
                    .unwrap()
            })
            .unwrap();
        let (id, control) = producer.join(&cx).await.unwrap();
        assert_eq!(client.children()[0].id, id);
        assert_eq!(client.outstanding_requests(), 0);
        let snapshot = control.which_children(&cx).await.unwrap();
        assert_eq!(snapshot.len(), 2);
        assert!(
            snapshot
                .iter()
                .all(|child| child.state == ManagedChildState::Dormant)
        );
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        let first = control.activate(&cx, "worker").await.unwrap();
        eventually(|| counts.entered.load(Ordering::SeqCst) == 1).await;
        let second = control.restart_child(&cx, "worker", first).await.unwrap();
        eventually(|| counts.entered.load(Ordering::SeqCst) == 2).await;
        assert!(second.number > first.number);
        assert_ne!(first.region, second.region);
        assert_eq!(counts.started.load(Ordering::SeqCst), 2);
        assert_eq!(counts.stopped.load(Ordering::SeqCst), 1);
        assert!(matches!(
            control.stop_child(&cx, "worker", first).await,
            Err(ManagedChildControlError::StaleGeneration { .. })
        ));
        assert_eq!(
            control.stop_child(&cx, "worker", second).await.unwrap(),
            second
        );
        assert_eq!(counts.stopped.load(Ordering::SeqCst), 2);

        // Both the unused deferred binding and this control remain alive here.
        let exit = service.shutdown().await;
        assert!(matches!(
            exit.task_outcome,
            Ok(()) | Err(JoinError::Cancelled(_))
        ));
        let mut shutdown = exit.report.unwrap().unwrap();
        assert!(shutdown.close.is_ok());
        assert_eq!(shutdown.children.len(), 1);
        let completion = shutdown.children.pop().unwrap();
        assert_eq!(completion.id, id);
        let managed = completion.supervisor.as_ref().unwrap();
        assert_eq!(
            (managed.started, managed.joined, managed.restart_batches),
            (2, 2, 1)
        );
        stopped(completion);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 2);
        assert_eq!(counts.dropped.load(Ordering::SeqCst), 2);
        assert!(client.is_closed());
        assert_eq!(client.outstanding_requests(), 0);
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
fn abandoned_queued_controlled_admission_returns_request_capacity_without_a_command() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        client.ready(&cx).await.unwrap();
        let counts = ControlledCounts::default();
        let mut admission = Box::pin(client.start_controlled_child(
            &cx,
            "abandoned",
            deferred_tree(&["worker"], &counts),
            NonZeroUsize::new(1).unwrap(),
        ));
        assert!(
            admission
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(client.outstanding_requests(), 1);
        assert_eq!(client.shared.mailbox.lock().queue.len(), 1);
        drop(admission); // No scheduler turn before the queued request is abandoned.
        eventually(|| client.outstanding_requests() == 0).await;
        assert!(client.children().is_empty());
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 0);
        assert_eq!(counts.dropped.load(Ordering::SeqCst), 1);
        report(service.shutdown().await);
    });
}

#[test]
fn abandoned_unclaimed_controlled_receipt_drains_idle_tree_and_releases_its_name() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        let counts = ControlledCounts::default();
        let wait = client
            .submit(
                &cx,
                Operation::Start(
                    "service".into(),
                    Work::ControlledTree(
                        UnstartedManagedSupervisor::new(deferred_tree(&["worker"], &counts)),
                        NonZeroUsize::new(1).unwrap(),
                    ),
                ),
            )
            .unwrap();
        // The successful reply itself retains the only control capability.
        eventually(|| wait.request.reply.lock().value.is_some()).await;
        let (old, probe) = {
            let reply = wait.request.reply.lock();
            let Some(Ok(Response::ControlledStarted(id, control))) = reply.value.as_ref() else {
                panic!("controlled admission reply retains its capability");
            };
            assert!(!reply.received);
            (id.clone(), control.clone())
        };
        // Establish an actually booted, idle controller without accepting the
        // service receipt, then return sole control ownership to that receipt.
        assert_eq!(
            probe.which_children(&cx).await.unwrap()[0].state,
            ManagedChildState::Dormant
        );
        drop(probe);
        assert_eq!(client.children()[0].id, old);
        assert_eq!(client.outstanding_requests(), 1);
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 0);
        drop(wait);
        eventually(|| client.children().is_empty() && client.outstanding_requests() == 0).await;
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 1);
        assert_eq!(counts.dropped.load(Ordering::SeqCst), 1);

        let replacement_counts = ControlledCounts::default();
        let (replacement, control) = client
            .start_controlled_child(
                &cx,
                "service",
                deferred_tree(&["worker"], &replacement_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(replacement, old);
        assert_eq!(client.outstanding_requests(), 0);
        assert_eq!(
            control.which_children(&cx).await.unwrap()[0].state,
            ManagedChildState::Dormant
        );
        stopped(client.terminate_child(&cx, &replacement).await.unwrap());
        report(service.shutdown().await);
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn cancelled_caller_after_controlled_publication_releases_unclaimed_credit_and_tree() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        client.ready(&cx).await.unwrap();
        let counts = ControlledCounts::default();
        let caller_counts = counts.clone();
        let caller_client = client.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&cancelled);
        let mut caller = cx
            .spawn(move |caller_cx| async move {
                let mut admission = Box::pin(caller_client.start_controlled_child(
                    &caller_cx,
                    "unclaimed",
                    deferred_tree(&["worker"], &caller_counts),
                    NonZeroUsize::new(1).unwrap(),
                ));
                poll_fn(|task| {
                    assert!(admission.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                // Keep the actual public admission unpolled while its reply
                // arrives. Only owner cancellation resumes this request task.
                caller_cx.cancelled().await;
                assert!(matches!(
                    admission.await,
                    Err(DynamicControlError::Cancelled(_))
                ));
                observed.store(true, Ordering::Release);
            })
            .unwrap();
        eventually(|| client.children().len() == 1).await;
        let request = client
            .shared
            .mailbox
            .lock()
            .requests
            .last()
            .unwrap()
            .upgrade()
            .unwrap();
        let probe = {
            let reply = request.reply.lock();
            let Some(Ok(Response::ControlledStarted(_, control))) = reply.value.as_ref() else {
                panic!("the admitted tree has a successfully published reply");
            };
            assert!(!reply.received);
            control.clone()
        };
        assert_eq!(
            probe.which_children(&cx).await.unwrap()[0].state,
            ManagedChildState::Dormant
        );
        drop(probe);
        drop(request);
        assert_eq!(client.outstanding_requests(), 1);
        assert!(matches!(client.ready(&cx).await, Err(DynamicControlError::Busy)));
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        caller.abort();
        assert!(matches!(
            caller.join(&cx).await,
            Ok(()) | Err(JoinError::Cancelled(_))
        ));
        assert!(cancelled.load(Ordering::Acquire));
        // No command after cancellation is needed to release either ceiling.
        eventually(|| client.children().is_empty() && client.outstanding_requests() == 0).await;
        assert_eq!(counts.started.load(Ordering::SeqCst), 0);
        assert_eq!(counts.retired.load(Ordering::SeqCst), 1);
        assert_eq!(counts.dropped.load(Ordering::SeqCst), 1);
        report(service.shutdown().await);
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn controlled_service_refusals_retire_factories_and_preserve_shared_request_credit() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        let kept = ControlledCounts::default();
        let (id, control) = client
            .start_controlled_child(
                &cx,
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
        let held = client.submit(&cx, Operation::Ready).unwrap();
        assert!(matches!(
            client
                .clone()
                .start_controlled_child(
                    &cx,
                    "busy",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicControlError::Busy)
        ));
        assert_eq!(client.outstanding_requests(), 1);
        drop(held);
        eventually(|| client.outstanding_requests() == 0).await;
        for (name, duplicate) in [("kept", true), ("extra", false)] {
            let result = client
                .start_controlled_child(
                    &cx,
                    name,
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await;
            assert!(matches!(result, Err(DynamicControlError::Child(error))
                if matches!((duplicate, error.as_ref()),
                    (true, DynamicSupervisorError::DuplicateName)
                        | (false, DynamicSupervisorError::Capacity))));
            assert_eq!(client.outstanding_requests(), 0);
        }
        let cancelled = Cx::for_testing();
        cancelled.set_cancel_requested(true);
        assert!(matches!(
            client
                .start_controlled_child(
                    &cancelled,
                    "cancelled",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicControlError::Cancelled(_))
        ));
        assert_eq!(refused.started.load(Ordering::SeqCst), 0);
        assert_eq!(refused.retired.load(Ordering::SeqCst), 0);
        assert_eq!(refused.dropped.load(Ordering::SeqCst), 4);
        assert_eq!(client.children()[0].id, id);
        stopped(client.terminate_child(&cx, &id).await.unwrap());
        report(service.shutdown().await);
        assert!(matches!(
            client
                .start_controlled_child(
                    &cx,
                    "closed",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicControlError::Closed)
        ));
        assert_eq!(refused.dropped.load(Ordering::SeqCst), 5);
        assert_eq!(client.outstanding_requests(), 0);
    });
}

#[test]
fn unpolled_controlled_service_admission_guards_every_independent_capture() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<()>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        client.ready(&cx).await.unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let pending = client.start_controlled_child(
            &cx,
            "tree",
            panicking_tree_for_dequeue(&client, &started, &dropped),
            NonZeroUsize::new(1).unwrap(),
        );
        assert_eq!(client.outstanding_requests(), 0);
        let failure = catch_unwind(AssertUnwindSafe(|| drop(pending)))
            .expect_err("all captures retire before the first panic resumes");
        assert_eq!(
            failure.downcast_ref::<String>().map(String::as_str),
            Some("queued factory legacy-first")
        );
        assert_eq!(started.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 4);
        assert_eq!(client.outstanding_requests(), 0);
        assert!(client.shared.mailbox.lock().queue.is_empty());
        assert!(client.children().is_empty());
        report(service.shutdown().await);
    });
}

#[test]
fn old_service_control_cannot_activate_a_reused_dynamic_name() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        let old_counts = ControlledCounts::default();
        let (old, old_control) = client
            .start_controlled_child(
                &cx,
                "service",
                deferred_tree(&["worker"], &old_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let generation = old_control.activate(&cx, "worker").await.unwrap();
        eventually(|| old_counts.entered.load(Ordering::SeqCst) == 1).await;
        stopped(client.terminate_child(&cx, &old).await.unwrap());
        assert_eq!(old_counts.stopped.load(Ordering::SeqCst), 1);
        let new_counts = ControlledCounts::default();
        let (new, new_control) = client
            .clone()
            .start_controlled_child(
                &cx,
                "service",
                deferred_tree(&["worker"], &new_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new.name(), old.name());
        assert_ne!(new.region_id(), old.region_id());
        assert!(new.generation() > old.generation());
        assert!(matches!(
            client.request_stop(&old),
            Err(DynamicControlError::StaleChild)
        ));
        assert!(matches!(
            old_control.activate(&cx, "worker").await,
            Err(ManagedActivationError::Closed)
        ));
        assert!(matches!(
            old_control.restart_child(&cx, "worker", generation).await,
            Err(ManagedChildControlError::Closed)
        ));
        assert_eq!(
            new_control.which_children(&cx).await.unwrap()[0].state,
            ManagedChildState::Dormant
        );
        assert_eq!(new_counts.started.load(Ordering::SeqCst), 0);
        new_control.activate(&cx, "worker").await.unwrap();
        eventually(|| new_counts.entered.load(Ordering::SeqCst) == 1).await;
        stopped(client.terminate_child(&cx, &new).await.unwrap());
        assert_eq!(new_counts.started.load(Ordering::SeqCst), 1);
        assert_eq!(new_counts.stopped.load(Ordering::SeqCst), 1);
        report(service.shutdown().await);
    });
}
