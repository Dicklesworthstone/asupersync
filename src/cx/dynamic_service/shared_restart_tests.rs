use super::controlled_admission_tests::{ControlledCounts, deferred_tree};
use super::*;
use crate::cx::SharedRestartConfig;
use crate::supervision::{
    BudgetRefusal, ManagedChildControlError, ManagedSnapshotError, ManagedSupervisorError,
};

#[test]
#[allow(clippy::too_many_lines)]
fn shared_restart_limit_spans_client_trees_and_preserves_completion_retrieval() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service_with_shared_restarts::<&'static str>(
                DynamicServiceConfig::new(4, 4),
                SharedRestartConfig::new(1, Duration::from_secs(60)),
            )
            .unwrap();
        let first_client = service.client();
        let second_client = first_client.clone();
        first_client.ready(&cx).await.unwrap();
        let first_counts = ControlledCounts::default();
        let second_counts = ControlledCounts::default();
        let idle_counts = ControlledCounts::default();
        let (first_id, first) = first_client
            .start_controlled_child(
                &cx,
                "first",
                deferred_tree(&["worker"], &first_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let (second_id, second) = second_client
            .start_controlled_child(
                &cx,
                "second",
                deferred_tree(&["worker"], &second_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let (idle_id, idle) = first_client
            .start_controlled_child(
                &cx,
                "idle",
                deferred_tree(&["worker"], &idle_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        // A retained control and dormant factory must not keep an idle tree
        // alive when another tree exhausts the shared restart window.
        assert_eq!(idle.which_children(&cx).await.unwrap().len(), 1);
        assert_eq!(idle_counts.started.load(Ordering::SeqCst), 0);
        let original_first = first.activate(&cx, "worker").await.unwrap();
        let original_second = second.activate(&cx, "worker").await.unwrap();
        eventually(|| {
            first_counts.entered.load(Ordering::SeqCst) == 1
                && second_counts.entered.load(Ordering::SeqCst) == 1
        })
        .await;
        let replacement = first
            .restart_child(&cx, "worker", original_first)
            .await
            .unwrap();
        assert!(replacement.number > original_first.number);
        eventually(|| first_counts.entered.load(Ordering::SeqCst) == 2).await;

        // Each tree permits three local restarts. The second tree's first
        // restart can therefore be refused only by the service's shared window.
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
        eventually(|| {
            first_counts.stopped.load(Ordering::SeqCst) == 2
                && second_counts.stopped.load(Ordering::SeqCst) == 1
                && first_client
                    .children()
                    .iter()
                    .all(|child| child.state == DynamicServiceChildState::Completed)
        })
        .await;
        assert!(
            cx.checkpoint().is_ok(),
            "refusal stays inside the dynamic root"
        );
        assert!(
            !first_client.is_closed(),
            "the service still owns retrievable completion receipts"
        );
        assert_eq!(first_client.children().len(), 3);

        let refused = ControlledCounts::default();
        assert!(matches!(
            first_client
                .start_controlled_child(
                    &cx,
                    "later",
                    deferred_tree(&["worker"], &refused),
                    NonZeroUsize::new(1).unwrap(),
                )
                .await,
            Err(DynamicControlError::Child(error))
                if matches!(&*error, DynamicSupervisorError::SharedRestartLimit(_))
        ));
        assert_eq!(refused.started.load(Ordering::SeqCst), 0);
        assert_eq!(refused.retired.load(Ordering::SeqCst), 0);
        assert_eq!(refused.dropped.load(Ordering::SeqCst), 1);

        let first_completion = first_client.wait_child(&cx, &first_id).await.unwrap();
        assert!(first_completion.close.is_ok());
        let first_report = first_completion.supervisor.unwrap();
        assert_eq!(
            (
                first_report.started,
                first_report.joined,
                first_report.restart_batches,
            ),
            (2, 2, 1)
        );
        let second_completion = second_client.wait_child(&cx, &second_id).await.unwrap();
        assert!(second_completion.close.is_ok());
        let second_report = second_completion.supervisor.unwrap();
        assert_eq!(
            (
                second_report.started,
                second_report.joined,
                second_report.restart_batches,
            ),
            (1, 1, 0)
        );
        assert!(matches!(
            second_report.outcome,
            Outcome::Err(ManagedSupervisorError::SharedRestartLimit {
                refusal: BudgetRefusal::WindowExhausted {
                    max_restarts: 1,
                    ..
                },
                ..
            })
        ));
        assert_eq!(first_counts.retired.load(Ordering::SeqCst), 1);
        assert_eq!(second_counts.retired.load(Ordering::SeqCst), 1);
        let idle_completion = first_client.wait_child(&cx, &idle_id).await.unwrap();
        assert!(idle_completion.close.is_ok());
        let idle_report = idle_completion.supervisor.unwrap();
        assert_eq!((idle_report.started, idle_report.joined), (0, 0));
        assert_eq!(idle_counts.started.load(Ordering::SeqCst), 0);
        assert_eq!(idle_counts.entered.load(Ordering::SeqCst), 0);
        assert_eq!(idle_counts.retired.load(Ordering::SeqCst), 1);
        assert_eq!(idle_counts.dropped.load(Ordering::SeqCst), 1);
        assert!(matches!(
            first.which_children(&cx).await,
            Err(ManagedSnapshotError::Closed)
        ));
        assert!(matches!(
            second.which_children(&cx).await,
            Err(ManagedSnapshotError::Closed)
        ));
        assert!(matches!(
            idle.which_children(&cx).await,
            Err(ManagedSnapshotError::Closed)
        ));
        eventually(|| {
            first_client.children().is_empty() && first_client.outstanding_requests() == 0
        })
        .await;
        report(service.shutdown().await);
        assert!(first_client.is_closed());
        assert!(cx.checkpoint().is_ok());
    });
}

#[test]
fn shared_restart_history_survives_reaping_and_same_name_readmission() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service_with_shared_restarts::<&'static str>(
                DynamicServiceConfig::new(1, 2),
                SharedRestartConfig::new(1, Duration::from_secs(60)),
            )
            .unwrap();
        let client = service.client();
        client.ready(&cx).await.unwrap();
        let old_counts = ControlledCounts::default();
        let (old_id, old_control) = client
            .start_controlled_child(
                &cx,
                "service",
                deferred_tree(&["worker"], &old_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        let old_generation = old_control.activate(&cx, "worker").await.unwrap();
        eventually(|| old_counts.entered.load(Ordering::SeqCst) == 1).await;
        old_control
            .restart_child(&cx, "worker", old_generation)
            .await
            .unwrap();
        eventually(|| old_counts.entered.load(Ordering::SeqCst) == 2).await;
        let previous = client.terminate_child(&cx, &old_id).await.unwrap();
        assert!(previous.close.is_ok());
        let previous_report = previous.supervisor.unwrap();
        assert_eq!(
            (
                previous_report.started,
                previous_report.joined,
                previous_report.restart_batches,
            ),
            (2, 2, 1)
        );
        assert_eq!(old_counts.stopped.load(Ordering::SeqCst), 2);
        eventually(|| client.children().is_empty() && client.outstanding_requests() == 0).await;

        // The name and local restart tracker are new, but the root's prior
        // reservation must remain charged for the configured time window.
        let new_counts = ControlledCounts::default();
        let (new_id, new_control) = client
            .start_controlled_child(
                &cx,
                "service",
                deferred_tree(&["worker"], &new_counts),
                NonZeroUsize::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_id.name(), new_id.name());
        assert_ne!(old_id.region_id(), new_id.region_id());
        assert!(new_id.generation() > old_id.generation());
        let generation = new_control.activate(&cx, "worker").await.unwrap();
        eventually(|| new_counts.entered.load(Ordering::SeqCst) == 1).await;
        assert!(matches!(
            new_control.restart_child(&cx, "worker", generation).await,
            Err(ManagedChildControlError::RestartRefused {
                refusal: BudgetRefusal::WindowExhausted {
                    max_restarts: 1,
                    ..
                },
                ..
            })
        ));
        let completion = client.wait_child(&cx, &new_id).await.unwrap();
        assert!(completion.close.is_ok());
        let current_report = completion.supervisor.unwrap();
        assert_eq!(
            (
                current_report.started,
                current_report.joined,
                current_report.restart_batches,
            ),
            (1, 1, 0)
        );
        assert_eq!(new_counts.started.load(Ordering::SeqCst), 1);
        assert_eq!(new_counts.stopped.load(Ordering::SeqCst), 1);
        assert_eq!(old_counts.retired.load(Ordering::SeqCst), 1);
        assert_eq!(new_counts.retired.load(Ordering::SeqCst), 1);
        assert!(matches!(
            old_control.which_children(&cx).await,
            Err(ManagedSnapshotError::Closed)
        ));
        eventually(|| client.children().is_empty() && client.outstanding_requests() == 0).await;
        assert!(cx.checkpoint().is_ok());
        report(service.shutdown().await);
    });
}

#[test]
fn shared_restart_service_preserves_configuration_and_runtime_refusals() {
    let cx = Cx::for_testing();
    let restarts = SharedRestartConfig::new(1, Duration::from_secs(60));
    assert!(matches!(
        cx.spawn_dynamic_supervisor_service_with_shared_restarts::<()>(
            DynamicServiceConfig::new(2, 0),
            restarts.clone(),
        ),
        Err(DynamicControlError::Configuration)
    ));
    assert!(matches!(
        cx.spawn_dynamic_supervisor_service_with_shared_restarts::<()>(
            DynamicServiceConfig::new(2, 1),
            restarts,
        ),
        Err(DynamicControlError::Spawn(_))
    ));
}
