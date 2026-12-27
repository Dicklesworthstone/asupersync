#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;

#[test]
fn test_integration_creation() {
    let config = CancellationTracerConfig::default();
    let integration = CancellationTracerIntegration::new(config);

    let stats = integration.tracer().stats();
    assert_eq!(stats.traces_collected, 0);
}

#[test]
fn test_task_cancel_flow() {
    let config = CancellationTracerConfig::default();
    let integration = CancellationTracerIntegration::new(config);

    let task_id = TaskId::new_for_test(1, 0);
    let cancel_reason = CancelReason::user("test");
    let cancel_kind = CancelKind::User;

    // Initiate cancellation
    integration.on_task_cancel_initiated(task_id, &cancel_reason, cancel_kind, None);

    // Task should be tracked
    let active_traces = integration.active_task_traces();
    assert!(active_traces.contains_key(&task_id));

    // Acknowledge cancellation
    integration.on_task_cancel_acknowledged(task_id, &cancel_reason, cancel_kind);

    // Enter finalizing
    integration.on_task_finalizing(task_id, &cancel_reason, cancel_kind);

    // Complete cancellation
    integration.on_task_cancel_completed(task_id);

    // Task should no longer be tracked
    let active_traces = integration.active_task_traces();
    assert!(!active_traces.contains_key(&task_id));

    // Should have recorded a complete trace
    let stats = integration.tracer().stats();
    assert_eq!(stats.traces_collected, 1);
    assert!(stats.steps_recorded >= 3); // At least 3 steps recorded
}

#[test]
fn a_repeated_request_stays_in_the_first_trace_and_the_last_owner_ends_it() {
    let integration = CancellationTracerIntegration::new(CancellationTracerConfig::default());
    let reason = CancelReason::user("test");
    let parent = TaskId::new_for_test(1, 0);
    let child = TaskId::new_for_test(2, 0);
    integration.on_task_cancel_initiated(parent, &reason, CancelKind::User, None);
    integration.on_task_cancel_initiated(child, &reason, CancelKind::User, Some(parent));
    // Both are asked again, for a stronger reason.
    let stronger = CancelReason::shutdown();
    integration.on_task_cancel_initiated(parent, &stronger, CancelKind::Shutdown, None);
    integration.on_task_cancel_initiated(child, &stronger, CancelKind::Shutdown, Some(parent));
    assert_eq!(integration.tracer().stats().traces_collected, 1);
    integration.on_task_cancel_completed(parent);
    assert_eq!(integration.tracer().in_progress_traces().len(), 1);
    integration.on_task_cancel_completed(child);
    assert_eq!(integration.tracer().in_progress_traces(), []);

    let region = RegionId::new_for_test(1, 0);
    integration.on_region_cancel_initiated(region, &reason, CancelKind::User, None);
    integration.on_region_cancel_initiated(region, &stronger, CancelKind::Shutdown, None);
    assert_eq!(integration.tracer().stats().traces_collected, 2);
    integration.on_region_closed(region);
    assert_eq!(integration.tracer().in_progress_traces(), []);
}

#[test]
fn a_cleanup_completes_the_silent_traces_that_nobody_owns() {
    let reason = CancelReason::user("test");
    let task = TaskId::new_for_test(1, 0);
    let region = RegionId::new_for_test(1, 0);
    // With each limit: a trace of a task, one of a region, and one that belongs to neither.
    let after_cleanup = |stuck_cancellation_timeout_ms| {
        let integration = CancellationTracerIntegration::new(CancellationTracerConfig {
            stuck_cancellation_timeout_ms,
            ..CancellationTracerConfig::default()
        });
        integration.on_task_cancel_initiated(task, &reason, CancelKind::User, None);
        integration.on_region_cancel_initiated(region, &reason, CancelKind::User, None);
        let orphan = integration.tracer().start_trace(
            "orphan".to_string(),
            EntityType::Task,
            &reason,
            CancelKind::User,
        );
        integration.cleanup_orphaned_traces();
        let mut held = integration.tracer().in_progress_traces();
        held.sort_unstable();
        let owned = [
            integration.active_task_traces()[&task],
            integration.active_region_traces()[&region],
        ];
        let completed = integration.tracer().completed_traces();
        let completed: Vec<_> = completed.iter().map(|trace| trace.trace_id).collect();
        (held, completed, owned, orphan)
    };

    let (held, completed, owned, orphan) = after_cleanup(0);
    assert_eq!(held, owned);
    assert_eq!(completed, [orphan]);

    let (held, completed, owned, orphan) = after_cleanup(3_600_000);
    assert_eq!(held, [owned[0], owned[1], orphan], "silent for too short");
    assert_eq!(completed, []);
}

#[test]
fn test_region_cancel_flow() {
    let config = CancellationTracerConfig::default();
    let integration = CancellationTracerIntegration::new(config);

    let region_id = RegionId::new_for_test(1, 0);
    let cancel_reason = CancelReason::user("region test");
    let cancel_kind = CancelKind::User;

    // Initiate region cancellation
    integration.on_region_cancel_initiated(region_id, &cancel_reason, cancel_kind, None);

    // Region should be tracked
    let active_traces = integration.active_region_traces();
    assert!(active_traces.contains_key(&region_id));

    // Transition through states
    integration.on_region_state_transition(
        region_id,
        RegionState::Open,
        RegionState::Closing,
        Some(&cancel_reason),
        Some(cancel_kind),
    );

    integration.on_region_state_transition(
        region_id,
        RegionState::Closing,
        RegionState::Draining,
        Some(&cancel_reason),
        Some(cancel_kind),
    );

    integration.on_region_state_transition(
        region_id,
        RegionState::Draining,
        RegionState::Finalizing,
        Some(&cancel_reason),
        Some(cancel_kind),
    );

    // Close region
    integration.on_region_closed(region_id);

    // Region should no longer be tracked
    let active_traces = integration.active_region_traces();
    assert!(!active_traces.contains_key(&region_id));

    // Should have recorded a complete trace
    let stats = integration.tracer().stats();
    assert_eq!(stats.traces_collected, 1);
    assert!(stats.steps_recorded >= 3);
}
