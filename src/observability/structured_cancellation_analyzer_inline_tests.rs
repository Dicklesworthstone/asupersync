#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::types::{CancelKind, CancelReason};

#[test]
fn test_analyzer_creation() {
    let config = StructuredCancellationConfig::default();
    let analyzer = StructuredCancellationAnalyzer::new(config);

    let stats = analyzer.get_real_time_stats();
    assert_eq!(stats.active_traces, 0);
}

#[test]
fn test_trace_lifecycle_integration() {
    let analyzer = StructuredCancellationAnalyzer::default();

    let trace_id = analyzer.start_trace(
        "test-task".to_string(),
        crate::observability::EntityType::Task,
        &CancelReason::user("test"),
        CancelKind::User,
    );

    analyzer.record_step(
        trace_id,
        "child-region".to_string(),
        crate::observability::EntityType::Region,
        &CancelReason::user("propagation"),
        CancelKind::User,
        "Closing".to_string(),
        Some("test-task".to_string()),
        true,
    );

    analyzer.complete_trace(trace_id);

    let stats = analyzer.get_tracer_stats();
    assert_eq!(stats.traces_collected, 1);

    let dashboard = analyzer.get_dashboard();
    assert_eq!(dashboard.completed_traces_period, 1);
}

#[test]
fn test_lab_runtime_integration() {
    let config = StructuredCancellationConfig::default();
    let lab_integration = LabRuntimeIntegration::new(config);

    let analysis = lab_integration.run_scenario(|analyzer| {
        let trace_id = analyzer.start_trace(
            "scenario-task".to_string(),
            crate::observability::EntityType::Task,
            &CancelReason::user("scenario"),
            CancelKind::User,
        );
        analyzer.complete_trace(trace_id);
    });

    assert_eq!(analysis.traces_analyzed, 1);
}

#[test]
fn clear_old_alerts_tolerates_oversized_window() {
    let analyzer = StructuredCancellationAnalyzer::default();

    analyzer.clear_old_alerts(Duration::MAX);

    assert_eq!(
        saturating_system_time_sub(std::time::SystemTime::UNIX_EPOCH, Duration::MAX),
        std::time::SystemTime::UNIX_EPOCH
    );
}

#[test]
fn the_cleanup_drops_what_the_alert_says_and_what_has_expired() {
    use crate::cx::Cx;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};

    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(1_000)));
    let cx: Cx = Cx::new_with_drivers(
        RegionId::new_for_test(1, 0),
        TaskId::new_for_test(1, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock))),
        None,
    );
    let _current = Cx::set_current(Some(cx));
    let start = |analyzer: &StructuredCancellationAnalyzer| {
        analyzer.start_trace(
            "task".to_string(),
            crate::observability::EntityType::Task,
            &CancelReason::user("test"),
            CancelKind::User,
        )
    };

    // Every profile has room for the traces that it promises to keep.
    for profile in [
        TraceStorageProfile::Default,
        TraceStorageProfile::LargeMemory256G,
    ] {
        let config = StructuredCancellationConfig::for_trace_storage_profile(profile);
        let budget = profile.budget();
        let promised = budget.cancellation_trace_slots * budget.assumed_cancellation_trace_bytes;
        assert!(promised * 100 < config.max_memory_usage_mb * 1024 * 1024 * 80);
    }

    // 500 traces of 2 KiB each take 98 percent of the megabyte that this analyzer may use.
    let analyzer = StructuredCancellationAnalyzer::new(StructuredCancellationConfig {
        max_memory_usage_mb: 1,
        ..StructuredCancellationConfig::default()
    });
    for _ in 0..499 {
        analyzer.complete_trace(start(&analyzer));
    }
    let last = start(&analyzer);
    assert_eq!(analyzer.get_real_time_stats().active_traces, 1);
    clock.advance(301_000_000_000);
    analyzer.complete_trace(last);
    let kept = analyzer.tracer.completed_traces();
    assert_eq!(kept.len(), 409, "80 percent of a megabyte");
    assert_eq!(kept.last().map(|trace| trace.trace_id), Some(last));
    let alerts = analyzer.get_recent_alerts(10);
    let messages: Vec<_> = alerts.iter().map(|alert| alert.message.as_str()).collect();
    assert_eq!(
        messages,
        ["High memory usage detected - dropped the 91 oldest completed traces"]
    );
    let stats = analyzer.get_real_time_stats();
    assert_eq!(stats.active_traces, 0);
    assert!((79.0..=80.0).contains(&stats.memory_usage_percentage));

    // With memory to spare, a trace goes once it is older than the retention time, without an alert.
    let analyzer = StructuredCancellationAnalyzer::default();
    analyzer.complete_trace(start(&analyzer));
    clock.advance(1_800_000_000_000);
    let younger = start(&analyzer);
    analyzer.complete_trace(younger);
    assert_eq!(analyzer.tracer.completed_traces().len(), 2);
    clock.advance(1_801_000_000_000);
    let newest = start(&analyzer);
    analyzer.complete_trace(newest);
    let kept = analyzer.tracer.completed_traces();
    let kept: Vec<_> = kept.iter().map(|trace| trace.trace_id).collect();
    assert_eq!(kept, [younger, newest]);
    assert!(analyzer.get_recent_alerts(10).is_empty());
}
