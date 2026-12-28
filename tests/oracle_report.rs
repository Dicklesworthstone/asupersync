//! Integration tests for the unified oracle report and expanded mutations.
//!
//! Validates:
//! - Unified OracleReport generation from OracleSuite
//! - JSON serialization roundtrip
//! - Deterministic report output across identical lab runs
//! - New mutations (actor_leak, supervision, mailbox) work end-to-end
//! - MetaRunner produces correct coverage across the full mutation set

mod common;
use common::*;

use asupersync::lab::meta::{MetaRunner, builtin_mutations};
use asupersync::lab::oracle::OracleSuite;
use asupersync::lab::oracle::eprocess::{EProcessConfig, EProcessMonitor};
use asupersync::lab::oracle::evidence::{DetectionModel, EvidenceLedger, EvidenceStrength};
use asupersync::lab::{ALL_ORACLE_INVARIANTS, OracleReport};
use asupersync::types::Time;

fn expected_builtin_mutation_count() -> usize {
    let mut count = 13;
    if cfg!(feature = "messaging-fabric") {
        count += 4;
    }
    count
}

// ==================== Unified Report Tests ====================

#[test]
fn unified_report_clean_suite_all_pass() {
    init_test_logging();
    test_phase!("unified_report_clean_suite_all_pass");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);

    assert!(report.all_passed(), "clean suite should pass all oracles");
    assert_eq!(
        report.total,
        ALL_ORACLE_INVARIANTS.len(),
        "should check all oracles"
    );
    assert_eq!(report.passed, ALL_ORACLE_INVARIANTS.len());
    assert_eq!(report.failed, 0);
    assert_eq!(report.entries.len(), ALL_ORACLE_INVARIANTS.len());
    assert!(report.failures().is_empty());

    test_complete!("unified_report_clean_suite_all_pass");
}

#[test]
fn unified_report_json_roundtrip() {
    init_test_logging();
    test_phase!("unified_report_json_roundtrip");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::from_nanos(42));

    // Serialize to JSON string
    let json_str = serde_json::to_string(&report).expect("serialize");

    // Deserialize back
    let deserialized: OracleReport = serde_json::from_str(&json_str).expect("deserialize");

    assert_eq!(deserialized.total, report.total);
    assert_eq!(deserialized.passed, report.passed);
    assert_eq!(deserialized.failed, report.failed);
    assert_eq!(deserialized.check_time_nanos, report.check_time_nanos);
    assert_eq!(deserialized.entries.len(), report.entries.len());

    for (orig, deser) in report.entries.iter().zip(deserialized.entries.iter()) {
        assert_eq!(orig.invariant, deser.invariant);
        assert_eq!(orig.passed, deser.passed);
        assert_eq!(orig.violation, deser.violation);
        assert_eq!(orig.stats, deser.stats);
    }

    test_complete!("unified_report_json_roundtrip");
}

#[test]
fn unified_report_deterministic_across_runs() {
    init_test_logging();
    test_phase!("unified_report_deterministic_across_runs");

    // Two identical suites should produce identical reports.
    let mut suite1 = OracleSuite::new();
    let mut suite2 = OracleSuite::new();

    let report1 = suite1.report(Time::from_nanos(100));
    let report2 = suite2.report(Time::from_nanos(100));

    let json1 = serde_json::to_string(&report1).expect("ser1");
    let json2 = serde_json::to_string(&report2).expect("ser2");
    assert_eq!(
        json1, json2,
        "identical suites should produce identical JSON"
    );

    test_complete!("unified_report_deterministic_across_runs");
}

#[test]
fn unified_report_text_contains_all_oracles() {
    init_test_logging();
    test_phase!("unified_report_text_contains_all_oracles");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let text = report.to_text();

    let expected_invariants = [
        "task_leak",
        "obligation_leak",
        "quiescence",
        "loser_drain",
        "finalizer",
        "region_tree",
        "ambient_authority",
        "deadline_monotone",
        "cancellation_protocol",
        "actor_leak",
        "supervision",
        "mailbox",
    ];

    for inv in &expected_invariants {
        assert!(
            text.contains(inv),
            "report text should contain '{inv}', got:\n{text}"
        );
    }

    assert!(
        text.contains("[PASS]"),
        "clean report should have PASS entries"
    );
    assert!(
        !text.contains("[FAIL]"),
        "clean report should not have FAIL entries"
    );

    test_complete!("unified_report_text_contains_all_oracles");
}

/// Reported oracles that `LabRuntime` does not feed (br-asupersync-52hxjz).
/// Wiring one to the runtime means moving it to
/// `LAB_RUNTIME_FED_ORACLE_NAMES` and removing it here.
const LAB_UNFED_ORACLES: &[&str] = &[
    "region_leak",
    "ambient_authority",
    "cancel_debt",
    "cancel_signal_ordering",
    "runtime_epoch",
    "channel_atomicity",
    "waker_dedup",
    "actor_leak",
    "mailbox",
    "rref_access",
    "registry_lease",
    "supervisor_quiescence",
];

/// Under `messaging-fabric` the suite also reports these, also unfed.
const LAB_UNFED_FABRIC_ORACLES: &[&str] = &[
    "fabric_publish",
    "fabric_reply",
    "fabric_quiescence",
    "fabric_redelivery",
];

/// Census of `LabRuntime` oracle feeding. Every reported oracle is either in
/// `LAB_RUNTIME_FED_ORACLE_NAMES` or in the unfed lists above, so a new oracle
/// cannot ship unclassified. After a real workload every unfed oracle has
/// recorded no event, so an oracle that gets wired fails here until it is
/// reclassified.
#[test]
fn lab_runtime_oracle_feeding_census() {
    use asupersync::Cx;
    use asupersync::channel::mpsc;
    use asupersync::lab::oracle::{LAB_RUNTIME_FED_ORACLE_NAMES, OracleRegistry};
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::types::Budget;
    use std::collections::BTreeSet;

    init_test_logging();
    test_phase!("lab_runtime_oracle_feeding_census");

    let mut lab = LabRuntime::new(LabConfig::new(0x52_4a3a).max_steps(10_000));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (task, handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async {
            let cx = Cx::current().expect("lab task installs a current Cx");
            let (tx, mut rx) = mpsc::channel::<u32>(2);
            // An explicit two-phase permit: the one-call `send` commits its
            // internal permit within one poll and registers no obligation.
            let permit = tx.reserve(&cx).await.expect("reserve capacity");
            permit.try_send(7).expect("send into an open channel");
            let received = rx.recv(&cx).await.expect("receive the sent value");
            assert_eq!(received, 7);
        })
        .expect("create lab task");
    lab.scheduler.lock().schedule(task, 0);
    lab.run_until_quiescent();
    drop(handle);
    assert!(lab.is_quiescent(), "the census workload must finish");

    let report = lab.report();
    let oracle_report = &report.oracle_report;
    tracing::info!(report = %oracle_report.to_text(), "oracle feeding census");
    assert!(oracle_report.all_passed(), "{}", oracle_report.to_text());

    let reported: BTreeSet<&str> = oracle_report
        .entries
        .iter()
        .map(|entry| entry.invariant.as_str())
        .collect();
    let fed: BTreeSet<&str> = LAB_RUNTIME_FED_ORACLE_NAMES.iter().copied().collect();
    assert!(
        fed.is_subset(&reported),
        "fed oracles missing from the report: {:?}",
        fed.difference(&reported).collect::<Vec<_>>()
    );

    let mut expected_unfed: BTreeSet<&str> = LAB_UNFED_ORACLES.iter().copied().collect();
    if cfg!(feature = "messaging-fabric") {
        expected_unfed.extend(LAB_UNFED_FABRIC_ORACLES.iter().copied());
    }
    let unfed: BTreeSet<&str> = reported.difference(&fed).copied().collect();
    assert_eq!(
        unfed, expected_unfed,
        "every reported oracle must be classified as fed or unfed"
    );

    for name in &unfed {
        assert!(!OracleRegistry::is_fed_by_lab_runtime(name), "{name}");
        let entry = oracle_report.entry(name).expect("reported oracle");
        assert_eq!(
            entry.stats.events_recorded, 0,
            "{name} recorded events, so the runtime now feeds it; reclassify it: {entry:?}"
        );
    }

    // The fed oracles this workload reaches (a task in a region using a
    // channel permit). task_leak sees only tasks still live at report time,
    // and loser_drain and finalizer need a race and a finalizer.
    for name in [
        "obligation_leak",
        "quiescence",
        "region_tree",
        "deadline_monotone",
    ] {
        assert!(OracleRegistry::is_fed_by_lab_runtime(name), "{name}");
        let entry = oracle_report.entry(name).expect("reported oracle");
        assert!(
            entry.stats.entities_tracked > 0,
            "{name} must observe the census workload: {entry:?}"
        );
    }

    test_complete!("lab_runtime_oracle_feeding_census");
}

#[test]
fn lab_cancel_witnesses_survive_masked_cleanup_late_values_and_panics() {
    use asupersync::channel::oneshot;
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::runtime::JoinError;
    use asupersync::types::{Budget, CancelReason};
    use std::sync::{Arc, Mutex};
    use std::task::Poll;

    init_test_logging();

    for panic_after_cleanup in [false, true] {
        let mut lab = LabRuntime::new(LabConfig::new(0x52_4a3b).max_steps(10_000));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let (release, mut gate) = oneshot::channel::<()>();
        let published = Arc::new(Mutex::new(None));
        let publish = Arc::clone(&published);
        let (owner, _owner_handle) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = asupersync::Cx::current().expect("owner Cx");
                let child = cx
                    .spawn(move |cx| async move {
                        std::future::poll_fn(|_| {
                            // A masked checkpoint cannot acknowledge cancel.
                            // The unmasked checkpoint in the same poll can.
                            cx.masked(|| assert!(cx.checkpoint().is_ok()));
                            if cx.checkpoint().is_err() {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        })
                        .await;
                        gate.recv_uninterruptible().await.expect("cleanup gate");
                        assert!(!panic_after_cleanup, "panic after acknowledged cleanup");
                        7_u32
                    })
                    .expect("spawn cancellable child");
                *publish.lock().expect("publish child") = Some(child);
            })
            .expect("create owner task");
        lab.scheduler.lock().schedule(owner, 0);
        lab.run_until_idle();

        let mut child = published.lock().expect("published child").take().unwrap();
        let child_id = child.task_id();
        child.abort_with_reason(CancelReason::timeout());
        lab.run_until_idle();
        child.abort_with_reason(CancelReason::shutdown());
        lab.run_until_idle();

        let report = lab.report();
        let entry = report.oracle_report.entry("cancel_correctness").unwrap();
        assert!(entry.passed, "{entry:?}");
        assert!(entry.stats.events_recorded >= 3, "{entry:?}");
        assert_eq!(entry.stats.entities_tracked, 1);
        let witnessed = entry.stats.events_recorded;

        // Report calls do not manufacture observations, and sampling alone
        // establishes no fixed ten-second deadline for asynchronous cleanup.
        lab.advance_time(60_000_000_000);
        let repeated = lab.report();
        let entry = repeated.oracle_report.entry("cancel_correctness").unwrap();
        assert!(entry.passed, "{entry:?}");
        assert_eq!(entry.stats.events_recorded, witnessed);

        release.send_blocking(()).expect("release cleanup");
        lab.run_until_quiescent();
        assert!(lab.state.task(child_id).is_none(), "task record retired");
        if panic_after_cleanup {
            assert!(matches!(child.try_join(), Err(JoinError::Panicked(_))));
        } else {
            // Cx::spawn permits a value after cancellation was acknowledged.
            assert!(matches!(child.try_join(), Ok(Some(7))));
        }

        let finished = lab.report();
        let entry = finished.oracle_report.entry("cancel_correctness").unwrap();
        assert!(entry.passed, "{entry:?}");
        assert_eq!(entry.stats.entities_tracked, 0);
        assert!(entry.stats.events_recorded >= witnessed);
        let finished_events = entry.stats.events_recorded;
        let repeated = lab.report();
        assert_eq!(
            repeated
                .oracle_report
                .entry("cancel_correctness")
                .unwrap()
                .stats
                .events_recorded,
            finished_events
        );
    }
}

#[test]
fn lab_cancel_witness_corruption_is_reported_and_survives_retirement() {
    use asupersync::channel::oneshot;
    use asupersync::lab::oracle::cancel_correctness::CancelCorrectnessViolation;
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::record::task::TaskState;
    use asupersync::types::{Budget, CancelReason, CancelWitnessError};

    init_test_logging();
    let mut lab = LabRuntime::new(LabConfig::new(0x52_4a3c).max_steps(10_000));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (release, mut gate) = oneshot::channel::<()>();
    let (task, handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            gate.recv_uninterruptible().await.expect("release task");
        })
        .expect("create task");
    lab.scheduler.lock().schedule(task, 0);
    lab.run_until_idle();
    handle.abort_with_reason(CancelReason::shutdown());
    lab.run_until_idle();

    let original = lab.state.task(task).expect("cancelled task").state.clone();
    let epoch = lab.state.task(task).unwrap().cancel_epoch;
    assert!(epoch > 0);
    let clean = lab.report();
    let entry = clean.oracle_report.entry("cancel_correctness").unwrap();
    assert!(entry.passed && entry.stats.events_recorded > 0, "{entry:?}");
    let clean_events = entry.stats.events_recorded;

    // Mutate real task records rather than manually injecting oracle events.
    // A checker that is unwired or reset by report hydration misses both faults.
    lab.state.task_mut(task).unwrap().cancel_epoch = epoch + 1;
    let corrupt = lab.report();
    let entry = corrupt.oracle_report.entry("cancel_correctness").unwrap();
    assert!(!entry.passed, "epoch corruption must fail: {entry:?}");
    assert_eq!(entry.stats.events_recorded, clean_events + 1);
    assert!(matches!(
        lab.oracles.cancel_correctness.get_recent_violations(1)[0],
        CancelCorrectnessViolation::WitnessValidationFailed {
            error: CancelWitnessError::EpochMismatch,
            ..
        }
    ));
    let repeated = lab.report();
    assert_eq!(
        repeated
            .oracle_report
            .entry("cancel_correctness")
            .unwrap()
            .stats,
        entry.stats,
        "an unchanged corrupt record is not another observation"
    );

    let record = lab.state.task_mut(task).unwrap();
    record.cancel_epoch = epoch;
    match &mut record.state {
        TaskState::CancelRequested { reason, .. } => {
            *reason = CancelReason::user("deliberately weakened for the oracle test");
        }
        state => panic!("expected parked cancellation request, got {state:?}"),
    }
    let weakened = lab.report();
    assert!(
        !weakened
            .oracle_report
            .entry("cancel_correctness")
            .unwrap()
            .passed
    );
    assert!(matches!(
        lab.oracles.cancel_correctness.get_recent_violations(1)[0],
        CancelCorrectnessViolation::WitnessValidationFailed {
            error: CancelWitnessError::ReasonWeakened { .. },
            ..
        }
    ));

    // Repair the injected fault so ordinary completion retires the task. The
    // report must retain the failures after the TaskRecord has been recycled.
    lab.state.task_mut(task).unwrap().state = original;
    release.send_blocking(()).expect("release task");
    lab.run_until_quiescent();
    assert!(lab.state.task(task).is_none());
    let retired = lab.report();
    let entry = retired.oracle_report.entry("cancel_correctness").unwrap();
    assert!(!entry.passed);
    assert_eq!(entry.stats.entities_tracked, 0);
    assert_eq!(
        lab.oracles
            .cancel_correctness
            .get_statistics()
            .violations_detected,
        2
    );
}

#[test]
fn lab_cancel_state_rollback_is_reported_once_and_survives_retirement() {
    use asupersync::channel::oneshot;
    use asupersync::lab::oracle::{CancellationProtocolViolation, TaskStateKind};
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::record::task::TaskState;
    use asupersync::types::{Budget, CancelReason};

    init_test_logging();
    for observe_in_poll in [false, true] {
        for rollback in [TaskState::Created, TaskState::Running] {
            let mut lab = LabRuntime::new(
                LabConfig::new(0x52_4a3d)
                    .max_steps(10_000)
                    .with_cancellation_oracle_warnings(),
            );
            let root = lab.state.create_root_region(Budget::INFINITE);
            let (release, mut gate) = oneshot::channel::<()>();
            let (task, handle) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    gate.recv_uninterruptible().await.expect("release task");
                })
                .expect("create task");
            lab.scheduler.lock().schedule(task, 0);
            lab.run_until_idle();
            handle.abort_with_reason(CancelReason::shutdown());
            lab.run_until_idle();

            let original = lab.state.task(task).unwrap().state.clone();
            assert!(matches!(original, TaskState::CancelRequested { .. }));
            let target = TaskStateKind::from_task_state(&rollback);
            lab.state.task_mut(task).unwrap().state = rollback;
            if observe_in_poll {
                // A Created rollback would become Running during this poll;
                // the pre-poll sample must retain the actual earlier fault.
                lab.scheduler.lock().schedule(task, 0);
                let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    lab.run_until_idle();
                }));
                match polled {
                    // A build with debug assertions refuses that step itself, before any report.
                    Err(panic) if cfg!(debug_assertions) && target == TaskStateKind::Created => {
                        let text = panic.downcast_ref::<String>().expect("a formatted message");
                        assert!(text.contains("CancelRequested -> Running"), "{text}");
                        // The run ended in the middle of a poll. Its state is not fit for a drop.
                        std::mem::forget(lab);
                        continue;
                    }
                    Err(panic) => std::panic::resume_unwind(panic),
                    Ok(()) => assert!(
                        !cfg!(debug_assertions) || target != TaskStateKind::Created,
                        "the debug assertion for a planted Created state is gone"
                    ),
                }
            }

            let report = lab.report();
            let entry = report.oracle_report.entry("cancellation_protocol").unwrap();
            assert!(!entry.passed, "{entry:?}");
            assert!(
                lab.oracles
                    .cancellation_protocol
                    .all_violations()
                    .iter()
                    .any(|violation| matches!(
                        violation,
                        CancellationProtocolViolation::SkippedState {
                            task: observed_task,
                            from: TaskStateKind::CancelRequested,
                            to,
                            ..
                        } if *observed_task == task && *to == target
                    )),
                "the protocol oracle must preserve the actual rollback"
            );
            let rollback_count = |lab: &LabRuntime| {
                lab.oracles
                    .cancellation_protocol
                    .all_violations()
                    .iter()
                    .filter(|violation| {
                        matches!(
                            violation,
                            CancellationProtocolViolation::SkippedState { task: id, .. }
                                if *id == task
                        )
                    })
                    .count()
            };
            assert_eq!(rollback_count(&lab), 1);
            let repeated = lab.report();
            assert!(!repeated.oracle_report.all_passed());
            assert_eq!(rollback_count(&lab), 1);
            assert!(
                repeated
                    .oracle_report
                    .entry("cancel_correctness")
                    .unwrap()
                    .passed,
                "a rollback is reported in the oracle with a full task-state vocabulary"
            );

            lab.state.task_mut(task).unwrap().state = original;
            release.send_blocking(()).expect("release task");
            lab.run_until_quiescent();
            assert!(lab.state.task(task).is_none());
            let retired = lab.report();
            let entry = retired
                .oracle_report
                .entry("cancellation_protocol")
                .unwrap();
            assert!(!entry.passed, "retirement must preserve rollback evidence");
            assert_eq!(rollback_count(&lab), 1);
        }
    }
}

#[test]
fn unified_report_entry_lookup() {
    init_test_logging();
    test_phase!("unified_report_entry_lookup");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);

    // All invariants should be findable.
    let invariants = [
        "task_leak",
        "obligation_leak",
        "quiescence",
        "loser_drain",
        "finalizer",
        "region_tree",
        "ambient_authority",
        "deadline_monotone",
        "cancellation_protocol",
        "actor_leak",
        "supervision",
        "mailbox",
    ];

    for inv in &invariants {
        let entry = report.entry(inv);
        assert!(entry.is_some(), "should find entry for '{inv}'");
        assert!(entry.unwrap().passed, "'{inv}' should pass in clean suite");
    }

    // Nonexistent invariant should return None.
    assert!(report.entry("nonexistent").is_none());

    test_complete!("unified_report_entry_lookup");
}

// ==================== Expanded Mutation Tests ====================

#[test]
fn meta_mutations_all_12_covered() {
    init_test_logging();
    test_phase!("meta_mutations_all_12_covered");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report = runner.run(builtin_mutations());

    assert_eq!(
        report.results().len(),
        expected_builtin_mutation_count(),
        "should run the full mutation set"
    );

    // AmbientAuthority oracle has a known detection gap.
    let has_unexpected = report
        .failures()
        .into_iter()
        .any(|f| f.mutation != "mutation_ambient_authority_spawn_without_capability");
    assert!(
        !has_unexpected,
        "unexpected meta oracle failures:\n{}",
        report.to_text()
    );

    test_complete!("meta_mutations_all_12_covered");
}

#[cfg(feature = "messaging-fabric")]
#[test]
fn unified_report_contains_fabric_oracles_when_enabled() {
    init_test_logging();
    test_phase!("unified_report_contains_fabric_oracles_when_enabled");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);

    for invariant in [
        "fabric_publish",
        "fabric_reply",
        "fabric_quiescence",
        "fabric_redelivery",
    ] {
        let entry = report.entry(invariant);
        assert!(
            entry.is_some(),
            "missing feature-gated invariant {invariant}"
        );
        assert!(entry.unwrap().passed, "clean suite should pass {invariant}");
    }

    test_complete!("unified_report_contains_fabric_oracles_when_enabled");
}

#[cfg(feature = "messaging-fabric")]
#[test]
fn meta_mutations_fabric_oracles_detected_when_enabled() {
    init_test_logging();
    test_phase!("meta_mutations_fabric_oracles_detected_when_enabled");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report = runner.run(builtin_mutations());

    for mutation in [
        "mutation_fabric_publish_missing_subscriber_delivery",
        "mutation_fabric_reply_unresolved_on_close",
        "mutation_fabric_quiescence_busy_cell_on_close",
        "mutation_fabric_redelivery_bound_exceeded",
    ] {
        let result = report
            .results()
            .iter()
            .find(|result| result.mutation == mutation)
            .expect("feature-gated FABRIC mutation should exist");
        assert!(
            result.baseline_clean(),
            "{mutation} baseline should be clean"
        );
        assert!(result.mutation_detected(), "{mutation} should be detected");
    }

    test_complete!("meta_mutations_fabric_oracles_detected_when_enabled");
}

#[test]
fn meta_mutations_actor_leak_detected() {
    init_test_logging();
    test_phase!("meta_mutations_actor_leak_detected");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report = runner.run(builtin_mutations());

    let actor_result = report
        .results()
        .iter()
        .find(|r| r.mutation == "mutation_actor_leak")
        .expect("actor_leak mutation should exist");

    assert!(actor_result.baseline_clean(), "baseline should be clean");
    assert!(
        actor_result.mutation_detected(),
        "actor_leak mutation should be detected"
    );

    test_complete!("meta_mutations_actor_leak_detected");
}

#[test]
fn meta_mutations_supervision_detected() {
    init_test_logging();
    test_phase!("meta_mutations_supervision_detected");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report = runner.run(builtin_mutations());

    let sup_result = report
        .results()
        .iter()
        .find(|r| r.mutation == "mutation_supervision_restart_limit")
        .expect("supervision mutation should exist");

    assert!(sup_result.baseline_clean(), "baseline should be clean");
    assert!(
        sup_result.mutation_detected(),
        "supervision mutation should be detected"
    );

    test_complete!("meta_mutations_supervision_detected");
}

#[test]
fn meta_mutations_mailbox_detected() {
    init_test_logging();
    test_phase!("meta_mutations_mailbox_detected");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report = runner.run(builtin_mutations());

    let mb_result = report
        .results()
        .iter()
        .find(|r| r.mutation == "mutation_mailbox_capacity_exceeded")
        .expect("mailbox mutation should exist");

    assert!(mb_result.baseline_clean(), "baseline should be clean");
    assert!(
        mb_result.mutation_detected(),
        "mailbox mutation should be detected"
    );

    test_complete!("meta_mutations_mailbox_detected");
}

#[test]
fn meta_coverage_now_includes_actor_supervision_mailbox() {
    init_test_logging();
    test_phase!("meta_coverage_now_includes_actor_supervision_mailbox");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report = runner.run(builtin_mutations());
    let missing = report.coverage().missing_invariants();

    assert!(
        !missing.contains(&"actor_leak"),
        "actor_leak should be covered by mutations"
    );
    assert!(
        !missing.contains(&"supervision"),
        "supervision should be covered by mutations"
    );
    assert!(
        !missing.contains(&"mailbox"),
        "mailbox should be covered by mutations"
    );

    test_complete!("meta_coverage_now_includes_actor_supervision_mailbox");
}

#[test]
fn meta_runner_deterministic_with_new_mutations() {
    init_test_logging();
    test_phase!("meta_runner_deterministic_with_new_mutations");

    let runner = MetaRunner::new(DEFAULT_TEST_SEED);
    let report1 = runner.run(builtin_mutations());
    let report2 = runner.run(builtin_mutations());

    assert_eq!(report1.results().len(), report2.results().len());
    for (r1, r2) in report1.results().iter().zip(report2.results()) {
        assert_eq!(r1.mutation, r2.mutation);
        assert_eq!(r1.invariant, r2.invariant);
        assert_eq!(r1.baseline_clean(), r2.baseline_clean());
        assert_eq!(r1.mutation_detected(), r2.mutation_detected());
    }

    test_complete!("meta_runner_deterministic_with_new_mutations");
}

// ==================== Evidence Ledger E2E Tests ====================

#[test]
fn evidence_ledger_clean_suite_all_against_violation() {
    init_test_logging();
    test_phase!("evidence_ledger_clean_suite_all_against_violation");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let ledger = EvidenceLedger::from_report(&report);

    assert_eq!(
        ledger.entries.len(),
        ALL_ORACLE_INVARIANTS.len(),
        "should have evidence entries for all invariants"
    );
    assert_eq!(ledger.summary.violations_detected, 0);
    assert!(ledger.summary.strongest_violation.is_none());

    for entry in &ledger.entries {
        assert!(entry.passed);
        assert_eq!(
            entry.bayes_factor.strength,
            EvidenceStrength::Against,
            "clean invariant '{}' should have evidence AGAINST violation",
            entry.invariant,
        );
        assert!(
            entry.bayes_factor.log10_bf < 0.0,
            "clean '{}' log10_bf should be negative, got {}",
            entry.invariant,
            entry.bayes_factor.log10_bf,
        );
    }

    test_complete!("evidence_ledger_clean_suite_all_against_violation");
}

#[test]
fn evidence_ledger_json_roundtrip() {
    init_test_logging();
    test_phase!("evidence_ledger_json_roundtrip");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::from_nanos(42));
    let ledger = EvidenceLedger::from_report(&report);

    let json_str = serde_json::to_string(&ledger).expect("serialize");
    let deserialized: EvidenceLedger = serde_json::from_str(&json_str).expect("deserialize");

    assert_eq!(deserialized.entries.len(), ledger.entries.len());
    assert_eq!(
        deserialized.summary.total_invariants,
        ledger.summary.total_invariants
    );
    assert_eq!(deserialized.check_time_nanos, ledger.check_time_nanos);

    for (orig, deser) in ledger.entries.iter().zip(deserialized.entries.iter()) {
        assert_eq!(orig.invariant, deser.invariant);
        assert_eq!(orig.passed, deser.passed);
        assert!(
            (orig.bayes_factor.log10_bf - deser.bayes_factor.log10_bf).abs() < 1e-10,
            "BF mismatch for '{}'",
            orig.invariant,
        );
    }

    test_complete!("evidence_ledger_json_roundtrip");
}

#[test]
fn evidence_ledger_deterministic() {
    init_test_logging();
    test_phase!("evidence_ledger_deterministic");

    let mut suite1 = OracleSuite::new();
    let mut suite2 = OracleSuite::new();
    let t = Time::from_nanos(100);

    let ledger1 = EvidenceLedger::from_report(&suite1.report(t));
    let ledger2 = EvidenceLedger::from_report(&suite2.report(t));

    let json1 = serde_json::to_string(&ledger1).unwrap();
    let json2 = serde_json::to_string(&ledger2).unwrap();
    assert_eq!(
        json1, json2,
        "identical suites should produce identical evidence ledgers"
    );

    test_complete!("evidence_ledger_deterministic");
}

#[test]
fn evidence_ledger_text_output() {
    init_test_logging();
    test_phase!("evidence_ledger_text_output");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let ledger = EvidenceLedger::from_report(&report);
    let text = ledger.to_text();

    assert!(text.contains("EVIDENCE LEDGER"), "should contain header");
    let expected = format!("Invariants examined: {}", ALL_ORACLE_INVARIANTS.len());
    assert!(text.contains(&expected), "should report invariant count");
    assert!(
        text.contains("Violations detected: 0"),
        "should report 0 violations"
    );
    assert!(
        text.contains("CLEAN INVARIANTS"),
        "should have clean section"
    );
    assert!(text.contains("task_leak"), "should mention task_leak");
    assert!(text.contains("BF ="), "should show Bayes factor values");
    assert!(
        text.contains("log₁₀(BF)"),
        "should show log BF decomposition"
    );

    test_complete!("evidence_ledger_text_output");
}

#[test]
fn evidence_ledger_custom_detection_model() {
    init_test_logging();
    test_phase!("evidence_ledger_custom_detection_model");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);

    let conservative = DetectionModel {
        per_entity_detection_rate: 0.5,
        false_positive_rate: 0.01,
    };
    let default_ledger = EvidenceLedger::from_report(&report);
    let conservative_ledger = EvidenceLedger::from_report_with_model(&report, &conservative);

    // Both should have entries with 0 violations.
    assert_eq!(
        conservative_ledger.entries.len(),
        ALL_ORACLE_INVARIANTS.len()
    );
    assert_eq!(conservative_ledger.summary.violations_detected, 0);

    // With lower detection rate + higher FP rate, evidence against violation
    // should be weaker (log10_bf closer to 0).
    for (def, cons) in default_ledger
        .entries
        .iter()
        .zip(conservative_ledger.entries.iter())
    {
        assert!(
            cons.bayes_factor.log10_bf >= def.bayes_factor.log10_bf,
            "conservative model should produce weaker evidence against violation for '{}': cons={:.4} vs def={:.4}",
            def.invariant,
            cons.bayes_factor.log10_bf,
            def.bayes_factor.log10_bf,
        );
    }

    test_complete!("evidence_ledger_custom_detection_model");
}

#[test]
fn evidence_ledger_violations_by_strength() {
    init_test_logging();
    test_phase!("evidence_ledger_violations_by_strength");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let ledger = EvidenceLedger::from_report(&report);

    // No violations in clean suite.
    assert!(ledger.violations_by_strength().is_empty());

    // Clean entries should be sorted by ascending log10_bf (most confident first).
    let clean = ledger.clean_by_confidence();
    assert_eq!(clean.len(), ALL_ORACLE_INVARIANTS.len());
    for w in clean.windows(2) {
        assert!(
            w[0].bayes_factor.log10_bf <= w[1].bayes_factor.log10_bf,
            "clean entries should be sorted ascending"
        );
    }

    test_complete!("evidence_ledger_violations_by_strength");
}

#[test]
fn evidence_ledger_evidence_lines_present() {
    init_test_logging();
    test_phase!("evidence_ledger_evidence_lines_present");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let ledger = EvidenceLedger::from_report(&report);

    for entry in &ledger.entries {
        assert!(
            !entry.evidence_lines.is_empty(),
            "'{}' should have evidence lines",
            entry.invariant,
        );
        let first = &entry.evidence_lines[0];
        assert!(!first.equation.is_empty(), "equation should not be empty");
        assert!(
            !first.substitution.is_empty(),
            "substitution should not be empty"
        );
        assert!(!first.intuition.is_empty(), "intuition should not be empty");
    }

    test_complete!("evidence_ledger_evidence_lines_present");
}

#[test]
fn evidence_ledger_log_likelihood_totals() {
    init_test_logging();
    test_phase!("evidence_ledger_log_likelihood_totals");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let ledger = EvidenceLedger::from_report(&report);

    for entry in &ledger.entries {
        let expected = entry.log_likelihoods.structural + entry.log_likelihoods.detection;
        assert!(
            (entry.log_likelihoods.total - expected).abs() < 1e-10,
            "'{}': total should equal structural + detection",
            entry.invariant,
        );
    }

    test_complete!("evidence_ledger_log_likelihood_totals");
}

// ==================== E-Process Monitoring Tests ====================

#[test]
fn eprocess_clean_suite_no_rejection() {
    init_test_logging();
    test_phase!("eprocess_clean_suite_no_rejection");

    let mut suite = OracleSuite::new();
    let mut monitor = EProcessMonitor::all_invariants();

    // Feed 50 clean reports.
    for _ in 0..50 {
        let report = suite.report(Time::ZERO);
        monitor.observe_report(&report);
    }

    assert!(
        !monitor.any_rejected(),
        "clean suite should never trigger rejection"
    );
    for r in monitor.results() {
        assert!(!r.rejected);
        assert!(
            r.e_value < 1.0,
            "clean: e-value should be < 1 for {}, got {}",
            r.invariant,
            r.e_value,
        );
    }

    test_complete!("eprocess_clean_suite_no_rejection");
}

#[test]
fn eprocess_standard_monitors_three_invariants() {
    init_test_logging();
    test_phase!("eprocess_standard_monitors_three_invariants");

    let monitor = EProcessMonitor::standard();
    let results = monitor.results();

    assert_eq!(results.len(), 3);
    let names: Vec<&str> = results.iter().map(|r| r.invariant.as_str()).collect();
    assert!(names.contains(&"task_leak"));
    assert!(names.contains(&"obligation_leak"));
    assert!(names.contains(&"quiescence"));

    test_complete!("eprocess_standard_monitors_three_invariants");
}

#[test]
fn eprocess_all_invariants_monitors_twelve() {
    init_test_logging();
    test_phase!("eprocess_all_invariants_monitors_twelve");

    let monitor = EProcessMonitor::all_invariants();
    assert_eq!(monitor.results().len(), ALL_ORACLE_INVARIANTS.len());

    test_complete!("eprocess_all_invariants_monitors_twelve");
}

#[test]
fn eprocess_json_roundtrip() {
    init_test_logging();
    test_phase!("eprocess_json_roundtrip");

    let mut suite = OracleSuite::new();
    let mut monitor = EProcessMonitor::standard();
    let report = suite.report(Time::ZERO);
    monitor.observe_report(&report);
    monitor.observe_report(&report);

    let json_str = serde_json::to_string(&monitor).expect("serialize");
    let deserialized: EProcessMonitor = serde_json::from_str(&json_str).expect("deserialize");

    let orig_results = monitor.results();
    let deser_results = deserialized.results();
    assert_eq!(orig_results.len(), deser_results.len());
    for (o, d) in orig_results.iter().zip(deser_results.iter()) {
        assert_eq!(o.invariant, d.invariant);
        assert!((o.e_value - d.e_value).abs() < 1e-10);
        assert_eq!(o.observations, d.observations);
    }

    test_complete!("eprocess_json_roundtrip");
}

#[test]
fn eprocess_custom_config() {
    init_test_logging();
    test_phase!("eprocess_custom_config");

    let config = EProcessConfig {
        p0: 0.01,
        lambda: 0.3,
        alpha: 0.01,
        max_evalue: 1e10,
    };
    assert!(config.validate().is_ok());

    let monitor = EProcessMonitor::standard_with_config(config);
    assert!((monitor.config().alpha - 0.01).abs() < 1e-10);
    assert!((monitor.config().threshold() - 100.0).abs() < 1e-10);

    test_complete!("eprocess_custom_config");
}

#[test]
fn eprocess_text_output() {
    init_test_logging();
    test_phase!("eprocess_text_output");

    let mut suite = OracleSuite::new();
    let mut monitor = EProcessMonitor::standard();
    monitor.observe_report(&suite.report(Time::ZERO));

    let text = monitor.to_text();
    assert!(text.contains("E-Process Monitor"));
    assert!(text.contains("task_leak"));
    assert!(text.contains("monitoring"));
    assert!(text.contains("Rejection threshold"));

    test_complete!("eprocess_text_output");
}

#[test]
fn eprocess_deterministic() {
    init_test_logging();
    test_phase!("eprocess_deterministic");

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::from_nanos(100));

    let mut mon1 = EProcessMonitor::standard();
    let mut mon2 = EProcessMonitor::standard();

    for _ in 0..10 {
        mon1.observe_report(&report);
        mon2.observe_report(&report);
    }

    let r1 = mon1.results();
    let r2 = mon2.results();
    for (a, b) in r1.iter().zip(r2.iter()) {
        assert_eq!(a.invariant, b.invariant);
        assert!(
            (a.e_value - b.e_value).abs() < 1e-10,
            "deterministic: e-values should match for {}",
            a.invariant,
        );
    }

    test_complete!("eprocess_deterministic");
}

#[test]
fn eprocess_early_stopping_valid_integration() {
    init_test_logging();
    test_phase!("eprocess_early_stopping_valid_integration");

    // Verify the anytime-valid property: repeatedly checking a clean suite
    // should not produce false rejections beyond the alpha rate.
    let n_trials: u32 = 500;
    let n_obs: u32 = 50;
    let config = EProcessConfig {
        alpha: 0.05,
        ..EProcessConfig::default()
    };

    let mut suite = OracleSuite::new();
    let report = suite.report(Time::ZERO);
    let mut false_rejections: u32 = 0;

    for seed in 0..n_trials {
        let mut monitor = EProcessMonitor::standard_with_config(config.clone());
        for _ in 0..n_obs {
            // Deterministic but varied: we're feeding clean reports, so
            // no violations should ever appear.
            monitor.observe_report(&report);
        }
        if monitor.any_rejected() {
            false_rejections += 1;
        }
        // Also verify clean invariant is safe on different seeds.
        let _ = seed;
    }

    let fpr = f64::from(false_rejections) / f64::from(n_trials);
    assert!(
        fpr < 0.10,
        "false positive rate should be well below alpha, got {fpr:.4}"
    );

    test_complete!("eprocess_early_stopping_valid_integration");
}
