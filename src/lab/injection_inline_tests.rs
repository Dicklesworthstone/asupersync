#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::types::{RegionId, Time};
use crate::util::ArenaIndex;

/// A future that yields a specific number of times before completing.
struct YieldingFuture {
    yields_remaining: u32,
    value: i32,
}

impl YieldingFuture {
    fn new(yields: u32, value: i32) -> Self {
        Self {
            yields_remaining: yields,
            value,
        }
    }
}

impl Future for YieldingFuture {
    type Output = i32;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        if self.yields_remaining > 0 {
            self.yields_remaining -= 1;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(self.value)
        }
    }
}

struct NeverReadyFuture;

impl Future for NeverReadyFuture {
    type Output = i32;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

#[test]
fn lab_injection_config_builder() {
    let config = LabInjectionConfig::new(42)
        .with_strategy(InjectionStrategy::AllPoints)
        .with_all_oracles()
        .stop_on_failure(true)
        .max_steps_per_run(1000);

    assert_eq!(config.seed(), 42);
    assert!(matches!(config.strategy(), InjectionStrategy::AllPoints));
    assert!(config.use_all_oracles);
    assert!(config.stop_on_failure);
    assert_eq!(config.max_steps_per_run, Some(1000));
}

#[test]
fn lab_injection_runner_recording_phase() {
    let config = LabInjectionConfig::new(42).with_strategy(InjectionStrategy::Never);
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple(|injector| {
        let future = YieldingFuture::new(3, 42);
        InstrumentedFuture::new(future, injector)
    });

    // Recording run with Never strategy = no injection runs
    assert_eq!(report.total_await_points, 4);
    assert_eq!(report.tests_run, 0);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_runner_all_points() {
    let config = LabInjectionConfig::new(42).with_strategy(InjectionStrategy::AllPoints);
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple(|injector| {
        let future = YieldingFuture::new(3, 42);
        InstrumentedFuture::new(future, injector)
    });

    // Should run at all 4 await points
    assert_eq!(report.total_await_points, 4);
    assert_eq!(report.tests_run, 4);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_runner_with_oracles() {
    let config = LabInjectionConfig::new(42)
        .with_strategy(InjectionStrategy::FirstN(2))
        .with_all_oracles();
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_with_lab(|injector, _runtime, _oracles| {
        let future = YieldingFuture::new(3, 42);
        InstrumentedFuture::new(future, injector)
    });

    // Should run at first 2 points with oracle checks
    assert_eq!(report.tests_run, 2);
    assert!(report.all_passed());
    // No oracle violations expected since we're not creating any state
    for result in &report.results {
        assert!(result.oracle_violations.is_empty());
    }
}

/// br-asupersync-vcu2oz H2: with_all_oracles checked only the suite passed
/// to the test, which nothing feeds, so a run that left the lab runtime in
/// violation passed. Here the test closes a region around a live task.
#[test]
fn lab_injection_with_all_oracles_checks_the_runtime_state() {
    let close_a_region_around_a_live_task =
        |injector: Arc<CancellationInjector>,
         runtime: &mut LabRuntime,
         _oracles: &mut OracleSuite| {
            let root = runtime
                .state
                .create_root_region(crate::types::Budget::INFINITE);
            let _task = runtime
                .state
                .create_task(root, crate::types::Budget::INFINITE, async {})
                .expect("create task");
            runtime
                .state
                .region(root)
                .expect("region exists")
                .set_state(crate::record::region::RegionState::Closed);
            InstrumentedFuture::new(YieldingFuture::new(2, 42), injector)
        };

    let mut checked = LabInjectionRunner::new(
        LabInjectionConfig::new(42)
            .with_strategy(InjectionStrategy::AllPoints)
            .with_all_oracles(),
    );
    let report = checked.run_with_lab(close_a_region_around_a_live_task);
    // Keep the broken recording as well as every requested injection result.
    assert_eq!(report.tests_run, 4);
    assert_eq!(
        report
            .results
            .iter()
            .map(|result| result.injection.injection_point)
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3]
    );
    for result in &report.results {
        assert!(result.injection.is_success(), "{result:?}");
        assert!(
            result
                .oracle_violations
                .iter()
                .any(|violation| matches!(violation, OracleViolation::Quiescence(_))),
            "the region closed around a live task is reported: {result:?}"
        );
    }
    assert!(!report.all_passed());

    let mut unchecked = LabInjectionRunner::new(
        LabInjectionConfig::new(42).with_strategy(InjectionStrategy::AllPoints),
    );
    let report = unchecked.run_with_lab(close_a_region_around_a_live_task);
    assert_eq!(report.tests_run, 3);
    assert!(
        report.all_passed(),
        "without with_all_oracles only the injection is checked"
    );
}

#[test]
fn lab_injection_oracles_check_the_runtime_state() {
    use crate::lab::oracle::CancellationProtocolViolation;

    let config = LabInjectionConfig::new(42)
        .with_strategy(InjectionStrategy::FirstN(1))
        .with_all_oracles();
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_with_lab(|injector, runtime, _oracles| {
        let root = runtime
            .state
            .create_root_region(crate::types::Budget::INFINITE);
        let _child = runtime
            .state
            .create_child_region(root, crate::types::Budget::INFINITE)
            .expect("create child");
        runtime
            .state
            .region(root)
            .expect("root exists")
            .cancel_request(crate::types::CancelReason::shutdown());
        InstrumentedFuture::new(YieldingFuture::new(3, 42), injector)
    });

    assert_eq!(report.tests_run, 2);
    assert_eq!(report.results[0].injection.injection_point, 0);
    assert_eq!(report.results[1].injection.injection_point, 1);
    let reports_the_child = |violation: &OracleViolation| {
        matches!(
            violation,
            OracleViolation::CancellationProtocol(
                CancellationProtocolViolation::CancelNotPropagated { .. }
            )
        )
    };
    assert!(
        report
            .results
            .iter()
            .all(|result| result.oracle_violations.iter().any(reports_the_child)),
        "the uncancelled child must be reported: {:?}",
        report.results
    );
}

#[test]
fn lab_builder_api() {
    let report = lab(42)
        .with_cancellation_injection(InjectionStrategy::FirstN(2))
        .with_all_oracles()
        .run(|injector| {
            let future = YieldingFuture::new(3, 42);
            InstrumentedFuture::new(future, injector)
        });

    assert_eq!(report.tests_run, 2);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_deterministic() {
    // Same config should give same results
    let run1 = lab(12345)
        .with_cancellation_injection(InjectionStrategy::RandomSample(2))
        .run(|injector| {
            let future = YieldingFuture::new(5, 42);
            InstrumentedFuture::new(future, injector)
        });

    let run2 = lab(12345)
        .with_cancellation_injection(InjectionStrategy::RandomSample(2))
        .run(|injector| {
            let future = YieldingFuture::new(5, 42);
            InstrumentedFuture::new(future, injector)
        });

    // Same seed should select same injection points
    assert_eq!(run1.tests_run, run2.tests_run);
    for (r1, r2) in run1.results.iter().zip(run2.results.iter()) {
        assert_eq!(r1.injection.injection_point, r2.injection.injection_point);
    }
}

#[test]
fn lab_injection_marks_unreached_target_as_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let invocation_count = Arc::new(AtomicUsize::new(0));
    let config = LabInjectionConfig::new(42).with_strategy(InjectionStrategy::FirstN(2));
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple({
        let invocation_count = Arc::clone(&invocation_count);
        move |injector| {
            // Recording run discovers several points; subsequent injection runs
            // intentionally complete quickly, so higher targets may be unreachable.
            let call_index = invocation_count.fetch_add(1, Ordering::Relaxed);
            let yields = if call_index == 0 { 2 } else { 0 };
            let future = YieldingFuture::new(yields, 42);
            InstrumentedFuture::new(future, injector)
        }
    });

    assert_eq!(report.tests_run, 2);
    assert_eq!(report.successes, 1);
    assert_eq!(report.failures, 1);
    assert!(matches!(
        report.results[1].injection.outcome,
        InjectionOutcome::AssertionFailed(_)
    ));
    assert_eq!(report.results[1].injection.injection_point, 2);
}

#[test]
fn lab_injection_max_steps_bounds_recording_poll_loop() {
    let config = LabInjectionConfig::new(42)
        .with_strategy(InjectionStrategy::AllPoints)
        .max_steps_per_run(3);
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple(|injector| InstrumentedFuture::new(NeverReadyFuture, injector));

    assert_eq!(report.total_await_points, 3);
    assert_eq!(report.tests_run, 1);
    assert_eq!(report.failures, 1);
    assert!(matches!(
        report.results[0].injection.outcome,
        InjectionOutcome::Timeout
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}

#[test]
fn lab_injection_report_categorize_failures() {
    let results = vec![
        LabInjectionResult {
            injection: InjectionResult::success(1, 0),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(2, "test panic".to_string(), 1),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::success(3, 2),
            oracle_violations: vec![OracleViolation::TaskLeak(
                crate::lab::oracle::task_leak::TaskLeakViolation {
                    region: RegionId::from_arena(ArenaIndex::new(0, 1)),
                    leaked_tasks: vec![],
                    region_close_time: Time::ZERO,
                },
            )],
        },
    ];

    let report = LabInjectionReport::from_results(results, 5, "Test", 42);

    let (injection_failures, oracle_failures) = report.categorize_failures();
    assert_eq!(injection_failures.len(), 1);
    assert_eq!(oracle_failures.len(), 1);
    assert_eq!(injection_failures[0].injection.injection_point, 2);
    assert_eq!(oracle_failures[0].injection.injection_point, 3);
}

#[test]
fn lab_injection_stop_on_failure() {
    let config = LabInjectionConfig::new(42)
        .with_strategy(InjectionStrategy::AllPoints)
        .stop_on_failure(true);
    let mut runner = LabInjectionRunner::new(config);

    // Simple test with yielding future - tests that stop_on_failure config works
    let report = runner.run_simple(|injector| {
        let future = YieldingFuture::new(3, 42);
        InstrumentedFuture::new(future, injector)
    });

    // Should have run all 4 points (no failures in our simple test)
    assert_eq!(report.total_await_points, 4);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_report_to_json() {
    let results = vec![
        LabInjectionResult {
            injection: InjectionResult::success(1, 0),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(2, "test panic".to_string(), 1),
            oracle_violations: vec![],
        },
    ];

    let report = LabInjectionReport::from_results(results, 5, "AllPoints", 12345);
    let json = report.to_json();

    assert_eq!(json["summary"]["total_await_points"], 5);
    assert_eq!(json["summary"]["tests_run"], 2);
    assert_eq!(json["summary"]["passed"], 1);
    assert_eq!(json["summary"]["failed"], 1);
    assert_eq!(json["summary"]["seed"], 12345);
    assert_eq!(json["summary"]["verdict"], "FAIL");
    assert_eq!(json["failures"].as_array().unwrap().len(), 1);
}

#[test]
fn lab_injection_report_to_junit_xml() {
    let results = vec![
        LabInjectionResult {
            injection: InjectionResult::success(1, 0),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(2, "test panic".to_string(), 1),
            oracle_violations: vec![],
        },
    ];

    let report = LabInjectionReport::from_results(results, 5, "AllPoints", 12345);
    let xml = report.to_junit_xml();

    assert!(xml.contains("testsuite"));
    assert!(xml.contains("tests=\"2\""));
    assert!(xml.contains("failures=\"1\""));
    assert!(xml.contains("await_point_1"));
    assert!(xml.contains("await_point_2"));
    assert!(xml.contains("<failure"));
    assert!(xml.contains("Seed: 12345"));
}

#[test]
fn lab_injection_report_display() {
    let results = vec![
        LabInjectionResult {
            injection: InjectionResult::success(1, 0),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(2, "test panic".to_string(), 1),
            oracle_violations: vec![],
        },
    ];

    let report = LabInjectionReport::from_results(results, 5, "AllPoints", 12345);
    let display = format!("{report}");

    assert!(display.contains("Cancellation Injection Test Report"));
    assert!(display.contains("Await points discovered: 5"));
    assert!(display.contains("Points tested: 2"));
    assert!(display.contains("Passed: 1"));
    assert!(display.contains("Failed: 1"));
    assert!(display.contains("Verdict: FAIL"));
    assert!(display.contains("Await point 2"));
    assert!(display.contains("Seed: 12345"));
    assert!(display.contains("To reproduce:"));
}

#[test]
fn lab_injection_result_reproduction_code() {
    let result = LabInjectionResult {
        injection: InjectionResult::success(42, 5),
        oracle_violations: vec![],
    };

    let code = result.reproduction_code(12345);
    assert!(code.contains("LabInjectionConfig::new(12345)"));
    assert!(code.contains("InjectionStrategy::AtSequence(42)"));
    assert!(code.contains("InstrumentedFuture::new"));
}

#[test]
fn lab_injection_window_around_strategy() {
    let config = LabInjectionConfig::new(42).with_strategy(InjectionStrategy::WindowAround {
        center: 3,
        radius: 1,
    });
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple(|injector| {
        let future = YieldingFuture::new(5, 42);
        InstrumentedFuture::new(future, injector)
    });

    // Points are 1..=6, window [2,4] = 3 points
    assert_eq!(report.tests_run, 3);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_except_first_strategy() {
    let config = LabInjectionConfig::new(42).with_strategy(InjectionStrategy::ExceptFirst(3));
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple(|injector| {
        let future = YieldingFuture::new(5, 42);
        InstrumentedFuture::new(future, injector)
    });

    // 6 total points, skip first 3 = 3 remaining
    assert_eq!(report.tests_run, 3);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_last_n_strategy() {
    let config = LabInjectionConfig::new(42).with_strategy(InjectionStrategy::LastN(2));
    let mut runner = LabInjectionRunner::new(config);

    let report = runner.run_simple(|injector| {
        let future = YieldingFuture::new(5, 42);
        InstrumentedFuture::new(future, injector)
    });

    // 6 total points, last 2 = 2 tested
    assert_eq!(report.tests_run, 2);
    assert!(report.all_passed());
}

#[test]
fn lab_injection_reproduce_config() {
    let results = vec![
        LabInjectionResult {
            injection: InjectionResult::success(1, 0),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(3, "test panic".to_string(), 2),
            oracle_violations: vec![],
        },
    ];

    let report = LabInjectionReport::from_results(results, 5, "AllPoints", 42);

    // reproduce_config should target the specific injection point
    let repro = report.reproduce_config(3);
    assert_eq!(repro.seed(), 42);
    assert!(matches!(repro.strategy(), InjectionStrategy::AtSequence(3)));
    assert!(repro.use_all_oracles);
}

#[test]
fn lab_injection_reproduce_all_failures() {
    let results = vec![
        LabInjectionResult {
            injection: InjectionResult::success(1, 0),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(3, "panic a".to_string(), 2),
            oracle_violations: vec![],
        },
        LabInjectionResult {
            injection: InjectionResult::panic(5, "panic b".to_string(), 4),
            oracle_violations: vec![],
        },
    ];

    let report = LabInjectionReport::from_results(results, 10, "AllPoints", 99);
    let repros = report.reproduce_all_failures();

    assert_eq!(repros.len(), 2);
    assert_eq!(repros[0].0, 3);
    assert_eq!(repros[1].0, 5);
    assert_eq!(repros[0].1.seed(), 99);
    assert_eq!(repros[1].1.seed(), 99);
}

#[test]
fn lab_injection_window_around_edge_cases() {
    // Window with center at 1, radius 0 (single point)
    let strategy = InjectionStrategy::WindowAround {
        center: 1,
        radius: 0,
    };
    let points = strategy.select_points(&[1, 2, 3, 4, 5], 0);
    assert_eq!(points, vec![1]);

    // Window at the start (saturating subtraction handles underflow)
    let strategy = InjectionStrategy::WindowAround {
        center: 1,
        radius: 5,
    };
    let points = strategy.select_points(&[1, 2, 3, 4, 5], 0);
    assert_eq!(points, vec![1, 2, 3, 4, 5]);

    // Window with no matching points
    let strategy = InjectionStrategy::WindowAround {
        center: 100,
        radius: 2,
    };
    let points = strategy.select_points(&[1, 2, 3], 0);
    assert!(points.is_empty());
}

#[test]
fn lab_injection_except_first_edge_cases() {
    // Skip more than available
    let strategy = InjectionStrategy::ExceptFirst(100);
    let points = strategy.select_points(&[1, 2, 3], 0);
    assert!(points.is_empty());

    // Skip zero
    let strategy = InjectionStrategy::ExceptFirst(0);
    let points = strategy.select_points(&[1, 2, 3], 0);
    assert_eq!(points, vec![1, 2, 3]);
}

#[test]
fn lab_injection_last_n_edge_cases() {
    // Request more than available
    let strategy = InjectionStrategy::LastN(100);
    let points = strategy.select_points(&[1, 2, 3], 0);
    assert_eq!(points, vec![1, 2, 3]);

    // Request zero
    let strategy = InjectionStrategy::LastN(0);
    let points = strategy.select_points(&[1, 2, 3], 0);
    assert!(points.is_empty());
}

/// br-asupersync-vcu2oz: the operation, child, timer, and finalizer must
/// really run through Lab scheduling. Fixed seeds also pin replay order.
fn owned_injection_workflow(seed: u64) -> (LabInjectionReport, Vec<(usize, u8, u64)>) {
    use crate::channel::mpsc;
    use crate::cx::Cx;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let runs = Arc::new(AtomicUsize::new(0));
    let finalized = Arc::new(AtomicUsize::new(0));
    let cancelled_children = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let report = lab(seed)
        .with_cancellation_injection(InjectionStrategy::AllPoints)
        .with_all_oracles()
        .max_steps(200)
        .run_owned_with_lab({
            let runs = Arc::clone(&runs);
            let finalized = Arc::clone(&finalized);
            let cancelled_children = Arc::clone(&cancelled_children);
            let events = Arc::clone(&events);
            move |injector, runtime, _oracles, region| {
                let run = runs.fetch_add(1, Ordering::SeqCst);
                let final_events = Arc::clone(&events);
                let finalized = Arc::clone(&finalized);
                assert!(runtime.state.register_async_finalizer(region, async move {
                    let cx = Cx::current().expect("admitted async finalizer");
                    let start = cx.now();
                    final_events.lock().push((run, 5, start.as_nanos()));
                    crate::time::sleep(start, Duration::from_millis(2)).await;
                    assert!(cx.now() >= start.saturating_add_nanos(2_000_000));
                    final_events.lock().push((run, 6, cx.now().as_nanos()));
                    finalized.fetch_add(1, Ordering::SeqCst);
                }));

                let events = Arc::clone(&events);
                let cancelled_children = Arc::clone(&cancelled_children);
                InstrumentedFuture::new(
                    async move {
                        let cx = Cx::current().expect("admitted injection operation");
                        assert_eq!(cx.region_id(), region);
                        events.lock().push((run, 0, cx.now().as_nanos()));
                        let (started, mut observed_start) = mpsc::channel(1);
                        let child_events = Arc::clone(&events);
                        let mut child = cx
                            .spawn(move |child_cx| async move {
                                child_events
                                    .lock()
                                    .push((run, 1, child_cx.now().as_nanos()));
                                started
                                    .send(&child_cx, ())
                                    .await
                                    .expect("announce child start");
                                crate::time::sleep(child_cx.now(), Duration::from_millis(5)).await;
                                if child_cx.checkpoint().is_err() {
                                    // Completion after acknowledgement must survive
                                    // one more Pending while the region is draining.
                                    crate::runtime::yield_now().await;
                                    cancelled_children.fetch_add(1, Ordering::SeqCst);
                                    child_events
                                        .lock()
                                        .push((run, 3, child_cx.now().as_nanos()));
                                } else {
                                    child_events
                                        .lock()
                                        .push((run, 2, child_cx.now().as_nanos()));
                                }
                                42_u32
                            })
                            .expect("admit owned child");
                        observed_start
                            .recv(&cx)
                            .await
                            .expect("child really parked on its timer");
                        assert_eq!(child.join(&cx).await.expect("join timer child"), 42);
                        events.lock().push((run, 4, cx.now().as_nanos()));
                    },
                    injector,
                )
            }
        });

    assert!(report.all_passed(), "seed={seed} report={report:?}");
    assert_eq!(report.tests_run, report.total_await_points);
    assert!(
        report.total_await_points >= 3,
        "spawn/park/join polls must be observed"
    );
    assert_eq!(runs.load(Ordering::SeqCst), report.tests_run + 1);
    assert_eq!(finalized.load(Ordering::SeqCst), report.tests_run + 1);
    assert!(
        cancelled_children.load(Ordering::SeqCst) > 0,
        "a parked child must drain after injection"
    );
    let events = events.lock().clone();
    (report, events)
}

#[test]
fn owned_injection_drives_children_timers_finalizers_and_replays_deterministically() {
    for seed in [7, 19, 53] {
        let (first, first_events) = owned_injection_workflow(seed);
        let (second, second_events) = owned_injection_workflow(seed);
        assert_eq!(first.to_json(), second.to_json(), "seed={seed}");
        assert_eq!(
            first_events, second_events,
            "real dispatch order, seed={seed}"
        );
    }
}

#[test]
fn owned_injection_retires_held_channel_permits_before_region_finalizers() {
    use crate::channel::mpsc;
    use crate::cx::Cx;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let finalized = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(AtomicUsize::new(0));
    let report = lab(0xCACE)
        .with_cancellation_injection(InjectionStrategy::AllPoints)
        .with_all_oracles()
        .max_steps(100)
        .run_owned_with_lab({
            let finalized = Arc::clone(&finalized);
            let held = Arc::clone(&held);
            move |injector, runtime, _oracles, region| {
                let (sender, receiver) = mpsc::channel::<u32>(1);
                let inspect = sender.clone();
                let finalized = Arc::clone(&finalized);
                assert!(runtime.state.register_sync_finalizer(region, move || {
                    assert_eq!(
                        inspect.debug_counts(),
                        (0, 0),
                        "permit resolved before close"
                    );
                    finalized.fetch_add(1, Ordering::SeqCst);
                }));
                let held = Arc::clone(&held);
                InstrumentedFuture::new(
                    async move {
                        let cx = Cx::current().expect("real operation context");
                        let permit = sender.reserve(&cx).await.expect("reserve tracked slot");
                        assert_eq!(sender.debug_counts(), (0, 1));
                        held.fetch_add(1, Ordering::SeqCst);
                        crate::runtime::yield_now().await;
                        drop(permit);
                        drop(receiver);
                    },
                    injector,
                )
            }
        });
    assert!(report.all_passed(), "{report:?}");
    assert_eq!(report.total_await_points, 2);
    assert_eq!(
        held.load(Ordering::SeqCst),
        2,
        "recording and second-point injection held a permit"
    );
    assert_eq!(finalized.load(Ordering::SeqCst), 3);
}

#[test]
fn owned_injection_does_not_repoll_a_task_without_a_wake() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let polls = Arc::new(AtomicUsize::new(0));
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::AllPoints)
            .max_steps_per_run(8),
    );
    let report = runner.run_owned({
        let polls = Arc::clone(&polls);
        move |injector| {
            let polls = Arc::clone(&polls);
            InstrumentedFuture::new(
                std::future::poll_fn(move |_| {
                    polls.fetch_add(1, Ordering::SeqCst);
                    std::task::Poll::<()>::Pending
                }),
                injector,
            )
        }
    });
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    assert_eq!(report.total_await_points, 1);
    assert_eq!(report.failures, 1);
    assert_eq!(report.results[0].injection.injection_point, 0);
    assert!(matches!(
        report.results[0].injection.outcome,
        InjectionOutcome::Timeout
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}

#[test]
fn owned_injection_cannot_pass_with_an_escaped_task_in_an_open_region() {
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::Never)
            .max_steps_per_run(12),
    );
    // No with_all_oracles: the owned execution contract itself requires
    // a terminal run, even though the snapshot task-leak oracle permits
    // live work in a region that has not closed.
    let report = runner.run_owned_with_lab(|injector, runtime, _oracles, owned| {
        // RuntimeState admits one root: create_root_region debug-asserts
        // (5ab82329a). Mint the escaped root through the normal path, then
        // restore `owned` as the recorded root.
        let owned_root = runtime.state.root_region.take();
        assert_eq!(owned_root, Some(owned));
        let escaped = runtime.state.create_root_region(Budget::INFINITE);
        runtime.state.root_region = owned_root;
        assert_ne!(escaped, owned);
        let (task, _join) = runtime
            .state
            .create_task(escaped, Budget::INFINITE, std::future::pending::<()>())
            .unwrap();
        runtime.scheduler.lock().schedule(task, 0);
        InstrumentedFuture::new(async { 42_u32 }, injector)
    });
    assert_eq!(report.tests_run, 1, "a failed recording must be reported");
    assert_eq!(report.results[0].injection.injection_point, 0);
    assert!(matches!(
        report.results[0].injection.outcome,
        InjectionOutcome::Timeout
    ));
    assert!(!report.all_passed());
}

#[test]
fn owned_injection_step_budget_includes_async_finalizer_drain() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let finalizer_polls = Arc::new(AtomicUsize::new(0));
    let report = lab(0xCACE)
        .with_cancellation_injection(InjectionStrategy::Never)
        .max_steps(8)
        .run_owned_with_lab({
            let finalizer_polls = Arc::clone(&finalizer_polls);
            move |injector, runtime, _oracles, region| {
                let finalizer_polls = Arc::clone(&finalizer_polls);
                assert!(runtime.state.register_async_finalizer(
                    region,
                    std::future::poll_fn(move |_| {
                        finalizer_polls.fetch_add(1, Ordering::SeqCst);
                        std::task::Poll::<()>::Pending
                    }),
                ));
                InstrumentedFuture::new(async { 42_u32 }, injector)
            }
        });
    assert_eq!(
        finalizer_polls.load(Ordering::SeqCst),
        1,
        "the admitted finalizer really parked"
    );
    assert_eq!(report.tests_run, 1);
    assert!(matches!(
        report.results[0].injection.outcome,
        InjectionOutcome::Timeout
    ));
    assert!(
        !report.all_passed(),
        "a ready operation cannot conceal unfinished cleanup"
    );
}

#[test]
fn owned_injection_recording_panics_and_oracle_failures_are_not_silent() {
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::Never)
            .with_all_oracles()
            .max_steps_per_run(20),
    );
    let panic_report = runner.run_owned(|injector| {
        InstrumentedFuture::new(
            async {
                panic!("owned recording panic");
            },
            injector,
        )
    });
    assert_eq!(panic_report.tests_run, 1);
    assert!(matches!(
        &panic_report.results[0].injection.outcome,
        InjectionOutcome::Panic(message) if message.contains("owned recording panic")
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);

    let oracle_report = runner.run_owned_with_lab(|injector, _runtime, oracles, region| {
        let task = crate::types::TaskId::from_arena(ArenaIndex::new(999, 1));
        oracles.task_leak.on_spawn(task, region, Time::ZERO);
        oracles.task_leak.on_region_close(region, Time::ZERO);
        InstrumentedFuture::new(async { 42_u32 }, injector)
    });
    assert_eq!(
        oracle_report.tests_run, 1,
        "Never still checks its recording run"
    );
    assert!(oracle_report.results[0].injection.is_success());
    assert!(
        oracle_report.results[0]
            .oracle_violations
            .iter()
            .any(|violation| matches!(violation, OracleViolation::TaskLeak(_)))
    );
    assert!(!oracle_report.all_passed());
}

#[test]
fn owned_injection_rejects_an_unreached_target_and_restores_runner_mode() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let invocations = Arc::new(AtomicUsize::new(0));
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::AllPoints)
            .stop_on_failure(true)
            .max_steps_per_run(50),
    );
    let report = runner.run_owned({
        let invocations = Arc::clone(&invocations);
        move |injector| {
            let yields = if invocations.fetch_add(1, Ordering::SeqCst) == 0 {
                2
            } else {
                0
            };
            InstrumentedFuture::new(YieldingFuture::new(yields, 42), injector)
        }
    });
    assert_eq!(report.total_await_points, 3);
    assert_eq!(report.tests_run, 2);
    assert_eq!(report.successes, 1);
    assert_eq!(report.failures, 1);
    assert!(matches!(
        &report.results[1].injection.outcome,
        InjectionOutcome::AssertionFailed(message) if message.contains("target 2 was not reached")
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}


/// A successful recording must still check the selected oracles when the
/// strategy has no injection runs. Exercise the caller and runtime suites
/// independently so one cannot accidentally stand in for the other.
#[test]
fn lab_injection_recording_checks_both_oracle_suites_without_selected_points() {
    use std::cell::Cell;

    for strategy in [InjectionStrategy::Never, InjectionStrategy::FirstN(0)] {
        for runtime_violation in [false, true] {
            let invocations = Cell::new(0);
            let expected = Cell::new(None);
            let mut runner = LabInjectionRunner::new(
                LabInjectionConfig::new(0xCACE)
                    .with_strategy(strategy.clone())
                    .with_all_oracles()
                    .max_steps_per_run(16),
            );
            let report = runner.run_with_lab(|injector, runtime, oracles| {
                invocations.set(invocations.get() + 1);
                let (region, task) = if runtime_violation {
                    let region = runtime.state.create_root_region(Budget::INFINITE);
                    let (task, _join) = runtime
                        .state
                        .create_task(region, Budget::INFINITE, std::future::pending::<()>())
                        .expect("admit a live task before the illegal close");
                    runtime
                        .state
                        .region(region)
                        .expect("live task owns this region")
                        .set_state(crate::record::region::RegionState::Closed);
                    (region, task)
                } else {
                    let region = RegionId::from_arena(ArenaIndex::new(999, 1));
                    let task = crate::types::TaskId::from_arena(ArenaIndex::new(998, 1));
                    oracles.task_leak.on_spawn(task, region, Time::ZERO);
                    oracles.task_leak.on_region_close(region, Time::ZERO);
                    (region, task)
                };
                expected.set(Some((region, task)));
                InstrumentedFuture::new(YieldingFuture::new(1, 42), injector)
            });

            assert_eq!(invocations.get(), 1, "only the recording was requested");
            assert_eq!(report.total_await_points, 2);
            assert_eq!(report.tests_run, 1);
            assert_eq!(report.successes, 0);
            assert_eq!(report.failures, 1);
            assert!(!report.all_passed());
            assert_eq!(runner.current_mode(), InjectionMode::Recording);
            let result = &report.results[0];
            assert_eq!(result.injection.injection_point, 0);
            assert_eq!(result.injection.await_points_before, 2);
            assert!(result.injection.is_success());
            let (region, task) = expected.get().expect("recording reached the corrupt state");
            let found = result.oracle_violations.iter().any(|violation| {
                if runtime_violation {
                    matches!(
                        violation,
                        OracleViolation::Quiescence(violation)
                            if violation.region == region && violation.live_tasks.contains(&task)
                    )
                } else {
                    matches!(
                        violation,
                        OracleViolation::TaskLeak(violation)
                            if violation.region == region && violation.leaked_tasks.contains(&task)
                    )
                }
            });
            assert!(found, "the selected baseline oracle must fail: {result:?}");
        }
    }
}

#[test]
fn lab_injection_retains_a_failed_baseline_while_exploring_clean_injections() {
    use std::cell::Cell;

    for stop_on_failure in [false, true] {
        let invocations = Cell::new(0);
        let mut runner = LabInjectionRunner::new(
            LabInjectionConfig::new(0xCACE)
                .with_strategy(InjectionStrategy::AllPoints)
                .with_all_oracles()
                .stop_on_failure(stop_on_failure)
                .max_steps_per_run(16),
        );
        let report = runner.run_with_lab(|injector, _runtime, oracles| {
            let recording = invocations.get() == 0;
            invocations.set(invocations.get() + 1);
            if recording {
                let region = RegionId::from_arena(ArenaIndex::new(999, 1));
                let task = crate::types::TaskId::from_arena(ArenaIndex::new(998, 1));
                oracles.task_leak.on_spawn(task, region, Time::ZERO);
                oracles.task_leak.on_region_close(region, Time::ZERO);
            }
            InstrumentedFuture::new(YieldingFuture::new(2, 42), injector)
        });

        let injections = if stop_on_failure { 0 } else { 3 };
        assert_eq!(invocations.get(), injections + 1);
        assert_eq!(report.total_await_points, 3);
        assert_eq!(report.tests_run, injections + 1);
        assert_eq!(report.successes, injections);
        assert_eq!(report.failures, 1);
        assert!(!report.all_passed(), "clean injections cannot erase the baseline");
        assert_eq!(report.results[0].injection.injection_point, 0);
        assert!(report.results[0].injection.is_success());
        assert!(
            report.results[0]
                .oracle_violations
                .iter()
                .any(|violation| matches!(violation, OracleViolation::TaskLeak(_)))
        );
        for (index, result) in report.results.iter().skip(1).enumerate() {
            assert!(result.is_success(), "fresh injection oracle suite: {result:?}");
            assert_eq!(result.injection.injection_point, index as u64 + 1);
        }
        assert_eq!(runner.current_mode(), InjectionMode::Recording);
    }
}

#[test]
fn lab_injection_factory_panics_are_reported_in_recording_and_injection() {
    use std::cell::Cell;

    for panic_on_invocation in [0, 1] {
        let invocations = Cell::new(0);
        let mut runner = LabInjectionRunner::new(
            LabInjectionConfig::new(0xCACE)
                .with_strategy(InjectionStrategy::AllPoints)
                .stop_on_failure(true)
                .max_steps_per_run(16),
        );
        let report = runner.run_simple(|injector| {
            let invocation = invocations.get();
            invocations.set(invocation + 1);
            assert_ne!(invocation, panic_on_invocation, "injection factory failed");
            InstrumentedFuture::new(YieldingFuture::new(2, 42), injector)
        });

        assert_eq!(invocations.get(), panic_on_invocation + 1);
        assert_eq!(report.tests_run, 1);
        assert_eq!(report.failures, 1);
        assert_eq!(
            report.total_await_points,
            if panic_on_invocation == 0 { 0 } else { 3 }
        );
        assert_eq!(
            report.results[0].injection.injection_point,
            panic_on_invocation as u64
        );
        assert_eq!(report.results[0].injection.await_points_before, 0);
        assert!(matches!(
            &report.results[0].injection.outcome,
            InjectionOutcome::Panic(message) if message.contains("injection factory failed")
        ));
        assert_eq!(runner.current_mode(), InjectionMode::Recording);
    }
}

#[test]
fn lab_injection_recording_poll_panic_is_a_failed_result() {
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::Never)
            .with_all_oracles()
            .max_steps_per_run(16),
    );
    let report = runner.run_simple(|injector| {
        InstrumentedFuture::new(
            std::future::poll_fn(|_| -> std::task::Poll<()> {
                panic!("recording poll failed");
            }),
            injector,
        )
    });

    assert_eq!(report.total_await_points, 1);
    assert_eq!(report.tests_run, 1);
    assert_eq!(report.failures, 1);
    assert_eq!(report.results[0].injection.injection_point, 0);
    assert_eq!(report.results[0].injection.await_points_before, 1);
    assert!(matches!(
        &report.results[0].injection.outcome,
        InjectionOutcome::Panic(message) if message == "recording poll failed"
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}

#[test]
fn lab_injection_recording_output_drop_panic_is_a_failed_result() {
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Debug)]
    struct OutputDropBomb(Rc<Cell<usize>>);

    impl Drop for OutputDropBomb {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
            panic!("recording output dropped");
        }
    }

    let drops = Rc::new(Cell::new(0));
    let invocations = Cell::new(0);
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::AllPoints)
            .max_steps_per_run(16),
    );
    let report = runner.run_simple(|injector| {
        invocations.set(invocations.get() + 1);
        InstrumentedFuture::new(
            std::future::ready(OutputDropBomb(Rc::clone(&drops))),
            injector,
        )
    });

    assert_eq!(invocations.get(), 1, "a failed recording stops exploration");
    assert_eq!(drops.get(), 1, "the accepted output was retired exactly once");
    assert_eq!(report.total_await_points, 1);
    assert_eq!(report.tests_run, 1);
    assert_eq!(report.failures, 1);
    assert_eq!(report.results[0].injection.injection_point, 0);
    assert!(matches!(
        &report.results[0].injection.outcome,
        InjectionOutcome::Panic(message) if message == "recording output dropped"
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}

#[test]
fn lab_injection_does_not_drop_an_opaque_panic_payload_while_reporting() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct OpaquePanic(Arc<AtomicUsize>);

    impl Drop for OpaquePanic {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("opaque panic payload must not be dropped");
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::Never)
            .max_steps_per_run(16),
    );
    let report = runner.run_simple(|injector| {
        let drops = Arc::clone(&drops);
        InstrumentedFuture::new(
            std::future::poll_fn(move |_| -> std::task::Poll<()> {
                std::panic::panic_any(OpaquePanic(Arc::clone(&drops)));
            }),
            injector,
        )
    });

    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(report.total_await_points, 1);
    assert_eq!(report.tests_run, 1);
    assert_eq!(report.failures, 1);
    assert_eq!(report.results[0].injection.injection_point, 0);
    assert!(matches!(
        &report.results[0].injection.outcome,
        InjectionOutcome::Panic(message) if message == "Unknown panic"
    ));
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}

#[test]
fn lab_injection_preserves_borrowed_non_send_futures_and_borrowed_outputs() {
    use std::cell::Cell;
    use std::rc::Rc;

    let value = String::from("borrowed output");
    let borrowed = value.as_str();
    let completions = Rc::new(Cell::new(0));
    let invocations = Cell::new(0);
    let mut runner = LabInjectionRunner::new(
        LabInjectionConfig::new(0xCACE)
            .with_strategy(InjectionStrategy::AllPoints)
            .with_all_oracles()
            .max_steps_per_run(16),
    );
    let report = runner.run_simple(|injector| {
        invocations.set(invocations.get() + 1);
        let completions = Rc::clone(&completions);
        InstrumentedFuture::new(
            async move {
                crate::runtime::yield_now().await;
                // The Rc and the borrowed output both survive Pending.
                completions.set(completions.get() + 1);
                borrowed
            },
            injector,
        )
    });

    assert_eq!(invocations.get(), 3);
    assert_eq!(completions.get(), 1, "only the recording completes normally");
    assert_eq!(report.total_await_points, 2);
    assert_eq!(report.tests_run, 2, "a passing recording remains uncounted");
    assert_eq!(report.successes, 2);
    assert_eq!(report.failures, 0);
    assert!(report.all_passed());
    assert_eq!(value, "borrowed output");
    assert_eq!(runner.current_mode(), InjectionMode::Recording);
}

/// Failed points of a report with their outcomes. Point, await index, outcome
/// and oracles go to the test log.
fn failed_points(defect: &str, report: &LabInjectionReport) -> Vec<(u64, InjectionOutcome)> {
    eprintln!("{defect}\n{report}\n{:#}", report.to_json());
    report
        .failures()
        .iter()
        .map(|result| {
            (
                result.injection.injection_point,
                result.injection.outcome.clone(),
            )
        })
        .collect()
}

/// Every point, all oracles and a step budget that a stuck run exhausts fast.
/// docs/cancellation-testing.md shows a report of these settings.
fn checked_lab() -> LabBuilder {
    lab(42)
        .with_cancellation_injection(InjectionStrategy::AllPoints)
        .with_all_oracles()
        .max_steps(1_000)
}

/// Planted defect: holds a send permit across one await. The normal path
/// commits it. Dropped at that await, `ManuallyDrop` keeps the permit from
/// releasing its slot and its obligation.
async fn leaks_a_permit_when_dropped_at_the_yield(
    cx: crate::cx::Cx,
    sender: crate::channel::mpsc::Sender<u32>,
) {
    use std::mem::ManuallyDrop;

    let permit = ManuallyDrop::new(sender.reserve(&cx).await.expect("reserve a slot"));
    crate::runtime::yield_now().await;
    ManuallyDrop::into_inner(permit)
        .try_send(7)
        .expect("the receiver is alive");
}

/// asupersync-bi2462.238: the leak is real in both runs, and only the owned
/// run can report it. The first half pins the documented limit of `run`.
#[test]
fn a_leaked_permit_is_invisible_to_run_and_found_by_run_owned() {
    use crate::channel::mpsc;
    use crate::cx::Cx;

    let channels = parking_lot::Mutex::new(Vec::new());
    let unchecked = checked_lab().run(|injector| {
        let (sender, receiver) = mpsc::channel(1);
        channels.lock().push((sender.clone(), receiver));
        InstrumentedFuture::new(
            leaks_a_permit_when_dropped_at_the_yield(Cx::for_testing(), sender),
            injector,
        )
    });
    let counts: Vec<_> = channels
        .lock()
        .iter()
        .map(|(sender, _)| sender.debug_counts())
        .collect();
    assert_eq!(
        counts,
        [(1, 0), (0, 0), (0, 1)],
        "recording sends, point 1 never starts, point 2 loses the slot"
    );
    assert!(unchecked.all_passed(), "{unchecked}");
    assert_eq!(unchecked.tests_run, 2);

    let checked = checked_lab().run_owned(|injector| {
        let (sender, receiver) = mpsc::channel(1);
        InstrumentedFuture::new(
            async move {
                let _receiver = receiver;
                let cx = Cx::current().expect("admitted task context");
                leaks_a_permit_when_dropped_at_the_yield(cx, sender).await;
            },
            injector,
        )
    });
    let failed = failed_points("leaked permit", &checked);
    assert!(
        matches!(
            failed.as_slice(),
            [(2, InjectionOutcome::Panic(message))] if message.contains("obligation leak")
        ),
        "{checked}"
    );
    assert_eq!(checked.tests_run, 2, "point 1 was tested as well");
}

/// Runs a parent that starts a child, tells it to stop and joins it. The child
/// watches the parent's flag, and cancellation only if `obeys_cancellation`.
/// Returns the report and how many children stopped because of cancellation.
fn parent_with_a_looping_child(obeys_cancellation: bool) -> (LabInjectionReport, usize) {
    use crate::channel::mpsc;
    use crate::cx::Cx;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let cancelled = Arc::new(AtomicUsize::new(0));
    let report = checked_lab().run_owned(|injector| {
        let cancelled = Arc::clone(&cancelled);
        InstrumentedFuture::new(
            async move {
                let cx = Cx::current().expect("admitted task context");
                let stop = Arc::new(AtomicBool::new(false));
                let child_stop = Arc::clone(&stop);
                let (started, mut running) = mpsc::channel(1);
                let mut child = cx
                    .spawn(move |child_cx| async move {
                        started
                            .send(&child_cx, ())
                            .await
                            .expect("the parent waits for this");
                        while !child_stop.load(Ordering::Relaxed) {
                            if obeys_cancellation && child_cx.checkpoint().is_err() {
                                cancelled.fetch_add(1, Ordering::Relaxed);
                                return;
                            }
                            crate::runtime::yield_now().await;
                        }
                    })
                    .expect("admit the child");
                running.recv(&cx).await.expect("the child started");
                stop.store(true, Ordering::Relaxed);
                child.join(&cx).await.expect("the child stopped");
            },
            injector,
        )
    });
    (report, cancelled.load(Ordering::Relaxed))
}

#[test]
fn run_owned_finds_a_child_task_that_ignores_cancellation() {
    let (report, cancelled) = parent_with_a_looping_child(false);
    let failed = failed_points("child ignores cancellation", &report);
    assert!(
        matches!(failed.as_slice(), [(2, InjectionOutcome::Timeout)]),
        "only the drop before the stop flag leaves the child running: {report}"
    );
    assert_eq!(report.tests_run, report.total_await_points);
    assert_eq!(cancelled, 0);
}

/// Control: the region close cancels and drains the same child once it looks at
/// its context, so leaving it unjoined is not a leak.
#[test]
fn run_owned_accepts_a_child_task_that_obeys_cancellation() {
    let (report, cancelled) = parent_with_a_looping_child(true);
    assert!(report.all_passed(), "{report}");
    assert_eq!(report.tests_run, report.total_await_points);
    assert_eq!(cancelled, 1, "exactly point 2 left a child to the region");
}

/// The race waits for its loser, so a loser that never ends already blocks the
/// recording run. That run is reported as point zero.
#[test]
fn run_owned_finds_a_race_whose_loser_ignores_cancellation() {
    use crate::cx::Cx;
    use std::pin::Pin;

    let report = checked_lab().run_owned(|injector| {
        InstrumentedFuture::new(
            async {
                let cx = Cx::current().expect("admitted task context");
                let branches: Vec<Pin<Box<dyn Future<Output = u32> + Send>>> = vec![
                    Box::pin(async { 1 }),
                    Box::pin(std::future::pending::<u32>()),
                ];
                cx.race_drained(branches)
                    .await
                    .expect("the first branch wins")
            },
            injector,
        )
    });
    let failed = failed_points("race loser ignores cancellation", &report);
    assert!(
        matches!(failed.as_slice(), [(0, InjectionOutcome::Timeout)]),
        "{report}"
    );
    assert_eq!(
        report.tests_run, 1,
        "a failed recording ends the exploration"
    );
}

#[test]
fn run_owned_finds_a_finalizer_that_never_finishes() {
    use crate::cx::{ChildRegionSpec, Cx};
    use std::sync::atomic::{AtomicBool, Ordering};

    let report = checked_lab().run_owned(|injector| {
        InstrumentedFuture::new(
            async {
                let cx = Cx::current().expect("admitted task context");
                let work = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .expect("open the region");
                let flushed = Arc::new(AtomicBool::new(false));
                let seen = Arc::clone(&flushed);
                work.defer_async(async move {
                    // Waits for a step that only the normal path takes.
                    while !seen.load(Ordering::Relaxed) {
                        crate::runtime::yield_now().await;
                    }
                })
                .await
                .expect("register the finalizer");
                crate::runtime::yield_now().await;
                flushed.store(true, Ordering::Relaxed);
                work.close().await.expect("close the region");
            },
            injector,
        )
    });
    let failed = failed_points("finalizer never finishes", &report);
    assert!(
        matches!(
            failed.as_slice(),
            [
                (3, InjectionOutcome::Timeout),
                (4, InjectionOutcome::Timeout)
            ]
        ),
        "every drop between registration and the flush: {report}"
    );
    assert_eq!(report.tests_run, report.total_await_points);
}

/// Control: no oracle can miss a finalizer that was never registered. The
/// report is green although the cleanup never ran, so a test has to assert the
/// effect of its cleanup itself.
#[test]
fn run_owned_cannot_see_a_finalizer_that_was_never_registered() {
    use crate::cx::{ChildRegionSpec, Cx};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let cleaned = Arc::new(AtomicUsize::new(0));
    let report = checked_lab().run_owned(|injector| {
        let cleaned = Arc::clone(&cleaned);
        InstrumentedFuture::new(
            async move {
                let cx = Cx::current().expect("admitted task context");
                let work = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .expect("open the region");
                // Dropped without an await, so the request is never made.
                drop(work.defer_async(async move {
                    cleaned.fetch_add(1, Ordering::Relaxed);
                }));
                crate::runtime::yield_now().await;
                work.close().await.expect("close the region");
            },
            injector,
        )
    });
    assert!(report.all_passed(), "{report}");
    assert!(report.tests_run >= 3, "{report}");
    assert_eq!(cleaned.load(Ordering::Relaxed), 0);
}

/// Control: no oracle knows that two balances belong together. The report is
/// green although one run lost the money, so a test has to check its own data
/// after every run, as docs/cancellation-testing.md does.
#[test]
fn run_owned_cannot_see_a_half_done_transfer() {
    use std::sync::atomic::{AtomicI64, Ordering};

    let runs = parking_lot::Mutex::new(Vec::new());
    let report = checked_lab().run_owned(|injector| {
        let balances = Arc::new((AtomicI64::new(100), AtomicI64::new(0)));
        runs.lock().push(Arc::clone(&balances));
        InstrumentedFuture::new(
            async move {
                crate::runtime::yield_now().await;
                balances.0.fetch_sub(30, Ordering::Relaxed);
                crate::runtime::yield_now().await;
                balances.1.fetch_add(30, Ordering::Relaxed);
            },
            injector,
        )
    });
    assert!(report.all_passed(), "{report}");
    let balances: Vec<_> = runs
        .lock()
        .iter()
        .map(|run| (run.0.load(Ordering::Relaxed), run.1.load(Ordering::Relaxed)))
        .collect();
    assert_eq!(
        balances,
        [(70, 30), (100, 0), (100, 0), (70, 0)],
        "recording, then the points 1 to 3"
    );
}

/// A pasted reproduction must be able to fail the way the report did.
#[test]
fn reproduction_code_repeats_the_check_that_failed() {
    let mut result = LabInjectionResult {
        injection: InjectionResult::success(3, 2),
        oracle_violations: vec![],
    };
    let plain = result.reproduction_code(9);
    assert!(plain.contains("runner.run_owned("), "{plain}");
    assert!(!plain.contains("with_all_oracles"), "{plain}");

    let mut suite = OracleSuite::new();
    let region = RegionId::from_arena(ArenaIndex::new(1, 1));
    let task = crate::types::TaskId::from_arena(ArenaIndex::new(2, 1));
    suite.task_leak.on_spawn(task, region, Time::ZERO);
    suite.task_leak.on_region_close(region, Time::ZERO);
    result.oracle_violations = suite.check_all(Time::ZERO);
    assert!(!result.oracle_violations.is_empty());
    let checked = result.reproduction_code(9);
    assert!(
        checked.contains("AtSequence(3))\n    .with_all_oracles();"),
        "{checked}"
    );
}

#[cfg(feature = "tracing-integration")]
#[test]
fn asking_for_oracles_logs_a_warning_only_where_they_check_nothing() {
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct Warnings(Arc<parking_lot::Mutex<Vec<String>>>);

    struct Fields(String);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warnings {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut fields = Fields(String::new());
                event.record(&mut fields);
                self.0.lock().push(fields.0);
            }
        }
    }

    let warnings = Warnings::default();
    let subscriber = tracing_subscriber::registry().with(warnings.clone());
    let count = || {
        warnings
            .0
            .lock()
            .iter()
            .filter(|text| text.contains("the oracles have nothing to check"))
            .count()
    };
    tracing::subscriber::with_default(subscriber, || {
        let ready = |injector| InstrumentedFuture::new(async { 42_u32 }, injector);
        assert!(lab(1).run(ready).all_passed());
        assert_eq!(count(), 0, "no oracles requested");
        assert!(lab(1).with_all_oracles().run_owned(ready).all_passed());
        assert_eq!(count(), 0, "the owned run checks them");
        assert!(lab(1).with_all_oracles().run(ready).all_passed());
        assert_eq!(count(), 1);
    });
}
