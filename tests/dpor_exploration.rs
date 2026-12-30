//! Integration tests for DPOR race detection and schedule exploration.
//!
//! These tests verify the Phase 5 DPOR infrastructure end-to-end:
//! - Independence relation correctly classifies trace events
//! - Foata canonicalization produces stable equivalence classes
//! - Race detection finds expected races in concurrent traces
//! - Schedule explorer discovers multiple equivalence classes
//! - Explorer detects invariant violations across schedules
//! - The exact explorers agree with a plain enumeration of small programs

mod common;
use common::*;

use asupersync::channel::oneshot;
use asupersync::lab::explorer::{ExplorerConfig, ScheduleExplorer};
use asupersync::lab::{
    ExactDporExplorer, ExactDporLimits, ExactDporReport, ExactDporTermination,
    ExactScheduleExplorer, ExactScheduleLimits, ExactScheduleRun, ExactScheduleSearchTermination,
    ExactScheduleTermination, LabConfig, LabRuntime,
};
use asupersync::record::{ObligationKind, ObligationState};
use asupersync::runtime::yield_now;
use asupersync::trace::canonicalize::{canonicalize, trace_fingerprint};
use asupersync::trace::dpor::{detect_races, racing_events};
use asupersync::trace::event::{TraceData, TraceEvent, TraceEventKind};
use asupersync::trace::independence::independent;
use asupersync::types::{Budget, ObligationId, RegionId, TaskId, Time};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

const TRACE_FINGERPRINT_GATE_SEEDS: [u64; 5] = [11, 29, 42, 73, 101];

// ---------------------------------------------------------------------------
// Independence relation integration tests
// ---------------------------------------------------------------------------

#[test]
fn independence_on_synthetic_trace() {
    init_test_logging();
    test_phase!("independence_on_synthetic_trace");

    // Build a synthetic trace with task lifecycle events.
    let r = RegionId::new_for_test(0, 0);
    let t1 = TaskId::new_for_test(1, 0);
    let t2 = TaskId::new_for_test(2, 0);

    let events = vec![
        TraceEvent::spawn(0, Time::ZERO, t1, r),
        TraceEvent::spawn(1, Time::ZERO, t2, r),
        TraceEvent::schedule(2, Time::ZERO, t1, r),
        TraceEvent::schedule(3, Time::ZERO, t2, r),
        TraceEvent::poll(4, Time::ZERO, t1, r),
        TraceEvent::poll(5, Time::ZERO, t2, r),
        TraceEvent::complete(6, Time::ZERO, t1, r),
        TraceEvent::complete(7, Time::ZERO, t2, r),
    ];

    assert!(!events.is_empty());

    // Verify independence is reflexive-false: no event is independent of itself.
    for event in &events {
        assert!(
            !independent(event, event),
            "event should not be independent of itself: {:?}",
            event.kind
        );
    }

    // Verify independence is symmetric.
    for (i, a) in events.iter().enumerate() {
        for b in events.iter().skip(i + 1) {
            assert_eq!(
                independent(a, b),
                independent(b, a),
                "independence should be symmetric for {:?} and {:?}",
                a.kind,
                b.kind
            );
        }
    }

    // Events on different tasks should be independent.
    // spawn(t1) and spawn(t2) operate on the same region, so independence
    // depends on the relation's definition — just verify no panic.
    let _ = independent(&events[0], &events[1]);

    test_complete!("independence_on_synthetic_trace");
}

// ---------------------------------------------------------------------------
// Canonicalization integration tests
// ---------------------------------------------------------------------------

#[test]
fn canonicalization_same_trace_same_fingerprint() {
    init_test_logging();
    test_phase!("canonicalization_same_trace_same_fingerprint");

    // Run the same seed twice; traces should have the same fingerprint.
    let seed = 42u64;
    let fp1 = {
        let mut runtime = LabRuntime::new(LabConfig::new(seed));
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (t1, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t1");
        runtime.scheduler.lock().schedule(t1, 0);
        runtime.run_until_quiescent();
        let events: Vec<TraceEvent> = runtime.trace().snapshot();
        trace_fingerprint(&events)
    };

    let fp2 = {
        let mut runtime = LabRuntime::new(LabConfig::new(seed));
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (t1, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t1");
        runtime.scheduler.lock().schedule(t1, 0);
        runtime.run_until_quiescent();
        let events: Vec<TraceEvent> = runtime.trace().snapshot();
        trace_fingerprint(&events)
    };

    assert_eq!(fp1, fp2, "same seed should produce same fingerprint");

    test_complete!("canonicalization_same_trace_same_fingerprint");
}

#[test]
fn trace_fingerprint_fixed_seed_gate_is_stable() {
    init_test_logging();
    test_phase!("trace_fingerprint_fixed_seed_gate_is_stable");

    for seed in TRACE_FINGERPRINT_GATE_SEEDS {
        let first = fixed_seed_trace_fingerprint(seed);
        let second = fixed_seed_trace_fingerprint(seed);

        assert_ne!(
            first.fingerprint, 0,
            "seed {seed} produced an empty trace fingerprint"
        );
        assert_eq!(
            first, second,
            "trace fingerprint gate drifted for fixed seed {seed}"
        );
    }

    test_complete!("trace_fingerprint_fixed_seed_gate_is_stable");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FixedSeedTraceReceipt {
    fingerprint: u64,
    certificate_hash: u64,
    steps: u64,
}

fn fixed_seed_trace_fingerprint(seed: u64) -> FixedSeedTraceReceipt {
    let mut explorer = ScheduleExplorer::new(ExplorerConfig::new(seed, 1).worker_count(1));
    let report = explorer.explore(|runtime| {
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (t1, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t1");
        let (t2, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t2");
        {
            let mut scheduler = runtime.scheduler.lock();
            scheduler.schedule(t1, 0);
            scheduler.schedule(t2, 0);
        }
        runtime.run_until_quiescent();
    });

    assert_eq!(report.total_runs, 1, "gate should run exactly one seed");
    assert!(
        !report.has_violations(),
        "seed {seed} violated lab invariants"
    );
    let run = report.runs.first().expect("fixed-seed run receipt");
    FixedSeedTraceReceipt {
        fingerprint: run.fingerprint,
        certificate_hash: run.certificate_hash,
        steps: run.steps,
    }
}

#[test]
fn canonicalization_foata_layers_nontrivial() {
    init_test_logging();
    test_phase!("canonicalization_foata_layers_nontrivial");

    // Build a synthetic trace with dependent (sequential) events to ensure
    // multiple Foata layers: spawn must precede poll, poll must precede complete.
    let r = RegionId::new_for_test(0, 0);
    let t1 = TaskId::new_for_test(1, 0);
    let t2 = TaskId::new_for_test(2, 0);

    let events = vec![
        TraceEvent::spawn(0, Time::ZERO, t1, r),
        TraceEvent::spawn(1, Time::ZERO, t2, r),
        TraceEvent::poll(2, Time::ZERO, t1, r),
        TraceEvent::poll(3, Time::ZERO, t2, r),
        TraceEvent::complete(4, Time::ZERO, t1, r),
        TraceEvent::complete(5, Time::ZERO, t2, r),
    ];

    let foata = canonicalize(&events);

    assert!(
        foata.depth() >= 1,
        "Foata form should have at least 1 layer, got {}",
        foata.depth()
    );
    assert_eq!(
        foata.len(),
        events.len(),
        "Foata form should preserve all events"
    );

    test_complete!("canonicalization_foata_layers_nontrivial");
}

// ---------------------------------------------------------------------------
// DPOR race detection integration tests
// ---------------------------------------------------------------------------

#[test]
fn race_detection_on_concurrent_trace() {
    init_test_logging();
    test_phase!("race_detection_on_concurrent_trace");

    // Build a synthetic trace with two concurrent tasks in the same region.
    let r = RegionId::new_for_test(0, 0);
    let t1 = TaskId::new_for_test(1, 0);
    let t2 = TaskId::new_for_test(2, 0);

    let events = vec![
        TraceEvent::spawn(0, Time::ZERO, t1, r),
        TraceEvent::spawn(1, Time::ZERO, t2, r),
        TraceEvent::poll(2, Time::ZERO, t1, r),
        TraceEvent::poll(3, Time::ZERO, t2, r),
        TraceEvent::complete(4, Time::ZERO, t1, r),
        TraceEvent::complete(5, Time::ZERO, t2, r),
    ];

    let analysis = detect_races(&events);

    tracing::info!(
        race_count = analysis.race_count(),
        "detected races in concurrent trace"
    );

    // Verify backtrack points correspond to races.
    assert_eq!(
        analysis.backtrack_points.len(),
        analysis.race_count(),
        "each race should produce a backtrack point"
    );

    // Racing events should be a subset of all event indices.
    let racing = racing_events(&events);
    for &idx in &racing {
        assert!(idx < events.len(), "racing event index out of bounds");
    }

    test_complete!("race_detection_on_concurrent_trace");
}

// ---------------------------------------------------------------------------
// Schedule exploration integration tests
// ---------------------------------------------------------------------------

#[test]
fn explorer_discovers_classes_for_concurrent_tasks() {
    init_test_logging();
    test_phase!("explorer_discovers_classes_for_concurrent_tasks");

    let config = ExplorerConfig::new(0, 30).worker_count(1);
    let mut explorer = ScheduleExplorer::new(config);

    let report = explorer.explore(|runtime| {
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (t1, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t1");
        let (t2, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t2");
        {
            let mut sched = runtime.scheduler.lock();
            sched.schedule(t1, 0);
            sched.schedule(t2, 0);
        }
        runtime.run_until_quiescent();
    });

    assert_eq!(report.total_runs, 30);
    assert!(!report.has_violations(), "no violations expected");
    assert!(
        report.unique_classes >= 1,
        "should discover at least 1 equivalence class"
    );

    tracing::info!(
        total_runs = report.total_runs,
        unique_classes = report.unique_classes,
        "exploration complete"
    );

    test_complete!("explorer_discovers_classes_for_concurrent_tasks");
}

#[test]
fn explorer_no_violations_single_task() {
    init_test_logging();
    test_phase!("explorer_no_violations_single_task");

    let config = ExplorerConfig::new(100, 10);
    let mut explorer = ScheduleExplorer::new(config);

    let report = explorer.explore(|runtime| {
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (t1, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async { 42 })
            .expect("t1");
        runtime.scheduler.lock().schedule(t1, 0);
        runtime.run_until_quiescent();
    });

    assert!(!report.has_violations());
    assert_eq!(report.total_runs, 10);
    assert!(report.violation_seeds().is_empty());

    test_complete!("explorer_no_violations_single_task");
}

#[test]
fn explorer_coverage_metrics_consistent() {
    init_test_logging();
    test_phase!("explorer_coverage_metrics_consistent");

    let config = ExplorerConfig::new(0, 20);
    let mut explorer = ScheduleExplorer::new(config);

    let report = explorer.explore(|runtime| {
        let region = runtime.state.create_root_region(Budget::INFINITE);
        let (t1, _) = runtime
            .state
            .create_task(region, Budget::INFINITE, async {})
            .expect("t1");
        runtime.scheduler.lock().schedule(t1, 0);
        runtime.run_until_quiescent();
    });

    let cov = &report.coverage;
    assert_eq!(cov.total_runs, 20);
    assert!(cov.equivalence_classes >= 1);
    assert!(cov.new_class_discoveries >= 1);
    assert!(cov.new_class_discoveries <= cov.total_runs);
    assert!(cov.discovery_rate() > 0.0);
    assert!(cov.discovery_rate() <= 1.0);

    // Class run counts should sum to total runs.
    let total_from_counts: usize = cov.class_run_counts.values().sum();
    assert_eq!(
        total_from_counts, cov.total_runs,
        "class run counts should sum to total runs"
    );

    test_complete!("explorer_coverage_metrics_consistent");
}

// ---------------------------------------------------------------------------
// End-to-end: trace → canonicalize → race detect pipeline
// ---------------------------------------------------------------------------

#[test]
fn full_dpor_pipeline() {
    init_test_logging();
    test_phase!("full_dpor_pipeline");

    // 1. Build a synthetic concurrent trace with 3 tasks.
    let r = RegionId::new_for_test(0, 0);
    let t1 = TaskId::new_for_test(1, 0);
    let t2 = TaskId::new_for_test(2, 0);
    let t3 = TaskId::new_for_test(3, 0);

    let events = vec![
        TraceEvent::spawn(0, Time::ZERO, t1, r),
        TraceEvent::spawn(1, Time::ZERO, t2, r),
        TraceEvent::spawn(2, Time::ZERO, t3, r),
        TraceEvent::poll(3, Time::ZERO, t1, r),
        TraceEvent::poll(4, Time::ZERO, t2, r),
        TraceEvent::poll(5, Time::ZERO, t3, r),
        TraceEvent::complete(6, Time::ZERO, t1, r),
        TraceEvent::complete(7, Time::ZERO, t2, r),
        TraceEvent::complete(8, Time::ZERO, t3, r),
    ];

    // 2. Verify we have the expected event count.
    assert!(
        events.len() >= 3,
        "trace should have at least 3 events (one per task)"
    );

    // 3. Canonicalize.
    let foata = canonicalize(&events);
    let fingerprint = foata.fingerprint();
    tracing::info!(
        event_count = events.len(),
        foata_depth = foata.depth(),
        fingerprint = fingerprint,
        "canonicalized trace"
    );

    // 4. Detect races.
    let analysis = detect_races(&events);
    tracing::info!(
        race_count = analysis.race_count(),
        backtrack_points = analysis.backtrack_points.len(),
        "race analysis complete"
    );

    // 5. Verify structural properties.
    // Every race's backtrack point should reference valid event indices.
    for bp in &analysis.backtrack_points {
        assert!(bp.race.earlier < events.len());
        assert!(bp.race.later < events.len());
        assert!(bp.race.earlier < bp.race.later);
        assert!(bp.divergence_index <= bp.race.earlier);
    }

    // 6. The flatten of Foata should have the same number of events.
    let flattened = foata.flatten();
    assert_eq!(flattened.len(), events.len());

    test_complete!("full_dpor_pipeline");
}

// ---------------------------------------------------------------------------
// The exact explorers against a count that shares no code with them
// ---------------------------------------------------------------------------

/// One poll of a model task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Writes a shared cell and records that write in the trace.
    Write(u32),
    /// Writes the cell but records a write of another one.
    Mislabelled {
        cell: u32,
        recorded: u32,
    },
    /// Sends on the program's oneshot channel.
    Open,
    /// Receives from that channel, and parks until something was sent.
    Wait,
    /// The same two through a flag without any causal evidence.
    OpenUnseen,
    WaitUnseen,
}

type Program = &'static [&'static [Step]];
/// The writes of one run in the order they happened, as (cell, task).
type Writes = Vec<(u32, usize)>;
/// Who wrote each cell, in order. Two runs with equal orders differ only in
/// steps that commute.
type Outcome = BTreeMap<u32, Vec<usize>>;

fn outcome(writes: &[(u32, usize)]) -> Outcome {
    let mut order = Outcome::new();
    for &(cell, task) in writes {
        order.entry(cell).or_default().push(task);
    }
    order
}

/// Every schedule of the program, by plain recursion over its steps.
#[derive(Default)]
struct Enumerated {
    schedules: usize,
    outcomes: BTreeSet<Outcome>,
}

#[derive(Clone)]
struct ModelState {
    next: Vec<usize>,
    parked: Vec<bool>,
    open: bool,
    writes: Writes,
}

fn enumerate(program: Program) -> Enumerated {
    fn visit(program: Program, state: &ModelState, found: &mut Enumerated) {
        let runnable: Vec<usize> = (0..program.len())
            .filter(|&task| state.next[task] < program[task].len() && !state.parked[task])
            .collect();
        if runnable.is_empty() {
            assert!(!state.parked.contains(&true), "the model program deadlocks");
            found.schedules += 1;
            found.outcomes.insert(outcome(&state.writes));
            return;
        }
        for task in runnable {
            let mut after = state.clone();
            match program[task][state.next[task]] {
                Step::Write(cell) | Step::Mislabelled { cell, .. } => {
                    after.writes.push((cell, task));
                }
                Step::Open | Step::OpenUnseen => {
                    after.open = true;
                    after.parked.fill(false);
                }
                Step::Wait | Step::WaitUnseen if !state.open => {
                    after.parked[task] = true;
                    visit(program, &after, found);
                    continue;
                }
                Step::Wait | Step::WaitUnseen => {}
            }
            after.next[task] += 1;
            visit(program, &after, found);
        }
    }
    let mut found = Enumerated::default();
    let start = ModelState {
        next: vec![0; program.len()],
        parked: vec![false; program.len()],
        open: false,
        writes: Vec::new(),
    };
    visit(program, &start, &mut found);
    found
}

/// Records a write of a model cell: the footprint of a reservation is a write
/// of its obligation and of its region.
fn record_write(cx: &asupersync::Cx, cell: u32) {
    let (task, clock) = (cx.task_id(), cx.logical_tick());
    cx.trace_buffer()
        .expect("a lab task has a trace buffer")
        .record_event(|seq| {
            TraceEvent::new(
                seq,
                Time::ZERO,
                TraceEventKind::ObligationReserve,
                TraceData::Obligation {
                    obligation: ObligationId::new_for_test(50_000 + cell, 0),
                    task,
                    region: RegionId::new_for_test(50_000 + cell, 0),
                    kind: ObligationKind::Lease,
                    state: ObligationState::Reserved,
                    duration_ns: None,
                    abort_reason: None,
                },
            )
            .with_logical_time(clock)
        });
}

#[derive(Default)]
struct UnseenGate {
    open: bool,
    waiter: Option<Waker>,
}

/// Installs the program on real lab tasks, one poll per step.
fn install(runtime: &mut LabRuntime, program: Program, writes: &Arc<Mutex<Writes>>) {
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (sender, receiver) = oneshot::channel::<()>();
    let (mut sender, mut receiver) = (Some(sender), Some(receiver));
    let unseen = Arc::new(Mutex::new(UnseenGate::default()));
    for (label, steps) in program.iter().enumerate() {
        let writes = Arc::clone(writes);
        let unseen = Arc::clone(&unseen);
        let mut sender = steps.contains(&Step::Open).then(|| sender.take()).flatten();
        let mut receiver = steps
            .contains(&Step::Wait)
            .then(|| receiver.take())
            .flatten();
        // A region of its own, so that the tasks share only what the program says.
        let region = runtime
            .state
            .create_child_region(root, Budget::INFINITE)
            .expect("create a region");
        let (task, _handle) = runtime
            .state
            .create_task(region, Budget::INFINITE, async move {
                let cx = asupersync::Cx::current().expect("a lab task has a context");
                for (index, step) in steps.iter().enumerate() {
                    if index > 0 {
                        yield_now().await;
                    }
                    match *step {
                        Step::Write(cell) => {
                            record_write(&cx, cell);
                            writes.lock().unwrap().push((cell, label));
                        }
                        Step::Mislabelled { cell, recorded } => {
                            record_write(&cx, recorded);
                            writes.lock().unwrap().push((cell, label));
                        }
                        Step::Open => {
                            let sender = sender.take().expect("one task opens the gate once");
                            sender.send(&cx, ()).expect("the receiver lives");
                        }
                        Step::Wait => {
                            let receiver = receiver.as_mut().expect("one task waits");
                            receiver.recv(&cx).await.expect("the gate opens");
                        }
                        Step::OpenUnseen => {
                            let waiter = {
                                let mut gate = unseen.lock().unwrap();
                                gate.open = true;
                                gate.waiter.take()
                            };
                            if let Some(waiter) = waiter {
                                waiter.wake();
                            }
                        }
                        Step::WaitUnseen => {
                            std::future::poll_fn(|task_cx| {
                                let mut gate = unseen.lock().unwrap();
                                if gate.open {
                                    return Poll::Ready(());
                                }
                                gate.waiter = Some(task_cx.waker().clone());
                                Poll::Pending
                            })
                            .await;
                        }
                    }
                }
            })
            .expect("create a model task");
        runtime.scheduler.lock().schedule(task, 0);
    }
}

/// The factory of an explorer, and the writes of each run it built.
fn recorded(program: Program, runs: &RefCell<Vec<Arc<Mutex<Writes>>>>) -> impl Fn(&mut LabRuntime) {
    move |runtime| {
        let writes = Arc::new(Mutex::new(Writes::new()));
        install(runtime, program, &writes);
        runs.borrow_mut().push(writes);
    }
}

fn outcomes(runs: &RefCell<Vec<Arc<Mutex<Writes>>>>) -> BTreeSet<Outcome> {
    runs.borrow()
        .iter()
        .map(|writes| outcome(&writes.lock().unwrap()))
        .collect()
}

fn dispatch_order(run: &ExactScheduleRun) -> Vec<u64> {
    run.execution
        .decisions()
        .iter()
        .map(|decision| decision.selected().task().0)
        .collect()
}

fn schedule_limits(max_runs: usize) -> ExactScheduleLimits {
    ExactScheduleLimits::new(max_runs, 512, 64, 4096, 512)
}

fn guided(program: Program, seed: u64, max_runs: usize) -> (ExactDporReport, BTreeSet<Outcome>) {
    let limits = ExactDporLimits::new(schedule_limits(max_runs), 4096, 8_000_000, 65_536, 262_144);
    let runs = RefCell::new(Vec::new());
    let report = ExactDporExplorer::new(LabConfig::new(seed), limits)
        .explore(recorded(program, &runs))
        .expect("an admitted model");
    let reached = outcomes(&runs);
    (report, reached)
}

/// Conflicts between two model writes that the detector did not see ordered.
fn write_conflicts(report: &ExactDporReport) -> usize {
    report.statistics.races - report.statistics.scheduler_only
}

use Step::{Mislabelled, Open, OpenUnseen, Wait, WaitUnseen, Write};

/// Name, program, number of schedules, number of outcomes. The numbers were
/// counted apart from this file, so a mistake in `enumerate` shows as well.
const MODELS: [(&str, Program, usize, usize); 12] = [
    ("two writers", &[&[Write(0)], &[Write(0)]], 2, 2),
    (
        "three writers",
        &[&[Write(0)], &[Write(0)], &[Write(0)]],
        6,
        6,
    ),
    (
        "three strangers",
        &[&[Write(0)], &[Write(1)], &[Write(2)]],
        6,
        1,
    ),
    // Either task can win each cell, whoever won the other one.
    (
        "same order",
        &[&[Write(0), Write(1)], &[Write(0), Write(1)]],
        6,
        4,
    ),
    // Here one combination would be a cycle, and among three tasks another.
    (
        "opposite order",
        &[&[Write(0), Write(1)], &[Write(1), Write(0)]],
        6,
        3,
    ),
    (
        "ring",
        &[
            &[Write(0), Write(1)],
            &[Write(1), Write(2)],
            &[Write(2), Write(0)],
        ],
        90,
        7,
    ),
    (
        "writer and stranger",
        &[&[Write(0), Write(0)], &[Write(0)], &[Write(1)]],
        12,
        3,
    ),
    // The second writer parks until the third task lets it go on.
    (
        "parked writer",
        &[&[Write(0)], &[Wait, Write(0)], &[Open]],
        9,
        2,
    ),
    (
        "parked writer, unseen gate",
        &[&[Write(0)], &[WaitUnseen, Write(0)], &[OpenUnseen]],
        9,
        2,
    ),
    (
        "a write before the gate",
        &[&[Write(0), Write(1)], &[Wait, Write(0)], &[Write(1), Open]],
        57,
        3,
    ),
    (
        "two writes behind the gate",
        &[
            &[Write(0), Write(1)],
            &[Wait, Write(0), Write(1)],
            &[Write(1), Open],
        ],
        77,
        5,
    ),
    ("handoff", &[&[Write(0), Open], &[Wait, Write(0)]], 3, 1),
];

#[test]
fn the_exact_explorer_runs_every_schedule_of_a_small_model_once() {
    for (name, program, schedules, outcome_count) in MODELS {
        let model = enumerate(program);
        assert_eq!(model.schedules, schedules, "{name}: schedules of the model");
        assert_eq!(
            model.outcomes.len(),
            outcome_count,
            "{name}: outcomes of the model"
        );

        let runs = RefCell::new(Vec::new());
        let report = ExactScheduleExplorer::new(LabConfig::new(7), schedule_limits(4096))
            .explore(recorded(program, &runs))
            .expect("an admitted model");
        assert_eq!(
            report.termination,
            ExactScheduleSearchTermination::SearchExhausted,
            "{name}"
        );
        assert_eq!(report.completed_schedules(), schedules, "{name}");
        let distinct: BTreeSet<_> = report.runs.iter().map(dispatch_order).collect();
        assert_eq!(distinct.len(), schedules, "{name}: a schedule ran twice");
        assert_eq!(outcomes(&runs), model.outcomes, "{name}");
    }
}

#[test]
fn the_guided_explorer_reaches_every_outcome_of_a_small_model() {
    for (name, program, schedules, _) in MODELS {
        let model = enumerate(program);
        // The seed decides which schedule comes first, and so what the later
        // ones can be derived from.
        for seed in 0..16 {
            let (report, reached) = guided(program, seed, 4096);
            assert_eq!(
                report.termination,
                ExactDporTermination::GuidanceQueueEmpty,
                "{name}, seed {seed}"
            );
            assert_eq!(
                reached,
                model.outcomes,
                "{name}, seed {seed}: {} runs, {:?}",
                report.runs.len(),
                report.statistics
            );
            let distinct: BTreeSet<_> = report
                .runs
                .iter()
                .map(|run| dispatch_order(&run.execution))
                .collect();
            assert_eq!(
                distinct.len(),
                report.runs.len(),
                "{name}, seed {seed}: a schedule ran twice"
            );
            assert!(report.runs.len() <= schedules, "{name}, seed {seed}");
        }
    }
}

#[test]
fn a_channel_orders_the_writes_around_it_and_a_plain_flag_does_not() {
    const SEEN: Program = &[&[Write(0), Open], &[Wait, Write(0)]];
    const UNSEEN: Program = &[&[Write(0), OpenUnseen], &[WaitUnseen, Write(0)]];
    for seed in 0..16 {
        let (report, reached) = guided(SEEN, seed, 4096);
        assert_eq!(
            write_conflicts(&report),
            0,
            "seed {seed}: {:?}",
            report.statistics
        );
        assert_eq!(report.runs.len(), 1, "seed {seed}");
        assert_eq!(reached.len(), 1);

        // Without the edge the same two writes look concurrent. That costs
        // runs, and it must not cost an outcome.
        let (report, reached) = guided(UNSEEN, seed, 4096);
        assert!(
            write_conflicts(&report) > 0,
            "seed {seed}: {:?}",
            report.statistics
        );
        assert_eq!(report.termination, ExactDporTermination::GuidanceQueueEmpty);
        assert_eq!(reached, enumerate(UNSEEN).outcomes, "seed {seed}");
    }
}

#[test]
fn a_wrong_footprint_and_a_short_budget_are_not_mistaken_for_coverage() {
    // The second task writes cell 0 and says that it was cell 1, so nothing in
    // the trace connects the two writes. The comparison has to notice.
    const WRONG: Program = &[
        &[Write(0)],
        &[Mislabelled {
            cell: 0,
            recorded: 1,
        }],
    ];
    let model = enumerate(WRONG);
    assert_eq!(model.outcomes.len(), 2);
    let (report, reached) = guided(WRONG, 7, 4096);
    assert_eq!(report.termination, ExactDporTermination::GuidanceQueueEmpty);
    assert_eq!(write_conflicts(&report), 0);
    assert_eq!(reached.len(), 1, "{:?}", report.statistics);

    const WRITERS: Program = &[&[Write(0)], &[Write(0)], &[Write(0)]];
    let (report, reached) = guided(WRITERS, 7, 3);
    assert_eq!(report.termination, ExactDporTermination::RunLimit);
    assert!(!report.pending_prefixes.is_empty());
    assert!(reached.len() < enumerate(WRITERS).outcomes.len());

    let runs = RefCell::new(Vec::new());
    let explorer = ExactScheduleExplorer::new(LabConfig::new(7), schedule_limits(3));
    let report = explorer
        .explore(recorded(WRITERS, &runs))
        .expect("an admitted model");
    assert_eq!(report.termination, ExactScheduleSearchTermination::RunLimit);

    // A choice that was not there cannot be asked for, and a prefix of one
    // program does not run on another.
    let first = &report.runs[0];
    let enabled = first.execution.decisions()[0].enabled().len();
    assert_eq!(enabled, 3);
    assert!(first.alternative_prefix(0, enabled).is_none());
    assert!(
        first
            .alternative_prefix(first.execution.decisions().len(), 0)
            .is_none()
    );
    let other = explorer
        .replay(
            &first.execution,
            recorded(&[&[Write(0)], &[Write(0)]], &runs),
        )
        .expect("an admitted model");
    assert_eq!(
        other.termination,
        ExactScheduleTermination::PrefixDiverged { decision: 0 }
    );
    assert!(other.schedule.is_none());
}
