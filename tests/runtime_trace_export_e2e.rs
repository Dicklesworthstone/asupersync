//! Behavioral proof that a production runtime's trace can be exported and
//! fed to the lab analysis tools.
//!
//! The README promises "trace capture/replay: debug production issues
//! locally". Until `Runtime::trace_snapshot` there was no public way to get
//! a production trace out of the runtime. This test spawns real tasks on a
//! production runtime, exports the trace, and asserts:
//!
//! - every spawned task has a `Spawn` and a `Complete` event carrying its
//!   task id (the same canonical schema the lab records);
//! - the lab analysis entry points accept the production trace:
//!   `normalize_trace_default` returns a trace of the same length, and
//!   `HappensBeforeGraph::from_trace` / `RaceDetector::from_trace` run on it;
//! - `RuntimeHandle::trace_snapshot` returns the same view;
//! - planted negative: an unused runtime exports no `Spawn` event; driving
//!   an empty root exports exactly that root's `Spawn` and `Complete` events.
//!
//! No-claim: this does not prove schedule re-execution (replay of a
//! production interleaving in the lab is a separate gap), nor completeness
//! of the ring buffer beyond its configured capacity.

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::lab::{LabRuntime, NativeTraceAnalysisError, NativeTraceAnalysisLimits};
use asupersync::runtime::{RuntimeBuilder, yield_now};
use asupersync::trace::capture::{ScheduleCaptureArchiveError, ScheduleCaptureArchiveLimits};
use asupersync::trace::{
    HappensBeforeGraph, RaceDetector, ScheduleCaptureError, ScheduleCaptureSnapshot, TraceData,
    TraceEvent, TraceEventKind, normalize_trace_default,
};
use asupersync::types::TaskId;

fn task_events(
    events: &[TraceEvent],
    kind: TraceEventKind,
    task_id: TaskId,
) -> impl Iterator<Item = &TraceEvent> {
    events.iter().filter(move |event| {
        event.kind == kind && matches!(event.data, TraceData::Task { task, .. } if task == task_id)
    })
}

#[test]
fn production_trace_exports_spawn_and_complete_for_every_task() {
    // Default trace storage profile: a 4096-event ring buffer.
    let runtime = RuntimeBuilder::current_thread()
        .capture_schedules(true)
        .build()
        .expect("build runtime");
    let task_ids: Vec<TaskId> = runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        let mut handles = Vec::new();
        for i in 0..3u32 {
            let handle = cx
                .spawn(move |_task_cx| async move {
                    for _ in 0..2 {
                        yield_now().await;
                    }
                    i * 10
                })
                .expect("spawn");
            handles.push(handle);
        }
        let mut ids = Vec::new();
        for (i, mut handle) in handles.into_iter().enumerate() {
            let value = handle.join(&cx).await.expect("join");
            assert_eq!(value, (i as u32) * 10);
            // Canonical id only after admission, so read it after the join.
            ids.push(handle.task_id());
        }
        ids
    });

    let events = runtime.trace_snapshot();
    assert!(
        !events.is_empty(),
        "the production runtime must record trace events"
    );
    for task_id in &task_ids {
        assert!(
            task_events(&events, TraceEventKind::Spawn, *task_id)
                .next()
                .is_some(),
            "missing Spawn event for {task_id:?}"
        );
        assert!(
            task_events(&events, TraceEventKind::Complete, *task_id)
                .next()
                .is_some(),
            "missing Complete event for {task_id:?}"
        );
    }
    // Sequence numbers are strictly increasing in the exported order.
    assert!(events.windows(2).all(|pair| pair[0].seq < pair[1].seq));

    // The lab analysis tools accept the production trace as-is.
    let (normalized, result) = normalize_trace_default(&events);
    assert_eq!(
        normalized.len(),
        events.len(),
        "normalization must not lose events"
    );
    let _ = result;
    let graph = HappensBeforeGraph::from_trace(&events);
    let _ = graph;
    let detector = RaceDetector::from_trace(&events);
    // Three independent tasks that touch no shared resource: the detector
    // must at least run to completion; its race count is reported but not
    // asserted (see the DPOR clock-mode gap bead).
    let _ = detector.races().len();

    let via_handle = runtime
        .handle()
        .trace_snapshot()
        .expect("strong handle can snapshot");
    assert!(via_handle.len() >= events.len());

    let capture = runtime
        .schedule_capture_snapshot()
        .expect("capture enabled");
    assert_native_analysis_round_trip(&capture, &task_ids);
}

fn assert_native_analysis_round_trip(capture: &ScheduleCaptureSnapshot, task_ids: &[TaskId]) {
    let report = LabRuntime::analyze_native_capture(capture, NativeTraceAnalysisLimits::default())
        .expect("complete native workload admits offline analysis");
    assert_eq!(report.source_events(), capture.events());
    assert_eq!(report.canonical_trace().len(), capture.events().len());
    for task_id in task_ids {
        let position = |kind| {
            report
                .source_events()
                .iter()
                .position(|event| {
                    event.kind == kind
                        && matches!(event.data, TraceData::Task { task, .. } if task == *task_id)
                })
                .expect("task lifecycle observation is preserved")
        };
        assert!(
            report.happens_before_graph().happens_before(
                position(TraceEventKind::Spawn),
                position(TraceEventKind::Complete),
            ),
            "the native task's own lifecycle remains ordered"
        );
    }

    let archive_limits = ScheduleCaptureArchiveLimits::default();
    let archive = capture.to_bytes(archive_limits).expect("encode capture");
    let reopened = LabRuntime::analyze_native_capture_archive(
        archive.as_bytes(),
        archive_limits,
        NativeTraceAnalysisLimits::default(),
    )
    .expect("validated archive admits the same offline analysis");
    assert_eq!(reopened.source_events(), report.source_events());
    assert_eq!(
        reopened.canonical_trace().flatten(),
        report.canonical_trace().flatten()
    );
    assert_eq!(reopened.fingerprint(), report.fingerprint());
    assert_eq!(reopened.races(), report.races());
    assert_eq!(
        reopened.production_schedule().steps().collect::<Vec<_>>(),
        report.production_schedule().steps().collect::<Vec<_>>(),
    );
}

#[test]
fn runtime_that_spawned_nothing_exports_no_spawn_events_planted_negative() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let events = runtime.trace_snapshot();
    assert!(
        events
            .iter()
            .all(|event| event.kind != TraceEventKind::Spawn),
        "no task was spawned, so no Spawn event may appear: {events:?}"
    );

    let root = runtime.block_on(async { Cx::current().expect("root cx").task_id() });
    let events = runtime.trace_snapshot();
    for kind in [TraceEventKind::Spawn, TraceEventKind::Complete] {
        assert_eq!(
            task_events(&events, kind, root).count(),
            1,
            "the empty root is still a real task: {events:?}"
        );
        assert_eq!(
            events.iter().filter(|event| event.kind == kind).count(),
            1,
            "the empty root must not create phantom child tasks: {events:?}"
        );
    }
}

fn captured_workload(yields: usize) -> ScheduleCaptureSnapshot {
    let runtime = RuntimeBuilder::current_thread()
        .capture_schedules(true)
        .build()
        .expect("build capture runtime");
    runtime.block_on(async {
        let cx = Cx::current().expect("caller context");
        let mut task = cx
            .spawn(move |_| async move {
                for _ in 0..yields {
                    yield_now().await;
                }
            })
            .expect("spawn captured task");
        task.join(&cx).await.expect("join captured task");
    });
    runtime
        .schedule_capture_snapshot()
        .expect("capture enabled")
}

#[test]
fn native_trace_analysis_enforces_explicit_work_budgets_and_archive_integrity() {
    let capture = captured_workload(2);
    let events = capture.events().len();
    assert!(events > 1);
    let pairs = events * (events - 1) / 2;
    let exact = NativeTraceAnalysisLimits::new(events, pairs);
    let report = LabRuntime::analyze_native_capture(&capture, exact)
        .expect("exact finite work budgets admit every observation");
    assert_eq!(report.source_events().len(), events);
    assert!(matches!(
        LabRuntime::analyze_native_capture(
            &capture,
            NativeTraceAnalysisLimits::new(events - 1, pairs),
        ),
        Err(NativeTraceAnalysisError::EventLimit { events: count, limit })
            if count == events && limit == events - 1
    ));
    assert!(matches!(
        LabRuntime::analyze_native_capture(
            &capture,
            NativeTraceAnalysisLimits::new(events, pairs - 1),
        ),
        Err(NativeTraceAnalysisError::PairLimit { pairs: count, limit })
            if count == pairs && limit == pairs - 1
    ));

    let archive_limits = ScheduleCaptureArchiveLimits::default();
    let archive = capture.to_bytes(archive_limits).expect("encode capture");
    let mut corrupted = archive.as_bytes().to_vec();
    *corrupted.last_mut().expect("archive has checksum") ^= 1;
    assert!(matches!(
        LabRuntime::analyze_native_capture_archive(&corrupted, archive_limits, exact),
        Err(NativeTraceAnalysisError::Archive(
            ScheduleCaptureArchiveError::Integrity
        ))
    ));
    assert!(matches!(
        LabRuntime::analyze_native_capture_archive(
            &archive.as_bytes()[..16],
            archive_limits,
            exact,
        ),
        Err(NativeTraceAnalysisError::Archive(
            ScheduleCaptureArchiveError::Truncated
        ))
    ));
}

#[test]
fn native_trace_analysis_refuses_parked_tasks_until_their_lifecycle_completes() {
    let runtime = RuntimeBuilder::current_thread()
        .capture_schedules(true)
        .build()
        .expect("build capture runtime");
    runtime.block_on(async {
        let cx = Cx::current().expect("caller context");
        let (started_tx, mut started_rx) = oneshot::channel();
        let (release_tx, mut release_rx) = oneshot::channel();
        let mut task = cx
            .spawn(move |task_cx| async move {
                started_tx.send(&task_cx, ()).expect("announce task entry");
                release_rx
                    .recv(&task_cx)
                    .await
                    .expect("release parked task");
            })
            .expect("spawn parked task");
        started_rx.recv(&cx).await.expect("task entered");
        let task_id = task.task_id();
        // On a current-thread runtime, the child returns Pending before this
        // caller resumes. Check its retained Yield instead of relying on time.
        let partial = runtime
            .schedule_capture_snapshot()
            .expect("capture enabled");
        assert!(
            task_events(partial.events(), TraceEventKind::Yield, task_id)
                .next()
                .is_some(),
            "the child genuinely parked before analysis"
        );
        assert!(
            task_events(partial.events(), TraceEventKind::Complete, task_id)
                .next()
                .is_none()
        );
        assert!(matches!(
            LabRuntime::analyze_native_capture(&partial, NativeTraceAnalysisLimits::default()),
            Err(NativeTraceAnalysisError::Capture(
                ScheduleCaptureError::UnfinishedTasks { count }
            )) if count > 0
        ));
        release_tx.send(&cx, ()).expect("unpark child");
        task.join(&cx).await.expect("join completed child");
    });
    let complete = runtime
        .schedule_capture_snapshot()
        .expect("capture enabled");
    LabRuntime::analyze_native_capture(&complete, NativeTraceAnalysisLimits::default())
        .expect("the completed workload is admissible");
}

#[test]
fn native_trace_analysis_refuses_eviction_even_after_valid_archive_reopening() {
    let capture = captured_workload(2_048);
    let dropped = capture.dropped_events();
    assert!(
        dropped > 0,
        "the workload must overflow the native trace ring"
    );
    assert!(matches!(
        LabRuntime::analyze_native_capture(&capture, NativeTraceAnalysisLimits::default()),
        Err(NativeTraceAnalysisError::Capture(
            ScheduleCaptureError::Truncated { dropped_events }
        )) if dropped_events == dropped
    ));
    let archive_limits = ScheduleCaptureArchiveLimits::default();
    let archive = capture
        .to_bytes(archive_limits)
        .expect("encode partial capture");
    assert!(matches!(
        LabRuntime::analyze_native_capture_archive(
            archive.as_bytes(),
            archive_limits,
            NativeTraceAnalysisLimits::default(),
        ),
        Err(NativeTraceAnalysisError::Capture(
            ScheduleCaptureError::Truncated { dropped_events }
        )) if dropped_events == dropped
    ));
}

#[test]
fn native_trace_analysis_refuses_a_capture_without_actual_polls() {
    let runtime = RuntimeBuilder::current_thread()
        .capture_schedules(true)
        .build()
        .expect("build capture runtime");
    let capture = runtime
        .schedule_capture_snapshot()
        .expect("capture enabled");
    assert!(matches!(
        LabRuntime::analyze_native_capture(&capture, NativeTraceAnalysisLimits::default()),
        Err(NativeTraceAnalysisError::Capture(
            ScheduleCaptureError::NoPolls
        ))
    ));
}
