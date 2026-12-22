//! Deterministic LabRuntime race suite for GH#101:
//! Races task spawn, cancel, wake, MPSC channel delivery, obligations, and
//! region close across deterministic seeds and verifies:
//!   - zero leaked obligations (`pending_obligation_count() == 0`)
//!   - zero dropped wakes (all tasks reach terminal state within bounded steps)
//!   - zero double completions (each task body finishes at most once)
//!   - zero successful region closes with live work (`check_invariants()` empty)

use asupersync::channel::mpsc;
use asupersync::cx::Cx;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::runtime::yield_now;
use asupersync::trace::TraceEvent;
use asupersync::trace::distributed::LogicalTime;
use asupersync::types::{Budget, CancelReason, SystemPressure};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Races spawned yielding tasks, pre- and post-poll cancellation, MPSC wakeups,
/// obligations, and region close under a single deterministic Lab seed.
fn run_spawn_wake_cancel_close_race(seed: u64) -> (u64, usize, usize, usize, Vec<TraceEvent>) {
    let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(50_000));
    let root = lab.state.create_root_region(Budget::INFINITE);

    let completions = Arc::new(AtomicUsize::new(0));
    let double_completions = Arc::new(AtomicUsize::new(0));
    let messages_received = Arc::new(AtomicUsize::new(0));

    let comp_clone = Arc::clone(&completions);
    let dbl_clone = Arc::clone(&double_completions);
    let msg_clone = Arc::clone(&messages_received);

    let (driver_id, _driver_handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("driver Cx::current");

            // 1. Bounded MPSC ping-pong exercising the single-lock Sender fast path
            //    and post-bi2462.269 waker-free Receiver wake delivery.
            let (tx, mut rx) = mpsc::channel::<u64>(2);
            let msg_counter = Arc::clone(&msg_clone);
            let comp_a = Arc::clone(&comp_clone);
            let dbl_a = Arc::clone(&dbl_clone);
            let consumer_runs = Arc::new(AtomicUsize::new(0));
            let consumer_runs_bg = Arc::clone(&consumer_runs);
            let mut consumer = cx
                .spawn(move |child_cx| async move {
                    while let Ok(v) = rx.recv(&child_cx).await {
                        msg_counter.fetch_add(1, Ordering::Relaxed);
                        if v % 3 == 0 {
                            yield_now().await;
                        }
                    }
                    if consumer_runs_bg.fetch_add(1, Ordering::AcqRel) > 0 {
                        dbl_a.fetch_add(1, Ordering::Relaxed);
                    }
                    comp_a.fetch_add(1, Ordering::Relaxed);
                })
                .expect("spawn consumer");

            // 2. Spawn burst of short-lived empty + yielding tasks, racing immediate abort vs join.
            let mut empty_handles = Vec::with_capacity(8);
            let mut empty_runs = Vec::with_capacity(8);
            for i in 0..8usize {
                let comp_i = Arc::clone(&comp_clone);
                let dbl_i = Arc::clone(&dbl_clone);
                let task_runs = Arc::new(AtomicUsize::new(0));
                let task_runs_bg = Arc::clone(&task_runs);
                empty_runs.push(task_runs);
                let h = cx
                    .spawn(move |_child_cx| async move {
                        if task_runs_bg.fetch_add(1, Ordering::AcqRel) > 0 {
                            dbl_i.fetch_add(1, Ordering::Relaxed);
                        }
                        comp_i.fetch_add(1, Ordering::Relaxed);
                        i
                    })
                    .expect("spawn empty");
                empty_handles.push(h);
            }

            let mut cancel_handles = Vec::with_capacity(8);
            let mut cancel_runs = Vec::with_capacity(8);
            for i in 0..8usize {
                let comp_i = Arc::clone(&comp_clone);
                let dbl_i = Arc::clone(&dbl_clone);
                let task_runs = Arc::new(AtomicUsize::new(0));
                let task_runs_bg = Arc::clone(&task_runs);
                cancel_runs.push(task_runs);
                let tx_i = tx.clone();
                let h = cx
                    .spawn(move |child_cx| async move {
                        // Reserve a real two-phase MPSC SendPermit obligation on half
                        // the tasks to exercise lazy obligation admission + clean
                        // abort/commit under cancellation races.
                        let maybe_permit = if i % 2 == 0 {
                            tx_i.reserve(&child_cx).await.ok()
                        } else {
                            None
                        };
                        for _ in 0..4 {
                            if child_cx.checkpoint().is_err() {
                                if let Some(permit) = maybe_permit {
                                    permit.abort();
                                }
                                if task_runs_bg.fetch_add(1, Ordering::AcqRel) > 0 {
                                    dbl_i.fetch_add(1, Ordering::Relaxed);
                                }
                                comp_i.fetch_add(1, Ordering::Relaxed);
                                return 0usize;
                            }
                            yield_now().await;
                        }
                        if let Some(permit) = maybe_permit {
                            permit.send(1000 + i as u64);
                        }
                        if task_runs_bg.fetch_add(1, Ordering::AcqRel) > 0 {
                            dbl_i.fetch_add(1, Ordering::Relaxed);
                        }
                        comp_i.fetch_add(1, Ordering::Relaxed);
                        1usize
                    })
                    .expect("spawn cancellable");
                cancel_handles.push(h);
            }

            // Interleave channel sends with immediate and delayed aborts.
            for (idx, h) in cancel_handles.iter().enumerate() {
                if idx % 2 == 0 {
                    h.abort();
                }
            }
            for v in 0..12u64 {
                if tx.send(&cx, v).await.is_err() {
                    break;
                }
                if v == 4 {
                    for (idx, h) in cancel_handles.iter().enumerate() {
                        if idx % 2 == 1 {
                            h.abort();
                        }
                    }
                }
            }
            drop(tx);

            // Join every spawned task through its retirement barrier.
            for (i, mut h) in empty_handles.into_iter().enumerate() {
                if let Ok(val) = h.join(&cx).await {
                    assert_eq!(val, i, "empty task returned wrong value");
                }
                assert!(
                    empty_runs[i].load(Ordering::Acquire) <= 1,
                    "empty task {i} completed more than once"
                );
            }
            for (i, mut h) in cancel_handles.into_iter().enumerate() {
                let _ = h.join(&cx).await;
                assert!(
                    cancel_runs[i].load(Ordering::Acquire) <= 1,
                    "cancellable task {i} completed more than once"
                );
            }
            let _ = consumer.join(&cx).await;
            assert!(
                consumer_runs.load(Ordering::Acquire) <= 1,
                "consumer task completed more than once"
            );
        })
        .expect("create driver task");

    lab.scheduler.lock().schedule(driver_id, 0);

    // Step partially on alternating seeds and race a region cancel/close.
    if seed % 3 == 0 {
        for _ in 0..((seed % 17) + 3) {
            lab.step_for_test();
        }
        let reason = CancelReason::shutdown();
        let effects = lab.state.cancel_request(root, &reason, None);
        let (to_cancel, wakes) = effects.into_parts();
        {
            let mut sched = lab.scheduler.lock();
            for (tid, prio) in to_cancel {
                sched.schedule_cancel(tid, prio);
            }
        }
        wakes.dispatch();
    }

    let steps = lab.run_until_quiescent();
    assert!(
        lab.is_quiescent(),
        "seed {seed}: runtime failed to reach quiescence (dropped wake or live work)"
    );
    let pending_obligations = lab.state.pending_obligation_count();
    let violations = lab.check_invariants();
    assert_eq!(
        pending_obligations, 0,
        "seed {seed}: leaked {pending_obligations} obligations"
    );
    assert!(
        violations.is_empty(),
        "seed {seed}: invariant violations detected: {violations:?}"
    );
    assert_eq!(
        double_completions.load(Ordering::Relaxed),
        0,
        "seed {seed}: observed double completion"
    );

    let trace = lab.trace().snapshot();
    (
        steps,
        completions.load(Ordering::Relaxed),
        messages_received.load(Ordering::Relaxed),
        violations.len(),
        trace,
    )
}

#[test]
fn audit101_lab_race_cancel_wake_close_across_32_seeds() {
    for seed in 0..32u64 {
        let (steps, completions, msgs, violations, trace) = run_spawn_wake_cancel_close_race(seed);
        assert_eq!(violations, 0, "seed {seed}: invariant violations");
        assert!(steps > 0, "seed {seed}: expected nonzero execution steps");
        assert!(!trace.is_empty(), "seed {seed}: expected non-empty trace");
        // Non-cancelled seeds must deliver at least all 12 driver MPSC messages
        // (plus any committed SendPermits from non-aborted workers) with zero dropped wakes.
        if seed % 3 != 0 {
            assert!(
                msgs >= 12,
                "seed {seed}: dropped MPSC wake/message (got {msgs} < 12)"
            );
            assert!(
                completions >= 9,
                "seed {seed}: expected empty + consumer tasks to complete (got {completions})"
            );
        }
    }
}

#[test]
fn audit101_lab_replay_determinism_identical_across_runs() {
    for seed in [0u64, 1, 7, 15, 21] {
        let (s1, c1, m1, v1, trace1) = run_spawn_wake_cancel_close_race(seed);
        let (s2, c2, m2, v2, trace2) = run_spawn_wake_cancel_close_race(seed);
        assert_eq!(
            (s1, c1, m1, v1),
            (s2, c2, m2, v2),
            "seed {seed}: deterministic lab replay counts diverged"
        );
        assert!(
            !trace1.is_empty(),
            "seed {seed}: trace replay must record real trace events"
        );
        assert_eq!(
            trace1, trace2,
            "seed {seed}: deterministic lab trace event sequence diverged (len {} vs {})",
            trace1.len(),
            trace2.len()
        );
    }
}

#[test]
fn bi2462_270_with_pressure_shares_clock_observability_and_obligation_admission() {
    let mut lab = LabRuntime::new(LabConfig::new(270).max_steps(10_000));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let verified = Arc::new(AtomicUsize::new(0));
    let verified_bg = Arc::clone(&verified);

    let (tid, _handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("driver Cx::current");
            // Force Arc::make_mut(&mut self.handles) BEFORE touching the
            // lazy logical clock, observability state, or obligation admission.
            let cx2 = cx.clone().with_pressure(Arc::new(SystemPressure::new()));

            // 1. Inline Lamport clock must promote and share one Arc<LamportClock>
            // across clones so ticks stay strictly monotonic instead of duplicating.
            let raw = |t: LogicalTime| {
                let LogicalTime::Lamport(lt) = t else {
                    assert!(
                        matches!(t, LogicalTime::Lamport(_)),
                        "expected Lamport logical time, got {t:?}"
                    );
                    return 0;
                };
                lt.raw()
            };
            let t1 = raw(cx.logical_tick());
            let t2 = raw(cx2.logical_tick());
            let t3 = raw(cx.logical_tick());
            assert!(
                t1 < t2 && t2 < t3,
                "cloned CxHandles split Lamport clock: t1={t1}, t2={t2}, t3={t3}"
            );

            // 2. Observability mutations on one handle must remain visible on its clone.
            cx.set_request_id("req-shared-bi2462-270");
            assert_eq!(
                cx2.request_id().as_deref(),
                Some("req-shared-bi2462-270"),
                "cloned CxHandles split LazyObservability state"
            );
            assert_eq!(
                cx.diagnostic_context().span_id(),
                cx2.diagnostic_context().span_id(),
                "cloned CxHandles diverged span_id"
            );

            // 3. Obligation admission must remain shared and cleanly tracked.
            let (tx, mut rx) = mpsc::channel::<u64>(1);
            let permit = tx.reserve(&cx2).await.expect("reserve via derived cx");
            permit.send(42);
            assert_eq!(rx.recv(&cx).await.expect("recv"), 42);

            verified_bg.fetch_add(1, Ordering::Relaxed);
        })
        .expect("create task");

    lab.scheduler.lock().schedule(tid, 0);
    lab.run_until_quiescent();
    assert_eq!(verified.load(Ordering::Relaxed), 1);
    assert_eq!(lab.state.pending_obligation_count(), 0);
    assert!(lab.check_invariants().is_empty());
}

#[test]
fn bi2462_270_child_spawn_inherits_parent_span_id_from_untouched_parent() {
    let mut lab = LabRuntime::new(LabConfig::new(2700).max_steps(10_000));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let verified = Arc::new(AtomicUsize::new(0));
    let verified_bg = Arc::clone(&verified);

    let (tid, _handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("driver Cx::current");
            // Intentionally do NOT call cx.diagnostic_context() before spawning!
            let mut child = cx
                .spawn(move |child_cx| async move { child_cx.diagnostic_context() })
                .expect("spawn child");
            let child_diag = child.join(&cx).await.expect("join child");
            let parent_diag = cx.diagnostic_context();
            assert!(
                parent_diag.span_id().is_some(),
                "parent must have a span_id"
            );
            assert_eq!(
                child_diag.parent_span_id(),
                parent_diag.span_id(),
                "child spawned from untouched parent lost parent_span_id linkage"
            );
            assert_ne!(
                child_diag.span_id(),
                parent_diag.span_id(),
                "child must mint its own distinct span_id"
            );
            verified_bg.fetch_add(1, Ordering::Relaxed);
        })
        .expect("create task");

    lab.scheduler.lock().schedule(tid, 0);
    lab.run_until_quiescent();
    assert_eq!(verified.load(Ordering::Relaxed), 1);
    assert_eq!(lab.state.pending_obligation_count(), 0);
    assert!(lab.check_invariants().is_empty());
}
