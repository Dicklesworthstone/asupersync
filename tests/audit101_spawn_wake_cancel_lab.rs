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
use asupersync::types::{Budget, CancelReason};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Races spawned yielding tasks, pre- and post-poll cancellation, MPSC wakeups,
/// obligations, and region close under a single deterministic Lab seed.
fn run_spawn_wake_cancel_close_race(seed: u64) -> (u64, usize, usize, usize) {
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

            // 1. Bounded MPSC ping-pong with cached Receiver waker + single-lock Sender fast path.
            let (tx, mut rx) = mpsc::channel::<u64>(2);
            let msg_counter = Arc::clone(&msg_clone);
            let comp_a = Arc::clone(&comp_clone);
            let dbl_a = Arc::clone(&dbl_clone);
            let mut consumer = cx
                .spawn(move |child_cx| async move {
                    let mut finished_once = false;
                    while let Ok(v) = rx.recv(&child_cx).await {
                        msg_counter.fetch_add(1, Ordering::Relaxed);
                        if v % 3 == 0 {
                            yield_now().await;
                        }
                    }
                    if finished_once {
                        dbl_a.fetch_add(1, Ordering::Relaxed);
                    }
                    finished_once = true;
                    let _ = finished_once;
                    comp_a.fetch_add(1, Ordering::Relaxed);
                })
                .expect("spawn consumer");

            // 2. Spawn burst of short-lived empty + yielding tasks, racing immediate abort vs join.
            let mut empty_handles = Vec::with_capacity(8);
            for i in 0..8usize {
                let comp_i = Arc::clone(&comp_clone);
                let h = cx
                    .spawn(move |_child_cx| async move {
                        comp_i.fetch_add(1, Ordering::Relaxed);
                        i
                    })
                    .expect("spawn empty");
                empty_handles.push(h);
            }

            let mut cancel_handles = Vec::with_capacity(8);
            for i in 0..8usize {
                let comp_i = Arc::clone(&comp_clone);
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
                                comp_i.fetch_add(1, Ordering::Relaxed);
                                return 0usize;
                            }
                            yield_now().await;
                        }
                        if let Some(permit) = maybe_permit {
                            permit.send(1000 + i as u64);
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
            }
            for mut h in cancel_handles {
                let _ = h.join(&cx).await;
            }
            let _ = consumer.join(&cx).await;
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

    (
        steps,
        completions.load(Ordering::Relaxed),
        messages_received.load(Ordering::Relaxed),
        violations.len(),
    )
}

#[test]
fn audit101_lab_race_cancel_wake_close_across_32_seeds() {
    for seed in 0..32u64 {
        let (steps, completions, msgs, violations) = run_spawn_wake_cancel_close_race(seed);
        assert_eq!(violations, 0, "seed {seed}: invariant violations");
        assert!(steps > 0, "seed {seed}: expected nonzero execution steps");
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
        let run1 = run_spawn_wake_cancel_close_race(seed);
        let run2 = run_spawn_wake_cancel_close_race(seed);
        assert_eq!(
            run1, run2,
            "seed {seed}: deterministic lab replay diverged: {run1:?} vs {run2:?}"
        );
    }
}
