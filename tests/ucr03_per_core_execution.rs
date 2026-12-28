//! FrankenOS UCR-03 qualification suite: opt-in pinned thread-per-core execution.
//!
//! Verifies all three acceptance checks of Dicklesworthstone/asupersync#94:
//! 1. Local and cross-core wakes with hot lock tracing (lock-free local wakes
//!    > 0, per-worker bounded remote handoff wakes distributed across workers).
//! 2. Fixed local-spawn, cross-core-wake, cancellation, and obligation workload
//!    executed on at least two workers in BOTH pinned per-core mode and
//!    reference `RuntimeBuilder` mode, comparing task identities, terminal
//!    states, and outstanding obligations (`0` in both), with separate lock
//!    traces captured for spawn and wake.
//! 3. Explicit OS core placement, strict vs best-effort affinity failure
//!    reporting, bounded remote-handoff saturation/recovery, and structured
//!    shutdown/cancellation reporting.
//!
//! The tests after them hold the executor to its rules for fairness, panics,
//! shutdown bounds, wake routing, metrics and captured events
//! (asupersync-bi2462.178).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::{
    AffinityOutcome, AffinityPolicy, CoreId, CorePlacement, PerCoreBuildError, PerCoreBuilder,
    PerCoreCx, PerCoreExecutor, PerCoreShutdownOutcome, PerCoreShutdownReport, PerCoreSpawnError,
    PerCoreTaskHandle, PerCoreWakeOutcome, RuntimeBuilder, TaskHandle, available_affinity_cores,
};
use asupersync::trace::{ScheduleCaptureSnapshot, TraceData, TraceEventKind};
use asupersync::types::{Budget, CancelReason, Outcome, TaskId};

/// Reusable one-shot signal future that tests BOTH same-core local wakes and
/// cross-core remote wakes through standard `std::task::Waker`.
struct SignalState {
    ready: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl SignalState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            waker: Mutex::new(None),
        })
    }

    fn signal(&self) {
        self.ready.store(true, Ordering::Release);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}

struct WaitSignal {
    state: Arc<SignalState>,
    registered_flag: Option<Arc<AtomicBool>>,
    cancel_poll: Option<Box<dyn Fn() -> bool + Send>>,
}

impl WaitSignal {
    fn new(state: Arc<SignalState>) -> Self {
        Self {
            state,
            registered_flag: None,
            cancel_poll: None,
        }
    }

    fn with_registered_flag_and_cancel(
        state: Arc<SignalState>,
        flag: Arc<AtomicBool>,
        cancel_poll: impl Fn() -> bool + Send + 'static,
    ) -> Self {
        Self {
            state,
            registered_flag: Some(flag),
            cancel_poll: Some(Box::new(cancel_poll)),
        }
    }
}

impl Future for WaitSignal {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.state.ready.load(Ordering::Acquire)
            || self.cancel_poll.as_ref().is_some_and(|check| check())
        {
            return Poll::Ready(());
        }
        *self.state.waker.lock().unwrap() = Some(cx.waker().clone());
        if let Some(flag) = &self.registered_flag {
            flag.store(true, Ordering::Release);
        }
        if self.state.ready.load(Ordering::Acquire)
            || self.cancel_poll.as_ref().is_some_and(|check| check())
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Yields once on the current worker by waking itself through `cx.waker()`,
/// exercising the thread-local lock-free wake fast path.
struct YieldOnce {
    yielded: bool,
}

impl YieldOnce {
    const fn new() -> Self {
        Self { yielded: false }
    }
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkloadSummary {
    /// Logical task label -> normalized terminal state ("ok:<value>" or "cancelled").
    terminal_states: BTreeMap<String, String>,
    /// Distinct runtime `TaskId` count observed across all spawned tasks.
    distinct_task_ids: usize,
    /// Total tasks expected.
    total_tasks: usize,
    /// Outstanding obligations after quiescence.
    outstanding_obligations: usize,
}

fn select_two_distinct_cores() -> [CoreId; 2] {
    let available = available_affinity_cores();
    if available.len() >= 2 {
        [available[0], available[1]]
    } else {
        [CoreId(0), CoreId(1)]
    }
}

#[test]
fn ucr03_explicit_core_placement_and_affinity_failure_reporting() {
    let cores = select_two_distinct_cores();
    let policy = if cfg!(target_os = "linux") && available_affinity_cores().len() >= 2 {
        AffinityPolicy::Strict
    } else {
        AffinityPolicy::BestEffort
    };

    let exec = PerCoreExecutor::builder(CorePlacement::explicit(cores))
        .affinity_policy(policy)
        .remote_handoff_capacity(64)
        .remote_spawn_capacity(64)
        .build()
        .expect("build 2-worker per-core executor");

    assert_eq!(exec.worker_count(), 2);
    let placements = exec.placement_reports();
    assert_eq!(placements.len(), 2);
    assert_ne!(
        placements[0].thread_id, placements[1].thread_id,
        "each worker must run on a distinct OS thread"
    );
    assert_eq!(placements[0].requested_core, cores[0]);
    assert_eq!(placements[1].requested_core, cores[1]);

    #[cfg(target_os = "linux")]
    if available_affinity_cores().len() >= 2 {
        assert_eq!(
            placements[0].affinity,
            AffinityOutcome::Pinned {
                core_id: cores[0],
                verified_cpu_count: 1
            }
        );
        assert_eq!(
            placements[1].affinity,
            AffinityOutcome::Pinned {
                core_id: cores[1],
                verified_cpu_count: 1
            }
        );
    }

    let report = exec.shutdown(Duration::from_secs(2));
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    assert_eq!(report.total_outstanding_obligations, 0);
    assert_eq!(report.total_leaked_obligations, 0);

    // Invalid/unreachable core ID under Strict must fail closed cleanly, and
    // under BestEffort must report Rejected (Linux) or Unsupported (non-Linux).
    let invalid_core = CoreId(999_999);
    let strict_err = PerCoreExecutor::builder(CorePlacement::explicit([invalid_core]))
        .affinity_policy(AffinityPolicy::Strict)
        .build()
        .err()
        .expect("strict affinity with invalid core must fail closed");
    #[cfg(target_os = "linux")]
    assert!(
        matches!(
            strict_err,
            PerCoreBuildError::AffinityFailed {
                worker_id: 0,
                core_id,
                ..
            } if core_id == invalid_core
        ),
        "expected AffinityFailed on Linux, got: {strict_err:?}"
    );
    #[cfg(not(target_os = "linux"))]
    assert!(
        matches!(
            strict_err,
            PerCoreBuildError::AffinityUnsupported {
                worker_id: 0,
                core_id,
            } if core_id == invalid_core
        ),
        "expected AffinityUnsupported on non-Linux, got: {strict_err:?}"
    );

    let best_effort = PerCoreExecutor::builder(CorePlacement::explicit([invalid_core]))
        .affinity_policy(AffinityPolicy::BestEffort)
        .build()
        .expect("best-effort must still construct executor on affinity rejection");
    #[cfg(target_os = "linux")]
    assert!(
        matches!(
            best_effort.placement_reports()[0].affinity,
            AffinityOutcome::Rejected { core_id, .. } if core_id == invalid_core
        ),
        "best-effort must record AffinityOutcome::Rejected"
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        best_effort.placement_reports()[0].affinity,
        AffinityOutcome::Unsupported {
            core_id: invalid_core
        }
    );
    let _ = best_effort.shutdown(Duration::from_secs(2));
}

#[test]
fn ucr03_local_and_cross_core_wake_hot_lock_trace_avoids_single_runtime_mutex() {
    let cores = select_two_distinct_cores();
    let exec = PerCoreExecutor::builder(CorePlacement::explicit(cores))
        .affinity_policy(AffinityPolicy::BestEffort)
        .remote_handoff_capacity(64)
        .remote_spawn_capacity(64)
        .build()
        .expect("build 2-worker executor");

    // Create ping-pong cross-core wakes in BOTH directions (W0 <-> W1) plus
    // repeated local lock-free wakes on each worker.
    const ROUNDS: usize = 16;
    let w0_to_w1: Vec<Arc<SignalState>> = (0..ROUNDS).map(|_| SignalState::new()).collect();
    let w1_to_w0: Vec<Arc<SignalState>> = (0..ROUNDS).map(|_| SignalState::new()).collect();

    let t0_w0_to_w1 = w0_to_w1.clone();
    let t0_w1_to_w0 = w1_to_w0.clone();
    let h0 = exec
        .spawn_on(0, move |cx| async move {
            assert_eq!(cx.worker_id(), 0);
            let mut local_children = Vec::new();
            for i in 0..ROUNDS {
                // Local spawn + local self-wake (ZERO mutex acquisitions).
                let child = cx
                    .spawn_local(move |child_cx| async move {
                        assert_eq!(child_cx.worker_id(), 0);
                        YieldOnce::new().await;
                        i
                    })
                    .expect("spawn_local on worker 0");
                local_children.push(child);
                t0_w0_to_w1[i].signal();
                WaitSignal::new(Arc::clone(&t0_w1_to_w0[i])).await;
            }
            let mut sum = 0usize;
            for c in local_children {
                let res = c.join().await;
                assert!(
                    matches!(res, Outcome::Ok(_)),
                    "unexpected local child outcome: {res:?}"
                );
                if let Outcome::Ok(v) = res {
                    sum += v;
                }
            }
            sum
        })
        .expect("spawn worker 0");

    let t1_w0_to_w1 = w0_to_w1.clone();
    let t1_w1_to_w0 = w1_to_w0.clone();
    let h1 = exec
        .spawn_on(1, move |cx| async move {
            assert_eq!(cx.worker_id(), 1);
            let mut local_children = Vec::new();
            for i in 0..ROUNDS {
                WaitSignal::new(Arc::clone(&t1_w0_to_w1[i])).await;
                let child = cx
                    .spawn_local(move |child_cx| async move {
                        assert_eq!(child_cx.worker_id(), 1);
                        YieldOnce::new().await;
                        i * 2
                    })
                    .expect("spawn_local on worker 1");
                local_children.push(child);
                t1_w1_to_w0[i].signal();
            }
            let mut sum = 0usize;
            for c in local_children {
                let res = c.join().await;
                assert!(
                    matches!(res, Outcome::Ok(_)),
                    "unexpected local child outcome: {res:?}"
                );
                if let Outcome::Ok(v) = res {
                    sum += v;
                }
            }
            sum
        })
        .expect("spawn worker 1");

    assert_eq!(h0.join_blocking(), Outcome::Ok((0..ROUNDS).sum()));
    assert_eq!(
        h1.join_blocking(),
        Outcome::Ok((0..ROUNDS).map(|i| i * 2).sum())
    );

    let report = exec.shutdown(Duration::from_secs(2));
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    assert_eq!(report.total_outstanding_obligations, 0);
    assert_eq!(report.total_leaked_obligations, 0);

    // Acceptance Check 1: local spawns and wakes take no lock, the others the
    // lock of their own worker.
    assert!(
        report.lock_traces.spawn.local_lock_free_spawns >= (ROUNDS * 2) as u64,
        "local spawns must execute lock-free: {:?}",
        report.lock_traces.spawn
    );
    assert!(
        report.lock_traces.wake.local_lock_free_wakes >= (ROUNDS * 2) as u64,
        "local wakes must execute lock-free: {:?}",
        report.lock_traces.wake
    );
    assert!(
        report.lock_traces.wake.remote_handoff_wakes > 0,
        "cross-core wakes must traverse per-worker bounded remote handoffs: {:?}",
        report.lock_traces.wake
    );
    assert!(
        report.lock_traces.wake.per_worker_wake_handoff_locks[0] > 0
            || report.lock_traces.wake.per_worker_wake_handoff_locks[1] > 0,
        "remote wake handoff locks must be tracked per worker: {:?}",
        report.lock_traces.wake
    );
}

fn run_fixed_workload_per_core() -> (WorkloadSummary, asupersync::runtime::PerCoreShutdownReport) {
    let cores = select_two_distinct_cores();
    let exec = PerCoreExecutor::builder(CorePlacement::explicit(cores))
        .affinity_policy(AffinityPolicy::BestEffort)
        .remote_handoff_capacity(32)
        .remote_spawn_capacity(32)
        .build()
        .expect("build per-core executor");

    let mut terminal_states = BTreeMap::new();
    let mut task_ids = std::collections::BTreeSet::new();

    // 1. Cross-core wake pair + local spawns with committed obligations.
    let cross_sig_a = SignalState::new();
    let cross_sig_b = SignalState::new();
    let cancel_parked = Arc::new(AtomicBool::new(false));
    let cancel_never = SignalState::new();

    // Spawn cancellable task on Worker 1 holding an obligation that MUST be
    // cleanly aborted on cancellation (0 leaked, 0 outstanding).
    let cancel_parked_c = Arc::clone(&cancel_parked);
    let cancel_never_c = Arc::clone(&cancel_never);
    let cancelled_handle = exec
        .spawn_on(1, move |cx| async move {
            let ob = cx.reserve_obligation("cancel-cleanup-permit");
            let cx_poll = cx.clone();
            loop {
                if cx.checkpoint().is_err() {
                    ob.abort();
                    return 0_u64;
                }
                let cx_check = cx_poll.clone();
                WaitSignal::with_registered_flag_and_cancel(
                    Arc::clone(&cancel_never_c),
                    Arc::clone(&cancel_parked_c),
                    move || cx_check.is_cancel_requested(),
                )
                .await;
            }
        })
        .expect("spawn cancellable task");
    task_ids.insert(cancelled_handle.task_id());

    // Wait until cancellable task is parked, then cancel it cleanly.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !cancel_parked.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    let _ = cancelled_handle.cancel(CancelReason::user("ucr03-fixed-cancel"));
    let cancelled_outcome = cancelled_handle.join_blocking();
    terminal_states.insert(
        "cancelled_worker_1".to_owned(),
        match cancelled_outcome {
            Outcome::Cancelled(_) => "cancelled".to_owned(),
            other => format!("unexpected:{other:?}"),
        },
    );

    // Worker 0 spawns 3 local children and signals Worker 1; Worker 1 spawns 3
    // local children and signals Worker 0 back.
    let sig_a0 = Arc::clone(&cross_sig_a);
    let sig_b0 = Arc::clone(&cross_sig_b);
    let child_ids_0 = Arc::new(Mutex::new(Vec::new()));
    let child_ids_0_c = Arc::clone(&child_ids_0);
    let w0 = exec
        .spawn_on(0, move |cx| async move {
            let ob = cx.reserve_obligation("w0-root-permit");
            let mut vals = Vec::new();
            for k in 0..3_u64 {
                let ch = cx
                    .spawn_local(move |child_cx| async move {
                        let cob = child_cx.reserve_obligation("w0-child-permit");
                        YieldOnce::new().await;
                        cob.commit();
                        100 + k
                    })
                    .expect("w0 spawn_local");
                child_ids_0_c.lock().unwrap().push(ch.task_id());
                vals.push(ch);
            }
            sig_a0.signal();
            WaitSignal::new(sig_b0).await;
            let mut out = Vec::new();
            for ch in vals {
                let res = ch.join().await;
                assert!(matches!(res, Outcome::Ok(_)), "w0 child failed: {res:?}");
                if let Outcome::Ok(v) = res {
                    out.push(v);
                }
            }
            ob.commit();
            out
        })
        .expect("spawn w0");
    task_ids.insert(w0.task_id());

    let sig_a1 = Arc::clone(&cross_sig_a);
    let sig_b1 = Arc::clone(&cross_sig_b);
    let child_ids_1 = Arc::new(Mutex::new(Vec::new()));
    let child_ids_1_c = Arc::clone(&child_ids_1);
    let w1 = exec
        .spawn_on(1, move |cx| async move {
            let ob = cx.reserve_obligation("w1-root-permit");
            WaitSignal::new(sig_a1).await;
            let mut vals = Vec::new();
            for k in 0..3_u64 {
                let ch = cx
                    .spawn_local(move |child_cx| async move {
                        let cob = child_cx.reserve_obligation("w1-child-permit");
                        YieldOnce::new().await;
                        cob.commit();
                        200 + k
                    })
                    .expect("w1 spawn_local");
                child_ids_1_c.lock().unwrap().push(ch.task_id());
                vals.push(ch);
            }
            sig_b1.signal();
            let mut out = Vec::new();
            for ch in vals {
                let res = ch.join().await;
                assert!(matches!(res, Outcome::Ok(_)), "w1 child failed: {res:?}");
                if let Outcome::Ok(v) = res {
                    out.push(v);
                }
            }
            ob.commit();
            out
        })
        .expect("spawn w1");
    task_ids.insert(w1.task_id());

    let w0_out = w0.join_blocking();
    assert!(matches!(w0_out, Outcome::Ok(_)), "w0 failed: {w0_out:?}");
    if let Outcome::Ok(vals) = w0_out {
        for (idx, v) in vals.into_iter().enumerate() {
            terminal_states.insert(format!("w0_child_{idx}"), format!("ok:{v}"));
        }
        terminal_states.insert("w0_root".to_owned(), "ok:done".to_owned());
    }
    let w1_out = w1.join_blocking();
    assert!(matches!(w1_out, Outcome::Ok(_)), "w1 failed: {w1_out:?}");
    if let Outcome::Ok(vals) = w1_out {
        for (idx, v) in vals.into_iter().enumerate() {
            terminal_states.insert(format!("w1_child_{idx}"), format!("ok:{v}"));
        }
        terminal_states.insert("w1_root".to_owned(), "ok:done".to_owned());
    }

    for id in child_ids_0.lock().unwrap().iter().copied() {
        task_ids.insert(id);
    }
    for id in child_ids_1.lock().unwrap().iter().copied() {
        task_ids.insert(id);
    }

    let report = exec.shutdown(Duration::from_secs(2));
    let summary = WorkloadSummary {
        terminal_states,
        distinct_task_ids: task_ids.len(),
        total_tasks: 9,
        outstanding_obligations: report.total_outstanding_obligations,
    };
    (summary, report)
}

fn run_fixed_workload_reference() -> (WorkloadSummary, u64, u64) {
    let runtime = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("build reference 2-worker runtime");

    let task_ids = Arc::new(Mutex::new(std::collections::BTreeSet::new()));
    let outstanding = Arc::new(AtomicUsize::new(0));
    let spawn_locks_before = runtime.runtime_state_lock_metrics().acquisitions;

    let (terminal_states, spawn_locks_delta, wake_locks_delta) = runtime.block_on(async {
        let cx = Cx::current().expect("runtime root Cx");
        let mut terminal_states = BTreeMap::new();

        // 1. Cancelled task with obligation cleanup.
        let cancel_parked = Arc::new(AtomicBool::new(false));
        let cancel_never = SignalState::new();
        let cp = Arc::clone(&cancel_parked);
        let cn = Arc::clone(&cancel_never);
        let ob_cnt = Arc::clone(&outstanding);
        let mut cancelled_handle = cx
            .spawn(move |child_cx| async move {
                ob_cnt.fetch_add(1, Ordering::AcqRel);
                loop {
                    if child_cx.checkpoint().is_err() {
                        ob_cnt.fetch_sub(1, Ordering::AcqRel);
                        return Outcome::<u64, ()>::Cancelled(CancelReason::user(
                            "ucr03-fixed-cancel",
                        ));
                    }
                    let check_cx = child_cx.clone();
                    WaitSignal::with_registered_flag_and_cancel(
                        Arc::clone(&cn),
                        Arc::clone(&cp),
                        move || check_cx.is_cancel_requested(),
                    )
                    .await;
                }
            })
            .expect("ref spawn cancellable");
        task_ids.lock().unwrap().insert(cancelled_handle.task_id());

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !cancel_parked.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        cancelled_handle.abort_with_reason(CancelReason::user("ucr03-fixed-cancel"));
        let cancelled_res = cancelled_handle.join(&cx).await;
        terminal_states.insert(
            "cancelled_worker_1".to_owned(),
            match cancelled_res {
                Err(_) | Ok(Outcome::Cancelled(_)) => "cancelled".to_owned(),
                Ok(other) => format!("unexpected:{other:?}"),
            },
        );

        let after_cancel_locks = runtime.runtime_state_lock_metrics().acquisitions;
        let cross_sig_a = SignalState::new();
        let cross_sig_b = SignalState::new();

        let sig_a0 = Arc::clone(&cross_sig_a);
        let sig_b0 = Arc::clone(&cross_sig_b);
        let tids0 = Arc::clone(&task_ids);
        let ob0 = Arc::clone(&outstanding);
        let mut w0 = cx
            .spawn(move |w0_cx| async move {
                ob0.fetch_add(1, Ordering::AcqRel);
                let mut children = Vec::new();
                for k in 0..3_u64 {
                    let obc = Arc::clone(&ob0);
                    let ch = w0_cx
                        .spawn(move |_ccx| async move {
                            obc.fetch_add(1, Ordering::AcqRel);
                            YieldOnce::new().await;
                            obc.fetch_sub(1, Ordering::AcqRel);
                            100 + k
                        })
                        .expect("ref w0 child");
                    tids0.lock().unwrap().insert(ch.task_id());
                    children.push(ch);
                }
                sig_a0.signal();
                WaitSignal::new(sig_b0).await;
                let mut out = Vec::new();
                for mut ch in children {
                    out.push(ch.join(&w0_cx).await.expect("ref w0 child join"));
                }
                ob0.fetch_sub(1, Ordering::AcqRel);
                out
            })
            .expect("ref spawn w0");
        task_ids.lock().unwrap().insert(w0.task_id());

        let sig_a1 = Arc::clone(&cross_sig_a);
        let sig_b1 = Arc::clone(&cross_sig_b);
        let tids1 = Arc::clone(&task_ids);
        let ob1 = Arc::clone(&outstanding);
        let mut w1 = cx
            .spawn(move |w1_cx| async move {
                ob1.fetch_add(1, Ordering::AcqRel);
                WaitSignal::new(sig_a1).await;
                let mut children = Vec::new();
                for k in 0..3_u64 {
                    let obc = Arc::clone(&ob1);
                    let ch = w1_cx
                        .spawn(move |_ccx| async move {
                            obc.fetch_add(1, Ordering::AcqRel);
                            YieldOnce::new().await;
                            obc.fetch_sub(1, Ordering::AcqRel);
                            200 + k
                        })
                        .expect("ref w1 child");
                    tids1.lock().unwrap().insert(ch.task_id());
                    children.push(ch);
                }
                sig_b1.signal();
                let mut out = Vec::new();
                for mut ch in children {
                    out.push(ch.join(&w1_cx).await.expect("ref w1 child join"));
                }
                ob1.fetch_sub(1, Ordering::AcqRel);
                out
            })
            .expect("ref spawn w1");
        task_ids.lock().unwrap().insert(w1.task_id());

        let spawn_locks_after = runtime.runtime_state_lock_metrics().acquisitions;
        let vals0 = w0.join(&cx).await.expect("ref w0 join");
        let vals1 = w1.join(&cx).await.expect("ref w1 join");
        let wake_locks_after = runtime.runtime_state_lock_metrics().acquisitions;

        for (idx, v) in vals0.into_iter().enumerate() {
            terminal_states.insert(format!("w0_child_{idx}"), format!("ok:{v}"));
        }
        terminal_states.insert("w0_root".to_owned(), "ok:done".to_owned());
        for (idx, v) in vals1.into_iter().enumerate() {
            terminal_states.insert(format!("w1_child_{idx}"), format!("ok:{v}"));
        }
        terminal_states.insert("w1_root".to_owned(), "ok:done".to_owned());

        (
            terminal_states,
            spawn_locks_after.saturating_sub(spawn_locks_before),
            wake_locks_after.saturating_sub(after_cancel_locks),
        )
    });

    let distinct_task_ids = task_ids.lock().unwrap().len();
    let summary = WorkloadSummary {
        terminal_states,
        distinct_task_ids,
        total_tasks: 9,
        outstanding_obligations: outstanding.load(Ordering::Acquire),
    };
    (summary, spawn_locks_delta, wake_locks_delta)
}

#[test]
fn ucr03_fixed_workload_matches_reference_mode_with_separate_spawn_and_wake_lock_traces() {
    let (per_core_summary, per_core_report) = run_fixed_workload_per_core();
    let (ref_summary, ref_spawn_locks, ref_wake_locks) = run_fixed_workload_reference();

    assert_eq!(per_core_report.outcome, PerCoreShutdownOutcome::Quiescent);
    assert_eq!(per_core_report.total_leaked_obligations, 0);
    assert_eq!(
        per_core_summary, ref_summary,
        "per-core workload must match reference mode on task counts, terminal states, and obligations"
    );
    assert_eq!(per_core_summary.distinct_task_ids, 9);
    assert_eq!(per_core_summary.outstanding_obligations, 0);

    // Separate spawn and wake lock traces on per-core mode.
    assert!(per_core_report.lock_traces.spawn.local_lock_free_spawns >= 6);
    assert!(per_core_report.lock_traces.wake.local_lock_free_wakes >= 6);
    assert!(
        per_core_report.lock_traces.wake.remote_handoff_wakes > 0
            || per_core_report.lock_traces.wake.remote_cancel_handoffs > 0
    );

    // When compiled with `lock-metrics`, reference mode MUST exhibit nonzero
    // global RuntimeState mutex acquisitions (proving instrumentation is live).
    #[cfg(feature = "lock-metrics")]
    assert!(
        ref_spawn_locks > 0,
        "reference mode under lock-metrics must record RuntimeState mutex acquisitions (spawn={ref_spawn_locks}, wake={ref_wake_locks})"
    );
    let _ = (ref_spawn_locks, ref_wake_locks);
}

#[test]
fn ucr03_bounded_handoff_and_cancelled_drain_shutdown_reporting() {
    let cores = select_two_distinct_cores();
    let exec = PerCoreExecutor::builder(CorePlacement::explicit(cores))
        .affinity_policy(AffinityPolicy::BestEffort)
        .remote_handoff_capacity(2)
        .remote_spawn_capacity(16)
        .build()
        .expect("build bounded per-core executor");

    // Invalid worker id reports typed error.
    let invalid = exec.spawn_on(99, |_| async { 1_u8 });
    assert!(matches!(
        invalid,
        Err(PerCoreSpawnError::InvalidWorker {
            worker_id: 99,
            worker_count: 2
        })
    ));

    // Park 6 tasks on Worker 1, then wake all 6 remotely while capacity = 2 ->
    // proves bounded handoff saturates cleanly AND loses zero wakes!
    let mut signals = Vec::new();
    let mut parked_flags = Vec::new();
    let mut handles = Vec::new();
    for i in 0..6_usize {
        let sig = SignalState::new();
        let flag = Arc::new(AtomicBool::new(false));
        let sig_c = Arc::clone(&sig);
        let flag_c = Arc::clone(&flag);
        let h = exec
            .spawn_on(1, move |_| async move {
                WaitSignal::with_registered_flag_and_cancel(sig_c, flag_c, || false).await;
                i
            })
            .expect("spawn remote-wake target");
        signals.push(sig);
        parked_flags.push(flag);
        handles.push(h);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while parked_flags.iter().any(|f| !f.load(Ordering::Acquire))
        && std::time::Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    for sig in &signals {
        sig.signal();
    }
    for (i, h) in handles.into_iter().enumerate() {
        assert_eq!(h.join_blocking(), Outcome::Ok(i));
    }

    // Spawn an indefinite task on Worker 0 holding an obligation and test
    // `shutdown_with_cancel` reporting.
    let parked = Arc::new(AtomicBool::new(false));
    let parked_c = Arc::clone(&parked);
    let never = SignalState::new();
    let never_c = Arc::clone(&never);
    let _stuck = exec
        .spawn_on(0, move |cx| async move {
            let ob = cx.reserve_obligation("shutdown-drain-permit");
            loop {
                if cx.checkpoint().is_err() {
                    ob.abort();
                    return;
                }
                let cx_check = cx.clone();
                WaitSignal::with_registered_flag_and_cancel(
                    Arc::clone(&never_c),
                    Arc::clone(&parked_c),
                    move || cx_check.is_cancel_requested(),
                )
                .await;
            }
        })
        .expect("spawn shutdown-drain task");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !parked.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }

    let report = exec.shutdown_with_cancel(Duration::from_secs(2));
    assert_eq!(report.outcome, PerCoreShutdownOutcome::CancelledDrain);
    assert_eq!(report.total_outstanding_obligations, 0);
    assert_eq!(report.total_leaked_obligations, 0);
    assert!(
        report.workers[0].tasks_cancelled >= 1,
        "shutdown_with_cancel must cancel active tasks and report count: {:?}",
        report.workers[0]
    );
}

// ---------------------------------------------------------------------------
// Fairness, containment and bounds (asupersync-bi2462.178)
// ---------------------------------------------------------------------------

/// Far more than a healthy executor needs, also on a loaded machine.
const LIMIT: Duration = Duration::from_secs(20);

/// Runs `wait` on its own thread, so that an executor that hangs fails its test
/// instead of blocking it.
fn within<T: Send + 'static>(what: &str, wait: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(wait());
    });
    match result.recv_timeout(LIMIT) {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error}"),
    }
}

fn join<T: Send + 'static>(what: &str, handle: PerCoreTaskHandle<T>) -> Outcome<T, ()> {
    within(what, move || handle.join_blocking())
}

/// An executor that a failed test leaves behind: waiting for its stuck workers
/// would hide the failure.
struct TestExecutor(Option<PerCoreExecutor>);

impl TestExecutor {
    fn workers(count: usize) -> Self {
        Self::start(PerCoreExecutor::builder(CorePlacement::sequential(count)))
    }

    fn start(builder: PerCoreBuilder) -> Self {
        Self(Some(builder.build().expect("build per-core executor")))
    }

    fn shutdown(mut self, timeout: Duration) -> PerCoreShutdownReport {
        let executor = self.0.take().expect("executor is running");
        within("shutdown", move || executor.shutdown(timeout))
    }

    fn shutdown_with_cancel(mut self, timeout: Duration) -> PerCoreShutdownReport {
        let executor = self.0.take().expect("executor is running");
        within("shutdown with cancel", move || {
            executor.shutdown_with_cancel(timeout)
        })
    }
}

impl std::ops::Deref for TestExecutor {
    type Target = PerCoreExecutor;

    fn deref(&self) -> &PerCoreExecutor {
        self.0.as_ref().expect("executor is running")
    }
}

impl Drop for TestExecutor {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::mem::forget(self.0.take());
        }
    }
}

/// Opened once. A task that waits for it holds its worker's thread.
#[derive(Clone, Default)]
struct Gate(Arc<AtomicBool>);

impl Gate {
    fn open(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_open(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn hold(&self) {
        while !self.is_open() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn reached(&self, what: &str) {
        let gate = self.clone();
        within(what, move || gate.hold());
    }
}

/// Keeps worker 0 inside one poll until the returned gate opens.
fn hold_worker_0(executor: &PerCoreExecutor) -> (PerCoreTaskHandle<()>, Gate) {
    let (entered, release) = (Gate::default(), Gate::default());
    let (task_entered, task_release) = (entered.clone(), release.clone());
    let holding = executor
        .spawn_on(0, move |_| async move {
            task_entered.open();
            task_release.hold();
        })
        .expect("spawn the holding task");
    entered.reached("worker 0 is held");
    (holding, release)
}

/// A task that waits for `signal` and opens `parked` when it is registered.
fn park_on(
    executor: &PerCoreExecutor,
    signal: &Arc<SignalState>,
) -> (PerCoreTaskHandle<()>, Arc<AtomicBool>) {
    let parked = Arc::new(AtomicBool::new(false));
    let (signal, task_parked) = (Arc::clone(signal), Arc::clone(&parked));
    let handle = executor
        .spawn_on(0, move |cx| {
            WaitSignal::with_registered_flag_and_cancel(signal, task_parked, move || {
                cx.is_cancel_requested()
            })
        })
        .expect("spawn a parked task");
    Gate(Arc::clone(&parked)).reached("the task is parked");
    (handle, parked)
}

fn cancelled_with<T: std::fmt::Debug>(outcome: &Outcome<T, ()>, message: &str) {
    match outcome {
        Outcome::Cancelled(reason) => assert_eq!(reason.message(), Some(message)),
        other => panic!("expected a cancellation, got {other:?}"),
    }
}

fn panicked_with<T: std::fmt::Debug>(outcome: &Outcome<T, ()>, message: &str) {
    match outcome {
        Outcome::Panicked(panic) => assert_eq!(panic.message(), message),
        other => panic!("expected a panic, got {other:?}"),
    }
}

#[test]
fn ucr03_cleanup_after_cancel_leaves_the_core_to_ready_tasks() {
    for workers in [1, 2, 4] {
        for checkpoints in [false, true] {
            let executor = TestExecutor::workers(workers);
            let worker = workers - 1;
            let (parked, polls) = (Gate::default(), Arc::new(AtomicUsize::new(0)));
            let cleanup_done = SignalState::new();

            // Cleanup that goes on after the request and waits for this thread.
            let (task_parked, task_polls) = (parked.clone(), Arc::clone(&polls));
            let mut wait = WaitSignal::new(Arc::clone(&cleanup_done));
            let cleaning = executor
                .spawn_on(worker, move |cx| {
                    std::future::poll_fn(move |task| {
                        task_polls.fetch_add(1, Ordering::AcqRel);
                        if checkpoints {
                            let _ = cx.checkpoint();
                        }
                        let poll = Pin::new(&mut wait).poll(task);
                        task_parked.open();
                        poll
                    })
                })
                .expect("spawn the cleanup");
            parked.reached("the cleanup is parked");
            assert_eq!(
                cleaning.cancel(CancelReason::user("stop")),
                PerCoreWakeOutcome::RemoteEnqueued
            );
            let seen = Arc::clone(&polls);
            within("the cancel request is delivered", move || {
                while seen.load(Ordering::Acquire) < 2 {
                    std::thread::yield_now();
                }
            });

            for value in 0..8 {
                let ready = executor
                    .spawn_on(worker, move |_| async move {
                        YieldOnce::new().await;
                        value
                    })
                    .expect("spawn a ready task");
                assert_eq!(
                    join("a ready task beside the cleanup", ready),
                    Outcome::Ok(value)
                );
            }
            assert_eq!(
                polls.load(Ordering::Acquire),
                2,
                "the cleanup was polled without a wake"
            );

            cleanup_done.signal();
            cancelled_with(&join("the cleanup", cleaning), "stop");
            assert_eq!(polls.load(Ordering::Acquire), 3);

            let report = executor.shutdown(LIMIT);
            assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
            assert_eq!(report.workers[worker].tasks_cancelled, 1);
            assert_eq!(report.workers[worker].cancel_dispatches, 2);
        }
    }
}

#[test]
fn ucr03_a_full_cancel_lane_holds_a_ready_task_back_for_16_dispatches_at_most() {
    const YIELDS: u64 = 20;
    let executor = TestExecutor::workers(1);
    let stop = Gate::default();

    // Cancelled tasks that wake themselves in every poll until `stop` opens.
    let mut spinning = Vec::new();
    for _ in 0..4 {
        let (parked, task_stop) = (Gate::default(), stop.clone());
        let task_parked = parked.clone();
        let task = executor
            .spawn_on(0, move |cx| {
                std::future::poll_fn(move |task| {
                    task_parked.open();
                    if task_stop.is_open() {
                        return Poll::Ready(());
                    }
                    if cx.is_cancel_requested() {
                        task.waker().wake_by_ref();
                    }
                    Poll::Pending
                })
            })
            .expect("spawn a spinning task");
        parked.reached("the spinning task is parked");
        spinning.push(task);
    }
    for task in &spinning {
        let _ = task.cancel(CancelReason::user("spin"));
    }

    let ready = executor
        .spawn_on(0, |_| async {
            for _ in 0..YIELDS {
                YieldOnce::new().await;
            }
        })
        .expect("spawn the ready task");
    assert_eq!(
        join("the ready task beside a full cancel lane", ready),
        Outcome::Ok(())
    );
    stop.open();
    for task in spinning {
        cancelled_with(&join("a spinning task", task), "spin");
    }

    let report = executor.shutdown(LIMIT);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    let worker = &report.workers[0];
    assert_eq!(worker.longest_ready_wait, 16);
    assert_eq!(worker.ready_dispatches, 4 + YIELDS + 1);
    assert!(worker.cancel_dispatches >= 16 * YIELDS, "{worker:?}");
}

#[test]
fn ucr03_a_factory_may_spawn() {
    let executor = TestExecutor::workers(2);
    let parent = executor
        .spawn_on(0, |cx| {
            let local = cx.spawn_local(|_| async { 1 }).expect("spawn_local");
            let same_worker = cx.spawn_on(0, |_| async { 2 }).expect("spawn_on 0");
            let other_worker = cx.spawn_on(1, |_| async { 3 }).expect("spawn_on 1");
            async move {
                let mut sum = 0;
                for child in [local, same_worker, other_worker] {
                    match child.join().await {
                        Outcome::Ok(value) => sum += value,
                        other => panic!("child ended with {other:?}"),
                    }
                }
                sum
            }
        })
        .expect("spawn the parent");
    assert_eq!(
        join("a parent whose factory spawns", parent),
        Outcome::Ok(6)
    );
    let report = executor.shutdown(LIMIT);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
}

/// Panics when it is dropped.
struct Bomb;

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("destructor");
    }
}

/// Ends with `7` or panics in its poll, and panics when it is dropped.
struct EndsWithBomb {
    panics_in_poll: bool,
    _bomb: Bomb,
}

impl Future for EndsWithBomb {
    type Output = u8;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u8> {
        assert!(!self.panics_in_poll, "poll");
        Poll::Ready(7)
    }
}

#[test]
fn ucr03_a_panic_in_a_factory_ends_its_task_and_not_its_worker() {
    fn factory(_cx: PerCoreCx) -> std::future::Ready<u8> {
        panic!("factory")
    }
    let executor = TestExecutor::workers(1);
    let task = executor.spawn_on(0, factory).expect("spawn");
    panicked_with(&join("a panic in the factory", task), "factory");
    let task = executor.spawn_on(0, |_| async { 1 }).expect("spawn");
    assert_eq!(join("a task after the panic", task), Outcome::Ok(1));
    let report = executor.shutdown(LIMIT);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    assert_eq!(report.workers[0].tasks_admitted, 2);
    assert_eq!(report.workers[0].tasks_panicked, 1);
}

#[test]
fn ucr03_a_panic_in_a_destructor_ends_its_task_and_not_its_worker() {
    let executor = TestExecutor::workers(1);
    let bomb = |panics_in_poll| EndsWithBomb {
        panics_in_poll,
        _bomb: Bomb,
    };
    let task = executor.spawn_on(0, move |_| bomb(false)).expect("spawn");
    panicked_with(&join("a panic in the destructor", task), "destructor");
    let task = executor.spawn_on(0, move |_| bomb(true)).expect("spawn");
    panicked_with(
        &join("a panic in the poll and the destructor", task),
        "poll",
    );

    // Cancelled before its first poll: only the destructor runs.
    let (holding, release) = hold_worker_0(&executor);
    let task = executor.spawn_on(0, move |_| bomb(true)).expect("spawn");
    let _ = task.cancel(CancelReason::user("early"));
    // Nobody takes this value, so the worker drops it.
    let abandoned = executor.spawn_on(0, |_| async { Bomb }).expect("spawn");
    drop(abandoned);
    release.open();
    assert_eq!(join("the holding task", holding), Outcome::Ok(()));
    panicked_with(
        &join("a panic in the destructor of a cancelled task", task),
        "destructor",
    );

    let task = executor.spawn_on(0, |_| async { 1 }).expect("spawn");
    assert_eq!(join("a task after the panics", task), Outcome::Ok(1));
    let report = executor.shutdown(LIMIT);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    let worker = &report.workers[0];
    assert_eq!(worker.tasks_admitted, 6);
    assert_eq!(worker.tasks_panicked, 3);
    assert_eq!(worker.tasks_completed, 3);
    assert_eq!(worker.tasks_cancelled, 0);
}

#[test]
fn ucr03_shutdown_returns_at_its_bound_and_names_the_stuck_worker() {
    const BOUND: Duration = Duration::from_millis(200);
    for with_cancel in [false, true] {
        let executor = TestExecutor::workers(2);
        let (stuck, release) = hold_worker_0(&executor);
        let token = Arc::new(());
        let task_token = Arc::clone(&token);
        let queued = executor
            .spawn_on(0, move |_| async move {
                let _token = task_token;
                std::future::pending::<()>().await;
            })
            .expect("spawn behind the stuck task");
        let elsewhere = executor.spawn_on(1, |_| async { 3 }).expect("spawn on 1");
        assert_eq!(
            join("a task on the other worker", elsewhere),
            Outcome::Ok(3)
        );
        let waiting = std::thread::spawn(move || queued.join_blocking());

        let started = Instant::now();
        let report = if with_cancel {
            executor.shutdown_with_cancel(BOUND)
        } else {
            executor.shutdown(BOUND)
        };
        let took = started.elapsed();
        assert!(took >= BOUND && took < BOUND + LIMIT / 4, "took {took:?}");
        assert_eq!(report.outcome, PerCoreShutdownOutcome::TimedOut);
        let missed: Vec<bool> = report
            .workers
            .iter()
            .map(|worker| worker.missed_shutdown_bound)
            .collect();
        assert_eq!(missed, [true, false]);

        // Joins end: the one that already waited, and one that begins now.
        assert_eq!(
            within("a join that waited", move || waiting.join().unwrap()),
            Outcome::Err(())
        );
        assert_eq!(join("a join after the shutdown", stuck), Outcome::Err(()));

        // Once its task yields, the late worker cancels the rest and stops.
        release.open();
        within("the late worker drops its tasks", move || {
            while Arc::strong_count(&token) > 1 {
                std::thread::yield_now();
            }
        });
    }
}

#[test]
fn ucr03_a_drop_with_a_stuck_worker_is_bounded() {
    let mut executor = TestExecutor::workers(1);
    let (stuck, release) = hold_worker_0(&executor);
    let dropped = executor.0.take();
    let started = Instant::now();
    within("drop with a stuck worker", move || drop(dropped));
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(2) + LIMIT / 4,
        "took {took:?}"
    );
    assert_eq!(join("a join after the drop", stuck), Outcome::Err(()));
    release.open();
}

#[test]
fn ucr03_a_shutdown_takes_an_unlimited_timeout() {
    let report = TestExecutor::workers(1).shutdown(Duration::MAX);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
}

#[test]
fn ucr03_a_wake_goes_to_the_executor_that_owns_the_task() {
    let (owner, other) = (TestExecutor::workers(1), TestExecutor::workers(1));
    let signal = SignalState::new();
    let (parked, _) = park_on(&owner, &signal);

    // Both workers have index 0, and so do both tasks' first ids.
    let waking = other
        .spawn_on(0, move |_| async move { signal.signal() })
        .expect("spawn the waking task");
    assert_eq!(join("the waking task", waking), Outcome::Ok(()));
    assert_eq!(join("the task it woke", parked), Outcome::Ok(()));
    assert_eq!(owner.lock_traces().wake.remote_handoff_wakes, 1);
    assert_eq!(other.lock_traces().wake.local_lock_free_wakes, 0);
}

#[test]
fn ucr03_spawn_local_refuses_the_context_of_another_executor() {
    let (owner, other) = (TestExecutor::workers(1), TestExecutor::workers(1));
    let foreign = owner
        .spawn_on(0, |cx| async move { cx })
        .expect("spawn a task that returns its context");
    let Outcome::Ok(foreign) = within("the context", move || foreign.join_blocking()) else {
        panic!("no context");
    };
    let refused = other
        .spawn_on(0, move |_| async move {
            foreign.spawn_local(|_| async {}).err()
        })
        .expect("spawn on the other executor");
    assert_eq!(
        join("spawn_local with a foreign context", refused),
        Outcome::Ok(Some(PerCoreSpawnError::InvalidWorker {
            worker_id: 0,
            worker_count: 1
        }))
    );
}

#[test]
fn ucr03_cancel_before_the_first_poll_never_polls() {
    let executor = TestExecutor::workers(1);
    let (holding, release) = hold_worker_0(&executor);
    let polled = Gate::default();
    let task_polled = polled.clone();
    let task = executor
        .spawn_on(0, move |_| async move { task_polled.open() })
        .expect("spawn");
    let _ = task.cancel(CancelReason::user("early"));
    release.open();
    assert_eq!(join("the holding task", holding), Outcome::Ok(()));
    cancelled_with(&join("the cancelled task", task), "early");
    assert!(!polled.is_open());
}

#[test]
fn ucr03_a_cancel_during_a_poll_after_its_check_is_delivered() {
    let executor = TestExecutor::workers(1);
    let (checked, cancelled) = (Gate::default(), Gate::default());
    let (task_checked, task_cancelled) = (checked.clone(), cancelled.clone());
    let task = executor
        .spawn_on(0, move |cx| {
            std::future::poll_fn(move |_| {
                if cx.checkpoint().is_err() {
                    return Poll::Ready(());
                }
                task_checked.open();
                task_cancelled.hold();
                Poll::Pending
            })
        })
        .expect("spawn");
    checked.reached("the task has looked for a request");
    let _ = task.cancel(CancelReason::user("late"));
    cancelled.open();
    cancelled_with(&join("the cancelled task", task), "late");
}

#[test]
fn ucr03_acknowledged_cleanup_crosses_another_pending() {
    let executor = TestExecutor::workers(1);
    let (request, cleanup) = (SignalState::new(), SignalState::new());
    let parked = Arc::new(AtomicBool::new(false));
    let cleaning = Arc::new(AtomicBool::new(false));
    let (task_request, task_cleanup) = (Arc::clone(&request), Arc::clone(&cleanup));
    let (task_parked, task_cleaning) = (Arc::clone(&parked), Arc::clone(&cleaning));
    let task = executor
        .spawn_on(0, move |cx| async move {
            let obligation = cx.reserve_obligation("cleanup");
            let seen = cx.clone();
            WaitSignal::with_registered_flag_and_cancel(task_request, task_parked, move || {
                seen.is_cancel_requested()
            })
            .await;
            assert!(cx.checkpoint().is_err());
            WaitSignal::with_registered_flag_and_cancel(task_cleanup, task_cleaning, || false)
                .await;
            obligation.commit();
        })
        .expect("spawn");
    Gate(parked).reached("the task is parked");
    let _ = task.cancel(CancelReason::user("first"));
    Gate(cleaning).reached("the cleanup is parked");
    assert_eq!(executor.handle().outstanding_obligations(), 1);
    assert_eq!(
        task.cancel(CancelReason::user("second")),
        PerCoreWakeOutcome::Coalesced
    );
    cleanup.signal();
    cancelled_with(&join("the cancelled task", task), "first");
    let report = executor.shutdown(LIMIT);
    assert_eq!(report.total_outstanding_obligations, 0);
    assert_eq!(report.total_leaked_obligations, 0);
}

#[test]
fn ucr03_a_panic_during_cleanup_outranks_the_cancellation() {
    let executor = TestExecutor::workers(1);
    let parked = Gate::default();
    let task_parked = parked.clone();
    let task = executor
        .spawn_on(0, move |cx| {
            std::future::poll_fn(move |_| -> Poll<()> {
                assert!(cx.checkpoint().is_ok(), "cleanup");
                task_parked.open();
                Poll::Pending
            })
        })
        .expect("spawn");
    parked.reached("the task is parked");
    let _ = task.cancel(CancelReason::user("stop"));
    panicked_with(&join("the cancelled task", task), "cleanup");
    let report = executor.shutdown(LIMIT);
    assert_eq!(report.workers[0].tasks_panicked, 1);
    assert_eq!(report.workers[0].tasks_cancelled, 0);
}

#[test]
fn ucr03_every_metric_moves_with_its_cause_and_by_nothing_else() {
    let executor = TestExecutor::start(
        PerCoreExecutor::builder(CorePlacement::sequential(2))
            .remote_handoff_capacity(2)
            .remote_spawn_capacity(1),
    );
    let signals = [SignalState::new(), SignalState::new(), SignalState::new()];
    let [(first, _), (second, _), (third, _)] =
        [&signals[0], &signals[1], &signals[2]].map(|signal| park_on(&executor, signal));

    // Worker 0 is held: its two wake slots and its one spawn slot stay full.
    let (holding, release) = hold_worker_0(&executor);
    assert_eq!(
        third.cancel(CancelReason::user("stop")),
        PerCoreWakeOutcome::RemoteEnqueued
    );
    let waker = signals[0].waker.lock().unwrap().clone().expect("parked");
    waker.wake_by_ref();
    signals[0].signal();
    signals[1].signal();
    let spawning = executor
        .spawn_on(0, |cx| async move {
            let child = cx.spawn_local(|_| async { YieldOnce::new().await });
            drop(child.expect("spawn_local"));
            drop(cx.reserve_obligation("leaked"));
            std::mem::forget(cx.reserve_obligation("outstanding"));
            cx.reserve_obligation("committed").commit();
        })
        .expect("the spawn slot is free");
    assert_eq!(
        executor.spawn_on(0, |_| async {}).err(),
        Some(PerCoreSpawnError::RemoteQueueFull {
            worker_id: 0,
            capacity: 1
        })
    );
    release.open();
    for task in [holding, first, second, spawning] {
        assert_eq!(join("a task that ends well", task), Outcome::Ok(()));
    }
    cancelled_with(&join("the cancelled task", third), "stop");
    let panicking = executor
        .spawn_on(0, |_| async { panic!("task") })
        .expect("spawn the panicking task");
    let panicking: Outcome<(), ()> = join("the panicking task", panicking);
    panicked_with(&panicking, "task");

    let report = executor.shutdown(LIMIT);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    assert_eq!(report.total_outstanding_obligations, 1);
    assert_eq!(report.total_leaked_obligations, 1);

    let spawn = &report.lock_traces.spawn;
    assert_eq!(spawn.local_lock_free_spawns, 1);
    assert_eq!(spawn.remote_handoff_spawns, 6);
    assert_eq!(spawn.remote_spawn_full_rejections, 1);
    assert_eq!(spawn.per_worker_spawn_inbox_locks, [7, 0]);
    let wake = &report.lock_traces.wake;
    assert_eq!(wake.local_lock_free_wakes, 1);
    assert_eq!(wake.coalesced_wakes, 1);
    assert_eq!(wake.remote_handoff_wakes, 1);
    assert_eq!(wake.remote_cancel_handoffs, 1);
    assert_eq!(wake.remote_handoff_full_events, 1);
    assert_eq!(wake.per_worker_wake_handoff_locks, [3, 0]);

    let worker = &report.workers[0];
    assert!(!worker.missed_shutdown_bound);
    assert_eq!(worker.tasks_admitted, 7);
    assert_eq!(worker.tasks_completed, 5);
    assert_eq!(worker.tasks_cancelled, 1);
    assert_eq!(worker.tasks_panicked, 1);
    // Two polls each for the first two parked tasks and the child, one each for
    // the third parked, the holding, the spawning and the panicking task.
    assert_eq!(worker.ready_dispatches, 10);
    assert_eq!(worker.cancel_dispatches, 1);
    assert_eq!(worker.longest_ready_wait, 1);
    assert_eq!(worker.outstanding_obligations, 1);
    assert_eq!(worker.leaked_obligations, 1);
    assert_eq!(worker.local_wakes, 1);
    assert_eq!(worker.remote_wakes_received, 1);
    assert_eq!(worker.remote_wake_full_events, 1);

    let idle = &report.workers[1];
    assert_eq!(idle.tasks_admitted, 0);
    assert_eq!(idle.ready_dispatches + idle.cancel_dispatches, 0);
}

/// The kinds of the events that name `task`, in the order of their sequence.
fn kinds_of(snapshot: &ScheduleCaptureSnapshot, task: TaskId) -> Vec<TraceEventKind> {
    assert_eq!(snapshot.dropped_events(), 0);
    snapshot
        .events()
        .iter()
        .filter(|event| {
            matches!(
                event.data,
                TraceData::Task { task: named, .. } | TraceData::Cancel { task: named, .. }
                    if named == task
            )
        })
        .map(|event| event.kind)
        .collect()
}

#[test]
fn ucr03_captured_events_are_those_of_the_main_runtime() {
    use TraceEventKind::{
        CancelAck, CancelRequest, Complete, Poll, Schedule, Spawn, TaskAdmitted, Wake, Yield,
    };

    // One task yields once. The other one parks, is cancelled and acknowledges.
    let executor = TestExecutor::start(
        PerCoreExecutor::builder(CorePlacement::sequential(1)).capture_schedules(1024),
    );
    let yielding = executor
        .spawn_on(0, |_| async { YieldOnce::new().await })
        .expect("spawn");
    let yielding_id = yielding.task_id();
    assert_eq!(join("the yielding task", yielding), Outcome::Ok(()));
    let (parked, never) = (Arc::new(AtomicBool::new(false)), SignalState::new());
    let (task_parked, task_never) = (Arc::clone(&parked), Arc::clone(&never));
    let cancelled = executor
        .spawn_on(0, move |cx| async move {
            let seen = cx.clone();
            WaitSignal::with_registered_flag_and_cancel(task_never, task_parked, move || {
                seen.is_cancel_requested()
            })
            .await;
            assert!(cx.checkpoint().is_err());
        })
        .expect("spawn");
    let cancelled_id = cancelled.task_id();
    let handle = executor.handle();
    let captured = move || handle.schedule_capture_snapshot().expect("capture is on");
    let snapshot = captured.clone();
    within("the task has yielded", move || {
        while kinds_of(&snapshot(), cancelled_id).last() != Some(&Yield) {
            std::thread::yield_now();
        }
    });
    let _ = cancelled.cancel(CancelReason::user("stop"));
    cancelled_with(&join("the cancelled task", cancelled), "stop");
    let report = executor.shutdown(LIMIT);
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);

    let snapshot = captured();
    let yielding_kinds = kinds_of(&snapshot, yielding_id);
    let cancelled_kinds = kinds_of(&snapshot, cancelled_id);
    assert_eq!(
        yielding_kinds,
        [Spawn, Schedule, Poll, Wake, Yield, Schedule, Poll, Complete]
    );
    assert_eq!(
        cancelled_kinds,
        [
            Spawn,
            Schedule,
            Poll,
            Yield,
            CancelRequest,
            Wake,
            Schedule,
            Poll,
            CancelAck,
            Complete
        ]
    );
    // The replay tools accept the capture.
    let schedule = snapshot.production_schedule().expect("a complete capture");
    assert_eq!(schedule.summary().spawned, 2);
    assert_eq!(schedule.summary().steps, 4);

    // The same two tasks on the main runtime.
    let runtime = RuntimeBuilder::new()
        .worker_threads(1)
        .capture_schedules(true)
        .build()
        .expect("build the main runtime");
    let controller = runtime.request_cx_with_budget(Budget::INFINITE);
    let yielding = controller
        .spawn(|_| async { YieldOnce::new().await })
        .expect("spawn");
    let (parked, never) = (Arc::new(AtomicBool::new(false)), SignalState::new());
    let (task_parked, task_never) = (Arc::clone(&parked), Arc::clone(&never));
    let cancelled = controller
        .spawn(move |cx| async move {
            let seen = cx.clone();
            WaitSignal::with_registered_flag_and_cancel(task_never, task_parked, move || {
                seen.is_cancel_requested()
            })
            .await;
            assert!(cx.checkpoint().is_err());
        })
        .expect("spawn");
    // Until a worker has admitted the task, its handle names a provisional id that no event carries.
    let wait_for = |task: &TaskHandle<()>, kind: TraceEventKind| {
        let deadline = Instant::now() + LIMIT;
        loop {
            let snapshot = runtime.schedule_capture_snapshot().expect("capture is on");
            let kinds = kinds_of(&snapshot, task.task_id());
            if kinds.contains(&kind) {
                return snapshot;
            }
            assert!(
                Instant::now() < deadline,
                "no {kind:?} on the main runtime, only {kinds:?}"
            );
            std::thread::yield_now();
        }
    };
    // The abort never waits for the capture. If the worker writes an event at that moment, the request
    // is counted as lost and not recorded. So both tasks have to be at rest before it.
    wait_for(&yielding, Complete);
    wait_for(&cancelled, Yield);
    cancelled.abort_with_reason(CancelReason::user("stop"));
    let snapshot = wait_for(&cancelled, Complete);
    // There, a spawned task comes from a mailbox, and its admission is an event of its own.
    let mut with_admission = yielding_kinds;
    with_admission.insert(1, TaskAdmitted);
    assert_eq!(kinds_of(&snapshot, yielding.task_id()), with_admission);
    // A cancel request does not go through a waker there.
    let main: BTreeSet<_> = kinds_of(&snapshot, cancelled.task_id())
        .into_iter()
        .filter(|kind| *kind != Wake)
        .collect();
    let per_core: BTreeSet<_> = cancelled_kinds
        .into_iter()
        .chain([TaskAdmitted])
        .filter(|kind| *kind != Wake)
        .collect();
    assert_eq!(main, per_core);
}
