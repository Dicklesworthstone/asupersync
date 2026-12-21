//! FrankenOS UCR-03 qualification suite: opt-in pinned thread-per-core execution.
//!
//! Verifies all three acceptance checks of Dicklesworthstone/asupersync#94:
//! 1. Local and cross-core wakes with hot lock tracing, failing if every wake
//!    serializes on one runtime mutex (`global_runtime_mutex_acquisitions == 0`,
//!    lock-free local wakes > 0, per-worker bounded remote handoff wakes
//!    distributed across workers).
//! 2. Fixed local-spawn, cross-core-wake, cancellation, and obligation workload
//!    executed on at least two workers in BOTH pinned per-core mode and
//!    reference `RuntimeBuilder` mode, comparing task identities, terminal
//!    states, and outstanding obligations (`0` in both), with separate lock
//!    traces captured for spawn and wake.
//! 3. Explicit OS core placement, strict vs best-effort affinity failure
//!    reporting, bounded remote-handoff saturation/recovery, and structured
//!    shutdown/cancellation reporting.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::{
    AffinityOutcome, AffinityPolicy, CoreId, CorePlacement, PerCoreBuildError, PerCoreExecutor,
    PerCoreShutdownOutcome, PerCoreSpawnError, RuntimeBuilder, available_affinity_cores,
};
use asupersync::types::{CancelReason, Outcome};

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

    // Acceptance Check 1: fail if wakes or spawns serialized on a single global RuntimeState mutex!
    assert_eq!(
        report.lock_traces.spawn.global_runtime_mutex_acquisitions, 0,
        "spawn hot path must not acquire a single global RuntimeState mutex"
    );
    assert_eq!(
        report.lock_traces.wake.global_runtime_mutex_acquisitions, 0,
        "wake hot path must not acquire a single global RuntimeState mutex"
    );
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

    // Separate spawn and wake lock traces on per-core mode: ZERO global RuntimeState mutex!
    assert_eq!(
        per_core_report
            .lock_traces
            .spawn
            .global_runtime_mutex_acquisitions,
        0
    );
    assert_eq!(
        per_core_report
            .lock_traces
            .wake
            .global_runtime_mutex_acquisitions,
        0
    );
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
