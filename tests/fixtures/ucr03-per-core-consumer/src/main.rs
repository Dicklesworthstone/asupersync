//! Standalone public-interface consumer for FrankenOS UCR-03
//! (`asupersync::runtime::PerCoreExecutor` pinned thread-per-core execution).
//!
//! Uses only the public `asupersync` crate API (`default-features = false`,
//! `features = ["runtime-core", "native-runtime", "lock-metrics"]`).
//! Supports `--failing-control` to verify that serializing wakes/spawns on a
//! single global `RuntimeState` mutex is caught and rejected with exit code 1.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::{
    AffinityPolicy, CoreId, CorePlacement, PerCoreExecutor, PerCoreShutdownOutcome, RuntimeBuilder,
    available_affinity_cores,
};
use asupersync::types::{CancelReason, Outcome};

struct Signal {
    ready: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Signal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            waker: Mutex::new(None),
        })
    }

    fn fire(&self) {
        self.ready.store(true, Ordering::Release);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}

struct Wait(Arc<Signal>);

impl Future for Wait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0.ready.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
        if self.0.ready.load(Ordering::Acquire) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

struct WaitUntilCancel {
    sig: Arc<Signal>,
    cx: asupersync::runtime::PerCoreCx,
}

impl Future for WaitUntilCancel {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.sig.ready.load(Ordering::Acquire) || self.cx.is_cancel_requested() {
            return Poll::Ready(());
        }
        *self.sig.waker.lock().unwrap() = Some(cx.waker().clone());
        if self.sig.ready.load(Ordering::Acquire) || self.cx.is_cancel_requested() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn main() {
    let failing_control = std::env::args().any(|arg| arg == "--failing-control");

    let available = available_affinity_cores();
    let cores = if available.len() >= 2 {
        [available[0], available[1]]
    } else {
        [CoreId(0), CoreId(1)]
    };
    let policy = if cfg!(target_os = "linux") && available.len() >= 2 {
        AffinityPolicy::Strict
    } else {
        AffinityPolicy::BestEffort
    };

    // 1. Run reference mode with lock-metrics to measure global RuntimeState mutex usage.
    let ref_rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("build reference runtime");
    let ref_before = ref_rt.runtime_state_lock_metrics().acquisitions;
    let ref_sum: usize = ref_rt.block_on(async {
        let cx = Cx::current().expect("root Cx");
        let sig_a = Signal::new();
        let sig_b = Signal::new();
        let sa0 = Arc::clone(&sig_a);
        let sb0 = Arc::clone(&sig_b);
        let mut h0 = cx
            .spawn(move |w0| async move {
                let mut ch = w0
                    .spawn(|_| async move {
                        YieldOnce(false).await;
                        10_usize
                    })
                    .expect("ref spawn local");
                sa0.fire();
                Wait(sb0).await;
                ch.join(&w0).await.expect("join")
            })
            .expect("ref spawn 0");
        let mut h1 = cx
            .spawn(move |w1| async move {
                Wait(sig_a).await;
                let mut ch = w1
                    .spawn(|_| async move {
                        YieldOnce(false).await;
                        20_usize
                    })
                    .expect("ref spawn local");
                sig_b.fire();
                ch.join(&w1).await.expect("join")
            })
            .expect("ref spawn 1");
        h0.join(&cx).await.expect("join 0") + h1.join(&cx).await.expect("join 1")
    });
    let ref_global_mutex_acquisitions = ref_rt
        .runtime_state_lock_metrics()
        .acquisitions
        .saturating_sub(ref_before);

    if failing_control {
        // Negative control: apply the UCR-03 zero-global-mutex invariant to the
        // reference single-RuntimeState-mutex path; it MUST fail!
        if ref_global_mutex_acquisitions > 0 {
            eprintln!("UCR03_NEGATIVE_CONTROL_CAUGHT_GLOBAL_MUTEX={ref_global_mutex_acquisitions}");
            std::process::exit(1);
        }
        eprintln!("NEGATIVE CONTROL UNEXPECTEDLY PASSED");
        std::process::exit(2);
    }

    // 2. Run opt-in pinned PerCoreExecutor on the identical workload + cancel check.
    let exec = PerCoreExecutor::builder(CorePlacement::explicit(cores))
        .affinity_policy(policy)
        .remote_handoff_capacity(64)
        .remote_spawn_capacity(64)
        .build()
        .expect("build PerCoreExecutor");

    let sig_a = Signal::new();
    let sig_b = Signal::new();
    let sa0 = Arc::clone(&sig_a);
    let sb0 = Arc::clone(&sig_b);
    let h0 = exec
        .spawn_on(0, move |cx| async move {
            let ob = cx.reserve_obligation("consumer-w0");
            let ch = cx
                .spawn_local(|_| async move {
                    YieldOnce(false).await;
                    10_usize
                })
                .expect("spawn_local w0");
            sa0.fire();
            Wait(sb0).await;
            let Outcome::Ok(v) = ch.join().await else {
                std::process::exit(3);
            };
            ob.commit();
            v
        })
        .expect("spawn w0");
    let h1 = exec
        .spawn_on(1, move |cx| async move {
            let ob = cx.reserve_obligation("consumer-w1");
            Wait(sig_a).await;
            let ch = cx
                .spawn_local(|_| async move {
                    YieldOnce(false).await;
                    20_usize
                })
                .expect("spawn_local w1");
            sig_b.fire();
            let Outcome::Ok(v) = ch.join().await else {
                std::process::exit(3);
            };
            ob.commit();
            v
        })
        .expect("spawn w1");

    let per_core_sum = match (h0.join_blocking(), h1.join_blocking()) {
        (Outcome::Ok(a), Outcome::Ok(b)) => a + b,
        other => {
            eprintln!("UNEXPECTED PER-CORE OUTCOMES: {other:?}");
            std::process::exit(3);
        }
    };
    assert_eq!(per_core_sum, ref_sum);

    // Explicit cancellation check on public interface.
    let never = Signal::new();
    let never_c = Arc::clone(&never);
    let cancel_h = exec
        .spawn_on(1, move |cx| async move {
            let ob = cx.reserve_obligation("consumer-cancel");
            loop {
                if cx.checkpoint().is_err() {
                    ob.abort();
                    return;
                }
                WaitUntilCancel {
                    sig: Arc::clone(&never_c),
                    cx: cx.clone(),
                }
                .await;
            }
        })
        .expect("spawn cancel target");
    let _ = cancel_h.cancel(CancelReason::user("consumer-cancel"));
    assert!(matches!(cancel_h.join_blocking(), Outcome::Cancelled(_)));

    let report = exec.shutdown(Duration::from_secs(2));
    assert_eq!(report.outcome, PerCoreShutdownOutcome::Quiescent);
    assert_eq!(report.total_outstanding_obligations, 0);
    assert_eq!(report.total_leaked_obligations, 0);
    assert_eq!(
        report.lock_traces.spawn.global_runtime_mutex_acquisitions,
        0
    );
    assert_eq!(report.lock_traces.wake.global_runtime_mutex_acquisitions, 0);
    assert!(report.lock_traces.spawn.local_lock_free_spawns >= 2);
    assert!(report.lock_traces.wake.local_lock_free_wakes >= 2);
    assert!(ref_global_mutex_acquisitions > 0);

    println!(
        "UCR03_STANDALONE_CONSUMER_PASS per_core_sum={per_core_sum} ref_sum={ref_sum} \
         ref_global_mutex_acquisitions={ref_global_mutex_acquisitions} \
         per_core_spawn_global_mutex={} per_core_wake_global_mutex={} \
         per_core_local_spawns={} per_core_local_wakes={} per_core_remote_wakes={}",
        report.lock_traces.spawn.global_runtime_mutex_acquisitions,
        report.lock_traces.wake.global_runtime_mutex_acquisitions,
        report.lock_traces.spawn.local_lock_free_spawns,
        report.lock_traces.wake.local_lock_free_wakes,
        report.lock_traces.wake.remote_handoff_wakes,
    );
}
