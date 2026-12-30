//! Native root-close regressions for br-asupersync-bi2462.92.

use super::*;
use crate::cx::Cx;
use crate::record::{ObligationAbortReason, ObligationKind};
use crate::sync::ContendedMutex;
use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::types::{
    CancelKind, CancelReason, CapabilityBudget, CapabilityBudgetDimension, CapabilityBudgetRefusal,
    CapabilityBudgetRequirements, Outcome, RegionId, TaskId,
};
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};

fn runtime_for(case: u8) -> Runtime {
    match case {
        0 => RuntimeBuilder::current_thread(),
        1 => RuntimeBuilder::new().worker_threads(1),
        2 => RuntimeBuilder::new().worker_threads(2),
        _ => RuntimeBuilder::new()
            .worker_threads(2)
            .with_sharded_state(true),
    }
    .build()
    .expect("build native root-drain runtime")
}

fn wait_until(mut predicate: impl FnMut() -> bool, message: &str) {
    let started = Instant::now();
    while !predicate() {
        assert!(started.elapsed() < Duration::from_secs(3), "{message}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn wait_parked(runtime: &Runtime, task: TaskId) {
    wait_until(
        || {
            if let Some(table) = runtime.inner.scheduler.dispatch_task_table() {
                let mut table = table
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                table.get_stored_future(task).is_some()
                    && table
                        .task(task)
                        .is_some_and(|record| !record.wake_state.is_notified())
            } else {
                let mut state = runtime
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.get_stored_future(task).is_some()
                    && state
                        .task(task)
                        .is_some_and(|record| !record.wake_state.is_notified())
            }
        },
        "finalizer/child must return Pending to native dispatch with no pending wake",
    );
}

#[derive(Default)]
struct ReleaseGate {
    released: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl ReleaseGate {
    fn release(&self) {
        self.released.store(true, Ordering::Release);
        let waker = self.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct RootFinalizer {
    gate: Arc<ReleaseGate>,
    parked: Option<std::sync::mpsc::Sender<TaskId>>,
    completed: Arc<AtomicBool>,
    drops: Arc<AtomicUsize>,
}

impl Future for RootFinalizer {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<()> {
        let cx = Cx::current().expect("native finalizer context");
        assert!(
            cx.inner.read().mask_depth > 0,
            "root finalizer executes masked"
        );
        assert!(cx.checkpoint().is_ok());
        *self.gate.waker.lock() = Some(task.waker().clone());
        if self.gate.released.load(Ordering::Acquire) {
            self.completed.store(true, Ordering::Release);
            return Poll::Ready(());
        }
        if let Some(parked) = self.parked.take() {
            parked
                .send(cx.task_id())
                .expect("publish pending finalizer");
        }
        // Only the external release owns a wake. The drain must not mistake
        // this real parked finalizer for completed work.
        Poll::Pending
    }
}

impl Drop for RootFinalizer {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn finalizer_only_root_closes_after_pending_async_and_sync_cleanup() {
    finalizer_only_root_cleanup(false);
}

#[test]
fn finalizer_only_root_executes_pending_cleanup_with_zero_normal_task_quota() {
    finalizer_only_root_cleanup(true);
}

#[test]
fn prepared_cleanup_retains_storage_without_liveness_and_runs_at_quota_exhaustion() {
    use crate::runtime::state::PreparedCleanupError;
    for case in 0..4 {
        let runtime = runtime_for(case);
        runtime
            .configure_prepared_cleanup(1)
            .expect("prepare capacity");
        let ran = Arc::new(AtomicUsize::new(0));
        let completed = Arc::clone(&ran);
        let activated_task = Arc::new(Mutex::new(None));
        let observed_task = Arc::clone(&activated_task);
        let spawns_before = runtime
            .trace_snapshot()
            .iter()
            .filter(|event| event.kind == crate::trace::TraceEventKind::Spawn)
            .count();
        let root = runtime.inner.root_region;
        let lifo_completed = Arc::clone(&ran);
        assert!(
            runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .register_sync_finalizer(root, move || {
                    assert_eq!(
                        lifo_completed.load(Ordering::Acquire),
                        1,
                        "prepared async cleanup precedes older synchronous cleanup"
                    );
                })
        );
        assert!(
            runtime
                .prepare_async_cleanup(async move {
                    let cx = Cx::current().expect("real cleanup context");
                    *observed_task.lock() = Some(cx.task_id());
                    assert!(cx.inner.read().mask_depth > 0);
                    let mut sleep =
                        std::pin::pin!(crate::time::sleep(cx.now(), Duration::from_millis(5)));
                    let mut observed_pending = false;
                    std::future::poll_fn(|task| {
                        let poll = sleep.as_mut().poll(task);
                        observed_pending |= poll.is_pending();
                        poll
                    })
                    .await;
                    assert!(observed_pending, "timer must exercise pending/wake path");
                    assert!(
                        cx.checkpoint().is_ok(),
                        "cleanup remains masked during shutdown"
                    );
                    completed.fetch_add(1, Ordering::AcqRel);
                })
                .is_ok()
        );
        assert_eq!(
            runtime
                .trace_snapshot()
                .iter()
                .filter(|event| event.kind == crate::trace::TraceEventKind::Spawn)
                .count(),
            spawns_before,
            "preparation owns storage but must not announce a live task"
        );
        let rejected_polled = Arc::new(AtomicBool::new(false));
        let polled = Arc::clone(&rejected_polled);
        let rejection = runtime.prepare_async_cleanup(async move {
            polled.store(true, Ordering::Release);
        });
        let Err((PreparedCleanupError::AtCapacity, rejected_future)) = rejection else {
            panic!("second reservation must return the unconsumed future");
        };
        assert_eq!(
            runtime
                .trace_snapshot()
                .iter()
                .filter(|event| event.kind == crate::trace::TraceEventKind::Spawn)
                .count(),
            spawns_before,
            "capacity refusal cannot publish a phantom task"
        );
        // The caller still owns the rejected future and can execute it elsewhere.
        runtime.block_on(rejected_future);
        assert!(rejected_polled.load(Ordering::Acquire));
        assert_eq!(
            ran.load(Ordering::Acquire),
            0,
            "prepared cleanup cannot run early"
        );
        {
            let state = runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(
                state.region_finalizer_count(root),
                2,
                "refusal registered nothing"
            );
        }
        assert_eq!(
            runtime.root_drain_snapshot(Duration::ZERO).live_tasks,
            0,
            "dormant cleanup must not prevent entering Finalizing"
        );
        assert_normal_quota_exhausted(&runtime, 0);
        {
            let mut state = runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(state.set_region_limits(
                root,
                crate::record::region::RegionLimits {
                    max_tasks: Some(0),
                    max_heap_bytes: Some(0),
                    ..crate::record::region::RegionLimits::unlimited()
                }
            ));
            assert!(state.region(root).unwrap().heap_alloc(1_u8).is_err());
        }
        let report = runtime.shutdown_drained(Duration::from_secs(2));
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent);
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.live_regions, 0);
        assert_eq!(report.queued_finalizers, 0);
        assert_eq!(ran.load(Ordering::Acquire), 1);
        let activated = activated_task
            .lock()
            .expect("callback observed its actual task");
        let events = runtime.trace_snapshot();
        for kind in [
            crate::trace::TraceEventKind::Spawn,
            crate::trace::TraceEventKind::Complete,
        ] {
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.kind == kind
                        && matches!(event.data,
                crate::trace::TraceData::Task { task, .. } if task == activated))
                    .count(),
                1,
                "activated cleanup has exactly one matched spawn/retirement"
            );
        }
        eprintln!(
            "prepared_cleanup case={case} reservation_refused=true callback_returned=true timer_completed=true task_quota=0 heap_accounting_quota=0 retired=true"
        );
    }
}

fn assert_normal_quota_exhausted(runtime: &Runtime, limit: usize) {
    let root = runtime.inner.root_region;
    {
        let mut state = runtime
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(state.set_region_limits(
            root,
            crate::record::region::RegionLimits {
                max_tasks: Some(limit),
                ..crate::record::region::RegionLimits::unlimited()
            },
        ));
    }
    let result = runtime.handle().try_spawn(async {
        panic!("ordinary task rejected at quota must never execute");
    });
    assert!(matches!(
        result,
        Err(SpawnError::RegionAtCapacity {
            region,
            limit: observed_limit,
            live,
        }) if region == root && observed_limit == limit && live == limit
    ));
    eprintln!(
        "{{\"scenario\":\"normal-task-quota-exhausted\",\"limit\":{limit},\"live\":{limit},\"extra_spawn\":\"RegionAtCapacity\"}}"
    );
}

fn finalizer_only_root_cleanup(exhaust_normal_quota: bool) {
    for case in 0..4 {
        let runtime = runtime_for(case);
        let root = runtime.inner.root_region;
        let gate = Arc::new(ReleaseGate::default());
        let asynchronous = Arc::new(AtomicBool::new(false));
        let synchronous = Arc::new(AtomicBool::new(false));
        let drops = Arc::new(AtomicUsize::new(0));
        let returned = Arc::new(AtomicBool::new(false));
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        {
            let mut state = runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let sync_flag = Arc::clone(&synchronous);
            let async_flag = Arc::clone(&asynchronous);
            assert!(state.register_sync_finalizer(root, move || {
                assert!(
                    async_flag.load(Ordering::Acquire),
                    "LIFO async cleanup completed first"
                );
                sync_flag.store(true, Ordering::Release);
            }));
            assert!(state.register_async_finalizer(
                root,
                RootFinalizer {
                    gate: Arc::clone(&gate),
                    parked: Some(parked_tx),
                    completed: Arc::clone(&asynchronous),
                    drops: Arc::clone(&drops),
                }
            ));
            assert_eq!(state.live_task_count(), 0);
            assert_eq!(state.pending_obligation_count(), 0);
        }
        if exhaust_normal_quota {
            assert_normal_quota_exhausted(&runtime, 0);
        }
        let observer_runtime = runtime.clone();
        let observer_returned = Arc::clone(&returned);
        let release = std::thread::spawn(move || {
            let task = parked_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("empty root started its finalizer");
            wait_parked(&observer_runtime, task);
            assert!(
                !observer_returned.load(Ordering::Acquire),
                "drain returned before finalizer receipt"
            );
            std::thread::sleep(Duration::from_millis(20));
            assert!(!observer_returned.load(Ordering::Acquire));
            gate.release();
        });
        let outcome = runtime.drain_root_region(Duration::from_secs(2));
        returned.store(true, Ordering::Release);
        release.join().expect("release pending root finalizer");
        assert_eq!(outcome, RootDrainOutcome::Quiescent);
        assert!(asynchronous.load(Ordering::Acquire));
        assert!(synchronous.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::Acquire), 1);
        let state = runtime
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            state.region(root).is_none(),
            "Quiescent requires actual root removal"
        );
        assert_eq!(state.live_region_count(), 0);
        eprintln!(
            "{{\"bead\":\"asupersync-bi2462.92\",\"case\":{case},\"scenario\":\"finalizer-only-root\",\"outcome\":\"Quiescent\",\"async_done\":true,\"sync_done\":true,\"root_removed\":true}}"
        );
    }
}

#[test]
fn root_drain_timeout_retains_pending_finalizer_until_a_later_drain() {
    for case in 0..4 {
        let runtime = runtime_for(case);
        let root = runtime.inner.root_region;
        let gate = Arc::new(ReleaseGate::default());
        let completed = Arc::new(AtomicBool::new(false));
        let drops = Arc::new(AtomicUsize::new(0));
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        assert!(
            runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .register_async_finalizer(
                    root,
                    RootFinalizer {
                        gate: Arc::clone(&gate),
                        parked: Some(parked_tx),
                        completed: Arc::clone(&completed),
                        drops: Arc::clone(&drops),
                    }
                )
        );
        let report = runtime.shutdown_drained(Duration::from_millis(100));
        assert!(
            report.elapsed < Duration::from_secs(1),
            "bounded wait: {report:?}"
        );
        let task = parked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("root finalizer was polled");
        wait_parked(&runtime, task);
        assert_eq!(report.outcome, RootDrainOutcome::TimedOut);
        assert_eq!(report.live_tasks, 1);
        assert_eq!(report.live_regions, 1);
        assert_eq!(report.queued_finalizers, 0);
        assert!(!completed.load(Ordering::Acquire));
        assert_eq!(
            drops.load(Ordering::Acquire),
            0,
            "timeout preserves pending cleanup ownership"
        );
        gate.release();
        let finished = runtime.shutdown_drained(Duration::from_secs(2));
        assert_eq!(finished.outcome, RootDrainOutcome::Quiescent);
        assert_eq!(finished.live_tasks, 0);
        assert_eq!(finished.live_regions, 0);
        assert!(completed.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::Acquire), 1);
        eprintln!(
            "{{\"bead\":\"asupersync-bi2462.92\",\"case\":{case},\"scenario\":\"pending-finalizer-timeout\",\"timed_out\":\"{report:?}\",\"later\":\"{finished:?}\"}}"
        );
    }
}

/// `drain_root_region` returns no counts, so the entry macros and other callers
/// learn only from this event what teardown is about to drop.
#[cfg(feature = "tracing-integration")]
#[test]
fn a_root_drain_that_times_out_is_one_warning_with_its_counts() {
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct Warnings(Arc<std::sync::Mutex<Vec<String>>>);

    struct Fields<'a>(&'a mut String);

    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{field}={value:?};"));
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warnings {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut text = String::new();
            event.record(&mut Fields(&mut text));
            if *event.metadata().level() == tracing::Level::WARN && text.contains("root region") {
                self.0.lock().unwrap().push(text);
            }
        }
    }

    let drain = |runtime: &Runtime, bound: Duration| {
        let warnings = Warnings::default();
        let subscriber = tracing_subscriber::registry().with(warnings.clone());
        let outcome =
            tracing::subscriber::with_default(subscriber, || runtime.drain_root_region(bound));
        let texts = std::mem::take(&mut *warnings.0.lock().unwrap());
        (outcome, texts)
    };

    for case in 0..4 {
        let runtime = runtime_for(case);
        let gate = Arc::new(ReleaseGate::default());
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        assert!(
            runtime
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .register_async_finalizer(
                    runtime.inner.root_region,
                    RootFinalizer {
                        gate: Arc::clone(&gate),
                        parked: Some(parked_tx),
                        completed: Arc::new(AtomicBool::new(false)),
                        drops: Arc::new(AtomicUsize::new(0)),
                    }
                )
        );
        let (outcome, warnings) = drain(&runtime, Duration::from_millis(100));
        let task = parked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("root finalizer was polled");
        wait_parked(&runtime, task);
        assert_eq!(outcome, RootDrainOutcome::TimedOut);
        assert_eq!(warnings.len(), 1, "case {case}: {warnings:?}");
        for field in [
            "bound_ms=100;",
            "live_tasks=1;",
            "pending_obligations=0;",
            "live_regions=1;",
            "queued_finalizers=0;",
            "pending_spawns=0;",
        ] {
            assert!(warnings[0].contains(field), "case {case}: {warnings:?}");
        }
        gate.release();
        let (outcome, warnings) = drain(&runtime, Duration::from_secs(2));
        assert_eq!(outcome, RootDrainOutcome::Quiescent);
        assert!(warnings.is_empty(), "case {case}: {warnings:?}");
    }
}

#[test]
fn handle_drain_of_an_already_closed_root_preserves_bounded_teardown() {
    for case in 0..4 {
        let runtime = runtime_for(case);
        let handle = runtime.handle();
        assert_eq!(
            runtime.shutdown_drained(Duration::ZERO).outcome,
            RootDrainOutcome::Quiescent
        );
        let repeated = handle
            .shutdown_drained(Duration::ZERO)
            .expect("live handle drains closed root");
        assert_eq!(repeated.outcome, RootDrainOutcome::Quiescent);
        assert_eq!(repeated.live_tasks, 0);
        assert_eq!(repeated.live_regions, 0);
        assert_eq!(
            runtime
                .trace_snapshot()
                .iter()
                .filter(|event| event.kind == crate::trace::TraceEventKind::RegionCloseBegin)
                .count(),
            1,
            "repeat drain must not invent another root close"
        );
        drop(handle);
        assert!(
            runtime.shutdown_timeout(Duration::from_secs(2)),
            "borrowed root drain must preserve teardown-reaper ownership"
        );
    }
}

/// Keeps native workers outside their dispatch loops so the caller's progress
/// cannot be supplied accidentally by a worker winning the state-lock race.
/// Release precedes Runtime field teardown even when a test assertion unwinds.
struct HeldDrainWorkers {
    runtime: Runtime,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

impl HeldDrainWorkers {
    fn new(workers: usize, sharded: bool) -> Self {
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let worker_gate = Arc::clone(&gate);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(sharded)
            .on_thread_start(move || {
                started_tx.send(()).expect("publish held worker startup");
                let (released, changed) = &*worker_gate;
                let released = released.lock().unwrap();
                // A later worker spawn can fail before HeldDrainWorkers is
                // constructed. Build then joins already-started workers, so
                // they must not depend solely on the not-yet-created Drop guard.
                let (released, _) = changed
                    .wait_timeout_while(released, Duration::from_secs(10), |released| !*released)
                    .unwrap();
                assert!(
                    *released,
                    "held drain worker was not released within its bound"
                );
            })
            .build()
            .expect("build native runtime with held workers");
        let held = Self { runtime, gate };
        for _ in 0..workers {
            started_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("each native worker is held before its dispatch loop");
        }
        held
    }
}

impl Drop for HeldDrainWorkers {
    fn drop(&mut self) {
        let (released, changed) = &*self.gate;
        *released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        changed.notify_all();
    }
}

struct RootDrainCancelWake {
    state: Arc<ContendedMutex<RuntimeState>>,
    caller: std::thread::ThreadId,
    calls: AtomicUsize,
    lock_was_available: AtomicBool,
    ran_on_caller: AtomicBool,
}

impl std::task::Wake for RootDrainCancelWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // Callback panics are intentionally contained by CancelWakeEffects;
        // store observations for assertions outside that containment boundary.
        self.lock_was_available
            .store(self.state.try_lock().is_ok(), Ordering::Release);
        self.ran_on_caller.store(
            std::thread::current().id() == self.caller,
            Ordering::Release,
        );
        self.calls.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn root_drain_publishes_parked_cancellation_without_a_worker_turn() {
    use crate::types::task_context::{CancelWakeEffects, CancelWaker, CancellationEffects};

    for workers in [1, 2] {
        for sharded in [false, true] {
            let held = HeldDrainWorkers::new(workers, sharded);
            let runtime = &held.runtime;
            assert_eq!(
                runtime.shutdown_drained(Duration::ZERO).outcome,
                RootDrainOutcome::Quiescent,
                "an empty root closes without polling any worker"
            );
            let probe = Arc::new(RootDrainCancelWake {
                state: Arc::clone(&runtime.inner.state),
                caller: std::thread::current().id(),
                calls: AtomicUsize::new(0),
                lock_was_available: AtomicBool::new(false),
                ran_on_caller: AtomicBool::new(false),
            });
            {
                let mut state = runtime.inner.state.lock().unwrap();
                assert!(state.region(runtime.inner.root_region).is_none());
                assert_eq!(state.live_task_count(), 0);
                state.defer_cancel_dispatch(CancellationEffects::new(
                    Vec::new(),
                    CancelWakeEffects::new(smallvec::smallvec![Arc::new(CancelWaker::new(
                        Waker::from(Arc::clone(&probe)),
                    ))]),
                ));
                assert!(state.has_deferred_cancel_dispatches());
            }
            assert_eq!(probe.calls.load(Ordering::Acquire), 0);
            assert!(!runtime.is_quiescent(), "the parked batch is live residue");
            assert_eq!(
                runtime.root_drain_snapshot(Duration::ZERO).outcome,
                RootDrainOutcome::TimedOut,
                "a root-close snapshot must not overlook parked cancellation"
            );

            let report = runtime.shutdown_drained(Duration::ZERO);
            assert_eq!(
                report.outcome,
                RootDrainOutcome::Quiescent,
                "zero-bound shutdown must finish residual publication without a worker turn"
            );
            assert!(runtime.is_quiescent());
            assert_eq!(probe.calls.load(Ordering::Acquire), 1);
            assert!(probe.lock_was_available.load(Ordering::Acquire));
            assert!(probe.ran_on_caller.load(Ordering::Acquire));
            assert_eq!(
                runtime.shutdown_drained(Duration::ZERO).outcome,
                RootDrainOutcome::Quiescent
            );
            assert_eq!(
                probe.calls.load(Ordering::Acquire),
                1,
                "dispatch is one-shot"
            );
            eprintln!(
                "ROOT_DRAIN bead=asupersync-wcc1f5 workers={workers} sharded={sharded} parked_batch=true caller_published=true report={report:?}"
            );
        }
    }
}

#[derive(Default)]
struct CancellationDispatchObservation {
    wake_calls: AtomicUsize,
    drop_calls: AtomicUsize,
    lock_was_available: AtomicBool,
    released: AtomicBool,
}

struct HeldCancellationCallback {
    state: Arc<ContendedMutex<RuntimeState>>,
    entered: std::sync::mpsc::Sender<()>,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    observed: Arc<CancellationDispatchObservation>,
    pause_in_drop: bool,
    panic_after_release: bool,
}

impl HeldCancellationCallback {
    fn pause(&self) {
        // Another native worker may briefly inspect the now-empty queue.
        // Retry that contention while still bounding a callback-under-lock bug.
        wait_until(
            || self.state.try_lock().is_ok(),
            "cancellation callback runs outside the state lock",
        );
        self.observed
            .lock_was_available
            .store(true, Ordering::Release);
        self.entered.send(()).expect("publish entered callback");
        let (released, changed) = &*self.gate;
        let released = released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (released, _) = changed
            .wait_timeout_while(released, Duration::from_secs(5), |released| !*released)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.observed.released.store(*released, Ordering::Release);
        assert!(
            *released,
            "test must release its held cancellation callback"
        );
        drop(released);
        assert!(
            !self.panic_after_release,
            "contained cancellation callback panic"
        );
    }
}

impl std::task::Wake for HeldCancellationCallback {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.observed.wake_calls.fetch_add(1, Ordering::AcqRel);
        if !self.pause_in_drop {
            self.pause();
        }
    }
}

impl Drop for HeldCancellationCallback {
    fn drop(&mut self) {
        self.observed.drop_calls.fetch_add(1, Ordering::AcqRel);
        if self.pause_in_drop {
            self.pause();
        }
    }
}

struct ReleaseCancellationCallback(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl ReleaseCancellationCallback {
    fn release(&self) {
        let (released, changed) = &*self.0;
        *released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        changed.notify_all();
    }
}

impl Drop for ReleaseCancellationCallback {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy)]
enum CancellationDispatchDriver {
    Caller,
    Worker,
}

#[derive(Clone, Copy)]
enum CancellationDispatchPause {
    Wake,
    Drop,
}

fn assert_in_flight_cancellation_blocks_root_drain(
    driver: CancellationDispatchDriver,
    pause: CancellationDispatchPause,
    panic_after_release: bool,
    sharded: bool,
) {
    use crate::types::task_context::{CancelWakeEffects, CancelWaker, CancellationEffects};

    let dispatch_by_worker = matches!(driver, CancellationDispatchDriver::Worker);
    let pause_in_drop = matches!(pause, CancellationDispatchPause::Drop);
    // Hold every worker in the caller case: only the first shutdown call can
    // have taken the batch. In the worker case no shutdown call runs until
    // the native dispatch callback proves that its batch has left the queue.
    let held = (!dispatch_by_worker).then(|| HeldDrainWorkers::new(2, sharded));
    let runtime = held.as_ref().map_or_else(
        || {
            RuntimeBuilder::multi_thread()
                .worker_threads(2)
                .with_sharded_state(sharded)
                .build()
                .expect("build native cancellation-dispatch runtime")
        },
        |held| held.runtime.clone(),
    );
    assert_eq!(
        runtime.shutdown_drained(Duration::ZERO).outcome,
        RootDrainOutcome::Quiescent
    );
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let observed = Arc::new(CancellationDispatchObservation::default());

    std::thread::scope(|threads| {
        // Release before the scoped join even if a regression assertion fails.
        let release = ReleaseCancellationCallback(Arc::clone(&gate));
        let target = Arc::new(CancelWaker::new(Waker::from(Arc::new(
            HeldCancellationCallback {
                state: Arc::clone(&runtime.inner.state),
                entered: entered_tx,
                gate: Arc::clone(&gate),
                observed: Arc::clone(&observed),
                pause_in_drop,
                panic_after_release,
            },
        ))));
        runtime
            .inner
            .state
            .lock()
            .unwrap()
            .defer_cancel_dispatch(CancellationEffects::new(
                Vec::new(),
                CancelWakeEffects::new(smallvec::smallvec![target]),
            ));
        let first_drain = (!dispatch_by_worker)
            .then(|| threads.spawn(|| runtime.shutdown_drained(Duration::ZERO)));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the native deferred callback reached its held boundary");
        assert!(observed.lock_was_available.load(Ordering::Acquire));
        assert_eq!(observed.wake_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            observed.drop_calls.load(Ordering::Acquire),
            usize::from(pause_in_drop)
        );
        {
            let state = runtime.inner.state.lock().unwrap();
            assert!(state.region(runtime.inner.root_region).is_none());
            assert!(!state.has_deferred_cancel_dispatches(), "batch was taken");
        }
        assert!(
            !runtime.is_quiescent(),
            "taking a cancellation batch cannot retire its running callback"
        );
        let report = runtime.shutdown_drained(Duration::ZERO);
        assert_eq!(
            report.outcome,
            RootDrainOutcome::TimedOut,
            "a concurrent drain must wait for callback and target retirement"
        );
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.live_regions, 0);
        assert_eq!(report.pending_obligations, 0);
        assert_eq!(report.pending_spawns, 0);
        assert_eq!(report.queued_finalizers, 0);
        assert!(!report.has_pending_obligation_posts);

        release.release();
        if let Some(first_drain) = first_drain {
            assert_eq!(
                first_drain.join().expect("first drain completes").outcome,
                RootDrainOutcome::Quiescent
            );
        } else {
            wait_until(
                || runtime.is_quiescent(),
                "worker dispatch retires its callback completion token",
            );
        }
    });

    assert!(observed.released.load(Ordering::Acquire));
    assert_eq!(observed.wake_calls.load(Ordering::Acquire), 1);
    assert_eq!(observed.drop_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        runtime.shutdown_drained(Duration::ZERO).outcome,
        RootDrainOutcome::Quiescent
    );
    assert!(runtime.is_quiescent());
}

#[test]
fn root_drain_waits_for_another_callers_deferred_cancellation_wake() {
    assert_in_flight_cancellation_blocks_root_drain(
        CancellationDispatchDriver::Caller,
        CancellationDispatchPause::Wake,
        false,
        false,
    );
}

#[test]
fn root_drain_waits_for_another_callers_panicking_cancellation_destructor() {
    assert_in_flight_cancellation_blocks_root_drain(
        CancellationDispatchDriver::Caller,
        CancellationDispatchPause::Drop,
        true,
        true,
    );
}

#[test]
fn root_drain_waits_for_worker_dispatch_even_when_the_waker_panics() {
    assert_in_flight_cancellation_blocks_root_drain(
        CancellationDispatchDriver::Worker,
        CancellationDispatchPause::Wake,
        true,
        false,
    );
}

#[test]
fn root_drain_waits_for_worker_owned_cancellation_destructors() {
    assert_in_flight_cancellation_blocks_root_drain(
        CancellationDispatchDriver::Worker,
        CancellationDispatchPause::Drop,
        false,
        true,
    );
}

struct HeldRootCancellationMetrics {
    /// The cancellation whose callback is held; the end of the runtime reports
    /// `Shutdown` too, which a test that holds another kind lets pass.
    held: CancelKind,
    entered: std::sync::mpsc::Sender<RegionId>,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    calls: Arc<AtomicUsize>,
    completed: Arc<AtomicBool>,
}

impl crate::observability::metrics::MetricsProvider for HeldRootCancellationMetrics {
    fn task_spawned(&self, _: RegionId, _: TaskId) {}

    fn task_completed(
        &self,
        _: TaskId,
        _: crate::observability::metrics::OutcomeKind,
        _: Duration,
    ) {
    }

    fn region_created(&self, _: RegionId, _: Option<RegionId>) {}

    fn region_closed(&self, _: RegionId, _: Duration) {}

    fn cancellation_requested(&self, region: RegionId, kind: CancelKind) {
        if kind == CancelKind::Shutdown && self.held != kind {
            return;
        }
        assert_eq!(kind, self.held);
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.entered
            .send(region)
            .expect("publish root cancellation");
        let (released, changed) = &*self.gate;
        let released = released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (released, _) = changed
            .wait_timeout_while(released, Duration::from_secs(5), |released| !*released)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.completed.store(*released, Ordering::Release);
    }

    fn drain_completed(&self, _: RegionId, _: Duration) {}

    fn deadline_set(&self, _: RegionId, _: Duration) {}

    fn deadline_exceeded(&self, _: RegionId) {}

    fn deadline_warning(&self, _: &str, _: &'static str, _: Duration) {}

    fn deadline_violation(&self, _: &str, _: Duration) {}

    fn deadline_remaining(&self, _: &str, _: Duration) {}

    fn checkpoint_interval(&self, _: &str, _: Duration) {}

    fn task_stuck_detected(&self, _: &str) {}

    fn obligation_created(&self, _: RegionId) {}

    fn obligation_discharged(&self, _: RegionId) {}

    fn obligation_leaked(&self, _: RegionId) {}

    fn scheduler_tick(&self, _: usize, _: Duration) {}

    fn wants_scheduler_ticks(&self) -> bool {
        false
    }
}

#[test]
fn root_drain_waits_for_another_callers_initial_cancellation_metrics() {
    for current_thread in [true, false] {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicBool::new(false));
        let builder = if current_thread {
            RuntimeBuilder::current_thread()
        } else {
            RuntimeBuilder::multi_thread()
                .worker_threads(2)
                .with_sharded_state(true)
        };
        let runtime = builder
            .metrics(HeldRootCancellationMetrics {
                held: CancelKind::Shutdown,
                entered: entered_tx,
                gate: Arc::clone(&gate),
                calls: Arc::clone(&calls),
                completed: Arc::clone(&completed),
            })
            .build()
            .expect("build native runtime with a held cancellation metric");

        std::thread::scope(|threads| {
            let release = ReleaseCancellationCallback(Arc::clone(&gate));
            let first_drain = threads.spawn(|| runtime.shutdown_drained(Duration::ZERO));
            let cancelled = entered_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("initial root cancellation reached its metrics callback");
            assert_eq!(cancelled, runtime.inner.root_region);
            {
                let mut available_state = None;
                wait_until(
                    || {
                        available_state = runtime.inner.state.try_lock().ok();
                        available_state.is_some()
                    },
                    "root cancellation callback runs outside the state lock",
                );
                let state = available_state.expect("state lock became available");
                assert!(state.region(cancelled).is_none(), "the empty root closed");
                assert!(!state.has_deferred_cancel_dispatches());
            }
            assert!(!completed.load(Ordering::Acquire));
            assert!(
                !runtime.is_quiescent(),
                "the initial root cancellation has not finished publishing"
            );
            assert_eq!(
                runtime.shutdown_drained(Duration::ZERO).outcome,
                RootDrainOutcome::TimedOut,
                "a second drain cannot certify the first drain's unfinished callback"
            );
            release.release();
            assert_eq!(
                first_drain
                    .join()
                    .expect("initial root drain completes")
                    .outcome,
                RootDrainOutcome::Quiescent
            );
        });

        assert!(completed.load(Ordering::Acquire));
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert!(runtime.is_quiescent());
        assert_eq!(
            runtime.shutdown_drained(Duration::ZERO).outcome,
            RootDrainOutcome::Quiescent
        );
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }
}

/// Whoever awaited the close of a region may ask at once whether the runtime is
/// quiescent. The close must not be announced while its own cancellation batch
/// still runs a callback on a worker. With a task in the region, the other
/// worker ends that task and closes the region during the callback.
#[test]
fn a_close_is_announced_after_its_cancellation_metrics() {
    for (sharded, occupied) in [(false, false), (true, false), (false, true), (true, true)] {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicBool::new(false));
        let ended = Arc::new(AtomicBool::new(!occupied));
        let task_ended = Arc::clone(&ended);
        let announced = AtomicBool::new(false);
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .with_sharded_state(sharded)
            .metrics(HeldRootCancellationMetrics {
                held: CancelKind::User,
                entered: entered_tx,
                gate: Arc::clone(&gate),
                calls: Arc::clone(&calls),
                completed: Arc::clone(&completed),
            })
            .build()
            .expect("build native runtime with a held cancellation metric");

        std::thread::scope(|threads| {
            let release = ReleaseCancellationCallback(Arc::clone(&gate));
            let announced = &announced;
            let holder = threads.spawn(move || {
                let closed = entered_rx.recv_timeout(Duration::from_secs(3));
                wait_until(
                    || ended.load(Ordering::Acquire),
                    "the other worker ends the task during the callback",
                );
                // The callback is held: a close announced too early shows here.
                let started = Instant::now();
                while !announced.load(Ordering::Acquire)
                    && started.elapsed() < Duration::from_millis(500)
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let early = announced.load(Ordering::Acquire);
                release.release();
                (closed, early)
            });
            let region = runtime.block_on(async {
                let cx = Cx::current().expect("native root context");
                let boundary = cx
                    .open_child_region(crate::cx::ChildRegionSpec::inherit())
                    .await
                    .expect("open a region");
                let region = boundary.cx().region_id();
                let (parked_tx, mut parked_rx) = crate::channel::oneshot::channel();
                let task = occupied.then(|| {
                    boundary
                        .cx()
                        .spawn(move |task| async move {
                            parked_tx.send_blocking(()).expect("report the first poll");
                            task.cancelled().await;
                            task_ended.store(true, Ordering::Release);
                        })
                        .expect("spawn a task that only a cancellation ends")
                });
                if occupied {
                    parked_rx.recv(&cx).await.expect("the task runs");
                }
                boundary.close().await.expect("close it");
                drop(task);
                region
            });
            announced.store(true, Ordering::Release);
            let ran = completed.load(Ordering::Acquire);
            let quiescent = runtime.is_quiescent();
            let (closed, early) = holder.join().expect("release the callback");
            assert_eq!(closed, Ok(region), "the close reached its callback");
            assert!(
                !early && ran && quiescent,
                "sharded={sharded} occupied={occupied}: early={early} callback_ran={ran} \
                 quiescent={quiescent}"
            );
        });
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }
}

/// A region closes after its descendants, so a cancel batch that still names a
/// closed child holds back the announcement of the parent's close as well. An
/// abandoned batch holds back nothing, whether the closes wait already or not.
#[test]
fn a_close_waits_for_the_cancel_batch_of_a_closed_descendant() {
    use crate::runtime::state::LifecycleObserverBatch;

    for abandon_at in [
        None,
        Some("before the closes"),
        Some("while the closes wait"),
    ] {
        let early = abandon_at == Some("before the closes");
        let mut state = RuntimeState::new();
        let root = state.create_root_region(Budget::INFINITE);
        let parent = state
            .create_child_region(root, Budget::INFINITE)
            .expect("parent region");
        let child = state
            .create_child_region(parent, Budget::INFINITE)
            .expect("child region");
        let (task, _handle) = state
            .create_task(child, Budget::INFINITE, async {})
            .expect("task in the child");
        let close_of = |region| Arc::clone(&state.region(region).expect("open").close_notify);
        let (parent_close, child_close) = (close_of(parent), close_of(child));
        let effects = state.cancel_request(child, &CancelReason::user("child"), None);
        state.defer_cancel_dispatch(effects);
        let mut child_batches = state.take_deferred_cancel_dispatches();
        assert_eq!(child_batches.len(), 1);
        if early {
            child_batches.clear();
        }

        // The last task of the child ends while the batch still runs.
        let mut observers = LifecycleObserverBatch::default();
        assert!(state.complete_task(task, Outcome::Ok(())));
        let completed = state.task_completed_with_obligation_observers(task, &mut observers);
        let (_waiters, observer) = completed.into_parts();
        assert!(state.region(child).is_none(), "the child has closed");
        observers.dispatch();
        observer.dispatch();
        assert_eq!(child_close.lock().closed, early, "abandoned {abandon_at:?}");

        let mut observers = LifecycleObserverBatch::default();
        state.close_region_command_deferred(
            parent,
            &CancelReason::user("parent"),
            None,
            None,
            None,
            &mut observers,
        );
        assert!(state.region(parent).is_none(), "the parent has closed");
        assert!(!parent_close.lock().closed, "its own batch has not run");
        observers.dispatch();
        for batch in state.take_deferred_cancel_dispatches() {
            batch.into_parts().1.dispatch();
        }
        assert_eq!(
            parent_close.lock().closed,
            early,
            "abandoned {abandon_at:?}"
        );

        if abandon_at.is_some() {
            child_batches.clear();
        }
        for batch in child_batches {
            batch.into_parts().1.dispatch();
        }
        assert!(child_close.lock().closed && parent_close.lock().closed);
        assert_eq!(
            state.has_outstanding_cancel_dispatches(),
            abandon_at.is_some()
        );
    }
}

#[test]
fn abandoned_deferred_cancellation_never_certifies_quiescence() {
    use crate::types::task_context::CancellationEffects;

    for abandon_at in 0..3 {
        let mut state = RuntimeState::new();
        assert!(state.is_quiescent());
        state.defer_cancel_dispatch(CancellationEffects::ready(Vec::new()));
        let batch = state
            .take_deferred_cancel_dispatches()
            .pop()
            .expect("one queued batch");
        assert!(!state.has_deferred_cancel_dispatches());
        match abandon_at {
            0 => drop(batch),
            1 => {
                let (_tasks, wakes) = batch.into_parts();
                drop(wakes);
            }
            _ => {
                let (_tasks, wakes) = batch.into_parts();
                wakes.suppress();
            }
        }
        assert!(
            !state.is_quiescent(),
            "an abandoned dispatch has no completion receipt: stage={abandon_at}"
        );
    }
}

#[test]
fn root_drain_contains_a_residual_cancellation_clock_panic() {
    use crate::types::task_context::{
        CancelReportStamp, CancelWakeEffects, CancelWaker, CancellationEffects,
    };

    #[derive(Debug, Default)]
    struct PanicClock {
        armed: AtomicBool,
        panics: AtomicUsize,
    }

    impl crate::time::TimeSource for PanicClock {
        fn now(&self) -> crate::types::Time {
            if self.armed.load(Ordering::Acquire) {
                self.panics.fetch_add(1, Ordering::AcqRel);
                panic!("residual cancellation clock panic");
            }
            crate::types::Time::ZERO
        }
    }

    let held = HeldDrainWorkers::new(1, false);
    let runtime = &held.runtime;
    assert_eq!(
        runtime.shutdown_drained(Duration::ZERO).outcome,
        RootDrainOutcome::Quiescent
    );
    let probe = Arc::new(RootDrainCancelWake {
        state: Arc::clone(&runtime.inner.state),
        caller: std::thread::current().id(),
        calls: AtomicUsize::new(0),
        lock_was_available: AtomicBool::new(false),
        ran_on_caller: AtomicBool::new(false),
    });
    let clock = Arc::new(PanicClock::default());
    let timer = crate::time::TimerDriverHandle::new(Arc::new(
        crate::time::TimerDriver::with_clock(Arc::clone(&clock)),
    ));
    clock.armed.store(true, Ordering::Release);
    let mut wakes = CancelWakeEffects::new(smallvec::smallvec![Arc::new(CancelWaker::new(
        Waker::from(Arc::clone(&probe)),
    ))]);
    wakes.push_region_cancellation_metric(
        Arc::new(crate::observability::metrics::NoOpMetrics),
        runtime.inner.root_region,
        CancelKind::Shutdown,
        Some(CancelReportStamp {
            stamp: Arc::new(crate::sync::atomic::AtomicU64::new(u64::MAX)),
            timer: Some(timer),
            fallback_now: crate::types::Time::ZERO,
        }),
    );
    runtime
        .inner
        .state
        .lock()
        .unwrap()
        .defer_cancel_dispatch(CancellationEffects::new(Vec::new(), wakes));

    let report = runtime.shutdown_drained(Duration::ZERO);
    assert_eq!(clock.panics.load(Ordering::Acquire), 1);
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent);
    assert_eq!(probe.calls.load(Ordering::Acquire), 1);
    assert!(probe.lock_was_available.load(Ordering::Acquire));
    assert!(runtime.is_quiescent());
}

#[test]
fn shutdown_drained_cancels_parked_child_settles_obligation_and_runs_finalizer() {
    shutdown_child_obligation_finalizer(false, false);
}

#[test]
fn shutdown_drained_executes_cleanup_after_normal_task_quota_exhaustion() {
    shutdown_child_obligation_finalizer(true, false);
}

#[test]
fn prepared_cleanup_retires_after_cancelled_child_at_normal_quota_exhaustion() {
    shutdown_child_obligation_finalizer(true, true);
}

fn shutdown_child_obligation_finalizer(exhaust_normal_quota: bool, prepared: bool) {
    for case in 0..4 {
        let runtime = runtime_for(case);
        let root = runtime.inner.root_region;
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        let settled = Arc::new(AtomicBool::new(false));
        let child_settled = Arc::clone(&settled);
        let mut child = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            cx.spawn(move |child| async move {
                let obligation = child
                    .try_register_obligation_checked(ObligationKind::Lease, child.task_id())
                    .expect("admit native obligation")
                    .expect("runtime obligation token");
                let mut cancelled = std::pin::pin!(child.cancelled());
                let mut parked = Some(parked_tx);
                std::future::poll_fn(|task| {
                    let result = cancelled.as_mut().poll(task);
                    if result.is_pending()
                        && let Some(parked) = parked.take()
                    {
                        parked.send(child.task_id()).expect("publish parked child");
                    }
                    result
                })
                .await;
                child.checkpoint().expect_err("child acknowledges shutdown");
                let reason = child
                    .cancel_reason()
                    .expect("the shutdown drain records its cancel reason");
                assert_eq!(reason.kind, CancelKind::Shutdown);
                assert!(obligation.abort(ObligationAbortReason::Cancel));
                child_settled.store(true, Ordering::Release);
                Outcome::<(), ()>::Cancelled(reason)
            })
            .expect("spawn parked root child")
        });
        let task = parked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("child actually polled");
        wait_parked(&runtime, task);
        wait_until(
            || {
                runtime
                    .root_drain_snapshot(Duration::ZERO)
                    .pending_obligations
                    == 1
            },
            "obligation publication must materialize before shutdown",
        );
        let finalized = Arc::new(AtomicUsize::new(0));
        let finalizer_flag = Arc::clone(&finalized);
        let cleanup = async move {
            assert!(
                settled.load(Ordering::Acquire),
                "child settled before root finalization"
            );
            finalizer_flag.fetch_add(1, Ordering::AcqRel);
        };
        if prepared {
            runtime
                .configure_prepared_cleanup(1)
                .expect("cleanup capacity");
            assert!(runtime.prepare_async_cleanup(cleanup).is_ok());
        } else {
            assert!(
                runtime
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .register_async_finalizer(root, cleanup)
            );
        }
        if exhaust_normal_quota {
            assert_normal_quota_exhausted(&runtime, 1);
        }
        let report = runtime.shutdown_drained(Duration::from_secs(2));
        assert_eq!(report.outcome, RootDrainOutcome::Quiescent);
        assert_eq!(report.live_tasks, 0);
        assert_eq!(report.pending_obligations, 0);
        assert_eq!(report.live_regions, 0);
        assert_eq!(report.queued_finalizers, 0);
        assert_eq!(report.pending_spawns, 0);
        assert!(!report.has_pending_obligation_posts);
        assert_eq!(finalized.load(Ordering::Acquire), 1);
        let Some(Outcome::Cancelled(reason)) = child
            .try_join()
            .expect("typed child result survives shutdown")
        else {
            panic!("expected a completed domain cancellation");
        };
        assert_eq!(reason.kind, CancelKind::Shutdown);
        let events = runtime.trace_snapshot();
        assert!(events.iter().any(
            |event| matches!(&event.data, crate::trace::TraceData::Message(message)
            if message.starts_with("root_drain outcome=drain_completed"))
        ));
        eprintln!(
            "{{\"bead\":\"asupersync-bi2462.92\",\"case\":{case},\"scenario\":\"child-obligation-finalizer\",\"task\":\"{task:?}\",\"report\":\"{report:?}\"}}"
        );
    }
}

fn immediate_scope_region<T>(future: impl Future<Output = T>) -> T {
    // The legacy region surface borrows RuntimeState. These fixtures create
    // only empty regions with ready bodies, so no state lock may cross a
    // Pending boundary or block native admission/completion.
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("empty scope region must close in its first poll"),
    }
}

fn assert_scope_root_drained(runtime: &Runtime, workers: u8) {
    let report = runtime.shutdown_drained(Duration::from_secs(3));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent);
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.pending_obligations, 0);
    assert_eq!(report.live_regions, 0);
    assert_eq!(report.queued_finalizers, 0);
    assert_eq!(report.pending_spawns, 0);
    assert!(!report.has_pending_obligation_posts);
    eprintln!("SCOPE_ADMISSION bead=asupersync-bi2462.46 workers={workers} report={report:?}");
}

#[test]
fn scope_region_admission_preserves_context_only_constraints_on_native_workers() {
    use crate::runtime::resource_monitor::RegionPriority;
    use crate::types::policy::FailFast;

    for workers in [1, 2] {
        let runtime = runtime_for(workers);
        let state = Arc::downgrade(&runtime.inner.state);
        let caller_thread = std::thread::current().id();
        runtime.block_on(async {
            let owner = Cx::current().expect("native block_on context");
            let mut task = owner
                .spawn(move |cx| async move {
                    assert_ne!(std::thread::current().id(), caller_thread);
                    let now = cx.now();
                    let budget = Budget::new()
                        .with_timeout(now, Duration::from_secs(60))
                        .with_poll_quota(41)
                        .with_cost_quota(73)
                        .with_priority(211);
                    let capabilities = CapabilityBudget::new()
                        .with_memory_bytes(4_096)
                        .with_cpu_units(32)
                        .with_io_bytes(8_192)
                        .with_artifact_bytes(512)
                        .with_cleanup_budget(
                            Budget::new()
                                .with_timeout(now, Duration::from_secs(90))
                                .with_poll_quota(7)
                                .with_cost_quota(19)
                                .with_priority(213),
                        );
                    let plain_scope = cx.scope_with_budget(budget);
                    assert_eq!(plain_scope.budget(), budget);
                    let scope = cx
                        .scope_with_budget_and_capability_budget(
                            budget,
                            capabilities,
                            CapabilityBudgetRequirements::NONE,
                        )
                        .expect("context-only envelopes are admitted");
                    let state = state.upgrade().expect("live native state");
                    let mut state = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let parent = state.region(cx.region_id()).expect("native owner region");
                    assert_eq!(parent.budget(), Budget::INFINITE);
                    assert_eq!(parent.capability_budget(), CapabilityBudget::UNSPECIFIED);
                    let mut observed_regions = Vec::new();

                    let outcome = immediate_scope_region(plain_scope.region_with_budget(
                        &mut state,
                        &cx,
                        Budget::INFINITE,
                        FailFast,
                        |child, _state| std::future::ready(Outcome::Ok(child.budget())),
                    ))
                    .expect("plain scope opens an empty child");
                    assert!(matches!(outcome, Outcome::Ok(actual) if actual == budget));
                    let exhausted_scope = cx.scope_with_budget(Budget::ZERO);
                    let outcome = immediate_scope_region(exhausted_scope.region_with_budget(
                        &mut state,
                        &cx,
                        Budget::INFINITE,
                        FailFast,
                        |child, _state| std::future::ready(Outcome::Ok(child.budget())),
                    ))
                    .expect("legacy admission represents exhausted scheduler constraints");
                    assert!(matches!(outcome, Outcome::Ok(actual) if actual == Budget::ZERO));

                    for entry in 0..5 {
                        let inspect = |child: crate::cx::Scope<'_>, state: &mut RuntimeState| {
                            let child_id = child.region_id();
                            assert_eq!(child.budget(), budget, "entry={entry}");
                            assert_eq!(child.capability_budget(), capabilities, "entry={entry}");
                            let nested = immediate_scope_region(
                                child.region_with_budget_and_capability_budget(
                                    state,
                                    &cx,
                                    Budget::INFINITE,
                                    CapabilityBudget::UNSPECIFIED,
                                    CapabilityBudgetRequirements::NONE,
                                    FailFast,
                                    |leaf, state| {
                                        let record = state.region(leaf.region_id()).expect("leaf");
                                        assert_eq!(record.budget(), budget);
                                        assert_eq!(record.capability_budget(), capabilities);
                                        assert_eq!(leaf.budget(), budget);
                                        assert_eq!(leaf.capability_budget(), capabilities);
                                        std::future::ready(Outcome::Ok(leaf.region_id()))
                                    },
                                ),
                            )
                            .expect("nested child inherits every constraint");
                            let Outcome::Ok(leaf_id) = nested else {
                                panic!("empty nested region must close successfully");
                            };
                            assert!(state.region(leaf_id).is_none());
                            std::future::ready(Outcome::Ok((child_id, leaf_id)))
                        };
                        let outcome = match entry {
                            0 => immediate_scope_region(
                                scope.region(&mut state, &cx, FailFast, inspect),
                            ),
                            1 => immediate_scope_region(scope.region_with_priority(
                                &mut state,
                                &cx,
                                RegionPriority::Low,
                                FailFast,
                                inspect,
                            )),
                            2 => immediate_scope_region(scope.region_with_budget(
                                &mut state,
                                &cx,
                                Budget::INFINITE,
                                FailFast,
                                inspect,
                            )),
                            3 => immediate_scope_region(scope.region_with_budget_and_priority(
                                &mut state,
                                &cx,
                                Budget::INFINITE,
                                RegionPriority::Low,
                                FailFast,
                                inspect,
                            )),
                            _ => immediate_scope_region(
                                scope.region_with_budget_and_capability_budget(
                                    &mut state,
                                    &cx,
                                    Budget::INFINITE,
                                    CapabilityBudget::UNSPECIFIED,
                                    CapabilityBudgetRequirements::NONE,
                                    FailFast,
                                    inspect,
                                ),
                            ),
                        }
                        .expect("scope entry point admits an empty child");
                        let Outcome::Ok((child_id, leaf_id)) = outcome else {
                            panic!("empty scope region must close successfully");
                        };
                        assert!(state.region(child_id).is_none());
                        assert!(
                            state
                                .region(cx.region_id())
                                .expect("parent")
                                .child_ids()
                                .is_empty()
                        );
                        observed_regions.push((entry, child_id, leaf_id));
                    }
                    drop(state);
                    eprintln!(
                        "SCOPE_ADMISSION workers={workers} task={:?} regions={observed_regions:?} budget={budget:?} capabilities={capabilities:?}",
                        cx.task_id()
                    );
                })
                .expect("spawn native scope owner");
            crate::time::timeout(owner.now(), Duration::from_secs(10), task.join(&owner))
                .await
                .expect("native scope owner completes within bound")
                .expect("native scope owner retains its successful result");
        });
        assert_scope_root_drained(&runtime, workers);
    }
}

#[test]
fn scope_region_admission_cannot_replenish_exhausted_native_capabilities() {
    use crate::types::policy::FailFast;

    for workers in [1, 2] {
        let runtime = runtime_for(workers);
        let state = Arc::downgrade(&runtime.inner.state);
        runtime.block_on(async {
            let owner = Cx::current().expect("native block_on context");
            let mut task = owner
                .spawn(move |cx| async move {
                    let cases = [
                        (
                            CapabilityBudget::new().with_memory_bytes(0),
                            CapabilityBudgetRequirements::new().require_memory_bytes(),
                            CapabilityBudgetDimension::MemoryBytes,
                        ),
                        (
                            CapabilityBudget::new().with_cpu_units(0),
                            CapabilityBudgetRequirements::new().require_cpu_units(),
                            CapabilityBudgetDimension::CpuUnits,
                        ),
                        (
                            CapabilityBudget::new().with_io_bytes(0),
                            CapabilityBudgetRequirements::new().require_io_bytes(),
                            CapabilityBudgetDimension::IoBytes,
                        ),
                        (
                            CapabilityBudget::new().with_artifact_bytes(0),
                            CapabilityBudgetRequirements::new().require_artifact_bytes(),
                            CapabilityBudgetDimension::ArtifactBytes,
                        ),
                        (
                            CapabilityBudget::new()
                                .with_cleanup_budget(Budget::new().with_poll_quota(0)),
                            CapabilityBudgetRequirements::new().require_cleanup(),
                            CapabilityBudgetDimension::Cleanup,
                        ),
                        (
                            CapabilityBudget::new()
                                .with_cleanup_budget(Budget::new().with_cost_quota(0)),
                            CapabilityBudgetRequirements::new().require_cleanup(),
                            CapabilityBudgetDimension::Cleanup,
                        ),
                    ];
                    let replenishment = CapabilityBudget::new()
                        .with_memory_bytes(1_024)
                        .with_cpu_units(16)
                        .with_io_bytes(1_024)
                        .with_artifact_bytes(64)
                        .with_cleanup_budget(Budget::INFINITE);
                    for (exhausted, requirements, dimension) in cases {
                        let scope = cx
                            .scope_with_budget_and_capability_budget(
                                Budget::INFINITE,
                                exhausted,
                                CapabilityBudgetRequirements::NONE,
                            )
                            .expect("non-required exhausted envelope can be represented");
                        let state = state.upgrade().expect("live native state");
                        let mut state = state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let before = state.live_region_count();
                        let mut factory_called = false;
                        let error = immediate_scope_region(
                            scope.region_with_budget_and_capability_budget(
                                &mut state,
                                &cx,
                                Budget::INFINITE,
                                replenishment,
                                requirements,
                                FailFast,
                                |_child, _state| {
                                    factory_called = true;
                                    std::future::ready(Outcome::Ok(()))
                                },
                            ),
                        )
                        .expect_err("new child cannot replenish a context-only exhausted envelope");
                        assert!(matches!(
                            error,
                            crate::runtime::RegionCreateError::CapabilityBudgetRefused {
                                parent,
                                reason: CapabilityBudgetRefusal::Exhausted(actual),
                            } if parent == cx.region_id() && actual == dimension
                        ));
                        assert!(!factory_called, "refusal must precede factory side effects");
                        assert_eq!(state.live_region_count(), before);
                        assert!(
                            state
                                .region(cx.region_id())
                                .expect("parent")
                                .child_ids()
                                .is_empty()
                        );
                        drop(state);
                        eprintln!(
                            "SCOPE_ADMISSION workers={workers} task={:?} refused={dimension:?} exhausted={exhausted:?} live_regions={before}",
                            cx.task_id()
                        );
                    }
                })
                .expect("spawn native refusal owner");
            crate::time::timeout(owner.now(), Duration::from_secs(10), task.join(&owner))
                .await
                .expect("native capability refusals complete within bound")
                .expect("native capability refusal owner completes successfully");
        });
        assert_scope_root_drained(&runtime, workers);
    }
}

#[derive(Debug)]
struct GatedCleanupEntropy {
    entered: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
    drops: Arc<AtomicUsize>,
    child: bool,
}

impl crate::util::EntropySource for GatedCleanupEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn next_u64(&self) -> u64 {
        0
    }
    fn source_id(&self) -> &'static str {
        "gated-cleanup-retirement"
    }
    fn fork(&self, _task: TaskId) -> Arc<dyn crate::util::EntropySource> {
        Arc::new(Self {
            entered: Arc::clone(&self.entered),
            released: Arc::clone(&self.released),
            drops: Arc::clone(&self.drops),
            child: true,
        })
    }
}

impl Drop for GatedCleanupEntropy {
    fn drop(&mut self) {
        if self.child {
            self.entered.store(true, Ordering::Release);
            let started = Instant::now();
            while !self.released.load(Ordering::Acquire) {
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "retirement test gate timed out"
                );
                std::thread::yield_now();
            }
            self.drops.fetch_add(1, Ordering::AcqRel);
        }
    }
}

#[test]
fn prepared_retirement_fences_quiescence_after_actual_region_close() {
    for case in 0..4 {
        for abandoned in [false, true] {
            let runtime = runtime_for(case);
            let entered = Arc::new(AtomicBool::new(false));
            let released = Arc::new(AtomicBool::new(false));
            let drops = Arc::new(AtomicUsize::new(0));
            runtime
                .inner
                .state
                .lock()
                .unwrap()
                .set_entropy_source(Arc::new(GatedCleanupEntropy {
                    entered: Arc::clone(&entered),
                    released: Arc::clone(&released),
                    drops: Arc::clone(&drops),
                    child: false,
                }));
            runtime.configure_prepared_cleanup(1).unwrap();
            assert!(runtime.prepare_async_cleanup(async {}).is_ok());
            let root = runtime.inner.root_region;
            let (finalizer, mut receipt) = {
                let mut state = runtime.inner.state.lock().unwrap();
                let region = state.region(root).unwrap();
                region.begin_close(None);
                assert!(region.begin_finalize());
                state.pop_region_finalizer(root).unwrap()
            };
            if abandoned {
                drop(finalizer);
            } else {
                let crate::record::Finalizer::Async(mut future) = finalizer else {
                    panic!("async callback")
                };
                assert!(
                    future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_ready()
                );
            }
            {
                let mut state = runtime.inner.state.lock().unwrap();
                if abandoned {
                    state.abandon_manual_finalizer(&mut receipt).unwrap();
                } else {
                    state.complete_manual_finalizer(&mut receipt).unwrap();
                }
                drop(receipt); // Allowed caller holds the state lock.
                state.advance_region_state(root);
                assert!(state.region(root).is_none(), "actual close must progress");
                assert!(!state.is_quiescent(), "queued foreign resources remain");
            }
            assert!(!runtime.is_quiescent());
            assert_eq!(
                runtime.root_drain_snapshot(Duration::ZERO).outcome,
                RootDrainOutcome::TimedOut
            );
            let state = Arc::clone(&runtime.inner.state);
            let retiring = std::thread::spawn(move || retire_prepared_cleanup_batch(&state));
            wait_until(
                || entered.load(Ordering::Acquire),
                "foreign destructor must start",
            );
            // Capture observations before releasing the destructor, but release and
            // join before asserting so a failed oracle cannot strand the helper.
            let state_quiet = runtime.inner.state.lock().unwrap().is_quiescent();
            let runtime_quiet = runtime.is_quiescent();
            let outcome = runtime.root_drain_snapshot(Duration::ZERO).outcome;
            released.store(true, Ordering::Release);
            retiring.join().unwrap();
            assert!(!state_quiet, "detached destructor remains live");
            assert!(!runtime_quiet);
            assert_eq!(outcome, RootDrainOutcome::TimedOut);
            // A parked worker drains this queue too. If it was first, the
            // helper found nothing and its join says nothing about the
            // destructor. The retirement's credit ends with the destructor,
            // whichever thread ran it.
            wait_until(
                || {
                    !runtime
                        .inner
                        .state
                        .lock()
                        .unwrap()
                        .has_prepared_cleanup_retirements()
                },
                "the finished destructor must return its credit",
            );
            assert_eq!(drops.load(Ordering::Acquire), 1);
            assert!(runtime.inner.state.lock().unwrap().is_quiescent());
            assert!(runtime.is_quiescent());
            assert_eq!(
                runtime.root_drain_snapshot(Duration::ZERO).outcome,
                RootDrainOutcome::Quiescent
            );
        }
    }
}

struct ParkedNormalTask {
    gate: Arc<ReleaseGate>,
    parked: Option<std::sync::mpsc::Sender<TaskId>>,
    completed: Arc<AtomicBool>,
    drops: Arc<AtomicUsize>,
}

impl Future for ParkedNormalTask {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<()> {
        let cx = Cx::current().expect("native normal task context");
        *self.gate.waker.lock() = Some(task.waker().clone());
        if self.gate.released.load(Ordering::Acquire) {
            self.completed.store(true, Ordering::Release);
            return Poll::Ready(());
        }
        assert!(cx.checkpoint().is_ok());
        if let Some(parked) = self.parked.take() {
            parked
                .send(cx.task_id())
                .expect("publish parked normal task");
        }
        Poll::Pending
    }
}

impl Drop for ParkedNormalTask {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn prepared_cleanup_and_child_finalizer_poll_while_normal_max_tasks_slot_is_occupied() {
    use crate::runtime::state::{PreparedCleanupError, SpawnError};

    for case in 0..4 {
        let runtime = runtime_for(case);
        let root = runtime.inner.root_region;
        {
            let mut state = runtime.inner.state.lock().unwrap();
            assert!(state.set_region_limits(
                root,
                RegionLimits {
                    max_tasks: Some(1),
                    ..RegionLimits::unlimited()
                },
            ));
        }
        runtime
            .configure_prepared_cleanup(2)
            .expect("configure prepared cleanup capacity");

        let normal_gate = Arc::new(ReleaseGate::default());
        let (normal_parked_tx, normal_parked_rx) = mpsc::channel();
        let normal_done = Arc::new(AtomicBool::new(false));
        let normal_drops = Arc::new(AtomicUsize::new(0));
        let normal_handle = runtime
            .handle()
            .try_spawn(ParkedNormalTask {
                gate: Arc::clone(&normal_gate),
                parked: Some(normal_parked_tx),
                completed: Arc::clone(&normal_done),
                drops: Arc::clone(&normal_drops),
            })
            .expect("occupy single normal max_tasks=1 slot");

        assert!(
            matches!(
                runtime.handle().try_spawn(async {}),
                Err(SpawnError::RegionAtCapacity { .. })
            ),
            "case {case}: second normal task must fail while max_tasks=1 slot is occupied"
        );

        let gate_first = Arc::new(ReleaseGate::default());
        let gate_second = Arc::new(ReleaseGate::default());
        let (prep_tx, prep_rx) = mpsc::channel();
        let prep1_done = Arc::new(AtomicBool::new(false));
        let prep2_done = Arc::new(AtomicBool::new(false));
        let prep_drops = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|threads| {
            let r1 = &runtime;
            let g1 = Arc::clone(&gate_first);
            let tx1 = prep_tx.clone();
            let d1 = Arc::clone(&prep1_done);
            let dr1 = Arc::clone(&prep_drops);
            let t1 = threads.spawn(move || {
                r1.prepare_async_cleanup(RootFinalizer {
                    gate: g1,
                    parked: Some(tx1),
                    completed: d1,
                    drops: dr1,
                })
                .map_err(|(err, _)| err)
            });

            let r2 = &runtime;
            let g2 = Arc::clone(&gate_second);
            let tx2 = prep_tx.clone();
            let d2 = Arc::clone(&prep2_done);
            let dr2 = Arc::clone(&prep_drops);
            let t2 = threads.spawn(move || {
                r2.prepare_async_cleanup(RootFinalizer {
                    gate: g2,
                    parked: Some(tx2),
                    completed: d2,
                    drops: dr2,
                })
                .map_err(|(err, _)| err)
            });

            assert!(
                t1.join().unwrap().is_ok(),
                "case {case}: concurrent prepare 1 failed"
            );
            assert!(
                t2.join().unwrap().is_ok(),
                "case {case}: concurrent prepare 2 failed"
            );
        });

        assert!(
            matches!(
                runtime.prepare_async_cleanup(async {}),
                Err((PreparedCleanupError::AtCapacity, _))
            ),
            "case {case}: capacity 2 exhausted"
        );

        if case > 0 {
            let normal_task_id = normal_parked_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("case > 0: normal task must park on native worker");
            wait_parked(&runtime, normal_task_id);

            let child_gate = Arc::new(ReleaseGate::default());
            let (child_parked_tx, child_parked_rx) = mpsc::channel();
            let child_done = Arc::new(AtomicBool::new(false));
            let child_drops = Arc::new(AtomicUsize::new(0));
            let cancel_effects = {
                let mut state = runtime.inner.state.lock().unwrap();
                let child = state
                    .create_child_region(root, Budget::INFINITE)
                    .expect("create child region under occupied root");
                assert!(state.register_async_finalizer(
                    child,
                    RootFinalizer {
                        gate: Arc::clone(&child_gate),
                        parked: Some(child_parked_tx),
                        completed: Arc::clone(&child_done),
                        drops: Arc::clone(&child_drops),
                    },
                ));
                let effects =
                    state.cancel_request(child, &crate::types::CancelReason::shutdown(), None);
                state.track_cancel_dispatch(effects)
            };
            let (tasks_to_schedule, wakes) = cancel_effects.into_parts();
            for (task_id, priority) in tasks_to_schedule {
                runtime.inner.scheduler.inject_cancel(task_id, priority);
            }
            wakes.dispatch();
            runtime.inner.scheduler.wake_all();

            let child_fin_task = child_parked_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("child async finalizer must poll while root max_tasks=1 slot is occupied");
            assert!(
                matches!(
                    runtime.handle().try_spawn(async {}),
                    Err(SpawnError::RegionAtCapacity { .. })
                ),
                "case {case}: root normal slot must remain occupied while child finalizer polls"
            );
            child_gate.release();
            wait_until(
                || child_done.load(Ordering::Acquire) && child_drops.load(Ordering::Acquire) == 1,
                "child finalizer finishes while root max_tasks=1 slot stays occupied",
            );
            let _ = child_fin_task;
            assert!(
                matches!(
                    runtime.handle().try_spawn(async {}),
                    Err(SpawnError::RegionAtCapacity { .. })
                ),
                "case {case}: root normal slot must still be occupied after child finalizer finishes"
            );
        }

        normal_gate.release();
        if case > 0 {
            wait_until(
                || normal_done.load(Ordering::Acquire),
                "occupied normal task completes",
            );
        }
        drop(normal_handle);

        let report = std::thread::scope(|threads| {
            let drain = threads.spawn(|| runtime.shutdown_drained(Duration::from_secs(2)));
            let _first_fin = prep_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("first prepared finalizer polled");
            if gate_first.waker.lock().is_some() {
                gate_first.release();
            } else {
                assert!(
                    gate_second.waker.lock().is_some(),
                    "case {case}: expected one parked prepared finalizer gate"
                );
                gate_second.release();
            }
            let _second_fin = prep_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("second prepared finalizer polled");
            gate_first.release();
            gate_second.release();
            drain.join().expect("shutdown_drained join")
        });

        assert_eq!(
            report.outcome,
            RootDrainOutcome::Quiescent,
            "case {case}: report={report:?}"
        );
        assert_eq!(report.queued_finalizers, 0);
        assert!(normal_done.load(Ordering::Acquire));
        assert!(prep1_done.load(Ordering::Acquire));
        assert!(prep2_done.load(Ordering::Acquire));
        assert_eq!(prep_drops.load(Ordering::Acquire), 2);
        assert!(runtime.inner.state.lock().unwrap().region(root).is_none());
    }
}

#[test]
fn arena_activate_dormant_and_task_table_activate_cleanup_preserve_capacity_without_realloc() {
    use crate::record::TaskRecord;
    use crate::runtime::task_table::TaskTable;
    use crate::types::{RegionId, TaskId};
    use crate::util::{Arena, ArenaIndex};

    let mut arena = Arena::with_capacity(2);
    let a = arena.insert(11_u64);
    let b = arena.insert(22_u64);
    let initial_cap = arena.capacity();
    let initial_bytes = arena.reserved_bytes();
    assert_eq!(initial_cap, 2);
    assert_eq!(arena.len(), 2);

    assert!(arena.make_dormant(a));
    assert_eq!(arena.len(), 1);
    assert!(arena.get(a).is_none());
    assert!(!arena.make_dormant(a));
    assert!(!arena.activate_dormant(b));

    let stale = ArenaIndex::new(a.index(), a.generation().wrapping_add(1));
    assert!(!arena.activate_dormant(stale));

    assert!(arena.activate_dormant(a));
    assert_eq!(arena.len(), 2);
    assert_eq!(arena.get(a).copied(), Some(11));
    assert_eq!(arena.capacity(), initial_cap);
    assert_eq!(arena.reserved_bytes(), initial_bytes);

    let mut table = TaskTable::new();
    let owner = RegionId::from_arena(ArenaIndex::new(0, 0));
    let idx1 = table.insert(TaskRecord::new(
        TaskId::from_arena(ArenaIndex::new(0, 0)),
        owner,
        Budget::INFINITE,
    ));
    let task1 = TaskId::from_arena(idx1);
    let idx2 = table.insert(TaskRecord::new(
        TaskId::from_arena(ArenaIndex::new(1, 0)),
        owner,
        Budget::INFINITE,
    ));
    let task2 = TaskId::from_arena(idx2);

    assert!(table.make_cleanup_dormant(task1));
    assert!(table.make_cleanup_dormant(task2));
    let table_cap = table.tasks_arena().capacity();
    let table_bytes = table.tasks_arena().reserved_bytes();
    assert_eq!(table.len(), 0);
    assert_eq!(table.live_task_count(), 0);

    let stale_task = TaskId::from_arena(ArenaIndex::new(
        idx1.index(),
        idx1.generation().wrapping_add(1),
    ));
    assert!(!table.activate_cleanup(stale_task));
    assert!(table.activate_cleanup(task1));
    assert_eq!(table.len(), 1);
    assert!(table.task(task1).is_some());
    assert_eq!(table.tasks_arena().capacity(), table_cap);
    assert_eq!(table.tasks_arena().reserved_bytes(), table_bytes);

    let retired = table
        .take_dormant_cleanup(task2)
        .expect("retire dormant cleanup task2");
    assert_eq!(retired.id, task2);
    assert!(table.take_dormant_cleanup(task2).is_none());
    assert_eq!(table.len(), 1);
}

#[test]
fn prepared_cleanup_error_paths_preserve_future_and_reject_invalid_capacities() {
    use crate::runtime::state::PreparedCleanupError;

    let runtime = runtime_for(0);

    struct DropProbe(Arc<AtomicUsize>);
    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Release);
        }
    }

    let unconfigured_drops = Arc::new(AtomicUsize::new(0));
    let probe = DropProbe(Arc::clone(&unconfigured_drops));
    let Err((PreparedCleanupError::Disabled, fut)) = runtime.prepare_async_cleanup(async move {
        let _keep = probe;
    }) else {
        panic!("unconfigured prepared cleanup must return Disabled");
    };
    assert_eq!(unconfigured_drops.load(Ordering::Acquire), 0);
    drop(fut);
    assert_eq!(unconfigured_drops.load(Ordering::Acquire), 1);

    assert!(matches!(
        runtime.configure_prepared_cleanup(0),
        Err(PreparedCleanupError::Disabled)
    ));
    assert!(matches!(
        runtime.configure_prepared_cleanup(65_537),
        Err(PreparedCleanupError::Disabled)
    ));
    assert!(runtime.configure_prepared_cleanup(1).is_ok());
    assert!(runtime.prepare_async_cleanup(async {}).is_ok());

    assert!(matches!(
        runtime.configure_prepared_cleanup(2),
        Err(PreparedCleanupError::ReservationsActive)
    ));

    let cap_drops = Arc::new(AtomicUsize::new(0));
    let cap_probe = DropProbe(Arc::clone(&cap_drops));
    let Err((PreparedCleanupError::AtCapacity, cap_fut)) =
        runtime.prepare_async_cleanup(async move {
            let _keep = cap_probe;
        })
    else {
        panic!("exhausted prepared cleanup must return AtCapacity");
    };
    assert_eq!(cap_drops.load(Ordering::Acquire), 0);
    drop(cap_fut);
    assert_eq!(cap_drops.load(Ordering::Acquire), 1);

    let report = runtime.shutdown_drained(Duration::from_secs(2));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent);

    let closed_drops = Arc::new(AtomicUsize::new(0));
    let closed_probe = DropProbe(Arc::clone(&closed_drops));
    let Err((PreparedCleanupError::RegionUnavailable, closed_fut)) =
        runtime.prepare_async_cleanup(async move {
            let _keep = closed_probe;
        })
    else {
        panic!("closed root prepared cleanup must return RegionUnavailable");
    };
    assert_eq!(closed_drops.load(Ordering::Acquire), 0);
    drop(closed_fut);
    assert_eq!(closed_drops.load(Ordering::Acquire), 1);
}
