//! Native ownership proof for asupersync-bi2462.40 and fu6cr0 M2.
//! Fixed two-worker fixtures exercise both authoritative task-table layouts.

use super::*;
use crate::record::region::{RegionHeapAccess, RegionState};
use crate::runtime::state::{
    AdmissionRegionTarget, AdmissionTaskTarget, LifecycleObserverBatch,
    close_wake_test_support::close_work,
};
use crate::types::{Budget, CancelReason, Outcome, RRefError};
use std::sync::mpsc;

struct BlockingHeapPayload {
    state: Weak<ContendedMutex<RuntimeState>>,
    tasks: Option<Arc<ContendedMutex<TaskTable>>>,
    child: RegionId,
    parent: RegionId,
    heap: RegionHeapAccess,
    drops: Arc<AtomicUsize>,
    entered: mpsc::Sender<()>,
    release: std::sync::Mutex<mpsc::Receiver<()>>,
    panic_on_drop: bool,
}

impl Drop for BlockingHeapPayload {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        // try_lock makes the old destructor-under-lock implementation fail
        // promptly instead of wedging the test suite on a recursive mutex.
        let state = self.state.upgrade().unwrap();
        let runtime = state.try_lock().expect("heap Drop may reenter runtime inspection");
        if let Some(tasks) = &self.tasks {
            let _tasks = tasks.try_lock().expect("heap Drop owns no task-table lock");
        }
        let child = runtime.region(self.child).expect("retiring child remains linked");
        assert_eq!(child.state(), RegionState::Finalizing);
        assert!(child.close_receipt_handle().lock().is_none());
        assert!(runtime.region(self.parent).unwrap().child_ids().contains(&self.child));
        assert!(!runtime.is_quiescent());
        assert!(matches!(self.heap.stats(), Err(RRefError::RegionClosed)));
        drop(runtime);
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!self.panic_on_drop, "heap destructor panic sentinel");
    }
}

struct CountHeapDrop(Arc<AtomicUsize>);

impl Drop for CountHeapDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[allow(clippy::fn_params_excessive_bools)]
fn run_heap_retirement(sharded: bool, panic_task: bool, panic_heap: bool, cancel: bool) {
    let mut runtime = RuntimeState::new();
    let root = runtime.create_root_region(Budget::INFINITE);
    let parent = runtime.create_child_region(root, Budget::INFINITE).unwrap();
    let child = runtime.create_child_region(parent, Budget::INFINITE).unwrap();
    let state = Arc::new(ContendedMutex::new("runtime_state", runtime));
    let shards = sharded.then(|| {
        let mut runtime = state.lock().unwrap();
        let shards = Arc::new(crate::runtime::ShardedState::new(
            runtime.trace_handle(),
            runtime.metrics_provider(),
            runtime.sharded_construction_config(),
        ));
        runtime.install_shard_tables(Arc::clone(&shards));
        shards
    });
    let task_table = shards.as_ref().map(|shards| shards.task_shard_handle());
    let drops = Arc::new(AtomicUsize::new(0));
    let finalized = Arc::new(AtomicUsize::new(0));
    let (entered, observed_drop) = mpsc::channel();
    let (release_drop, released_drop) = mpsc::channel();
    let (release_task, receive_task) = crate::channel::oneshot::channel();
    let (task, mut handle, effects, child_receipt, parent_receipt) = {
        let mut runtime = state.lock().unwrap();
        let record = runtime.region(child).unwrap();
        record.heap_alloc(BlockingHeapPayload {
            state: Arc::downgrade(&state),
            tasks: task_table.clone(),
            child,
            parent,
            heap: record.heap_access(),
            drops: Arc::clone(&drops),
            entered,
            release: std::sync::Mutex::new(released_drop),
            panic_on_drop: panic_heap,
        }).unwrap();
        record.heap_alloc(CountHeapDrop(Arc::clone(&drops))).unwrap();
        let child_receipt = record.close_receipt_handle();
        let parent_receipt = runtime.region(parent).unwrap().close_receipt_handle();
        let finalized_in_callback = Arc::clone(&finalized);
        let drops_in_callback = Arc::clone(&drops);
        assert!(runtime.register_sync_finalizer(parent, move || {
            assert_eq!(drops_in_callback.load(Ordering::SeqCst), 2);
            finalized_in_callback.fetch_add(1, Ordering::SeqCst);
        }));
        let mut target = task_table.as_ref().map_or(AdmissionTaskTarget::Embedded, |table| {
            AdmissionTaskTarget::External(table.lock().unwrap())
        });
        let (task, handle, effects) = runtime.create_task_with_deferred_spawn_effects_in(
            child,
            Budget::INFINITE,
            close_work(Some(receive_task), panic_task),
            &mut target,
            &AdmissionRegionTarget::Embedded,
        ).unwrap();
        assert!(runtime.region(child).unwrap().begin_close(None));
        assert!(runtime.region(parent).unwrap().begin_close(None));
        (task, handle, effects, child_receipt, parent_receipt)
    };
    effects.dispatch();
    let mut scheduler = match shards.as_ref() {
        Some(shards) => ThreeLaneScheduler::new_with_sharded_state(
            2, &state, shards, DEFAULT_CANCEL_STREAK_LIMIT, false, 32,
        ),
        None => ThreeLaneScheduler::new(2, &state),
    };
    let notifications = Arc::new(AtomicUsize::new(0));
    let observed_notifications = Arc::clone(&notifications);
    scheduler.coordinator.set_wake_notifier(Arc::new(move || {
        observed_notifications.fetch_add(1, Ordering::SeqCst);
    }));
    scheduler.inject_ready(task, 50);
    let mut workers = scheduler.take_workers();
    let mut completing_worker = workers.remove(0);
    let mut observing_worker = workers.remove(0);
    std::thread::scope(|scope| {
        let (parked, observed_park) = mpsc::channel();
        let (resume, resumed) = mpsc::channel();
        let (done, completed) = mpsc::channel();
        scope.spawn(move || {
            assert_eq!(completing_worker.next_task(), Some(task));
            completing_worker.execute(task);
            parked.send(()).unwrap();
            resumed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(completing_worker.next_task(), Some(task));
            completing_worker.execute(task);
            done.send(()).unwrap();
        });
        observed_park.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0, "task is genuinely parked");
        if cancel {
            let mut observers = LifecycleObserverBatch::default();
            {
                let mut runtime = state.lock().unwrap();
                runtime.close_region_command_deferred(
                    child,
                    &CancelReason::user("heap retirement cancellation witness"),
                    None,
                    task_table.as_ref(),
                    None,
                    &mut observers,
                );
            }
            observers.dispatch();
        }
        release_task.send_blocking(()).unwrap();
        resume.send(()).unwrap();
        observed_drop.recv_timeout(Duration::from_secs(5)).unwrap();

        // A different real worker keeps advancing while this destructor is
        // parked. Neither parent finalizer nor close receipt may get ahead.
        assert_eq!(observing_worker.drain_heap_retirements(), 0);
        assert!(!observing_worker.schedule_ready_finalizers());
        // Each waker of a cancelled task may have put it into the cancel lane
        // once more (`CancelLaneWaker`), and an older ready entry stays there
        // (`inject_cancel`). These entries name the retired task and poll
        // nothing; no other work may be runnable.
        let mut stale_entries = 0;
        while let Some(stale) = observing_worker.next_task() {
            assert!(cancel, "only a cancelled task leaves further entries");
            assert_eq!(stale, task);
            observing_worker.execute(stale);
            stale_entries += 1;
            assert!(stale_entries < 10, "the entries of a retired task run out");
        }
        {
            let mut runtime = state.lock().unwrap();
            runtime.advance_region_state(parent);
            assert!(runtime.region(parent).unwrap().child_ids().contains(&child));
            assert_eq!(runtime.region(child).unwrap().state(), RegionState::Finalizing);
            assert!(runtime.has_heap_retirements());
            assert!(!runtime.can_region_complete_close(child));
        }
        assert!(child_receipt.lock().is_none());
        assert!(parent_receipt.lock().is_none());
        assert_eq!(finalized.load(Ordering::SeqCst), 0);
        let notifications_before = notifications.load(Ordering::SeqCst);
        release_drop.send(()).unwrap();
        completed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(notifications.load(Ordering::SeqCst) > notifications_before);
        assert_eq!(drops.load(Ordering::SeqCst), 2, "panic cannot skip a later payload");
        assert!(child_receipt.lock().is_none(), "destruction alone does not publish close");
        assert_eq!(observing_worker.drain_heap_retirements(), 1);
        let finalizer = observing_worker.next_task().expect("parent finalizer published by ack");
        observing_worker.execute(finalizer);
    });
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    assert_eq!(finalized.load(Ordering::SeqCst), 1);
    let runtime = state.lock().unwrap();
    assert!(runtime.region_was_closed(child));
    assert!(runtime.region_was_closed(parent));
    assert!(!runtime.has_heap_retirements());
    assert!(runtime.region(root).unwrap().child_ids().is_empty());
    drop(runtime);
    let receipt = child_receipt.lock();
    let receipt = receipt.as_ref().unwrap();
    if panic_task || panic_heap {
        assert!(matches!(&receipt.outcome, Outcome::Panicked(_)));
        assert!(parent_receipt.lock().as_ref().unwrap().descendant_panic.is_some());
    } else if cancel {
        assert!(matches!(&receipt.outcome, Outcome::Cancelled(reason)
            if reason.message.as_deref() == Some("heap retirement cancellation witness")));
    } else {
        assert!(matches!(&receipt.outcome, Outcome::Ok(())), "retirement cannot invent cancellation");
    }
    if panic_heap {
        assert!(matches!(
            parent_receipt.lock().as_ref().unwrap().cleanup_outcome.as_ref(),
            Some(Outcome::Panicked(_))
        ));
    }
    let cx = crate::cx::Cx::for_testing();
    let result = futures_lite::future::block_on(handle.join(&cx));
    if panic_task || cancel {
        assert!(result.is_err());
    } else {
        assert_eq!(result.unwrap(), 73);
    }
}

#[test]
fn native_heap_retirement_keeps_parent_link_and_receipts_behind_parked_drop() {
    for sharded in [false, true] {
        for (panic_task, panic_heap, cancel) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            run_heap_retirement(sharded, panic_task, panic_heap, cancel);
        }
    }
}
