//! Region heap destruction and acknowledgement at the legacy worker boundary.
use super::*;
use crate::record::region::RegionState;
use crate::runtime::state::close_wake_test_support::{ClosePanic, CloseProbe, close_work};
use crate::types::{Budget, Outcome, RegionId};
use std::sync::Weak;

struct HeapReentry {
    state: Weak<ContendedMutex<RuntimeState>>,
    region: RegionId,
    parent: RegionId,
    drops: Arc<AtomicUsize>,
    unlocked: Arc<AtomicUsize>,
    barrier_observed: Arc<AtomicUsize>,
    panic: bool,
}

impl Drop for HeapReentry {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        if let Some(state) = self.state.upgrade() {
            // Fail by observation rather than hanging the process if a
            // regression invokes this destructor beneath the runtime lock.
            let guard = match state.try_lock() {
                Ok(guard) => Some(guard),
                Err(std::sync::TryLockError::Poisoned(error)) => Some(error.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => None,
            };
            if let Some(guard) = guard {
                self.unlocked.fetch_add(1, Ordering::SeqCst);
                if guard.region(self.region).is_some_and(|region| {
                    region.state() == RegionState::Finalizing
                        && region.heap_retirement_pending()
                        && region.close_receipt_handle().lock().is_none()
                        && !region.close_notify.lock().closed
                }) && guard
                    .region(self.parent)
                    .is_some_and(|parent| parent.child_ids().contains(&self.region))
                    && guard.has_heap_retirements()
                {
                    self.barrier_observed.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        assert!(!self.panic, "legacy heap destructor sentinel");
    }
}

#[test]
fn legacy_heap_retirement_reenters_state_before_exactly_once_close() {
    for panic_heap in [false, true] {
        let mut runtime = RuntimeState::new();
        let root = runtime.create_root_region(Budget::INFINITE);
        let child = runtime.create_child_region(root, Budget::INFINITE).unwrap();
        let (release, receive) = crate::channel::oneshot::channel::<()>();
        let (task, mut handle) = runtime
            .create_task(child, Budget::INFINITE, close_work(Some(receive), false))
            .unwrap();
        let state = Arc::new(ContendedMutex::new("legacy_heap_state", runtime));
        let close = CloseProbe::install(&state, None, child, ClosePanic::None);
        let drops = Arc::new(AtomicUsize::new(0));
        let unlocked = Arc::new(AtomicUsize::new(0));
        let barrier_observed = Arc::new(AtomicUsize::new(0));
        {
            let guard = state.lock().unwrap();
            let region = guard.region(child).unwrap();
            region
                .heap_alloc(HeapReentry {
                    state: Arc::downgrade(&state),
                    region: child,
                    parent: root,
                    drops: Arc::clone(&drops),
                    unlocked: Arc::clone(&unlocked),
                    barrier_observed: Arc::clone(&barrier_observed),
                    panic: panic_heap,
                })
                .unwrap();
            assert!(region.begin_close(None));
        }
        let global = Arc::new(GlobalQueue::new());
        let worker = Worker::new(
            0,
            Vec::new(),
            Arc::clone(&global),
            Arc::clone(&state),
            Arc::new(AtomicBool::new(false)),
        );
        worker.execute(task);
        close.assert_pending();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        release.send_blocking(()).unwrap();
        assert_eq!(global.pop(), Some(task));
        worker.execute(task);
        close.assert_delivered();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(unlocked.load(Ordering::SeqCst), 1);
        assert_eq!(barrier_observed.load(Ordering::SeqCst), 1);
        assert_eq!(worker.drain_heap_retirements(), 0);
        let guard = state.lock().unwrap();
        assert!(guard.region_was_closed(child));
        assert!(!guard.has_heap_retirements());
        if panic_heap {
            assert!(matches!(
                guard.region_close_outcome(child),
                Some(Outcome::Panicked(_))
            ));
        } else {
            assert!(matches!(
                guard.region_close_outcome(child),
                Some(Outcome::Ok(()))
            ));
        }
        drop(guard);
        let cx = crate::cx::Cx::for_testing();
        assert_eq!(futures_lite::future::block_on(handle.join(&cx)).unwrap(), 73);
    }
}

#[test]
fn legacy_heap_ack_publishes_parent_finalizer_before_parent_close() {
    let mut runtime = RuntimeState::new();
    let root = runtime.create_root_region(Budget::INFINITE);
    let child = runtime.create_child_region(root, Budget::INFINITE).unwrap();
    let (task, _handle) = runtime
        .create_task(child, Budget::INFINITE, close_work(None, false))
        .unwrap();
    let state = Arc::new(ContendedMutex::new("legacy_parent_heap_state", runtime));
    let child_close = CloseProbe::install(&state, None, child, ClosePanic::None);
    let root_close = CloseProbe::install(&state, None, root, ClosePanic::None);
    let runs = Arc::new(AtomicUsize::new(0));
    {
        let weak_state = Arc::downgrade(&state);
        let runs = Arc::clone(&runs);
        let mut guard = state.lock().unwrap();
        assert!(guard.register_sync_finalizer(root, move || {
            let state = weak_state.upgrade().unwrap();
            let guard = state
                .try_lock()
                .expect("parent finalizer runs outside state lock");
            assert!(guard.region_was_closed(child));
            assert_eq!(guard.region(root).unwrap().child_count(), 0);
            runs.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(guard.region(root).unwrap().begin_close(None));
        assert!(guard.region(child).unwrap().begin_close(None));
    }
    let global = Arc::new(GlobalQueue::new());
    let worker = Worker::new(
        0,
        Vec::new(),
        Arc::clone(&global),
        Arc::clone(&state),
        Arc::new(AtomicBool::new(false)),
    );
    worker.execute(task);
    child_close.assert_delivered();
    root_close.assert_pending();
    assert_eq!(runs.load(Ordering::SeqCst), 0);
    let finalizer = global
        .pop()
        .expect("heap acknowledgement publishes parent cleanup");
    worker.execute(finalizer);
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    root_close.assert_delivered();
    assert!(global.pop().is_none());
    assert_eq!(worker.drain_heap_retirements(), 0);
    assert!(!state.lock().unwrap().has_heap_retirements());
}

struct StopAfterClose(Arc<AtomicBool>);

impl Wake for StopAfterClose {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[test]
fn legacy_heap_retirement_drives_parent_chain_past_one_batch_without_tasks() {
    let mut runtime = RuntimeState::new();
    let root = runtime.create_root_region(Budget::INFINITE);
    let mut chain = vec![root];
    for _ in 0..11 {
        let parent = *chain.last().unwrap();
        chain.push(runtime.create_child_region(parent, Budget::INFINITE).unwrap());
    }
    let (task, _handle) = runtime
        .create_task(*chain.last().unwrap(), Budget::INFINITE, close_work(None, false))
        .unwrap();
    let state = Arc::new(ContendedMutex::new("legacy_heap_chain_state", runtime));
    let closes: Vec<_> = chain
        .iter()
        .map(|&region| CloseProbe::install(&state, None, region, ClosePanic::None))
        .collect();
    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let guard = state.lock().unwrap();
        for &region in &chain {
            assert!(guard.region(region).unwrap().begin_close(None));
        }
        guard
            .region(root)
            .unwrap()
            .close_notify
            .lock()
            .waiters
            .push(Waker::from(Arc::new(StopAfterClose(Arc::clone(&shutdown)))));
    }
    let global = Arc::new(GlobalQueue::new());
    let mut worker = Worker::new(
        0,
        Vec::new(),
        Arc::clone(&global),
        Arc::clone(&state),
        Arc::clone(&shutdown),
    );
    worker.execute(task);
    assert!(global.pop().is_none());
    assert!(!shutdown.load(Ordering::Acquire));
    assert!(state.lock().unwrap().has_heap_retirements());
    // No task can drive another execute(): the run loop must service the
    // acknowledgement-only lane until the root's close waker stops it.
    let (stop_watchdog, monitor) = std::sync::mpsc::channel();
    let watchdog_shutdown = Arc::clone(&shutdown);
    let watchdog = std::thread::spawn(move || {
        if monitor.recv_timeout(Duration::from_secs(2)).is_err() {
            watchdog_shutdown.store(true, Ordering::Release);
        }
    });
    worker.run_loop();
    let _ = stop_watchdog.send(());
    watchdog.join().unwrap();
    for close in closes {
        close.assert_delivered();
    }
    assert!(shutdown.load(Ordering::Acquire));
    assert!(!state.lock().unwrap().has_heap_retirements());
    assert!(state.lock().unwrap().region_was_closed(root));
}
