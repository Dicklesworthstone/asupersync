//! Public region-data ownership journeys for asupersync-bi2462.40/.41.
//!
//! These cover the bounded data API, not pinned task-future placement or
//! allocator performance. Native journeys exercise current-thread and worker
//! runtimes with unified and sharded state; the same useful-work and parked
//! cancellation journeys run under fixed LabRuntime seeds.

#![cfg(not(target_arch = "wasm32"))]

use asupersync::channel::oneshot;
use asupersync::cx::{ChildRegionSpec, Cx, RegionHeapAllocFailure};
use asupersync::record::RegionLimits;
use asupersync::runtime::{RootDrainOutcome, Runtime, RuntimeBuilder, RuntimeHandle, yield_now};
use asupersync::runtime::task_handle::JoinError;
use asupersync::types::{CancelReason, RRefAccess, RRefError};
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::time::Duration;

fn bounded(test: impl FnOnce() + Send + 'static) {
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(test));
        let _ = send.send(result);
    });
    let result = receive
        .recv_timeout(Duration::from_secs(45))
        .expect("region data ownership journey must terminate");
    worker.join().unwrap();
    if let Err(payload) = result {
        resume_unwind(payload);
    }
}

fn drained(runtime: &Runtime) {
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.pending_spawns, 0);
    assert_eq!(report.pending_obligations, 0);
    assert!(!report.has_pending_obligation_posts);
}

fn native<F, Fut>(scenario: F)
where
    F: Fn(Cx) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    bounded(move || {
        for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
            let builder = if workers == 1 {
                RuntimeBuilder::current_thread()
            } else {
                RuntimeBuilder::new().worker_threads(workers)
            };
            let runtime = builder.with_sharded_state(sharded).build().unwrap();
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let mut owner = root.spawn(scenario).unwrap();
                owner.join(&root).await.unwrap();
            });
            drained(&runtime);
        }
    });
}

struct WorkData {
    values: [u64; 4],
    drops: Arc<AtomicUsize>,
}

impl WorkData {
    fn new(drops: &Arc<AtomicUsize>) -> Self {
        Self {
            values: [2, 3, 5, 7],
            drops: Arc::clone(drops),
        }
    }

    fn sum_of_squares(&self) -> u64 {
        self.values.iter().map(|value| value * value).sum()
    }
}

impl Drop for WorkData {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

async fn useful_work_and_finalizer_journey(cx: Cx) {
    let size = std::mem::size_of::<WorkData>();
    let child = cx
        .open_child_region_with_limits(
            ChildRegionSpec::inherit(),
            RegionLimits {
                max_heap_bytes: Some(size),
                ..RegionLimits::UNLIMITED
            },
        )
        .await
        .unwrap();
    let heap = child.heap().clone();
    assert_eq!(heap.region_id(), child.region_id());
    let drops = Arc::new(AtomicUsize::new(0));
    let value = child.heap_alloc(WorkData::new(&drops)).unwrap();
    let refused_drops = Arc::new(AtomicUsize::new(0));
    let refused = child.heap_alloc(WorkData::new(&refused_drops)).unwrap_err();
    assert_eq!(
        refused.reason(),
        RegionHeapAllocFailure::LimitReached {
            limit: size,
            live: size,
            requested: size,
        }
    );
    assert_eq!(refused_drops.load(Ordering::SeqCst), 0);
    let refused = refused.into_value();
    assert!(Arc::ptr_eq(&refused.drops, &refused_drops));
    drop(refused);
    assert_eq!(refused_drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.stats().unwrap().live, 1);
    assert_eq!(heap.stats().unwrap().bytes_live, size as u64);

    let finalized = Arc::new(AtomicUsize::new(0));
    let cleanup_heap = heap.clone();
    let cleanup_drops = Arc::clone(&drops);
    let cleanup_observed = Arc::clone(&finalized);
    child.defer_async(async move {
        assert_eq!(cleanup_drops.load(Ordering::SeqCst), 0);
        assert_eq!(cleanup_heap.rref_with(&value, WorkData::sum_of_squares), Ok(87));
        yield_now().await;
        assert_eq!(cleanup_heap.rref_with(&value, WorkData::sum_of_squares), Ok(87));
        assert_eq!(cleanup_drops.load(Ordering::SeqCst), 0);
        cleanup_observed.fetch_add(1, Ordering::SeqCst);
    }).await.unwrap();
    let task_heap = heap.clone();
    let mut task = child.cx().spawn(move |_task_cx| async move {
        yield_now().await;
        task_heap.rref_with(&value, WorkData::sum_of_squares).unwrap()
    }).unwrap();
    assert_eq!(task.join(&cx).await.unwrap(), 87);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(finalized.load(Ordering::SeqCst), 0);
    child.close().await.unwrap();
    assert_eq!(finalized.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.rref_with(&value, |_| ()), Err(RRefError::RegionClosed));
    let rejected = heap.try_alloc(13_u64).unwrap_err();
    assert_eq!(rejected.reason(), RegionHeapAllocFailure::Closed);
    assert_eq!(rejected.into_value(), 13);
    drop(heap);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

async fn parked_cancellation_journey(cx: Cx) {
    let child = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
    let heap = child.heap().clone();
    let drops = Arc::new(AtomicUsize::new(0));
    let value = child.heap_alloc(WorkData::new(&drops)).unwrap();
    let cleaned = Arc::new(AtomicUsize::new(0));
    let finalized = Arc::new(AtomicUsize::new(0));
    let cleanup_heap = heap.clone();
    let cleanup_done = Arc::clone(&cleaned);
    let cleanup_drops = Arc::clone(&drops);
    let cleanup_finalized = Arc::clone(&finalized);
    child.defer_async(async move {
        assert_eq!(cleanup_done.load(Ordering::SeqCst), 1);
        assert_eq!(cleanup_drops.load(Ordering::SeqCst), 0);
        yield_now().await;
        assert_eq!(cleanup_heap.rref_with(&value, WorkData::sum_of_squares), Ok(87));
        cleanup_finalized.fetch_add(1, Ordering::SeqCst);
    }).await.unwrap();

    let (ready, mut parked) = oneshot::channel();
    let task_heap = heap.clone();
    let task_drops = Arc::clone(&drops);
    let task_cleaned = Arc::clone(&cleaned);
    let mut task = child.cx().spawn(move |task_cx| async move {
        let mut ready = Some(ready);
        let mut cancelled = pin!(task_cx.cancelled());
        poll_fn(|task_context| match cancelled.as_mut().poll(task_context) {
            Poll::Ready(()) => Poll::Ready(()),
            Poll::Pending => {
                if let Some(ready) = ready.take() {
                    ready.send_blocking(()).unwrap();
                }
                Poll::Pending
            }
        }).await;
        assert!(task_cx.checkpoint().is_err(), "acknowledge region cancellation");
        assert_eq!(task_drops.load(Ordering::SeqCst), 0);
        assert_eq!(task_heap.try_alloc(1_u8).unwrap_err().reason(), RegionHeapAllocFailure::Closed);
        yield_now().await;
        let result = task_heap.rref_with(&value, WorkData::sum_of_squares).unwrap();
        assert_eq!(task_drops.load(Ordering::SeqCst), 0);
        task_cleaned.fetch_add(1, Ordering::SeqCst);
        result
    }).unwrap();
    parked.recv(&cx).await.unwrap();
    child.cancel(CancelReason::user("heap task is genuinely parked")).unwrap();
    assert_eq!(task.join(&cx).await.unwrap(), 87);
    child.close().await.unwrap();
    assert_eq!(cleaned.load(Ordering::SeqCst), 1);
    assert_eq!(finalized.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.rref_with(&value, |_| ()), Err(RRefError::RegionClosed));
}

async fn refused_spawn_journey(cx: Cx) {
    let child = cx.open_child_region_with_limits(
        ChildRegionSpec::inherit(),
        RegionLimits {
            max_tasks: Some(0),
            ..RegionLimits::UNLIMITED
        },
    ).await.unwrap();
    let heap = child.heap().clone();
    let drops = Arc::new(AtomicUsize::new(0));
    let value = child.heap_alloc(WorkData::new(&drops)).unwrap();
    let called = Arc::new(AtomicUsize::new(0));
    let task_called = Arc::clone(&called);
    let task_heap = heap.clone();
    let mut refused = child.cx().spawn(move |_| {
        task_called.fetch_add(1, Ordering::SeqCst);
        async move { task_heap.rref_with(&value, WorkData::sum_of_squares).unwrap() }
    }).unwrap();
    assert!(matches!(refused.join(&cx).await, Err(JoinError::Cancelled(_))));
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(heap.stats().unwrap().live, 1);
    assert_eq!(heap.rref_with(&value, WorkData::sum_of_squares), Ok(87));
    child.close().await.unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.rref_with(&value, |_| ()), Err(RRefError::RegionClosed));
}

#[test]
fn native_region_heap_data_outlives_tasks_and_async_finalizers() {
    native(useful_work_and_finalizer_journey);
}

#[test]
fn native_region_heap_data_survives_parked_task_cancellation_until_cleanup() {
    native(parked_cancellation_journey);
}

#[test]
fn native_refused_task_admission_preserves_region_data_until_close() {
    native(refused_spawn_journey);
}

struct InspectRuntimeOnDrop {
    runtime: RuntimeHandle,
    drops: Arc<AtomicUsize>,
    inspected: Arc<AtomicUsize>,
}

impl Drop for InspectRuntimeOnDrop {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        let snapshot = self.runtime.inspector_snapshot(
            asupersync::observability::InspectorProfile::Shareable,
        );
        assert!(snapshot.is_some(), "heap retirement retains runtime ownership");
        self.inspected.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn native_shutdown_retires_heap_only_children_outside_inspector_locks() {
    bounded(|| {
        for (workers, sharded) in [(1, false), (1, true), (2, false), (2, true)] {
            let builder = if workers == 1 {
                RuntimeBuilder::current_thread()
            } else {
                RuntimeBuilder::new().worker_threads(workers)
            };
            let runtime = builder.with_sharded_state(sharded).build().unwrap();
            let drops = Arc::new(AtomicUsize::new(0));
            let inspected = Arc::new(AtomicUsize::new(0));
            let child = runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let child = cx.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
                child.heap_alloc(InspectRuntimeOnDrop {
                    runtime: runtime.handle(),
                    drops: Arc::clone(&drops),
                    inspected: Arc::clone(&inspected),
                }).unwrap();
                child
            });
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            // No child task/finalizer completion will drive this close: the
            // public shutdown cancellation itself must use native retirement.
            drained(&runtime);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(inspected.load(Ordering::SeqCst), 1);
            assert!(runtime.is_quiescent());
            drop(child);
            drained(&runtime);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
    });
}

#[cfg(feature = "full-runtime")]
#[test]
fn lab_region_heap_runs_the_same_data_and_cancellation_journeys() {
    for seed in [0x40_DA70_u64, 0x40_DA71, 0x40_DA72] {
        let ((), report) = asupersync::lab::run_async_under_lab(
            seed,
            useful_work_and_finalizer_journey,
        );
        assert!(report.lab_test_passed(), "useful work seed {seed}");
        let ((), report) = asupersync::lab::run_async_under_lab(
            seed,
            parked_cancellation_journey,
        );
        assert!(report.lab_test_passed(), "cancellation seed {seed}");
        let ((), report) = asupersync::lab::run_async_under_lab(seed, refused_spawn_journey);
        assert!(report.lab_test_passed(), "refused spawn seed {seed}");
    }
}

#[test]
fn native_equal_region_ids_in_two_runtimes_cannot_alias_data() {
    bounded(|| {
        let left = RuntimeBuilder::current_thread().build().unwrap();
        let right = RuntimeBuilder::current_thread().build().unwrap();
        let left_child = left.block_on(async {
            Cx::current().unwrap()
                .open_child_region(ChildRegionSpec::inherit()).await.unwrap()
        });
        let right_child = right.block_on(async {
            Cx::current().unwrap()
                .open_child_region(ChildRegionSpec::inherit()).await.unwrap()
        });
        assert_eq!(left_child.region_id(), right_child.region_id());
        let left_heap = left_child.heap().clone();
        let right_heap = right_child.heap().clone();
        let left_ref = left_child.heap_alloc(17_u64).unwrap();
        let right_ref = right_child.heap_alloc(29_u64).unwrap();
        assert_eq!(left_ref.heap_index().index(), right_ref.heap_index().index());
        assert_eq!(left_ref.heap_index().generation(), right_ref.heap_index().generation());
        assert_ne!(left_ref, right_ref);
        assert_eq!(left_heap.rref_get(&left_ref), Ok(17));
        assert_eq!(right_heap.rref_get(&right_ref), Ok(29));
        assert_eq!(left_heap.rref_get(&right_ref), Err(RRefError::AllocationInvalid));
        assert_eq!(right_heap.rref_get(&left_ref), Err(RRefError::AllocationInvalid));
        left.block_on(left_child.close()).unwrap();
        assert_eq!(left_heap.rref_get(&left_ref), Err(RRefError::RegionClosed));
        assert_eq!(right_heap.rref_get(&right_ref), Ok(29));
        right.block_on(right_child.close()).unwrap();
        drained(&left);
        drained(&right);
    });
}
