//! Ownership boundaries for the native data heap (asupersync-bi2462.40/.41).

use super::*;
use crate::record::RegionLimits;
use crate::types::{Budget, CancelReason, TaskId};
use crate::util::ArenaIndex;
use std::sync::atomic::{AtomicUsize, Ordering};

fn record() -> RegionRecord {
    RegionRecord::new(
        RegionId::from_arena(ArenaIndex::new(0, 1)),
        None,
        Budget::INFINITE,
    )
}

#[derive(Debug)]
struct Payload {
    value: u64,
    drops: Arc<AtomicUsize>,
}

impl Drop for Payload {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

fn payload(value: u64, drops: &Arc<AtomicUsize>) -> Payload {
    Payload {
        value,
        drops: Arc::clone(drops),
    }
}

fn close(record: &RegionRecord) {
    assert!(record.begin_close(None));
    assert!(record.begin_drain());
    assert!(record.begin_finalize());
    assert!(record.complete_close());
}

#[test]
fn quota_refusal_preserves_value_and_close_reclaims_only_admitted_data() {
    let record = record();
    let size = std::mem::size_of::<Payload>();
    record.set_limits(RegionLimits {
        max_heap_bytes: Some(size),
        ..RegionLimits::UNLIMITED
    });
    let heap = record.heap_access();
    let drops = Arc::new(AtomicUsize::new(0));
    let admitted = heap.try_alloc(payload(17, &drops)).unwrap();
    assert_eq!(heap.rref_with(&admitted, |value| value.value), Ok(17));
    let refused = heap.try_alloc(payload(29, &drops)).unwrap_err();
    assert_eq!(
        refused.reason(),
        RegionHeapAllocFailure::LimitReached {
            limit: size,
            live: size,
            requested: size,
        }
    );
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(heap.stats().unwrap().allocations, 1);
    assert_eq!(heap.stats().unwrap().bytes_live, size as u64);
    let refused = refused.into_value();
    assert_eq!(refused.value, 29);
    assert!(Arc::ptr_eq(&refused.drops, &drops));
    close(&record);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.rref_with(&admitted, |_| ()), Err(RRefError::RegionClosed));
    let rejected_after_close = heap.try_alloc(payload(41, &drops)).unwrap_err();
    assert_eq!(rejected_after_close.reason(), RegionHeapAllocFailure::Closed);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    drop(rejected_after_close.into_value());
    drop(refused);
    assert_eq!(drops.load(Ordering::SeqCst), 3);
}

#[test]
fn weak_capability_refuses_removed_record_and_does_not_retain_its_heap() {
    let record = record();
    let heap = record.heap_access();
    let retained = heap.clone();
    let drops = Arc::new(AtomicUsize::new(0));
    let value = heap.try_alloc(payload(7, &drops)).unwrap();
    record.revoke_obligation_handles();
    assert_eq!(retained.rref_with(&value, |_| ()), Err(RRefError::RegionClosed));
    assert_eq!(retained.try_alloc(9_u64).unwrap_err().into_value(), 9);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(record);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.rref_with(&value, |_| ()), Err(RRefError::RegionClosed));
    drop(retained);
    drop(heap);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn equal_region_and_slot_ids_never_authorize_another_heap() {
    let left = record();
    let right = record();
    assert_eq!(left.id, right.id);
    let left_heap = left.heap_access();
    let right_heap = right.heap_access();
    let left_ref = left_heap.try_alloc(17_u64).unwrap();
    let right_ref = right_heap.try_alloc(29_u64).unwrap();
    assert_eq!(left_ref.heap_index().index(), right_ref.heap_index().index());
    assert_eq!(left_ref.heap_index().generation(), right_ref.heap_index().generation());
    assert_ne!(left_ref, right_ref);
    assert_eq!(left_heap.rref_get(&left_ref), Ok(17));
    assert_eq!(right_heap.rref_get(&right_ref), Ok(29));
    let witness = right_heap.access_witness().unwrap();
    assert_eq!(right_heap.rref_get(&left_ref), Err(RRefError::AllocationInvalid));
    assert_eq!(
        right_heap.rref_get_with(&left_ref, witness),
        Err(RRefError::AllocationInvalid)
    );
    assert_eq!(
        right_heap.rref_with_witness(&left_ref, witness, |value| *value),
        Err(RRefError::AllocationInvalid)
    );
    // Existing RegionRecord APIs and fixture constructors retain signatures,
    // but the index's heap identity is checked through every access path.
    let fixture = RRef::<u64>::new_for_tests(right.id, left_ref.heap_index());
    assert_eq!(right.rref_get(&fixture), Err(RRefError::AllocationInvalid));
    assert_eq!(right.rref_with(&fixture, |value| *value), Err(RRefError::AllocationInvalid));
    assert_eq!(right.rref_get_with(&fixture, witness), Err(RRefError::AllocationInvalid));
    assert_eq!(
        right.rref_with_witness(&fixture, witness, |value| *value),
        Err(RRefError::AllocationInvalid)
    );
    assert_eq!(left_heap.rref_get(&right_ref), Err(RRefError::AllocationInvalid));
    close(&left);
    close(&right);
}

#[test]
fn cancellation_keeps_data_readable_until_tasks_and_obligations_retire() {
    let record = record();
    let heap = record.heap_access();
    let drops = Arc::new(AtomicUsize::new(0));
    let value = heap.try_alloc(payload(73, &drops)).unwrap();
    let task = TaskId::from_arena(ArenaIndex::new(0, 1));
    record.add_task(task).unwrap();
    record.try_reserve_obligation().unwrap();
    assert!(record.begin_close(Some(CancelReason::user("heap cancellation"))));
    assert!(record.begin_drain());
    assert_eq!(heap.rref_with(&value, |value| value.value), Ok(73));
    assert_eq!(heap.try_alloc(1_u8).unwrap_err().reason(), RegionHeapAllocFailure::Closed);
    assert!(record.begin_finalize());
    assert!(!record.complete_close());
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    record.remove_task(task);
    assert!(!record.complete_close());
    assert_eq!(heap.rref_with(&value, |value| value.value), Ok(73));
    record.resolve_obligation();
    assert!(record.complete_close());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(heap.rref_with(&value, |_| ()), Err(RRefError::RegionClosed));
}

#[test]
fn callback_reentry_refuses_write_and_panic_releases_the_read_gate() {
    let record = record();
    let heap = record.heap_access();
    let value = heap.try_alloc(17_u64).unwrap();
    heap.rref_with(&value, |outer| {
        assert_eq!(heap.rref_get(&value), Ok(*outer));
        let refusal = heap.try_alloc(29_u64).unwrap_err();
        assert_eq!(refusal.reason(), RegionHeapAllocFailure::Busy);
        assert_eq!(refusal.into_value(), 29);
    }).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = heap.rref_with(&value, |_| panic!("heap callback panic"));
    }));
    assert!(panic.is_err());
    let after = heap.try_alloc(41_u64).unwrap();
    assert_eq!(heap.rref_get(&after), Ok(41));
    assert_eq!(heap.stats().unwrap().live, 2);
    close(&record);
}

#[test]
fn clone_callbacks_use_the_same_reentry_protection() {
    struct ReentrantClone {
        heap: RegionHeapAccess,
        calls: Arc<AtomicUsize>,
    }
    impl Clone for ReentrantClone {
        fn clone(&self) -> Self {
            let refusal = self.heap.try_alloc(11_u64).unwrap_err();
            assert_eq!(refusal.reason(), RegionHeapAllocFailure::Busy);
            self.calls.fetch_add(1, Ordering::SeqCst);
            Self {
                heap: self.heap.clone(),
                calls: Arc::clone(&self.calls),
            }
        }
    }
    let record = record();
    let heap = record.heap_access();
    let calls = Arc::new(AtomicUsize::new(0));
    let value = heap.try_alloc(ReentrantClone {
        heap: heap.clone(),
        calls: Arc::clone(&calls),
    }).unwrap();
    drop(heap.rref_get(&value).unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(heap.stats().unwrap().live, 1);
    close(&record);
}

#[test]
fn concurrent_allocators_share_one_region_byte_limit() {
    let record = record();
    record.set_limits(RegionLimits {
        max_heap_bytes: Some(std::mem::size_of::<u64>()),
        ..RegionLimits::UNLIMITED
    });
    let heap = record.heap_access();
    let start = Arc::new(std::sync::Barrier::new(3));
    let workers: Vec<_> = [17_u64, 29_u64]
        .into_iter()
        .map(|value| {
            let heap = heap.clone();
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                heap.try_alloc(value)
            })
        })
        .collect();
    start.wait();
    let mut admitted = 0;
    let mut refused = 0;
    for worker in workers {
        match worker.join().unwrap() {
            Ok(value) => {
                admitted += 1;
                assert!([17, 29].contains(&heap.rref_get(&value).unwrap()));
            }
            Err(error) => {
                refused += 1;
                assert!(matches!(error.reason(), RegionHeapAllocFailure::LimitReached { .. }));
                assert!([17, 29].contains(&error.into_value()));
            }
        }
    }
    assert_eq!((admitted, refused), (1, 1));
    assert_eq!(heap.stats().unwrap().live, 1);
    assert_eq!(heap.stats().unwrap().bytes_live, 8);
    close(&record);
}

#[test]
fn heap_payload_can_reenter_its_weak_capability_during_destruction() {
    struct ReentrantDrop {
        heap: RegionHeapAccess,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for ReentrantDrop {
        fn drop(&mut self) {
            assert!(matches!(self.heap.stats(), Err(RRefError::RegionClosed)));
            let refusal = self.heap.try_alloc(17_u64).unwrap_err();
            assert_eq!(refusal.reason(), RegionHeapAllocFailure::Closed);
            assert_eq!(refusal.into_value(), 17);
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    let record = record();
    let heap = record.heap_access();
    let drops = Arc::new(AtomicUsize::new(0));
    let _value = heap.try_alloc(ReentrantDrop {
        heap: heap.clone(),
        drops: Arc::clone(&drops),
    }).unwrap();
    close(&record);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    drop(record);
    drop(heap);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
