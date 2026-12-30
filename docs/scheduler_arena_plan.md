# Scheduler Hot-Path Allocation Audit + Arena Plan

**Bead:** bd-1p8g
**Status:** Completed
**Author:** TealCreek (claude-code/opus-4.5)
**Date:** 2026-02-03
**Reviewed against the code:** 2026-12-28. The status columns and the phases below state what the code
does now. The line numbers are those of the audit in February.

## Allocation Census Summary

### Critical (P0) - Per-Poll Allocations (FIXED)

| Location | Allocation | Frequency | Fix Applied |
|----------|-----------|-----------|-------------|
| `three_lane.rs:576` | `Arc::new(ThreeLaneWaker)` | Every poll | ✅ Waker caching in TaskRecord |
| `three_lane.rs:584` | `Arc::new(CancelLaneWaker)` | Every poll | ✅ Waker caching in TaskRecord |

**Implementation:** Added `cached_waker: Option<(Waker, u8)>` and `cached_cancel_waker: Option<(Waker, u8)>` to `TaskRecord`. On each poll, if the priority hasn't changed, the cached waker is reused instead of allocating a new one. Wakers are cached back after `Poll::Pending`.

### High (P1) - Per-Completion Allocations

| Location | Allocation | Frequency | Status |
|----------|-----------|-----------|--------|
| `state.rs:1601` | `task.waiters.clone()` | Every completion | ✅ `SmallVec<[TaskId; 4]>`, moved out instead of cloned |
| `state.rs:1582` | `task_completed() -> Vec<TaskId>` | Every completion | ✅ `TaskCompletionEffects` carries a `SmallVec<[TaskId; 4]>` |
| `state.rs:1635` | `orphaned.collect::<Vec<_>>()` | Every completion | ✅ `sorted_pending_ids_for_holder` returns a `SmallVec<[ObligationId; 4]>` |

Up to four waiters, or four pending obligations, need no heap allocation. More of them spill to the heap.

### Medium (P2) - Amortized Allocations

| Location | Allocation | Frequency | Status |
|----------|-----------|-----------|--------|
| `state.rs:1159,1178` | HashMap stored_futures | Twice per pending poll | ✅ `TaskTable::stored_futures: Vec<Option<StoredTask>>`, indexed by arena slot |
| `priority.rs:85` | HashSet for dedup | Per schedule/pop | ✅ `ScheduledSet`: one generation tag per arena index; a hash set only for collisions and very high indices |
| `priority.rs:79-83` | BinaryHeap growth | Per schedule | ✅ The three lanes are pre-sized in `Scheduler::with_capacity` and grow only beyond that |

### Low (P3) - Rare Allocations

| Location | Allocation | Frequency | Status |
|----------|-----------|-----------|--------|
| `global_injector.rs` | SegQueue segments | Per cross-thread inject | Acceptable |
| `priority.rs:278-363` | Heap rebuilds in cancel promotion | Per cancel promotion | ✅ `move_to_cancel_lane` pushes a second entry; the stale one is skipped when it is popped |

## Existing Good Patterns

1. **`Arena<TaskRecord>` / `Arena<RegionRecord>`** - Task and region records already use arena allocation
2. **`steal_buffer: Vec::with_capacity(8)`** - Pre-allocated scratch buffer for work stealing
3. **`scratch_entries` / `scratch_timed`** - Pre-allocated scratch vectors for RNG tie-breaking

## Implementation Summary

### Phase 1 (Completed)
- **Waker caching:** Eliminated 2x `Arc::new` per poll via `cached_waker` and `cached_cancel_waker` fields in `TaskRecord`
- **Benefit:** Reduces allocations from 2 per poll to 1 per task lifetime (or when priority changes)

### Phase 2 (Completed)
- `SmallVec<[TaskId; 4]>` for the waiters and for what `task_completed` returns
- Slot-indexed storage instead of `HashMap<TaskId, StoredTask>`
- Pre-sized heaps, with a fixed default capacity and not one derived from the expected task count

### Phase 3 (Completed)
- Lazy deletion for the promotion to the cancel lane, so no O(n) heap rebuild
- Generation tags per arena index, instead of the bitmap that was considered for `scheduled`

## Metrics

`tests/allocation_audit.rs` counts allocations with a global allocator of its own:

```bash
RCH_REQUIRE_REMOTE=1 rch exec -- env CARGO_TARGET_DIR="${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}/rch_target_allocation_audit" cargo test -p asupersync --features test-internals --test allocation_audit -- --nocapture
```

It requires zero allocations for schedule and pop in the three lanes of `PriorityScheduler`, and at most
29 allocations for one spawn and join on the native runtime.

The change of phase 1, from two waker allocations per poll to none in the steady state, was read from the
code. This document has no measurement of it.

## Files Changed

- `src/record/task.rs`: Added `cached_waker` and `cached_cancel_waker` fields
- `src/runtime/scheduler/three_lane.rs`: Waker reuse logic in `execute()`
