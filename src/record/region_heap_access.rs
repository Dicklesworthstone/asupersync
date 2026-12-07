//! Weak access to a region's existing data heap.
//!
//! This is the data-allocation slice of asupersync-bi2462.39/.40. It does
//! not move task futures into the heap or alter their Pin contract.

use super::{AtomicRegionState, ReentryGuard, RegionInner, RegionRecord};
use crate::runtime::region_heap::{HeapAllocationFailure, HeapStats};
use crate::sync::pl::RwLock;
use crate::types::{RRef, RRefAccess, RRefAccessWitness, RRefError, RegionId};
use std::fmt;
use std::sync::{Arc, Weak};

/// Why a value could not be admitted to a child region's data heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegionHeapAllocFailure {
    /// The owning region is closing, closed, or no longer exists.
    Closed,
    /// The region's configured heap-byte limit would be exceeded.
    LimitReached {
        /// Configured maximum live bytes.
        limit: usize,
        /// Approximate live bytes before this attempt.
        live: usize,
        /// The value's `size_of::<T>()` charge.
        requested: usize,
    },
    /// A nested heap callback cannot acquire the allocation gate immediately.
    /// Retry after the outer callback has returned.
    Busy,
    /// All representable slot indices have been consumed.
    CapacityExhausted,
    /// All process-wide heap identities have been consumed.
    NamespaceExhausted,
}

impl fmt::Display for RegionHeapAllocFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("region is not accepting heap allocations"),
            Self::LimitReached {
                limit,
                live,
                requested,
            } => write!(
                f,
                "region heap limit {limit} exceeded: {live} live bytes plus {requested} requested"
            ),
            Self::Busy => f.write_str("region heap is in use by a nested callback"),
            Self::CapacityExhausted => f.write_str("region heap slot capacity is exhausted"),
            Self::NamespaceExhausted => f.write_str("region heap identity space is exhausted"),
        }
    }
}

impl std::error::Error for RegionHeapAllocFailure {}

/// An allocation refusal that returns ownership of the submitted value.
///
/// No heap charge or destructor runs for a rejected value until the caller
/// chooses to drop it. Use [`Self::into_value`] to retry it elsewhere.
pub struct RegionHeapAllocError<T> {
    reason: RegionHeapAllocFailure,
    value: T,
}

impl<T> RegionHeapAllocError<T> {
    fn new(reason: RegionHeapAllocFailure, value: T) -> Self {
        Self { reason, value }
    }

    /// The admission failure, without consuming the returned value.
    #[must_use]
    pub const fn reason(&self) -> RegionHeapAllocFailure {
        self.reason
    }

    /// Recovers the value for retry or caller-controlled destruction.
    #[must_use]
    pub fn into_value(self) -> T {
        self.value
    }

    /// Returns both the refusal and the original value.
    #[must_use]
    pub fn into_parts(self) -> (RegionHeapAllocFailure, T) {
        (self.reason, self.value)
    }
}

// An error must remain printable even when the caller's payload is not Debug.
impl<T> fmt::Debug for RegionHeapAllocError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegionHeapAllocError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl<T> fmt::Display for RegionHeapAllocError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.reason, f)
    }
}

impl<T> std::error::Error for RegionHeapAllocError<T> {}

/// Cloneable access to data owned by one admitted child region.
///
/// Obtain this capability from [`crate::cx::ChildRegion::heap`]. It holds
/// only weak references: retaining it, or copying an [`RRef`], does not keep
/// a region or its allocations alive. Values remain owned by the region
/// until its tasks, obligations and finalizers permit reclamation.
///
/// [`Self::try_alloc`] accepts new values only while the region is open.
/// [`RRefAccess`] continues to read existing values during draining and
/// finalization. Every operation refuses after close or record removal,
/// including a record removed while its numeric region ID is later reused.
/// Heap identities also distinguish equal numeric IDs in different runtimes.
///
/// Read callbacks and `T::clone` execute under the region's read gate, with
/// no runtime-state lock acquired by this capability. Keep them synchronous
/// and bounded: they must not wait for work that needs this region's write
/// gate. A nested allocation fails with [`RegionHeapAllocFailure::Busy`]
/// instead of waiting on its own read guard. Reentrant reads use a nonblocking
/// attempt and can return [`RRefError::RegionClosed`] while a writer waits.
///
/// Value destructors follow the existing region-heap reclamation contract:
/// they run before the close receipt is published, outside the region's
/// data gate, but the runtime may still hold a state or table lock. A payload
/// destructor must not synchronously enter a runtime API that acquires those
/// locks. Reentering this weak capability is supported and refuses access
/// after the terminal transition. Destructor panics are contained by normal
/// region close so the remaining values are reclaimed.
///
/// Heap limits charge `size_of::<T>()`, matching [`crate::record::RegionLimits`].
/// A `Vec` or `String` therefore charges its inline header, not its separate
/// backing allocation. This API neither changes the global allocator nor
/// places pinned task futures in the region heap.
#[derive(Clone)]
pub struct RegionHeapAccess {
    region: RegionId,
    state: Weak<AtomicRegionState>,
    inner: Weak<RwLock<RegionInner>>,
}

impl fmt::Debug for RegionHeapAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegionHeapAccess")
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

impl RegionHeapAccess {
    pub(super) fn new(record: &RegionRecord) -> Self {
        Self {
            region: record.id,
            state: Arc::downgrade(&record.state),
            inner: Arc::downgrade(&record.inner),
        }
    }

    /// Identity of the region that owns this heap.
    #[must_use]
    pub const fn region_id(&self) -> RegionId {
        self.region
    }

    /// Allocates data under the owning region's heap-byte admission limit.
    ///
    /// The caller receives a copyable reference on success, or its original
    /// value on refusal. Dropping the reference does not release the value;
    /// structured region close reclaims it after all owned work and cleanup.
    /// There is no asynchronous admission gap or mailbox-owned payload.
    pub fn try_alloc<T: Send + Sync + 'static>(
        &self,
        value: T,
    ) -> Result<RRef<T>, RegionHeapAllocError<T>> {
        let Some(state) = self.state.upgrade() else {
            return Err(RegionHeapAllocError::new(
                RegionHeapAllocFailure::Closed,
                value,
            ));
        };
        if !state.load().can_accept_work() {
            return Err(RegionHeapAllocError::new(
                RegionHeapAllocFailure::Closed,
                value,
            ));
        }
        let Some(inner) = self.inner.upgrade() else {
            return Err(RegionHeapAllocError::new(
                RegionHeapAllocFailure::Closed,
                value,
            ));
        };
        let mut inner = if super::IN_REGION_WITH_CALL.with(std::cell::Cell::get) {
            let Some(inner) = inner.try_write() else {
                return Err(RegionHeapAllocError::new(RegionHeapAllocFailure::Busy, value));
            };
            inner
        } else {
            inner.write()
        };
        // The same gate serializes close, record revocation and byte charges.
        if !inner.obligation_handles_live || !state.load().can_accept_work() {
            return Err(RegionHeapAllocError::new(
                RegionHeapAllocFailure::Closed,
                value,
            ));
        }
        let requested = std::mem::size_of::<T>();
        if let Some(limit) = inner.limits.max_heap_bytes {
            let live = inner.heap.stats().bytes_live;
            if live.saturating_add(requested as u64) > limit as u64 {
                return Err(RegionHeapAllocError::new(
                    RegionHeapAllocFailure::LimitReached {
                        limit,
                        live: usize::try_from(live).unwrap_or(usize::MAX),
                        requested,
                    },
                    value,
                ));
            }
        }
        match inner.heap.try_alloc(value) {
            Ok(index) => Ok(RRef::new(self.region, index)),
            Err((reason, value)) => Err(RegionHeapAllocError::new(
                match reason {
                    HeapAllocationFailure::NamespaceExhausted => {
                        RegionHeapAllocFailure::NamespaceExhausted
                    }
                    HeapAllocationFailure::CapacityExhausted => {
                        RegionHeapAllocFailure::CapacityExhausted
                    }
                },
                value,
            )),
        }
    }

    /// Current allocation counts and approximate byte charges.
    pub fn stats(&self) -> Result<HeapStats, RRefError> {
        self.with_inner(|inner| inner.heap.stats())
    }

    /// Creates the existing region-identity witness for [`RRefAccess`].
    /// Actual allocation ownership is rechecked on every access; a witness
    /// never bypasses heap identity, generation or close validation.
    pub fn access_witness(&self) -> Result<RRefAccessWitness, RRefError> {
        self.with_inner(|_| RRefAccessWitness::new(self.region))
    }

    fn with_inner<R>(&self, f: impl FnOnce(&RegionInner) -> R) -> Result<R, RRefError> {
        let state = self.state.upgrade().ok_or(RRefError::RegionClosed)?;
        if state.load().is_terminal() {
            return Err(RRefError::RegionClosed);
        }
        let inner = self.inner.upgrade().ok_or(RRefError::RegionClosed)?;
        let reentry = ReentryGuard::new();
        let inner = if reentry.is_reentrant() {
            inner.try_read().ok_or(RRefError::RegionClosed)?
        } else {
            inner.read()
        };
        if !inner.obligation_handles_live || state.load().is_terminal() {
            return Err(RRefError::RegionClosed);
        }
        Ok(f(&inner))
    }
}

impl RRefAccess for RegionHeapAccess {
    fn rref_get<T: Clone + 'static>(&self, rref: &RRef<T>) -> Result<T, RRefError> {
        self.rref_with(rref, Clone::clone)
    }

    fn rref_with<T: 'static, R, F: FnOnce(&T) -> R>(
        &self,
        rref: &RRef<T>,
        f: F,
    ) -> Result<R, RRefError> {
        if rref.region_id() != self.region {
            return Err(RRefError::RegionMismatch {
                expected: rref.region_id(),
                actual: self.region,
            });
        }
        self.with_inner(|inner| {
            inner
                .heap
                .get::<T>(rref.heap_index())
                .map(f)
                .ok_or(RRefError::AllocationInvalid)
        })?
    }

    fn rref_get_with<T: Clone + 'static>(
        &self,
        rref: &RRef<T>,
        witness: RRefAccessWitness,
    ) -> Result<T, RRefError> {
        self.rref_with_witness(rref, witness, Clone::clone)
    }

    fn rref_with_witness<T: 'static, R, F: FnOnce(&T) -> R>(
        &self,
        rref: &RRef<T>,
        witness: RRefAccessWitness,
        f: F,
    ) -> Result<R, RRefError> {
        if witness.region() != self.region {
            return Err(RRefError::WrongRegion);
        }
        rref.validate_witness(&witness)?;
        self.rref_with(rref, f)
    }
}

#[cfg(test)]
#[path = "region_heap_access_tests.rs"]
mod tests;
