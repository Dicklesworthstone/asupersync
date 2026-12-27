//! Splits one stream into two by a predicate.
//!
//! [`partition`] returns two streams sharing a single source: items matching
//! the predicate go to the first, the rest to the second. The source is pulled
//! exactly once per item — this is a split, not a tee, so no item is
//! duplicated and the predicate runs once per item.

use super::Stream;
use crate::sync::pl::Mutex;
use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

/// Cooperative budget for items routed in a single poll.
///
/// Without this cap, a stream whose items nearly all belong to the *other* lane
/// would let one `poll_next` call route unboundedly many items before yielding.
const PARTITION_COOPERATIVE_BUDGET: usize = 1024;

/// Which half of a partition a value belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// Predicate returned `true`.
    Matched,
    /// Predicate returned `false`.
    Unmatched,
}

impl Lane {
    #[inline]
    const fn other(self) -> Self {
        match self {
            Self::Matched => Self::Unmatched,
            Self::Unmatched => Self::Matched,
        }
    }
}

/// What the two halves share. The source and the predicate are code of the caller
/// that may use either half, so they have a lock of their own: `state` is never
/// locked while they run, and nobody waits for `source`.
struct Shared<S: Stream, P> {
    state: Mutex<PartitionInner<S::Item>>,
    source: Mutex<Source<S, P>>,
}

struct Source<S, P> {
    stream: S,
    predicate: P,
}

impl<S, P> Source<S, P>
where
    S: Stream + Unpin,
    P: FnMut(&S::Item) -> bool,
{
    /// Pulls one item, and finds the half it belongs to.
    fn poll_routed(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Lane, S::Item)>> {
        let polled = Pin::new(&mut self.stream).poll_next(cx);
        polled.map(|next| {
            next.map(|item| {
                let lane = if (self.predicate)(&item) {
                    Lane::Matched
                } else {
                    Lane::Unmatched
                };
                (lane, item)
            })
        })
    }
}

struct PartitionInner<T> {
    matched: VecDeque<T>,
    unmatched: VecDeque<T>,
    capacity: usize,
    done: bool,
    matched_waker: Option<Waker>,
    unmatched_waker: Option<Waker>,
    matched_dropped: bool,
    unmatched_dropped: bool,
}

impl<T> PartitionInner<T> {
    #[inline]
    fn queue(&mut self, lane: Lane) -> &mut VecDeque<T> {
        match lane {
            Lane::Matched => &mut self.matched,
            Lane::Unmatched => &mut self.unmatched,
        }
    }

    #[inline]
    fn len_of(&self, lane: Lane) -> usize {
        match lane {
            Lane::Matched => self.matched.len(),
            Lane::Unmatched => self.unmatched.len(),
        }
    }

    #[inline]
    fn is_dropped(&self, lane: Lane) -> bool {
        match lane {
            Lane::Matched => self.matched_dropped,
            Lane::Unmatched => self.unmatched_dropped,
        }
    }

    #[inline]
    fn waker_slot(&mut self, lane: Lane) -> &mut Option<Waker> {
        match lane {
            Lane::Matched => &mut self.matched_waker,
            Lane::Unmatched => &mut self.unmatched_waker,
        }
    }

    #[inline]
    fn take_waker(&mut self, lane: Lane) -> Option<Waker> {
        self.waker_slot(lane).take()
    }

    #[inline]
    fn has_waker(&mut self, lane: Lane, waker: &Waker) -> bool {
        self.waker_slot(lane)
            .as_ref()
            .is_some_and(|existing| existing.will_wake(waker))
    }

    /// Leaves the clone of `waker` in `incoming` for `lane`, unless an equal one
    /// is there. A displaced waker takes its place in `incoming`, where the
    /// caller drops it after it has released the lock.
    #[inline]
    fn register_waker(&mut self, lane: Lane, waker: &Waker, incoming: &mut Option<Waker>) {
        if !self.has_waker(lane, waker) {
            std::mem::swap(self.waker_slot(lane), incoming);
        }
    }
}

/// One half of a [`partition`].
///
/// Created by [`partition`]; see that function for the backpressure contract.
#[must_use = "streams do nothing unless polled"]
pub struct Partition<S: Stream, P> {
    shared: Arc<Shared<S, P>>,
    lane: Lane,
}

impl<S: Stream, P> fmt::Debug for Partition<S, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.shared.state.lock();
        f.debug_struct("Partition")
            .field("lane", &self.lane)
            .field("buffered", &inner.len_of(self.lane))
            .field("peer_buffered", &inner.len_of(self.lane.other()))
            .field("capacity", &inner.capacity)
            .field("done", &inner.done)
            .finish_non_exhaustive()
    }
}

impl<S: Stream, P> Partition<S, P> {
    /// Number of items buffered for this half and not yet yielded.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.shared.state.lock().len_of(self.lane)
    }

    /// Number of items buffered for the *other* half.
    ///
    /// This is the backpressure signal: once it reaches the configured
    /// capacity, this half stops pulling from the source until the peer drains.
    #[must_use]
    pub fn peer_buffered_len(&self) -> usize {
        self.shared.state.lock().len_of(self.lane.other())
    }
}

impl<S: Stream, P> Drop for Partition<S, P> {
    fn drop(&mut self) {
        let mut inner = self.shared.state.lock();
        match self.lane {
            Lane::Matched => inner.matched_dropped = true,
            Lane::Unmatched => inner.unmatched_dropped = true,
        }
        let items = std::mem::take(inner.queue(self.lane));
        // The surviving half may be parked on this lane's capacity. Once this
        // half is gone its items are discarded instead of buffered, so the
        // capacity stall is over and the peer must be re-polled.
        let peer = inner.take_waker(self.lane.other());
        drop(inner);
        if let Some(waker) = peer {
            waker.wake();
        }
        // The caller's items may use the other half when they are dropped.
        drop(items);
    }
}

impl<S, P> Stream for Partition<S, P>
where
    S: Stream + Unpin,
    P: FnMut(&S::Item) -> bool,
{
    type Item = S::Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let lane = self.lane;
        let peer = lane.other();
        // Cloning, waking and dropping a waker run user code, which may use
        // either half: none of it happens while `inner` is locked.
        let mut incoming = None;
        let mut inner = self.shared.state.lock();

        let mut routed_this_poll = 0usize;
        loop {
            // 1. Own buffer first: it is already routed and ordered. Bound the
            //    pop to its own statement so the `&mut` borrow of `inner` ends
            //    before the body touches `inner` again.
            let own = inner.queue(lane).pop_front();
            if let Some(item) = own {
                // Yielding frees a slot in THIS lane, which may be what the
                // peer was stalled on.
                let peer_waker = inner.take_waker(peer);
                drop(inner);
                if let Some(waker) = peer_waker {
                    waker.wake();
                }
                return Poll::Ready(Some(item));
            }

            if inner.done {
                return Poll::Ready(None);
            }

            // From here on this half may have to park. Clone its waker first,
            // and look at the shared state again afterwards.
            if incoming.is_none() && !inner.has_waker(lane, cx.waker()) {
                drop(inner);
                incoming = Some(cx.waker().clone());
                inner = self.shared.state.lock();
                continue;
            }

            // 2. Backpressure. If the peer's buffer is full we must not pull,
            //    because the next item might belong to it and we would have
            //    nowhere to put it. A dropped peer is exempt: its items are
            //    discarded, so it can never stall us.
            if !inner.is_dropped(peer) && inner.len_of(peer) >= inner.capacity {
                inner.register_waker(lane, cx.waker(), &mut incoming);
                let peer_waker = inner.take_waker(peer);
                drop(inner);
                if let Some(waker) = peer_waker {
                    waker.wake();
                }
                return Poll::Pending;
            }

            // 3. Cooperative yield so one poll cannot route unboundedly many
            //    peer-bound items.
            if routed_this_poll >= PARTITION_COOPERATIVE_BUDGET {
                inner.register_waker(lane, cx.waker(), &mut incoming);
                drop(inner);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            // 4. Pull one item from the shared source, unless the peer is doing
            //    that right now. Then this half parks: the peer wakes it for an
            //    item and for the end, and if the source has neither, it is the
            //    peer whose waker the source has registered.
            let Some(mut source) = self.shared.source.try_lock() else {
                inner.register_waker(lane, cx.waker(), &mut incoming);
                return Poll::Pending;
            };
            drop(inner);
            let polled = source.poll_routed(cx);
            inner = self.shared.state.lock();
            // Released with `state` locked: a poll of the peer that found the
            // source taken has parked by now, and a later one finds it free.
            // It also keeps the items of a lane in the order of the source.
            drop(source);
            match polled {
                Poll::Ready(Some((target, item))) => {
                    routed_this_poll += 1;
                    if target == lane {
                        let peer_waker = inner.take_waker(peer);
                        drop(inner);
                        if let Some(waker) = peer_waker {
                            waker.wake();
                        }
                        return Poll::Ready(Some(item));
                    }
                    // Peer-bound. Drop it on the floor if the peer is gone,
                    // otherwise buffer it and make sure the peer is awake.
                    if inner.is_dropped(target) {
                        drop(inner);
                        drop(item);
                        inner = self.shared.state.lock();
                        continue;
                    }
                    inner.queue(target).push_back(item);
                    if let Some(waker) = inner.take_waker(target) {
                        // The peer may be polled right here.
                        drop(inner);
                        waker.wake();
                        inner = self.shared.state.lock();
                    }
                }
                Poll::Ready(None) => {
                    inner.done = true;
                    // End-of-source is news for the peer too: it may be parked
                    // waiting for items that will now never arrive.
                    let peer_waker = inner.take_waker(peer);
                    drop(inner);
                    if let Some(waker) = peer_waker {
                        waker.wake();
                    }
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    // The source registered `cx.waker()`, which belongs to THIS
                    // half. The peer is parked on its own waker and would not
                    // be woken by the source, so leave ours registered here too
                    // and let whichever half is polled next drive the source.
                    inner.register_waker(lane, cx.waker(), &mut incoming);
                    return Poll::Pending;
                }
            }
        }
    }
}

/// Splits `stream` into two streams by `predicate`.
///
/// The first returned stream yields items for which `predicate` returned
/// `true`; the second yields the rest. The predicate runs exactly once per
/// item, and each item is delivered to exactly one half.
///
/// # Backpressure contract
///
/// The two halves share one source, so whichever half is polled pulls for
/// both. An item destined for the *other* half is buffered for it. That buffer
/// is bounded by `lane_capacity`:
///
/// - While the peer's buffer holds fewer than `lane_capacity` items, a poll on
///   this half keeps pulling until it finds an item of its own.
/// - Once the peer's buffer is **full**, this half returns `Poll::Pending`
///   without pulling, and wakes the peer. It resumes as soon as the peer
///   consumes an item.
///
/// # Head-of-line rule
///
/// That is a real head-of-line coupling and it is deliberate: a slow consumer
/// on one half throttles the other half rather than growing an unbounded
/// buffer. **Both halves must be consumed** — if one is only held and never
/// polled, the other stalls permanently once `lane_capacity` items accumulate
/// for it.
///
/// The escape hatch is dropping. A dropped half is exempt from the rule: its
/// pending items are discarded and further items destined for it are dropped on
/// the floor, so the surviving half runs at full speed. Drop the half you do
/// not want rather than leaving it unpolled.
///
/// # Wakeup rule (why "must be consumed" is a real requirement)
///
/// Only one half drives the shared source at a time, and the source registers
/// the waker of whichever half polled it last. A half is therefore woken by
/// exactly three events:
///
/// 1. the driving half routes an item into its buffer,
/// 2. the driving half observes end-of-source,
/// 3. the peer half is dropped, or yields an item and so frees a capacity slot.
///
/// All three are driven by the *other* half being polled. That is why a half
/// which is held but never polled can strand its peer: it is the peer's only
/// source of wakeups once it has been superseded as the source's registrant.
/// Consuming both halves — or dropping the one you do not want — satisfies the
/// rule in every case.
///
/// # Example
///
/// ```ignore
/// use asupersync::stream::{iter, partition};
///
/// // `retries` and `dead` share one source; each record is routed once.
/// let (mut retries, mut dead) = partition(iter(records), |r: &Record| r.retryable, 32);
/// // Both halves must be consumed - see the head-of-line rule above.
/// # struct Record { retryable: bool }
/// # let records: Vec<Record> = Vec::new();
/// ```
///
/// # Panics
///
/// Panics if `lane_capacity` is zero: with no buffer, an item destined for the
/// peer could never be stored and the split could not make progress.
pub fn partition<S, P>(
    stream: S,
    predicate: P,
    lane_capacity: usize,
) -> (Partition<S, P>, Partition<S, P>)
where
    S: Stream + Unpin,
    P: FnMut(&S::Item) -> bool,
{
    assert!(
        lane_capacity > 0,
        "partition lane_capacity must be non-zero; a zero-capacity lane cannot buffer a peer-bound item"
    );
    let shared = Arc::new(Shared {
        state: Mutex::new(PartitionInner {
            matched: VecDeque::new(),
            unmatched: VecDeque::new(),
            capacity: lane_capacity,
            done: false,
            matched_waker: None,
            unmatched_waker: None,
            matched_dropped: false,
            unmatched_dropped: false,
        }),
        source: Mutex::new(Source { stream, predicate }),
    });
    (
        Partition {
            shared: Arc::clone(&shared),
            lane: Lane::Matched,
        },
        Partition {
            shared,
            lane: Lane::Unmatched,
        },
    )
}

#[cfg(test)]
#[path = "partition_inline_tests.rs"]
mod tests;
