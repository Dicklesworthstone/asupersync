//! How many transfers a receiver takes at a time.
//!
//! A [`TransferLimit`] counts the transfers of all listeners that share it. Before its transfer, a
//! client is an arrival: it has connected and not yet shown that it speaks the protocol. Arrivals
//! have places of their own, for each listener apart, so clients that go no further take none from
//! the transfers.

use crate::cx::Cx;
use crate::sync::Notify;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

/// Most arrivals of one listener.
const MAX_ARRIVALS: usize = 64;
/// Most of [`MAX_ARRIVALS`] from one source.
pub(crate) const MAX_ARRIVALS_PER_SOURCE: usize = MAX_ARRIVALS / 4;
/// How long a client waits for the end of a transfer before it is refused. A sender has its
/// receipt a moment before its transfer has ended here, and may send the next file at once.
const PATIENCE: Duration = Duration::from_secs(1);
/// Most bytes of the reason that a receiver gives a sender whose transfer it refuses.
const MAX_REFUSAL_REASON_BYTES: usize = 512;

/// Cuts the reason of a refused transfer to [`MAX_REFUSAL_REASON_BYTES`], between two characters.
/// It can quote names out of the sender's manifest, which has no such limit.
pub(crate) fn bounded_refusal_reason(mut reason: String) -> String {
    reason.truncate(reason.floor_char_boundary(MAX_REFUSAL_REASON_BYTES));
    reason
}

/// Why a [`TransferLimit`] has no place for a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferRefusal {
    /// As many transfers are running as may.
    Busy,
    /// As many transfers of this client's source are running as may.
    SourceBusy,
    /// The limit was [closed](TransferLimit::close).
    Stopping,
}

impl TransferRefusal {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Busy => "busy: too many transfers at a time",
            Self::SourceBusy => "busy: too many transfers from this source at a time",
            Self::Stopping => "stopping: this receiver takes no more transfers",
        }
    }
}

impl std::fmt::Display for TransferRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// Limits how many transfers run at a time, in total and from one source.
///
/// A source is an IPv4 address, or the IPv6 network of 64 bits that one host usually has for
/// itself. Clones are the same limit: listeners that each get one share its places.
#[derive(Debug, Clone)]
pub struct TransferLimit(Arc<Places>);

impl Default for TransferLimit {
    /// 64 transfers at a time, however many of one source.
    fn default() -> Self {
        Self::new(64, 64)
    }
}

impl TransferLimit {
    /// At most `max` transfers at a time, and at most `max_per_source` of them from one source.
    /// Zero is treated as one.
    #[must_use]
    pub fn new(max: usize, max_per_source: usize) -> Self {
        Self(Places::new(max.max(1), max_per_source.max(1)))
    }

    /// Changes the limit for transfers that start from now on. The running ones go on.
    pub fn set(&self, max: usize, max_per_source: usize) {
        let mut taken = self.0.taken.lock();
        taken.max = max.max(1);
        taken.max_per_source = max_per_source.max(1);
        drop(taken);
        self.0.freed.notify_waiters();
    }

    /// How many transfers are running.
    #[must_use]
    pub fn running(&self) -> usize {
        self.0.taken.lock().all
    }

    /// Starts no transfer from now on, for good. The running ones go on.
    ///
    /// The listeners that share this limit return `Ok` once the last running transfer has ended.
    /// Cancel their contexts to end the transfers earlier.
    pub fn close(&self) {
        self.0.taken.lock().closed = true;
        self.0.freed.notify_waiters();
    }

    /// Whether [`Self::close`] was called.
    pub(crate) fn is_closed(&self) -> bool {
        self.0.taken.lock().closed
    }

    /// Waits for [`Self::close`].
    pub(crate) async fn closed(&self) {
        self.wait_until(|taken| taken.closed).await;
    }

    /// Whether the limit is closed and no transfer is running, which is final.
    pub(crate) fn has_ended(&self) -> bool {
        self.0.taken.lock().has_ended()
    }

    /// Waits until [`Self::has_ended`].
    #[cfg(any(feature = "tls", test))]
    pub(crate) async fn ended(&self) {
        self.wait_until(Taken::has_ended).await;
    }

    async fn wait_until(&self, reached: impl Fn(&Taken) -> bool) {
        loop {
            // Enabled before the look, so no change after it is missed.
            let mut changed = pin!(self.0.freed.notified());
            changed.as_mut().enable();
            if reached(&self.0.taken.lock()) {
                return;
            }
            changed.await;
        }
    }

    /// Why no transfer from `address` could start now.
    #[cfg(any(feature = "tls", test))]
    pub(crate) fn refusal(&self, address: SocketAddr) -> Option<TransferRefusal> {
        self.0.taken.lock().refusal(source_of(address))
    }

    /// A place for a transfer from `address`. Waits a moment for the end of another one, but not
    /// beyond the cancellation of `cx`.
    pub(crate) async fn place(
        &self,
        cx: &Cx,
        address: SocketAddr,
    ) -> Result<Place, TransferRefusal> {
        let deadline = cx.now() + PATIENCE;
        loop {
            // Enabled before the look at the places, so none that becomes free later is missed.
            let mut freed = pin!(self.0.freed.notified());
            freed.as_mut().enable();
            let reason = match self.0.take(address) {
                Ok(place) => return Ok(place),
                Err(TransferRefusal::Stopping) => return Err(TransferRefusal::Stopping),
                Err(reason) => reason,
            };
            let freed = futures_lite::future::or(freed, cx.cancelled());
            let waited = crate::time::timeout_at(deadline, freed).await;
            if waited.is_err() || cx.checkpoint().is_err() {
                return Err(reason);
            }
        }
    }
}

/// The arrivals of one listener.
#[derive(Debug)]
pub(crate) struct Arrivals(Arc<Places>);

impl Default for Arrivals {
    fn default() -> Self {
        Self(Places::new(MAX_ARRIVALS, MAX_ARRIVALS_PER_SOURCE))
    }
}

impl Arrivals {
    /// A place for a new arrival, if there is one.
    pub(crate) fn place(&self, address: SocketAddr) -> Option<Place> {
        self.0.take(address).ok()
    }

    /// Whether no source gets a place.
    pub(crate) fn is_full(&self) -> bool {
        let taken = self.0.taken.lock();
        taken.all >= taken.max
    }

    /// How many clients are connected and have had no transfer yet.
    pub(crate) fn count(&self) -> usize {
        self.0.taken.lock().all
    }
}

#[derive(Debug)]
struct Places {
    taken: Mutex<Taken>,
    /// Notified when a place may have become free.
    freed: Notify,
}

#[derive(Debug)]
struct Taken {
    max: usize,
    max_per_source: usize,
    all: usize,
    sources: HashMap<IpAddr, usize>,
    closed: bool,
}

impl Taken {
    fn has_ended(&self) -> bool {
        self.closed && self.all == 0
    }

    fn refusal(&self, source: IpAddr) -> Option<TransferRefusal> {
        let of_source = self.sources.get(&source).copied().unwrap_or(0);
        if self.closed {
            Some(TransferRefusal::Stopping)
        } else if self.all >= self.max {
            Some(TransferRefusal::Busy)
        } else if of_source >= self.max_per_source {
            Some(TransferRefusal::SourceBusy)
        } else {
            None
        }
    }
}

impl Places {
    fn new(max: usize, max_per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            taken: Mutex::new(Taken {
                max,
                max_per_source,
                all: 0,
                sources: HashMap::new(),
                closed: false,
            }),
            freed: Notify::new(),
        })
    }

    fn take(self: &Arc<Self>, address: SocketAddr) -> Result<Place, TransferRefusal> {
        let source = source_of(address);
        let mut taken = self.taken.lock();
        if let Some(reason) = taken.refusal(source) {
            return Err(reason);
        }
        taken.all += 1;
        *taken.sources.entry(source).or_default() += 1;
        drop(taken);
        Ok(Place {
            places: Arc::clone(self),
            source,
        })
    }
}

/// The place of one client, given back on drop.
#[derive(Debug)]
pub(crate) struct Place {
    places: Arc<Places>,
    source: IpAddr,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.places.taken.lock();
        taken.all -= 1;
        if let Some(of_source) = taken.sources.get_mut(&self.source) {
            *of_source -= 1;
            if *of_source == 0 {
                taken.sources.remove(&self.source);
            }
        }
        drop(taken);
        self.places.freed.notify_waiters();
    }
}

fn source_of(address: SocketAddr) -> IpAddr {
    match address.ip().to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).into(),
        ip @ IpAddr::V4(_) => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::run_test_with_cx;
    use futures_lite::future::poll_once;

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn transfers_are_limited_in_total_and_for_each_source() {
        let limit = TransferLimit::new(3, 2);
        let take = |text| limit.0.take(address(text));
        let first = take("192.0.2.1:1").expect("first place");
        let _second = take("[::ffff:192.0.2.1]:9").expect("second place");
        assert_eq!(take("192.0.2.1:3").err(), Some(TransferRefusal::SourceBusy));
        let _third = take("[2001:db8:0:1::1]:1").expect("a place for another source");
        assert_eq!(limit.running(), 3);
        assert_eq!(take("192.0.2.2:1").err(), Some(TransferRefusal::Busy));
        assert_eq!(
            limit.refusal(address("192.0.2.2:1")),
            Some(TransferRefusal::Busy)
        );
        drop(first);
        let _fourth = take("192.0.2.1:6").expect("the place that became free");
        assert_eq!(limit.running(), 3);
    }

    #[test]
    fn the_reason_of_a_refusal_is_cut_between_two_characters() {
        let short = "unsafe manifest root_name: \u{e9}".to_string();
        assert_eq!(bounded_refusal_reason(short.clone()), short);
        // Two bytes each, and the first one starts at an odd offset.
        let long = format!("x{}", "\u{e9}".repeat(MAX_REFUSAL_REASON_BYTES));
        let cut = bounded_refusal_reason(long.clone());
        assert_eq!(cut.len(), MAX_REFUSAL_REASON_BYTES - 1);
        assert!(long.starts_with(&cut));
    }

    #[test]
    fn an_ipv6_network_is_one_source() {
        let source = |text| source_of(address(text));
        assert_eq!(
            source("[2001:db8::1]:1"),
            source("[2001:db8::ffff:0:0:2]:2")
        );
        assert_ne!(source("[2001:db8::1]:1"), source("[2001:db8:0:1::1]:1"));
        assert_eq!(source("[::ffff:192.0.2.1]:1"), source("192.0.2.1:2"));
    }

    #[test]
    fn arrivals_are_limited_apart_from_transfers() {
        let (limit, arrivals) = (TransferLimit::new(1, 1), Arrivals::default());
        let mut held = Vec::new();
        for source in 0..MAX_ARRIVALS / MAX_ARRIVALS_PER_SOURCE {
            let address = address(&format!("192.0.2.{source}:1"));
            for _ in 0..MAX_ARRIVALS_PER_SOURCE {
                held.push(arrivals.place(address).expect("a place"));
            }
            assert!(arrivals.place(address).is_none(), "source {source}");
        }
        assert!(arrivals.is_full());
        assert!(arrivals.place(address("192.0.2.200:1")).is_none());
        assert_eq!(limit.running(), 0);
        held.pop();
        assert!(!arrivals.is_full());
        assert!(arrivals.place(address("192.0.2.200:1")).is_some());
        drop(held);
        let taken = arrivals.0.taken.lock();
        assert!(taken.all == 0 && taken.sources.is_empty(), "{taken:?}");
    }

    #[test]
    fn a_client_waits_for_a_place_until_its_patience_ends() {
        run_test_with_cx(|cx| async move {
            let limit = TransferLimit::new(1, 1);
            let client = address("192.0.2.1:1");
            let running = limit.place(&cx, client).await.expect("free place");

            let mut waiting = pin!(limit.place(&cx, client));
            assert!(poll_once(waiting.as_mut()).await.is_none());
            drop(running);
            let second = waiting.await.expect("the place that became free");

            // A higher limit makes a place as well.
            let mut waiting = pin!(limit.place(&cx, client));
            assert!(poll_once(waiting.as_mut()).await.is_none());
            limit.set(2, 2);
            let third = waiting.await.expect("a place under the new limit");

            // A lower one leaves the running transfers alone and starts no other.
            limit.set(1, 1);
            assert_eq!(limit.running(), 2);
            drop(second);
            let started = std::time::Instant::now();
            assert_eq!(
                limit.place(&cx, client).await.err(),
                Some(TransferRefusal::Busy)
            );
            assert!(started.elapsed() >= PATIENCE, "{:?}", started.elapsed());
            drop(third);
            assert_eq!(limit.running(), 0);
        });
    }

    #[test]
    fn a_closed_limit_refuses_at_once_and_leaves_the_running_transfers_alone() {
        run_test_with_cx(|cx| async move {
            let limit = TransferLimit::new(1, 1);
            let client = address("192.0.2.1:1");
            let running = limit.place(&cx, client).await.expect("free place");
            let mut waiting = pin!(limit.place(&cx, client));
            let mut closed = pin!(limit.closed());
            assert!(poll_once(waiting.as_mut()).await.is_none());
            assert!(poll_once(closed.as_mut()).await.is_none());

            limit.close();
            // Neither of them needs the end of the patience or of the transfer.
            assert_eq!(
                poll_once(waiting).await.map(|place| place.err()),
                Some(Some(TransferRefusal::Stopping))
            );
            assert!(poll_once(closed).await.is_some());
            assert_eq!(limit.running(), 1);
            let mut ended = pin!(limit.ended());
            assert!(poll_once(ended.as_mut()).await.is_none());

            // Free places and a higher limit do not open it again.
            drop(running);
            assert!(poll_once(ended).await.is_some());
            limit.set(9, 9);
            assert_eq!(
                poll_once(pin!(limit.place(&cx, client)))
                    .await
                    .map(|place| place.err()),
                Some(Some(TransferRefusal::Stopping))
            );
            assert_eq!(limit.refusal(client), Some(TransferRefusal::Stopping));
            assert_eq!(limit.running(), 0);
        });
    }

    #[test]
    fn a_cancelled_client_does_not_wait() {
        run_test_with_cx(|cx| async move {
            let limit = TransferLimit::new(1, 1);
            let client = address("192.0.2.1:1");
            let running = limit.place(&cx, client).await.expect("free place");
            let cancelled = Cx::for_testing();
            let mut waiting = pin!(limit.place(&cancelled, client));
            assert!(poll_once(waiting.as_mut()).await.is_none());
            cancelled.cancel_with(crate::types::CancelKind::User, None);
            assert_eq!(
                poll_once(waiting).await.expect("the wait has ended").err(),
                Some(TransferRefusal::Busy)
            );
            assert_eq!(limit.running(), 1);
            drop(running);
        });
    }
}
