//! Transfer-wide pacing for bytes emitted by the TCP and RaptorQ data planes.
//!
//! The configured rate is bytes per second. Callers wait before each bounded
//! write or datagram, then charge the bytes actually emitted, including encoded
//! data, framing, and repair symbols. Logical file sizes, skipped delta chunks,
//! and bytes saved by compression must not be charged. Control traffic stays
//! outside this limiter so feedback and keepalives can make progress.
//!
//! One write or indivisible datagram may be sent immediately. The resulting
//! debt gates subsequent sends, giving an initial burst bounded by that write
//! or datagram, including when a small transfer completes within the burst.
//! Stream writers must use `write_quantum`; datagram writers must bound their
//! batches. Keep one limiter for the whole transfer, including all entries and
//! repair rounds. Idle time cannot accumulate credit for a later burst.

use std::future::poll_fn;
use std::io;
use std::task::{Poll, Waker};
use std::time::Duration;

use crate::cx::{CancelWakerToken, Cx};
use crate::types::Time;

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_WAIT_SLICE: Duration = Duration::from_millis(100);
const MAX_WRITE_BYTES: u64 = 64 * 1024;

/// A single transfer's byte debt. The disabled path allocates no state.
#[derive(Debug, Default)]
pub(crate) struct BandwidthLimiter {
    state: Option<ByteDebt>,
}

#[derive(Debug)]
struct ByteDebt {
    bytes_per_second: u64,
    /// Bytes scaled by 1e9; elapsed nanoseconds repay rate * elapsed.
    outstanding: u128,
    observed_at: Time,
}

impl ByteDebt {
    fn remaining(&self, now: Time) -> u128 {
        let elapsed = now.duration_since(self.observed_at);
        self.outstanding
            .saturating_sub(u128::from(self.bytes_per_second) * u128::from(elapsed))
    }
}

impl BandwidthLimiter {
    /// Validate before opening a connection or modifying transfer state.
    pub(crate) fn new(bytes_per_second: Option<u64>) -> io::Result<Self> {
        if bytes_per_second == Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bandwidth limit must be greater than zero",
            ));
        }
        Ok(Self {
            state: bytes_per_second.map(|bytes_per_second| ByteDebt {
                bytes_per_second,
                outstanding: 0,
                observed_at: Time::ZERO,
            }),
        })
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.state.is_some()
    }

    /// Bound a stream write to approximately 100 ms of allowance, at least
    /// one byte and at most 64 KiB. Preserve the caller's logical frame/chunk
    /// geometry; only the socket writes should be fragmented.
    pub(crate) fn write_quantum(&self, max_len: usize) -> usize {
        let Some(state) = &self.state else {
            return max_len;
        };
        let quantum = (state.bytes_per_second / 10).clamp(1, MAX_WRITE_BYTES);
        max_len.min(usize::try_from(quantum).unwrap_or(usize::MAX))
    }

    /// Charge a successful data-plane write. Failed writes must not count
    /// bytes that were never sent; partial writes count only their result.
    pub(crate) fn record_send(&mut self, now: Time, emitted_bytes: usize) {
        if emitted_bytes == 0 {
            return;
        }
        let Some(state) = &mut self.state else {
            return;
        };
        // A backward clock sample cannot grant credit a second time.
        let now = now.max(state.observed_at);
        state.outstanding = state
            .remaining(now)
            .saturating_add((emitted_bytes as u128) * NANOS_PER_SECOND);
        state.observed_at = now;
    }

    /// Remaining debt at the supplied clock sample, without changing state.
    /// RQ uses this with `wait_slice` to service feedback between waits.
    pub(crate) fn delay(&self, now: Time) -> Duration {
        let Some(state) = &self.state else {
            return Duration::ZERO;
        };
        let nanos = state
            .remaining(now)
            .div_ceil(u128::from(state.bytes_per_second));
        let seconds = nanos / NANOS_PER_SECOND;
        let Ok(seconds) = u64::try_from(seconds) else {
            return Duration::MAX;
        };
        // The remainder is strictly less than 1e9.
        let subsecond_nanos = (nanos % NANOS_PER_SECOND) as u32;
        Duration::new(seconds, subsecond_nanos)
    }

    /// Wait until all prior emitted bytes have been paid for. Uncapped sends
    /// return without reading the clock or creating a timer/registration.
    pub(crate) async fn wait(&self, cx: &Cx) -> io::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        loop {
            check_cancelled(cx)?;
            if self.delay(cx.now()).is_zero() {
                return Ok(());
            }
            self.wait_slice(cx, MAX_WAIT_SLICE).await?;
        }
    }

    /// Wait for at most one bounded slice of the current debt. This can
    /// return with debt remaining; callers must recheck `delay` before
    /// sending. Each slice is at most 100 ms, even if `max_delay` is larger.
    ///
    /// Cancellation wakes the task immediately, and both cancellation and
    /// timer registrations are retired if this future is completed or dropped.
    pub(crate) async fn wait_slice(&self, cx: &Cx, max_delay: Duration) -> io::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        check_cancelled(cx)?;
        let now = cx.now();
        let delay = self.delay(now).min(max_delay).min(MAX_WAIT_SLICE);
        if delay.is_zero() {
            return Ok(());
        }
        let mut deadline = now + delay;
        if let Some(owner_deadline) = cx.budget().deadline.filter(|deadline| *deadline > now) {
            deadline = deadline.min(owner_deadline);
        }
        if deadline <= now {
            return Err(io::Error::other("bandwidth pacing clock exhausted"));
        }
        let mut cancellation = CancelRegistration { cx, token: None };
        // Bind to the owner's clock, even when polled under another Cx.
        let mut timer = std::pin::pin!(cx.sleep_until_on_clock(deadline));
        poll_fn(|task| {
            cancellation.register(task.waker());
            if let Err(error) = check_cancelled(cx) {
                return Poll::Ready(Err(error));
            }
            if timer.as_mut().poll_deadline(task).is_ready() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

fn check_cancelled(cx: &Cx) -> io::Result<()> {
    cx.checkpoint()
        .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "bandwidth pacing cancelled"))
}

struct CancelRegistration<'cx> {
    cx: &'cx Cx,
    token: Option<CancelWakerToken>,
}

impl CancelRegistration<'_> {
    fn register(&mut self, waker: &Waker) {
        self.token = Some(self.cx.refresh_cancel_waker(self.token, waker));
    }
}

impl Drop for CancelRegistration<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::atomic::{AtomicUsize, Ordering};
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Wake};

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn virtual_context(budget: Budget) -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 1),
            budget,
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        );
        (cx, clock, driver)
    }

    #[test]
    fn zero_is_rejected_and_default_is_unlimited() {
        let error = BandwidthLimiter::new(Some(0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let mut limiter = BandwidthLimiter::default();
        assert!(!limiter.is_enabled());
        limiter.record_send(Time::ZERO, usize::MAX);
        assert_eq!(limiter.delay(Time::ZERO), Duration::ZERO);
        assert_eq!(limiter.write_quantum(usize::MAX), usize::MAX);
    }

    #[test]
    fn rate_is_bytes_per_second_and_debt_spans_sends() {
        let mut limiter = BandwidthLimiter::new(Some(1_024)).unwrap();
        // Two distinct writes/entries share the same budget.
        limiter.record_send(Time::ZERO, 512);
        limiter.record_send(Time::ZERO, 512);
        assert_eq!(limiter.delay(Time::ZERO), Duration::from_secs(1));
        assert_eq!(
            limiter.delay(Time::from_millis(250)),
            Duration::from_millis(750)
        );
        assert_eq!(limiter.delay(Time::from_secs(1)), Duration::ZERO);
    }

    #[test]
    fn fractional_debt_is_not_rounded_down_per_write() {
        let mut limiter = BandwidthLimiter::new(Some(3)).unwrap();
        limiter.record_send(Time::ZERO, 1);
        assert_eq!(
            limiter.delay(Time::ZERO),
            Duration::from_nanos(333_333_334)
        );
        let almost_paid = Time::from_nanos(333_333_333);
        assert_eq!(limiter.delay(almost_paid), Duration::from_nanos(1));
        limiter.record_send(almost_paid, 1);
        assert_eq!(
            limiter.delay(almost_paid),
            Duration::from_nanos(333_333_334)
        );
    }

    #[test]
    fn idle_time_does_not_bank_credit_or_reset_new_debt() {
        let mut limiter = BandwidthLimiter::new(Some(100)).unwrap();
        limiter.record_send(Time::ZERO, 100);
        let later = Time::from_secs(60);
        assert_eq!(limiter.delay(later), Duration::ZERO);
        limiter.record_send(later, 100);
        assert_eq!(limiter.delay(later), Duration::from_secs(1));
        limiter.record_send(later, 0);
        assert_eq!(limiter.delay(later), Duration::from_secs(1));
    }

    #[test]
    fn backward_clock_sample_cannot_create_credit() {
        let mut limiter = BandwidthLimiter::new(Some(100)).unwrap();
        limiter.record_send(Time::from_secs(2), 100);
        limiter.record_send(Time::from_secs(1), 50);
        assert_eq!(
            limiter.delay(Time::from_secs(2)),
            Duration::from_millis(1_500)
        );
    }

    #[test]
    fn full_width_rates_and_large_charges_do_not_wrap() {
        let mut slow = BandwidthLimiter::new(Some(1)).unwrap();
        slow.record_send(Time::ZERO, usize::MAX);
        assert_eq!(
            slow.delay(Time::ZERO),
            Duration::from_secs(u64::try_from(usize::MAX).unwrap())
        );
        let mut fast = BandwidthLimiter::new(Some(u64::MAX)).unwrap();
        fast.record_send(Time::ZERO, usize::MAX);
        assert!(!fast.delay(Time::ZERO).is_zero());
        assert!(fast.delay(Time::ZERO) <= Duration::from_secs(1));
        assert_eq!(fast.delay(Time::MAX), Duration::ZERO);
    }

    #[test]
    fn stream_quantum_bounds_initial_burst_without_changing_frames() {
        for (rate, expected) in [
            (1, 1),
            (9, 1),
            (10, 1),
            (1_024, 102),
            (u64::MAX, 65_536),
        ] {
            let limiter = BandwidthLimiter::new(Some(rate)).unwrap();
            assert_eq!(limiter.write_quantum(1_000_000), expected);
            assert_eq!(limiter.write_quantum(0), 0);
            assert_eq!(limiter.write_quantum(1), 1);
        }
    }

    #[test]
    fn wait_uses_owner_virtual_clock_and_retires_registrations() {
        let (cx, clock, driver) = virtual_context(Budget::INFINITE);
        // This epoch differs from the ambient wall-clock epoch.
        clock.advance_to(Time::from_secs(1_000));
        let mut limiter = BandwidthLimiter::new(Some(10)).unwrap();
        limiter.record_send(cx.now(), 1);
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut wait = Box::pin(limiter.wait(&cx));
        assert!(wait.as_mut().poll(&mut task).is_pending());
        assert_eq!(driver.pending_count(), 1);
        clock.advance(100_000_000);
        assert_eq!(driver.process_timers(), 1);
        assert!(matches!(wait.as_mut().poll(&mut task), Poll::Ready(Ok(()))));
        assert_eq!(driver.pending_count(), 0);
        let wakes = counter.0.load(Ordering::SeqCst);
        cx.set_cancel_requested(true);
        assert_eq!(counter.0.load(Ordering::SeqCst), wakes);
    }

    #[test]
    fn pending_wait_is_woken_by_cancellation_without_advancing_time() {
        let (cx, _clock, driver) = virtual_context(Budget::INFINITE);
        let mut limiter = BandwidthLimiter::new(Some(1)).unwrap();
        limiter.record_send(cx.now(), 4_096);
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut wait = Box::pin(limiter.wait(&cx));
        assert!(wait.as_mut().poll(&mut task).is_pending());
        assert_eq!(driver.pending_count(), 1);
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);
        cx.set_cancel_requested(true);
        assert!(counter.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(Err(error)) = wait.as_mut().poll(&mut task) else {
            panic!("cancellation must finish a pending bandwidth wait");
        };
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(driver.pending_count(), 0);
    }

    #[test]
    fn dropping_pending_wait_removes_timer_and_cancellation_wake() {
        let (cx, _clock, driver) = virtual_context(Budget::INFINITE);
        let mut limiter = BandwidthLimiter::new(Some(1)).unwrap();
        limiter.record_send(cx.now(), 4_096);
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut wait = Box::pin(limiter.wait(&cx));
        assert!(wait.as_mut().poll(&mut task).is_pending());
        assert_eq!(driver.pending_count(), 1);
        drop(wait);
        assert_eq!(driver.pending_count(), 0);
        let wakes = counter.0.load(Ordering::SeqCst);
        cx.set_cancel_requested(true);
        assert_eq!(counter.0.load(Ordering::SeqCst), wakes);
    }

    #[test]
    fn slice_returns_with_debt_for_control_service() {
        let (cx, clock, driver) = virtual_context(Budget::INFINITE);
        let mut limiter = BandwidthLimiter::new(Some(1)).unwrap();
        limiter.record_send(cx.now(), 100);
        let waker = Waker::noop();
        let mut task = Context::from_waker(waker);
        let mut wait = Box::pin(limiter.wait_slice(&cx, Duration::from_secs(5)));
        assert!(wait.as_mut().poll(&mut task).is_pending());
        clock.advance(100_000_000);
        assert_eq!(driver.process_timers(), 1);
        assert!(matches!(wait.as_mut().poll(&mut task), Poll::Ready(Ok(()))));
        assert_eq!(limiter.delay(cx.now()), Duration::from_millis(99_900));
        assert_eq!(driver.pending_count(), 0);
    }

    #[test]
    fn owner_deadline_interrupts_long_pacing_debt() {
        let budget = Budget::INFINITE.with_deadline(Time::from_millis(50));
        let (cx, clock, driver) = virtual_context(budget);
        let mut limiter = BandwidthLimiter::new(Some(1)).unwrap();
        limiter.record_send(cx.now(), 100);
        let waker = Waker::noop();
        let mut task = Context::from_waker(waker);
        let mut wait = Box::pin(limiter.wait(&cx));
        assert!(wait.as_mut().poll(&mut task).is_pending());
        clock.advance(50_000_000);
        assert_eq!(driver.process_timers(), 1);
        let Poll::Ready(Err(error)) = wait.as_mut().poll(&mut task) else {
            panic!("the owner deadline must interrupt bandwidth pacing");
        };
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(driver.pending_count(), 0);
    }
}
