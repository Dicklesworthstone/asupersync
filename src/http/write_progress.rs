//! Shared byte-progress and minimum-rate bounds for HTTP/1.1, HTTP/2, and gRPC
//! response writes (`asupersync-bi2462.181`).
//!
//! A write deadline resets whenever the underlying transport accepts additional
//! bytes (measured beneath TLS when TLS is active). A rolling minimum-rate
//! bound (default 240 B/s after a grace period of one progress window) closes
//! trickle readers without cutting slow producers or Server-Sent Events: only
//! time spent with a write actually pending counts toward the rate and total
//! bounds.

#![forbid(unsafe_code)]

use crate::cx::Cx;
use crate::http::listener_cancel::ListenerCancellation;
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::server::shutdown::{ShutdownPhase, ShutdownSignal};
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::time::{Sleep, TimerDriverHandle, raw_wall_now};
use crate::types::Time;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// Default minimum sustained write rate enforced after the grace period
/// whenever a response write progress timeout is configured (240 B/s).
pub const DEFAULT_MIN_WRITE_RATE_BYTES_PER_SEC: u64 = 240;

/// Minimum sustained write rate enforced once a write remains pending beyond
/// `grace_period`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteRateLimit {
    /// Minimum accepted bytes per second while writes are pending.
    pub min_bytes_per_sec: u64,
    /// Pending-write grace period before enforcing `min_bytes_per_sec`, and the
    /// rolling evaluation window length thereafter.
    pub grace_period: Duration,
}

impl WriteRateLimit {
    /// Construct a new rate limit.
    #[must_use]
    pub const fn new(min_bytes_per_sec: u64, grace_period: Duration) -> Self {
        Self {
            min_bytes_per_sec,
            grace_period,
        }
    }
}

/// Optional server/listener overrides for response write progress bounds.
///
/// Stored on server and listener structs (rather than on exhaustive config
/// structs like `Http1Config`) so callers can tune rate or total-write limits
/// without a source-breaking struct literal change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WriteProgressOverrides {
    /// `None` = derive default (240 B/s after `idle_timeout`) when an idle
    /// timeout is configured; `Some(None)` = explicitly disabled;
    /// `Some(Some(limit))` = explicit rate limit.
    min_rate: Option<Option<WriteRateLimit>>,
    /// Optional total active-write bound across one response.
    total_timeout: Option<Duration>,
}

impl WriteProgressOverrides {
    pub(crate) const fn with_min_rate(
        mut self,
        min_bytes_per_sec: Option<u64>,
        grace_period: Duration,
    ) -> Self {
        self.min_rate = Some(match min_bytes_per_sec {
            Some(rate) if rate > 0 => Some(WriteRateLimit::new(rate, grace_period)),
            _ => None,
        });
        self
    }

    pub(crate) const fn with_total_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.total_timeout = timeout;
        self
    }

    /// Resolve effective write progress bounds for a given progress timeout.
    ///
    /// When `progress_timeout` is `None` (e.g. `Http1Config::idle_timeout: None`),
    /// both the stall timeout and the default rate bound are disabled unless
    /// explicitly overridden via builder methods.
    #[must_use]
    pub(crate) fn resolve(self, progress_timeout: Option<Duration>) -> WriteProgressPolicy {
        let min_rate = match self.min_rate {
            Some(explicit) => explicit,
            None => progress_timeout
                .map(|grace| WriteRateLimit::new(DEFAULT_MIN_WRITE_RATE_BYTES_PER_SEC, grace)),
        };
        WriteProgressPolicy {
            progress_timeout,
            min_rate,
            total_timeout: self.total_timeout,
        }
    }
}

/// Resolved per-response write progress policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteProgressPolicy {
    /// Maximum time a pending write may remain without the transport accepting
    /// additional bytes. `None` disables stall timeouts.
    pub(crate) progress_timeout: Option<Duration>,
    /// Minimum sustained byte rate while writes are pending.
    pub(crate) min_rate: Option<WriteRateLimit>,
    /// Optional total active-write time budget across one response.
    pub(crate) total_timeout: Option<Duration>,
}

/// Accumulated pending-write accounting for one HTTP response (or H2 write
/// burst).
///
/// Time spent waiting for an application producer never touches this tracker,
/// and writes that complete synchronously without hitting `Poll::Pending`
/// accumulate zero pending time.
#[derive(Debug, Default, Clone)]
pub(crate) struct WriteProgressTracker {
    total_pending: Duration,
    window_pending: Duration,
    window_bytes: u64,
    rate_violated: bool,
}

impl WriteProgressTracker {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            total_pending: Duration::ZERO,
            window_pending: Duration::ZERO,
            window_bytes: 0,
            rate_violated: false,
        }
    }

    fn record_pending(&mut self, elapsed: Duration, delta_bytes: u64) {
        self.total_pending = self.total_pending.saturating_add(elapsed);
        self.window_pending = self.window_pending.saturating_add(elapsed);
        self.window_bytes = self.window_bytes.saturating_add(delta_bytes);
    }

    /// Evaluate the rolling rate window once `window_pending >= grace_period`.
    /// Returns `true` if the sustained write rate fell below `min_bytes_per_sec`.
    /// If the window passed, resets the rolling window so an earlier fast burst
    /// cannot mask a later trickle.
    fn evaluate_rate_window(&mut self, policy: WriteProgressPolicy) -> bool {
        if self.rate_violated {
            return true;
        }
        let Some(rate) = policy.min_rate else {
            return false;
        };
        if rate.min_bytes_per_sec == 0 {
            return false;
        }
        if self.window_pending < rate.grace_period {
            return false;
        }
        let required = required_bytes(self.window_pending, rate.min_bytes_per_sec);
        if u128::from(self.window_bytes) < required {
            self.rate_violated = true;
            return true;
        }
        self.window_pending = Duration::ZERO;
        self.window_bytes = 0;
        false
    }
}

fn required_bytes(elapsed: Duration, min_bytes_per_sec: u64) -> u128 {
    // Integer ceil((elapsed_ns * rate) / 1e9), with a minimum of 1 byte once
    // non-zero time has elapsed at a positive rate.
    let nanos = elapsed.as_nanos();
    if nanos == 0 || min_bytes_per_sec == 0 {
        return 0;
    }
    let numerator = nanos.saturating_mul(u128::from(min_bytes_per_sec));
    let exact = numerator / 1_000_000_000;
    let rem = numerator % 1_000_000_000;
    let rounded = if rem == 0 { exact } else { exact + 1 };
    rounded.max(1)
}

/// Clock behavior when no runtime timer driver is attached to the context.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TimerRequirement {
    /// Fall back to the raw wall clock (preserves driverless HTTP/1 servers).
    FallbackWallClock,
    /// Fail with `io::Error::other(message)` when no timer driver is present.
    RequireTimerDriver(&'static str),
}

enum ProgressClock {
    Driver(TimerDriverHandle),
    Wall,
}

impl ProgressClock {
    fn resolve(owner: Option<&Cx>, requirement: TimerRequirement) -> io::Result<Self> {
        if let Some(driver) = owner
            .and_then(Cx::timer_driver)
            .or_else(|| Cx::current().and_then(|cx| cx.timer_driver()))
        {
            return Ok(Self::Driver(driver));
        }
        match requirement {
            TimerRequirement::FallbackWallClock => Ok(Self::Wall),
            TimerRequirement::RequireTimerDriver(message) => Err(io::Error::other(message)),
        }
    }

    fn now(&self) -> Time {
        match self {
            Self::Driver(driver) => driver.now(),
            Self::Wall => raw_wall_now(),
        }
    }

    fn sleep_until(&self, deadline: Time) -> Sleep {
        match self {
            Self::Driver(driver) => Sleep::with_timer_driver(deadline, driver.clone()),
            Self::Wall => Sleep::with_wall_clock(deadline),
        }
    }
}

/// Wraps an I/O transport to count bytes accepted by `poll_write` /
/// `poll_write_vectored`, including directly beneath TLS wrappers.
pub(crate) struct WriteByteCounter<S> {
    stream: S,
    written: Arc<AtomicU64>,
}

impl<S> WriteByteCounter<S> {
    pub(crate) fn new(stream: S, written: Arc<AtomicU64>) -> Self {
        Self { stream, written }
    }

    pub(crate) fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteByteCounter<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteByteCounter<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result
            && *n > 0
        {
            self.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &result
            && *n > 0
        {
            self.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Either a transport already tracked below TLS by an external
/// [`WriteByteCounter`] / [`crate::http::handoff::SocketByteCounter`], or a
/// transport wrapped directly in a fresh [`WriteByteCounter`].
pub(crate) enum MaybeCountedIo<S> {
    External(S),
    Counted(WriteByteCounter<S>),
}

impl<S> MaybeCountedIo<S> {
    pub(crate) fn wrap(io: S, external_counter: Option<Arc<AtomicU64>>) -> (Self, Arc<AtomicU64>) {
        if let Some(counter) = external_counter {
            (Self::External(io), counter)
        } else {
            let counter = Arc::new(AtomicU64::new(0));
            (
                Self::Counted(WriteByteCounter::new(io, Arc::clone(&counter))),
                counter,
            )
        }
    }

    pub(crate) fn into_inner(self) -> S {
        match self {
            Self::External(io) => io,
            Self::Counted(counted) => counted.into_inner(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MaybeCountedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::External(io) => Pin::new(io).poll_read(cx, buf),
            Self::Counted(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MaybeCountedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::External(io) => Pin::new(io).poll_write(cx, buf),
            Self::Counted(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::External(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            Self::Counted(io) => Pin::new(io).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::External(io) => io.is_write_vectored(),
            Self::Counted(io) => io.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::External(io) => Pin::new(io).poll_flush(cx),
            Self::Counted(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::External(io) => Pin::new(io).poll_shutdown(cx),
            Self::Counted(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeadlineReason {
    Stall,
    Rate,
    Total,
}

/// Drive one write/flush/shutdown operation under byte-progress, minimum-rate,
/// optional total-write, cancellation, and force-close bounds.
///
/// `bytes_written` returns a monotonic counter of bytes accepted by the
/// underlying transport (beneath TLS when TLS is enabled).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn drive_write_progress<F, T>(
    tracker: &mut WriteProgressTracker,
    policy: WriteProgressPolicy,
    bytes_written: &AtomicU64,
    timer_req: TimerRequirement,
    owner: Option<&Cx>,
    shutdown_signal: Option<&ShutdownSignal>,
    observe_polling_cancel: bool,
    timeout_prefix: &'static str,
    mut poll_op: F,
) -> io::Result<T>
where
    F: FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
{
    let clock = ProgressClock::resolve(owner, timer_req)?;
    let mut owner_cancel = ListenerCancellation::new(owner.cloned());
    let mut polling_cancel = ListenerCancellation::new(if observe_polling_cancel {
        Cx::current()
    } else {
        None
    });
    let mut force_close_fut =
        shutdown_signal.map(|signal| Box::pin(signal.wait_for_phase(ShutdownPhase::ForceClosing)));

    let mut pending_since: Option<Time> = None;
    let mut last_sample_at: Option<Time> = None;
    let mut last_bytes = bytes_written.load(Ordering::Relaxed);
    let mut stall_deadline: Option<Time> = None;
    let mut active_sleep: Option<(Time, Sleep)> = None;

    poll_fn(|cx| {
        loop {
            // 1. Force-close takes immediate precedence even if timeouts are off.
            if let Some(signal) = shutdown_signal
                && signal.phase() as u8 >= ShutdownPhase::ForceClosing as u8
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("{timeout_prefix} force-closed"),
                )));
            }
            if let Some(force) = force_close_fut.as_mut()
                && force.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("{timeout_prefix} force-closed"),
                )));
            }

            // 2. Owner and polling-task cancellation interrupt immediately.
            let owner_cancelled = owner_cancel.poll_cancelled(cx);
            let polling_cancelled = polling_cancel.poll_cancelled(cx);
            if owner_cancelled || polling_cancelled {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("{timeout_prefix} owner cancelled"),
                )));
            }

            // 3. Enforce prior-chunk rate/total violation before polling again.
            if let Some(max_total) = policy.total_timeout
                && tracker.total_pending >= max_total
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{timeout_prefix} exceeded total write timeout"),
                )));
            }
            if tracker.evaluate_rate_window(policy) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{timeout_prefix} fell below minimum write rate"),
                )));
            }

            // 4. Poll the underlying write / flush / shutdown operation.
            if let Poll::Ready(result) = poll_op(cx) {
                if pending_since.is_some() {
                    let now = clock.now();
                    let prev_at = last_sample_at.unwrap_or(now);
                    let dt =
                        Duration::from_nanos(now.as_nanos().saturating_sub(prev_at.as_nanos()));
                    let after_bytes = bytes_written.load(Ordering::Relaxed);
                    let delta = after_bytes.wrapping_sub(last_bytes);
                    tracker.record_pending(dt, delta);
                    let _ = tracker.evaluate_rate_window(policy);
                }
                return Poll::Ready(result);
            }

            // 5. Write is pending: sample clock and accepted bytes.
            let now = clock.now();
            let after_bytes = bytes_written.load(Ordering::Relaxed);
            if pending_since.is_none() {
                // Initial synchronous buffer fill (e.g. SO_SNDBUF before
                // WouldBlock) does not bank rate credit for post-block trickling.
                pending_since = Some(now);
                last_sample_at = Some(now);
                last_bytes = after_bytes;
                stall_deadline = policy.progress_timeout.map(|timeout| now + timeout);
            } else {
                let prev_at = last_sample_at.unwrap_or(now);
                let dt = Duration::from_nanos(now.as_nanos().saturating_sub(prev_at.as_nanos()));
                let delta = after_bytes.wrapping_sub(last_bytes);
                last_sample_at = Some(now);
                tracker.record_pending(dt, delta);
                if after_bytes != last_bytes {
                    last_bytes = after_bytes;
                    stall_deadline = policy.progress_timeout.map(|timeout| now + timeout);
                }
            }

            // 6. Check total-timeout, minimum-rate, and stall deadlines.
            if let Some(max_total) = policy.total_timeout
                && tracker.total_pending >= max_total
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{timeout_prefix} exceeded total write timeout"),
                )));
            }
            if tracker.evaluate_rate_window(policy) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{timeout_prefix} fell below minimum write rate"),
                )));
            }
            if let Some(sd) = stall_deadline
                && now >= sd
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{timeout_prefix} stalled without write progress"),
                )));
            }

            // 7. Compute earliest next wakeup deadline across stall, rate, and total bounds.
            let mut next_deadline: Option<(Time, DeadlineReason)> =
                stall_deadline.map(|d| (d, DeadlineReason::Stall));

            if let Some(rate) = policy.min_rate
                && rate.min_bytes_per_sec > 0
            {
                let remaining = rate.grace_period.saturating_sub(tracker.window_pending);
                let rate_deadline = now + remaining;
                if next_deadline.is_none_or(|(d, _)| rate_deadline < d) {
                    next_deadline = Some((rate_deadline, DeadlineReason::Rate));
                }
            }

            if let Some(max_total) = policy.total_timeout {
                let remaining = max_total.saturating_sub(tracker.total_pending);
                let total_deadline = now + remaining;
                if next_deadline.is_none_or(|(d, _)| total_deadline < d) {
                    next_deadline = Some((total_deadline, DeadlineReason::Total));
                }
            }

            let Some((deadline, reason)) = next_deadline else {
                return Poll::Pending;
            };

            let rearm = active_sleep
                .as_ref()
                .is_none_or(|(armed, _)| *armed != deadline);
            if rearm {
                active_sleep = Some((deadline, clock.sleep_until(deadline)));
            }
            let (_, sleep) = active_sleep.as_mut().expect("sleep armed above");
            if Pin::new(sleep).poll_deadline(cx).is_ready() {
                let after = clock.now().max(deadline);
                let prev_at = last_sample_at.unwrap_or(after);
                let dt = Duration::from_nanos(after.as_nanos().saturating_sub(prev_at.as_nanos()));
                let cur_bytes = bytes_written.load(Ordering::Relaxed);
                let delta = cur_bytes.wrapping_sub(last_bytes);
                last_sample_at = Some(after);
                tracker.record_pending(dt, delta);
                if cur_bytes != last_bytes {
                    last_bytes = cur_bytes;
                    stall_deadline = policy.progress_timeout.map(|timeout| after + timeout);
                    continue;
                }
                match reason {
                    DeadlineReason::Total => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{timeout_prefix} exceeded total write timeout"),
                        )));
                    }
                    DeadlineReason::Rate => {
                        if tracker.evaluate_rate_window(policy) {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("{timeout_prefix} fell below minimum write rate"),
                            )));
                        }
                        continue;
                    }
                    DeadlineReason::Stall => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{timeout_prefix} stalled without write progress"),
                        )));
                    }
                }
            }

            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId};
    use std::sync::Arc;
    use std::task::{Wake, Waker};

    struct NoopWaker;
    impl Wake for NoopWaker {
        fn wake(self: Arc<Self>) {}
    }

    fn noop_waker() -> Waker {
        Waker::from(Arc::new(NoopWaker))
    }

    fn test_cx_with_timer(driver: TimerDriverHandle) -> Cx {
        Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(driver),
            None,
        )
    }

    #[test]
    fn trickle_reader_is_cut_by_minimum_rate_even_while_stall_timer_resets() {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = test_cx_with_timer(driver);

        // idle_timeout = 300ms => default min_rate = 240 B/s after 300ms grace
        // (requires >= 72 bytes per 300ms window).
        let policy = WriteProgressOverrides::default().resolve(Some(Duration::from_millis(300)));
        let mut tracker = WriteProgressTracker::new();
        let bytes = Arc::new(AtomicU64::new(0));

        let mut fut = Box::pin(drive_write_progress(
            &mut tracker,
            policy,
            bytes.as_ref(),
            TimerRequirement::FallbackWallClock,
            Some(&owner),
            None,
            false,
            "HTTP/1 response write",
            |_cx| Poll::<io::Result<()>>::Pending,
        ));

        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);

        // Poll 0: initial synchronous SO_SNDBUF burst of 16 KiB before blocking.
        bytes.store(16_384, Ordering::Relaxed);
        assert!(fut.as_mut().poll(&mut task_cx).is_pending());

        // Trickle 10 bytes every 50 ms (200 B/s < 240 B/s). Stall timeout (300 ms)
        // resets on every 50 ms tick, so ONLY the minimum-rate bound can cut it.
        let mut final_err = None;
        for step in 1..=10 {
            clock.advance(50_000_000); // 50 ms
            bytes.fetch_add(10, Ordering::Relaxed);
            if let Poll::Ready(res) = fut.as_mut().poll(&mut task_cx) {
                final_err = Some((step, res));
                break;
            }
        }
        let (cut_step, res) = final_err.expect("trickle reader must be cut by rate bound");
        let err = res.expect_err("must return TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            err.to_string().contains("minimum write rate"),
            "must report rate bound, not stall timeout: {err}"
        );
        assert_eq!(cut_step, 6, "should cut right at 6 * 50ms = 300ms grace");
    }

    #[test]
    fn steady_slow_reader_above_min_rate_completes_across_many_windows() {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = test_cx_with_timer(driver);

        let policy = WriteProgressOverrides::default().resolve(Some(Duration::from_millis(300)));
        let mut tracker = WriteProgressTracker::new();
        let bytes = Arc::new(AtomicU64::new(0));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_for_poll = Arc::clone(&done);

        let mut fut = Box::pin(drive_write_progress(
            &mut tracker,
            policy,
            bytes.as_ref(),
            TimerRequirement::FallbackWallClock,
            Some(&owner),
            None,
            false,
            "HTTP/1 response write",
            move |_cx| {
                if done_for_poll.load(Ordering::Acquire) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            },
        ));

        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        assert!(fut.as_mut().poll(&mut task_cx).is_pending());

        // 500 bytes every 100 ms = 5,000 B/s >> 240 B/s across 3 seconds (10x idle_timeout).
        for _ in 0..30 {
            clock.advance(100_000_000);
            bytes.fetch_add(500, Ordering::Relaxed);
            assert!(fut.as_mut().poll(&mut task_cx).is_pending());
        }
        done.store(true, Ordering::Release);
        let res = fut.as_mut().poll(&mut task_cx);
        assert!(matches!(res, Poll::Ready(Ok(()))));
    }

    #[test]
    fn burst_then_trickle_cannot_bank_infinite_credit() {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = test_cx_with_timer(driver);

        let policy = WriteProgressOverrides::default().resolve(Some(Duration::from_millis(300)));
        let mut tracker = WriteProgressTracker::new();
        let bytes = Arc::new(AtomicU64::new(0));

        let mut fut = Box::pin(drive_write_progress(
            &mut tracker,
            policy,
            bytes.as_ref(),
            TimerRequirement::FallbackWallClock,
            Some(&owner),
            None,
            false,
            "HTTP/2 transport write",
            |_cx| Poll::<io::Result<()>>::Pending,
        ));

        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        assert!(fut.as_mut().poll(&mut task_cx).is_pending());

        // Fast window: 100 KiB over 300ms passes and rolls the window.
        for _ in 0..3 {
            clock.advance(100_000_000);
            bytes.fetch_add(34_000, Ordering::Relaxed);
            assert!(fut.as_mut().poll(&mut task_cx).is_pending());
        }
        // Now switch to 10 B / 50 ms (200 B/s < 240 B/s): must cut after one fresh window.
        let mut cut = None;
        for step in 1..=10 {
            clock.advance(50_000_000);
            bytes.fetch_add(10, Ordering::Relaxed);
            if let Poll::Ready(res) = fut.as_mut().poll(&mut task_cx) {
                cut = Some((step, res));
                break;
            }
        }
        let (step, res) = cut.expect("burst-then-trickle must still be cut");
        assert!(res.unwrap_err().to_string().contains("minimum write rate"));
        assert!(
            step <= 6,
            "expected cut within 1 fresh window, got step {step}"
        );
    }

    #[test]
    fn eager_sse_writes_accumulate_zero_pending_time() {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = test_cx_with_timer(driver);

        let policy = WriteProgressOverrides::default().resolve(Some(Duration::from_millis(200)));
        let mut tracker = WriteProgressTracker::new();
        let bytes = Arc::new(AtomicU64::new(0));

        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);

        for _ in 0..20 {
            // Producer waits 500 ms (> 2x grace) between 20-byte events.
            clock.advance(500_000_000);
            let bytes_write = Arc::clone(&bytes);
            let mut fut = Box::pin(drive_write_progress(
                &mut tracker,
                policy,
                bytes.as_ref(),
                TimerRequirement::FallbackWallClock,
                Some(&owner),
                None,
                false,
                "HTTP/1 response write",
                move |_cx| {
                    bytes_write.fetch_add(20, Ordering::Relaxed);
                    Poll::Ready(Ok(()))
                },
            ));
            assert!(matches!(
                fut.as_mut().poll(&mut task_cx),
                Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(tracker.total_pending, Duration::ZERO);
        assert_eq!(tracker.window_pending, Duration::ZERO);
    }

    #[test]
    fn idle_timeout_none_disables_default_rate_bound() {
        let policy = WriteProgressOverrides::default().resolve(None);
        assert_eq!(policy.progress_timeout, None);
        assert_eq!(policy.min_rate, None);
        assert_eq!(policy.total_timeout, None);
    }

    #[test]
    fn total_write_timeout_cuts_long_active_transfer() {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let owner = test_cx_with_timer(driver);

        let policy = WriteProgressOverrides::default()
            .with_total_timeout(Some(Duration::from_millis(450)))
            .resolve(Some(Duration::from_millis(300)));
        let mut tracker = WriteProgressTracker::new();
        let bytes = Arc::new(AtomicU64::new(0));

        let mut fut = Box::pin(drive_write_progress(
            &mut tracker,
            policy,
            bytes.as_ref(),
            TimerRequirement::FallbackWallClock,
            Some(&owner),
            None,
            false,
            "HTTP/1 response write",
            |_cx| Poll::<io::Result<()>>::Pending,
        ));

        let waker = noop_waker();
        let mut task_cx = Context::from_waker(&waker);
        assert!(fut.as_mut().poll(&mut task_cx).is_pending());

        let mut cut = None;
        for _ in 0..10 {
            clock.advance(100_000_000);
            bytes.fetch_add(4096, Ordering::Relaxed);
            if let Poll::Ready(res) = fut.as_mut().poll(&mut task_cx) {
                cut = Some(res);
                break;
            }
        }
        let err = cut.expect("total write timeout must cut").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            err.to_string().contains("total write timeout"),
            "got: {err}"
        );
    }
}
