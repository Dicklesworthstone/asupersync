//! Rate limiting combinator for throughput control.
//!
//! Token-bucket, sliding-window, and fixed-window limiters enforce throughput
//! limits on operations. [`ConfiguredRateLimiter`] selects an algorithm from
//! a policy; [`RateLimiter`] retains its token-bucket contract.
//!
//! # Example
//!
//! ```ignore
//! use asupersync::combinator::rate_limit::*;
//! use std::time::Duration;
//!
//! let policy = RateLimitPolicy {
//!     name: "api".into(),
//!     rate: 100,  // 100 operations per second
//!     period: Duration::from_secs(1),
//!     burst: 10,
//!     ..Default::default()
//! };
//!
//! let limiter = RateLimiter::new(policy);
//! let now = Time::from_millis(0);
//!
//! // Try to acquire a token
//! if limiter.try_acquire(1, now) {
//!     // Execute rate-limited operation
//!     do_work();
//! } else {
//!     // Rate exceeded, check retry_after
//!     let wait = limiter.retry_after(1, now);
//! }
//! ```

use crate::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use crate::sync::pl::{Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use crate::cx::{Cx, cap::HasTime};
use crate::sync::Notify;
use crate::types::{CancelReason, Time};

// =========================================================================
// Policy Configuration
// =========================================================================

/// Rate limiter configuration.
#[derive(Clone)]
pub struct RateLimitPolicy {
    /// Name for logging/metrics.
    pub name: String,

    /// Operations allowed per period.
    pub rate: u32,

    /// Time period for rate calculation.
    ///
    /// The limiters keep time in whole milliseconds and round the period up,
    /// so a period of 100 us counts as 1 ms and 1.9 ms as 2 ms.
    pub period: Duration,

    /// Maximum burst capacity (tokens can accumulate up to this).
    pub burst: u32,

    /// How to handle rate exceeded.
    pub wait_strategy: WaitStrategy,

    /// Cost per operation (default 1, allows weighted operations).
    pub default_cost: u32,

    /// Algorithm selected by [`ConfiguredRateLimiter`]. [`RateLimiter`]
    /// preserves its token-bucket behavior whichever variant is set.
    pub algorithm: RateLimitAlgorithm,
}

/// Strategy when rate limit is exceeded.
#[derive(Clone, Debug, Default)]
pub enum WaitStrategy {
    /// Wait until tokens available (requires polling).
    #[default]
    Block,

    /// Fail immediately if rate exceeded.
    Reject,

    /// Wait up to specified duration, then fail.
    BlockWithTimeout(Duration),
}

/// Rate limiting algorithm.
///
/// [`RateLimiter`] implements only [`TokenBucket`](Self::TokenBucket) and
/// runs a token bucket for the other variants too. For a sliding window use
/// [`SlidingWindowRateLimiter`], whose window is the policy's `period`, or
/// [`FixedWindowRateLimiter`] for epoch-aligned fixed windows.
/// [`ConfiguredRateLimiter`] selects the implementation from this enum and
/// uses `window_size` for the sliding-window period.
#[derive(Clone, Debug, Default)]
pub enum RateLimitAlgorithm {
    /// Classic token bucket.
    #[default]
    TokenBucket,

    /// Sliding window log (more memory, smoother). Not implemented by
    /// [`RateLimiter`]; see the type docs.
    SlidingWindowLog {
        /// Window size used by [`ConfiguredRateLimiter`]. The explicit
        /// [`SlidingWindowRateLimiter`] uses `RateLimitPolicy::period` instead.
        window_size: Duration,
    },

    /// Fixed window (simpler, allows bursts at boundaries). Not implemented
    /// by [`RateLimiter`]; use [`FixedWindowRateLimiter`] explicitly.
    FixedWindow,
}

impl fmt::Debug for RateLimitPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimitPolicy")
            .field("name", &self.name)
            .field("rate", &self.rate)
            .field("period", &self.period)
            .field("burst", &self.burst)
            .field("wait_strategy", &self.wait_strategy)
            .field("default_cost", &self.default_cost)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            name: "default".into(),
            rate: 100,
            period: Duration::from_secs(1),
            burst: 10,
            wait_strategy: WaitStrategy::default(),
            default_cost: 1,
            algorithm: RateLimitAlgorithm::default(),
        }
    }
}

impl RateLimitPolicy {
    /// Sets the rate (operations per period).
    #[must_use]
    pub const fn rate(mut self, rate: u32) -> Self {
        self.rate = rate;
        self
    }

    /// Sets the burst capacity.
    #[must_use]
    pub const fn burst(mut self, burst: u32) -> Self {
        self.burst = burst;
        self
    }
}

// =========================================================================
// Metrics & Observability
// =========================================================================

/// Metrics exposed by rate limiter.
#[derive(Clone, Debug, Default)]
pub struct RateLimitMetrics {
    /// Current available tokens.
    pub available_tokens: u32,

    /// Total operations allowed.
    pub total_allowed: u64,

    /// Total operations rejected (immediate).
    pub total_rejected: u64,

    /// Total operations that waited.
    pub total_waited: u64,

    /// Total time spent waiting (all operations).
    pub total_wait_time: Duration,

    /// Average wait time per operation that waited.
    pub avg_wait_time: Duration,

    /// Maximum wait time observed.
    pub max_wait_time: Duration,

    /// Operations per second (recent).
    pub current_rate: u32,

    /// Time until next token available.
    pub next_token_available: Option<Duration>,
}

// =========================================================================
// Wait Queue Entry
// =========================================================================

/// Reason an entry was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RejectionReason {
    Timeout,
}

/// Result of a queue entry: None = waiting, Some(Ok(())) = granted, Some(Err(reason)) = rejected.
type QueueEntryResult = Option<Result<(), RejectionReason>>;

/// Out-of-band ID returned by `enqueue` when the caller acquired tokens
/// immediately and therefore has no queue entry to track.
const IMMEDIATE_ACQUIRE_SENTINEL: u64 = u64::MAX;

/// Entry in the waiting queue.
#[derive(Debug)]
struct QueueEntry {
    id: u64,
    cost: u32,
    /// Reset generation in which this entry was admitted.
    generation: Option<u64>,
    enqueued_at_millis: u64,
    deadline_millis: u64,
    /// State of this entry.
    result: QueueEntryResult,
}

// =========================================================================
// Token Bucket Implementation
// =========================================================================

#[inline]
fn duration_to_millis_saturating(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

/// The policy period in whole milliseconds, the unit these limiters keep time
/// in, rounded up. Truncated, a sub-millisecond period became 0: the token
/// bucket never refilled (retry_after said `Duration::MAX`) and the sliding
/// window never expired an entry, so the limiter stayed shut. A fractional
/// period such as 1.9 ms became 1 ms and admitted 1.9 times the rate. Rounded
/// up, a limiter never admits more than `rate` per period. Zero stays zero
/// (br-asupersync-e9gn8y).
#[inline]
fn period_to_millis_ceil(period: Duration) -> u64 {
    let whole = period.as_millis();
    let rounded = if period.subsec_nanos() % 1_000_000 == 0 {
        whole
    } else {
        whole + 1
    };
    u64::try_from(rounded).unwrap_or(u64::MAX)
}

/// Internal state of the token bucket.
struct BucketState {
    /// Token bucket state.
    tokens: u32,

    /// Fractional tokens accumulated (0 to period_ms - 1).
    fractional: u64,

    /// Last refill time (as millis since epoch).
    last_refill: u64,

    /// Refund ownership across reset. Exhaustion permanently disables refunds.
    generation: Option<u64>,
}

/// Credit admitted in one reset generation, even after refund epochs exhaust.
struct TokenBucketGrant {
    generation: Option<u64>,
}

/// Thread-safe rate limiter using token bucket algorithm.
pub struct RateLimiter {
    policy: RateLimitPolicy,

    /// Protected bucket state.
    state: Mutex<BucketState>,

    /// Waiting queue for FIFO ordering.
    wait_queue: RwLock<VecDeque<QueueEntry>>,

    /// Broadcasts published token and queue transitions to async owners.
    changed: Notify,

    /// Number of pending (result == None) entries. Maintained atomically
    /// so `try_acquire` can check if anyone is actually waiting without
    /// being blocked by zombie entries (granted/timed-out but not claimed).
    pending_queue_count: AtomicU32,

    /// Next entry ID.
    next_id: AtomicU64,

    // Atomic counters for hot path
    total_allowed: AtomicU64,
    total_rejected: AtomicU64,
    total_waited: AtomicU64,
    total_wait_time_ms: AtomicU64,
    max_wait_time_ms: AtomicU64,
}

/// RAII permit returned by [`RateLimiter::acquire_permit`].
///
/// The permit refunds its token cost if dropped before [`Self::commit`]. This
/// is useful for async or panic-prone call paths where the protected work is
/// split from synchronous token acquisition.
/// A reset leaves an existing permit usable, but its drop cannot refund into
/// the new reset generation.
pub struct RateLimitPermit<'a> {
    limiter: &'a RateLimiter,
    cost: u32,
    generation: Option<u64>,
    refund: bool,
}

impl RateLimitPermit<'_> {
    /// Mark the protected work as successfully completed.
    pub fn commit(mut self) {
        self.refund = false;
    }
}

impl Drop for RateLimitPermit<'_> {
    fn drop(&mut self) {
        if self.refund {
            self.limiter.refund_tokens(self.cost, self.generation);
        }
    }
}

/// Owns a rate-limit acquisition until its permit is claimed.
///
/// This guard removes its queue entry when dropped. If tokens have already
/// been granted, including an immediate acquisition, it refunds them instead
/// of leaving an abandoned reservation behind. Keep the guard alive across
/// waits so cancellation of the enclosing future releases the acquisition.
/// Refunds belong to the reset generation in which the guard was admitted;
/// dropping an old grant cannot replenish quota consumed after a reset.
///
/// This is a caller-driven queue handle, not a future: it does not register a
/// waker or arrange another poll. Call [`Self::poll_claim`] after the caller's
/// timer or other progress source fires.
#[derive(Debug)]
#[must_use = "dropping the guard cancels the acquisition and refunds any granted tokens"]
pub struct QueuedRateLimitAcquire<'a> {
    limiter: &'a RateLimiter,
    entry_id: Option<u64>,
    cost: u32,
    generation: Option<u64>,
    last_observed_now: Time,
    /// Async owners use their captured clock for cancellation-time queue progress.
    drop_timer: Option<crate::time::TimerDriverHandle>,
}

impl<'a> QueuedRateLimitAcquire<'a> {
    /// Claim the refundable permit once the acquisition is granted.
    ///
    /// Returns `Ok(None)` while waiting, `Ok(Some(permit))` on a grant, or the
    /// existing timeout/cancellation error after removing a terminal entry.
    /// After a permit or error is returned, this guard is spent: further calls
    /// return [`RateLimitError::Cancelled`] and dropping it has no effect.
    ///
    /// The returned [`RateLimitPermit`] owns the token reservation and refunds
    /// it on drop until committed. Queue capacity is released when the permit
    /// is claimed, even if the permit is kept alive.
    pub fn poll_claim(
        &mut self,
        now: Time,
    ) -> Result<Option<RateLimitPermit<'a>>, RateLimitError<()>> {
        let Some(entry_id) = self.entry_id else {
            return Err(RateLimitError::Cancelled);
        };
        self.last_observed_now = now;

        match self.limiter.check_entry(entry_id, now) {
            Ok(true) => {
                self.entry_id = None;
                Ok(Some(RateLimitPermit {
                    limiter: self.limiter,
                    cost: self.cost,
                    generation: self.generation,
                    refund: true,
                }))
            }
            Ok(false) => Ok(None),
            Err(error) => {
                self.entry_id = None;
                Err(error)
            }
        }
    }
}

impl Drop for QueuedRateLimitAcquire<'_> {
    fn drop(&mut self) {
        let Some(entry_id) = self.entry_id.take() else {
            return;
        };

        if entry_id == IMMEDIATE_ACQUIRE_SENTINEL {
            // The raw sentinel does not retain its cost, so cancel_entry()
            // cannot refund an immediate grant. This owner retains that cost.
            self.limiter.refund_tokens(self.cost, self.generation);
        } else {
            // Async drop uses the captured clock: a stale last poll must not
            // grant a follower whose queue deadline has since expired. Manual
            // owners retain their explicit caller-driven time semantics.
            let now = self
                .drop_timer
                .as_ref()
                .map_or(self.last_observed_now, |driver| driver.now());
            self.limiter.cancel_entry(entry_id, now);
        }
    }
}

impl RateLimiter {
    /// Create a new rate limiter with the given policy.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn new(policy: RateLimitPolicy) -> Self {
        let burst = policy.burst;
        Self {
            policy,
            state: Mutex::new(BucketState {
                tokens: burst,
                fractional: 0,
                last_refill: 0,
                generation: Some(0),
            }),
            wait_queue: RwLock::new(VecDeque::with_capacity(16)),
            changed: Notify::new(),
            pending_queue_count: AtomicU32::new(0),
            next_id: AtomicU64::new(0),
            total_allowed: AtomicU64::new(0),
            total_rejected: AtomicU64::new(0),
            total_waited: AtomicU64::new(0),
            total_wait_time_ms: AtomicU64::new(0),
            max_wait_time_ms: AtomicU64::new(0),
        }
    }

    /// Get policy name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.policy.name
    }

    /// Get the policy.
    #[must_use]
    pub fn policy(&self) -> &RateLimitPolicy {
        &self.policy
    }

    /// Get current metrics.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn metrics(&self) -> RateLimitMetrics {
        // Avoid lock-order inversion with process_queue() by not holding
        // metrics and state locks at the same time.
        let available_tokens = {
            let state = self.state.lock();
            state.tokens
        };

        let total_waited = self.total_waited.load(Ordering::Relaxed);
        let total_wait_time_ms = self.total_wait_time_ms.load(Ordering::Relaxed);
        let max_wait_time_ms = self.max_wait_time_ms.load(Ordering::Relaxed);
        let avg_wait_time = total_wait_time_ms
            .checked_div(total_waited)
            .map_or(Duration::ZERO, Duration::from_millis);

        RateLimitMetrics {
            available_tokens,
            total_allowed: self.total_allowed.load(Ordering::Relaxed),
            total_rejected: self.total_rejected.load(Ordering::Relaxed),
            total_waited,
            total_wait_time: Duration::from_millis(total_wait_time_ms),
            avg_wait_time,
            max_wait_time: Duration::from_millis(max_wait_time_ms),
            current_rate: 0,
            next_token_available: None,
        }
    }

    /// Refill tokens based on elapsed time.
    ///
    /// Requires lock on state.
    #[allow(clippy::cast_precision_loss, clippy::cast_sign_loss)]
    fn refill_inner(&self, state: &mut BucketState, now_millis: u64) {
        if now_millis <= state.last_refill {
            return;
        }

        let elapsed_ms = now_millis - state.last_refill;
        let period_ms = period_to_millis_ceil(self.policy.period);

        if period_ms > 0 && self.policy.rate > 0 {
            let added_fractional = u128::from(elapsed_ms) * u128::from(self.policy.rate);
            let total_fractional = u128::from(state.fractional) + added_fractional;

            let new_tokens =
                (total_fractional / u128::from(period_ms)).min(u128::from(u64::MAX)) as u64;
            let new_fractional = (total_fractional % u128::from(period_ms)) as u64;

            state.tokens = u64::from(state.tokens)
                .saturating_add(new_tokens)
                .min(u64::from(self.policy.burst)) as u32;
            state.fractional = new_fractional;

            if state.tokens == self.policy.burst {
                state.fractional = 0;
            }
        }

        state.last_refill = now_millis;
    }

    /// Refill tokens based on elapsed time from the provided deterministic clock.
    pub fn refill(&self, now: Time) {
        let mut state = self.state.lock();
        let previous_tokens = state.tokens;
        self.refill_inner(&mut state, now.as_millis());
        let changed = state.tokens != previous_tokens;
        drop(state);
        if changed {
            self.notify_admission_change();
        }
    }

    /// Try to acquire tokens without waiting.
    ///
    /// Returns `true` if tokens were acquired, `false` if insufficient tokens.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn try_acquire(&self, cost: u32, now: Time) -> bool {
        self.try_acquire_generation(cost, now).is_some()
    }

    /// Debit and capture refund ownership in the same state critical section.
    /// An admitted grant remains usable when its generation is exhausted,
    /// but cannot refund credit into a later reset.
    fn try_acquire_generation(&self, cost: u32, now: Time) -> Option<TokenBucketGrant> {
        if self.pending_queue_count.load(Ordering::Relaxed) > 0 {
            // Preserve FIFO fairness for queued waiters, but do not let stale
            // timed-out or already-grantable queue state strand the fast path.
            let _ = self.process_queue(now);
            if self.pending_queue_count.load(Ordering::Relaxed) > 0 {
                return None;
            }
        }

        // Serialize against enqueue so a waiter that was just pushed to the wait
        // queue — but whose `pending_queue_count` bump is not yet visible to the
        // counter checks above — cannot have its FIFO turn barged by this fast
        // path. Hold wait_queue.read() across the token consume (mirrors
        // bulkhead::try_acquire), acquiring it BEFORE `state` to match the
        // enqueue/process_queue lock order (wait_queue -> state) and avoid an
        // AB-BA deadlock (d8ji01).
        let wait_queue = self.wait_queue.read();
        if wait_queue.iter().any(|entry| entry.result.is_none()) {
            return None;
        }

        let mut state = self.state.lock();
        let now_millis = now.as_millis();

        self.refill_inner(&mut state, now_millis);

        let acquired = if state.tokens >= cost {
            state.tokens -= cost;
            Some(TokenBucketGrant {
                generation: state.generation,
            })
        } else {
            None
        };
        drop(state);
        drop(wait_queue);

        if acquired.is_some() {
            self.total_allowed.fetch_add(1, Ordering::Relaxed);
        }
        acquired
    }

    /// Allocate a queue entry ID while reserving `IMMEDIATE_ACQUIRE_SENTINEL`
    /// for the fast-path return from `enqueue`.
    ///
    /// Queue entry IDs are externally visible handles used by `check_entry()`
    /// and `cancel_entry()`. Reusing an ID after wrap would let a stale caller
    /// alias a later waiter and observe or cancel the wrong entry, so the
    /// allocator fails closed when the ID space is exhausted.
    fn allocate_entry_id(&self, queue: &VecDeque<QueueEntry>) -> Result<u64, RateLimitError<()>> {
        let mut current = self.next_id.load(Ordering::Relaxed);

        loop {
            let mut candidate = current;
            while candidate != IMMEDIATE_ACQUIRE_SENTINEL
                && queue.iter().any(|entry| entry.id == candidate)
            {
                candidate = candidate.saturating_add(1);
            }

            if candidate == IMMEDIATE_ACQUIRE_SENTINEL {
                return Err(RateLimitError::QueueIdExhausted);
            }

            let next = candidate.saturating_add(1);

            match self.next_id.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(candidate),
                Err(observed) => current = observed,
            }
        }
    }

    fn refund_tokens(&self, cost: u32, generation: Option<u64>) {
        if cost == 0 || generation.is_none() {
            return;
        }

        let mut state = self.state.lock();
        if state.generation != generation {
            return;
        }
        let previous_tokens = state.tokens;
        state.tokens = state.tokens.saturating_add(cost).min(self.policy.burst);
        if state.tokens == self.policy.burst {
            state.fractional = 0;
        }
        let changed = state.tokens != previous_tokens;
        drop(state);
        if changed {
            self.notify_admission_change();
        }
    }

    /// Acquire a refundable permit for `cost` tokens.
    ///
    /// The returned permit refunds tokens on drop until committed. Failed
    /// acquisitions update rejection metrics just like [`Self::call_weighted`].
    pub fn acquire_permit(
        &self,
        cost: u32,
        now: Time,
    ) -> Result<RateLimitPermit<'_>, RateLimitError<()>> {
        let Some(TokenBucketGrant { generation }) = self.try_acquire_generation(cost, now) else {
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(RateLimitError::RateLimitExceeded);
        };

        Ok(RateLimitPermit {
            limiter: self,
            cost,
            generation,
            refund: true,
        })
    }

    /// Try to acquire with default cost.
    #[must_use]
    pub fn try_acquire_default(&self, now: Time) -> bool {
        self.try_acquire(self.policy.default_cost, now)
    }

    /// Execute an operation if tokens are available (no waiting).
    ///
    /// This mirrors bulkhead's synchronous call pattern: fail fast when
    /// the rate limit is exceeded.
    pub fn call<T, E, F>(&self, now: Time, op: F) -> Result<T, RateLimitError<E>>
    where
        F: FnOnce() -> Result<T, E>,
    {
        self.call_weighted(now, self.policy.default_cost, op)
    }

    /// Execute a weighted operation if tokens are available (no waiting).
    pub fn call_weighted<T, E, F>(
        &self,
        now: Time,
        cost: u32,
        op: F,
    ) -> Result<T, RateLimitError<E>>
    where
        F: FnOnce() -> Result<T, E>,
    {
        let permit = self.acquire_permit(cost, now).map_err(|err| match err {
            RateLimitError::RateLimitExceeded => RateLimitError::RateLimitExceeded,
            RateLimitError::Timeout { waited } => RateLimitError::Timeout { waited },
            RateLimitError::Cancelled => RateLimitError::Cancelled,
            RateLimitError::QueueIdExhausted => RateLimitError::QueueIdExhausted,
            RateLimitError::Inner(()) => unreachable!("permit acquisition has no inner op"),
        })?;

        match catch_unwind(AssertUnwindSafe(op)) {
            Ok(Ok(v)) => {
                permit.commit();
                Ok(v)
            }
            Ok(Err(e)) => {
                permit.commit();
                Err(RateLimitError::Inner(e))
            }
            Err(panic) => resume_unwind(panic),
        }
    }

    /// Calculate time until tokens available.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn time_until_available(&self, cost: u32, now: Time) -> Duration {
        if cost > self.policy.burst {
            return Duration::MAX;
        }

        let (current_tokens, current_fractional) = {
            let mut state = self.state.lock();
            self.refill_inner(&mut state, now.as_millis());
            (state.tokens, state.fractional)
        };

        // Queued waiters are served first, so a new request also waits for
        // their tokens: free tokens the head waiter cannot use yet do not make
        // a try_acquire succeed now (br-asupersync-r0x5ho).
        let queued_cost: u64 = if self.pending_queue_count.load(Ordering::Relaxed) > 0 {
            self.wait_queue
                .read()
                .iter()
                .filter(|entry| entry.result.is_none())
                .map(|entry| u64::from(entry.cost))
                .sum()
        } else {
            0
        };
        let demand = queued_cost.saturating_add(u64::from(cost));
        if u64::from(current_tokens) >= demand {
            return Duration::ZERO;
        }

        if self.policy.rate == 0 || self.policy.period.is_zero() {
            return Duration::MAX; // No refill rate
        }

        let period_ms = period_to_millis_ceil(self.policy.period);

        let tokens_needed = demand - u64::from(current_tokens);
        let fractional_needed = u128::from(tokens_needed) * u128::from(period_ms);
        let additional_fractional =
            fractional_needed.saturating_sub(u128::from(current_fractional));

        let rate = u128::from(self.policy.rate);
        let ms_needed = additional_fractional
            .div_ceil(rate)
            .min(u128::from(u64::MAX)) as u64;

        Duration::from_millis(ms_needed)
    }

    /// Get retry-after duration (for HTTP 429 responses).
    ///
    /// Uses the provided time for determinism (pass `cx.now()` or similar).
    #[must_use]
    pub fn retry_after(&self, cost: u32, now: Time) -> Duration {
        self.time_until_available(cost, now)
    }

    /// Get retry-after duration for default cost.
    #[must_use]
    pub fn retry_after_default(&self, now: Time) -> Duration {
        self.retry_after(self.policy.default_cost, now)
    }

    /// Get available tokens (for metrics/debugging).
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn available_tokens(&self) -> u32 {
        let state = self.state.lock();
        state.tokens
    }

    // =========================================================================
    // Queue-based waiting (similar to bulkhead)
    // =========================================================================

    /// Acquire a queue-owned token reservation.
    ///
    /// Prefer this to [`Self::enqueue`] when the caller can be cancelled or
    /// dropped before claiming its grant. Dropping the returned guard removes
    /// the entry and refunds any granted tokens. Claim the reservation with
    /// [`QueuedRateLimitAcquire::poll_claim`], then commit its permit when the
    /// protected operation should consume the tokens.
    ///
    /// Waiting is caller-driven; this method does not register a waker.
    pub fn acquire_queued(
        &self,
        cost: u32,
        now: Time,
    ) -> Result<QueuedRateLimitAcquire<'_>, RateLimitError<()>> {
        let (entry_id, generation) = self.enqueue_with_limit(cost, now, None)?;
        Ok(QueuedRateLimitAcquire {
            limiter: self,
            entry_id: Some(entry_id),
            cost,
            generation,
            last_observed_now: now,
            drop_timer: None,
        })
    }

    /// Acquire a queue-owned reservation with a bound on retained queue entries.
    ///
    /// Immediate acquisitions do not need a queue slot. If the request must
    /// wait, admission fails with [`RateLimitError::RateLimitExceeded`] when
    /// `max_queued` entries are already retained. The check and insertion are
    /// atomic with respect to other queue admissions.
    ///
    /// All retained entries count, including grants and timeouts not yet
    /// claimed or dropped. A zero bound permits only immediate acquisitions.
    /// Use the same bound for all admissions to enforce a limiter-wide cap;
    /// [`Self::enqueue`] and [`Self::acquire_queued`] remain unbounded, and a
    /// different bound on another call does not evict existing entries.
    pub fn acquire_queued_bounded(
        &self,
        cost: u32,
        now: Time,
        max_queued: usize,
    ) -> Result<QueuedRateLimitAcquire<'_>, RateLimitError<()>> {
        let (entry_id, generation) = self.enqueue_with_limit(cost, now, Some(max_queued))?;
        Ok(QueuedRateLimitAcquire {
            limiter: self,
            entry_id: Some(entry_id),
            cost,
            generation,
            last_observed_now: now,
            drop_timer: None,
        })
    }

    /// Enqueue a waiting operation.
    ///
    /// Returns `Ok(entry_id)` if enqueued, `Err(RateLimitExceeded)` if rate exceeded
    /// and policy is Reject, or `Err(QueueIdExhausted)` if the queue-handle
    /// ID space has been exhausted and the limiter must fail closed.
    pub fn enqueue(&self, cost: u32, now: Time) -> Result<u64, RateLimitError<()>> {
        self.enqueue_with_limit(cost, now, None)
            .map(|(entry_id, _)| entry_id)
    }

    #[allow(clippy::cast_precision_loss, clippy::significant_drop_tightening)]
    fn enqueue_with_limit(
        &self,
        cost: u32,
        now: Time,
        max_queued: Option<usize>,
    ) -> Result<(u64, Option<u64>), RateLimitError<()>> {
        // Fast path: try immediate acquisition
        if let Some(TokenBucketGrant { generation }) = self.try_acquire_generation(cost, now) {
            return Ok((IMMEDIATE_ACQUIRE_SENTINEL, generation)); // Already acquired
        }

        if cost > self.policy.burst {
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(RateLimitError::RateLimitExceeded);
        }

        // Check wait strategy
        match &self.policy.wait_strategy {
            WaitStrategy::Reject => {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::RateLimitExceeded);
            }
            WaitStrategy::Block | WaitStrategy::BlockWithTimeout(_) => {
                // Will enqueue below
            }
        }

        // Calculate deadline
        let now_millis = now.as_millis();
        let deadline_millis = match &self.policy.wait_strategy {
            WaitStrategy::BlockWithTimeout(timeout) => {
                let timeout_millis = duration_to_millis_saturating(*timeout);
                now_millis.saturating_add(timeout_millis)
            }
            _ => u64::MAX,
        };

        let mut queue = self.wait_queue.write();
        if max_queued.is_some_and(|limit| queue.len() >= limit) {
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(RateLimitError::RateLimitExceeded);
        }
        let entry_id = self.allocate_entry_id(&queue)?;
        // Reset holds the same queue lock while advancing this generation
        // and clearing entries. A retained entry therefore cannot survive
        // into a different generation before its grant is claimed.
        let generation = self.state.lock().generation;

        queue.push_back(QueueEntry {
            id: entry_id,
            cost,
            generation,
            enqueued_at_millis: now_millis,
            deadline_millis,
            result: None,
        });

        self.pending_queue_count.fetch_add(1, Ordering::Relaxed);
        self.total_waited.fetch_add(1, Ordering::Relaxed);
        drop(queue);
        self.notify_admission_change();

        Ok((entry_id, generation))
    }

    /// Process the queue, granting entries that can now proceed.
    ///
    /// Call this periodically or when time advances.
    /// Returns the ID of any entry that was granted, or None.
    #[allow(clippy::cast_precision_loss, clippy::significant_drop_tightening)]
    pub fn process_queue(&self, now: Time) -> Option<u64> {
        let now_millis = now.as_millis();

        let mut queue = self.wait_queue.write();

        let mut state = self.state.lock();
        self.refill_inner(&mut state, now_millis);

        // Apply grants/timeouts in a single pass so an entry that becomes
        // runnable exactly at its deadline is granted instead of timing out.
        // Later entries may still time out behind a FIFO-blocking live waiter,
        // but they may not be granted out of order.
        let mut timeout_count = 0u64;
        let mut timeout_wait_ms = 0u64;
        let mut max_timeout_wait_ms = 0u64;
        let mut fifo_blocked = false;

        let mut first_granted = None;
        let mut granted_count = 0u64;
        let mut acc_wait_time = Duration::ZERO;
        let mut max_wait_time = Duration::ZERO;

        for entry in queue.iter_mut() {
            // Skip already processed (granted/timeout/cancelled)
            if entry.result.is_some() {
                continue;
            }

            match now_millis.cmp(&entry.deadline_millis) {
                std::cmp::Ordering::Greater => {
                    entry.result = Some(Err(RejectionReason::Timeout));
                    timeout_count += 1;
                    let wait = now_millis.saturating_sub(entry.enqueued_at_millis);
                    timeout_wait_ms = timeout_wait_ms.saturating_add(wait);
                    if wait > max_timeout_wait_ms {
                        max_timeout_wait_ms = wait;
                    }
                }
                std::cmp::Ordering::Equal => {
                    if !fifo_blocked && state.tokens >= entry.cost {
                        state.tokens -= entry.cost;
                        entry.result = Some(Ok(()));
                        self.pending_queue_count.fetch_sub(1, Ordering::Relaxed);

                        if first_granted.is_none() {
                            first_granted = Some(entry.id);
                        }

                        let wait_ms = now_millis.saturating_sub(entry.enqueued_at_millis);
                        let wait_duration = Duration::from_millis(wait_ms);
                        acc_wait_time += wait_duration;
                        if wait_duration > max_wait_time {
                            max_wait_time = wait_duration;
                        }
                        granted_count += 1;
                    } else {
                        entry.result = Some(Err(RejectionReason::Timeout));
                        timeout_count += 1;
                        let wait = now_millis.saturating_sub(entry.enqueued_at_millis);
                        timeout_wait_ms = timeout_wait_ms.saturating_add(wait);
                        if wait > max_timeout_wait_ms {
                            max_timeout_wait_ms = wait;
                        }
                    }
                }
                std::cmp::Ordering::Less => {
                    if !fifo_blocked && state.tokens >= entry.cost {
                        state.tokens -= entry.cost;
                        entry.result = Some(Ok(()));
                        self.pending_queue_count.fetch_sub(1, Ordering::Relaxed);

                        if first_granted.is_none() {
                            first_granted = Some(entry.id);
                        }

                        let wait_ms = now_millis.saturating_sub(entry.enqueued_at_millis);
                        let wait_duration = Duration::from_millis(wait_ms);
                        acc_wait_time += wait_duration;
                        if wait_duration > max_wait_time {
                            max_wait_time = wait_duration;
                        }
                        granted_count += 1;
                    } else {
                        fifo_blocked = true;
                    }
                }
            }
        }

        if timeout_count > 0 {
            #[allow(clippy::cast_possible_truncation)]
            self.pending_queue_count
                .fetch_sub(timeout_count as u32, Ordering::Relaxed);
            self.total_wait_time_ms
                .fetch_add(timeout_wait_ms, Ordering::Relaxed);
            self.max_wait_time_ms
                .fetch_max(max_timeout_wait_ms, Ordering::Relaxed);
        }

        // Flush accumulated metrics via atomics (no write lock needed).
        if granted_count > 0 {
            self.total_allowed
                .fetch_add(granted_count, Ordering::Relaxed);

            let wait_ms = duration_to_millis_saturating(acc_wait_time);
            self.total_wait_time_ms
                .fetch_add(wait_ms, Ordering::Relaxed);

            let new_max_ms = duration_to_millis_saturating(max_wait_time);
            self.max_wait_time_ms
                .fetch_max(new_max_ms, Ordering::Relaxed);
        }

        drop(state);
        drop(queue);
        if granted_count > 0 || timeout_count > 0 {
            self.notify_admission_change();
        }
        first_granted
    }

    /// Check the status of a queued entry.
    ///
    /// Returns:
    /// - `Ok(true)` if granted
    /// - `Ok(false)` if still waiting
    /// - `Err(Timeout)` if timed out
    /// - `Err(Cancelled)` if cancelled
    #[allow(clippy::option_if_let_else, clippy::significant_drop_tightening)]
    pub fn check_entry(&self, entry_id: u64, now: Time) -> Result<bool, RateLimitError<()>> {
        // Special sentinel for already acquired
        if entry_id == IMMEDIATE_ACQUIRE_SENTINEL {
            return Ok(true);
        }

        // Process queue to handle timeouts and grants
        let _ = self.process_queue(now);

        let mut queue = self.wait_queue.write();
        let entry_idx = queue.iter().position(|e| e.id == entry_id);

        if let Some(idx) = entry_idx {
            match queue[idx].result {
                Some(Ok(())) => {
                    queue.remove(idx);
                    Ok(true)
                }
                Some(Err(RejectionReason::Timeout)) => {
                    let entry = queue.remove(idx).expect("must exist");
                    let wait_ms = now.as_millis().saturating_sub(entry.enqueued_at_millis);
                    Err(RateLimitError::Timeout {
                        waited: Duration::from_millis(wait_ms),
                    })
                }
                None => Ok(false),
            }
        } else {
            // Entry not found - likely already processed and garbage collected
            Err(RateLimitError::Cancelled)
        }
    }

    /// Cancel a queued entry.
    pub fn cancel_entry(&self, entry_id: u64, now: Time) {
        if entry_id == IMMEDIATE_ACQUIRE_SENTINEL {
            return; // Special sentinel, nothing to cancel
        }

        let mut queue = self.wait_queue.write();
        if let Some(idx) = queue.iter().position(|e| e.id == entry_id) {
            let entry = queue.remove(idx).expect("must exist");
            let previous_result = entry.result;
            let cost = entry.cost;
            let generation = entry.generation;
            let enqueued_at_millis = entry.enqueued_at_millis;
            // Every change to the count happens under the queue lock: a
            // concurrent reset() zeroing it between the removal and this
            // decrement wrapped it to u32::MAX, closing the fast path for good.
            if previous_result.is_none() {
                self.pending_queue_count.fetch_sub(1, Ordering::Relaxed);
            }
            drop(queue);

            if previous_result == Some(Ok(())) {
                // Refund tokens if already granted but not consumed by the caller
                self.refund_tokens(cost, generation);
                // total_allowed records the grant, even when its owner cancels.
                let _ = self.process_queue(now);
            } else if previous_result.is_none() {
                let wait_ms = now.as_millis().saturating_sub(enqueued_at_millis);
                self.total_wait_time_ms
                    .fetch_add(wait_ms, Ordering::Relaxed);
                self.max_wait_time_ms.fetch_max(wait_ms, Ordering::Relaxed);
            }
            self.notify_admission_change();
        }
    }

    /// Reset the rate limiter to full capacity.
    ///
    /// Queued entries are invalidated. Existing grants remain usable, but
    /// their eventual drops cannot refund tokens into the new generation.
    pub fn reset(&self) {
        let initial_tokens = self.policy.burst;

        // Refill, clear and zero under the queue lock (taken before `state`,
        // the order process_queue uses), so no enqueue, grant or cancel lands
        // between them. A grant between a refill and the clear took tokens for
        // an entry the clear then dropped, leaving the bucket short.
        let mut queue = self.wait_queue.write();
        {
            let mut state = self.state.lock();
            state.tokens = initial_tokens;
            state.fractional = 0;
            state.last_refill = 0;
            state.generation = state.generation.and_then(|value| value.checked_add(1));
        }
        queue.clear();
        self.pending_queue_count.store(0, Ordering::Relaxed);
        drop(queue);
        self.notify_admission_change();
    }
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("name", &self.policy.name)
            .field("available_tokens", &self.available_tokens())
            .field("rate", &self.policy.rate)
            .field("burst", &self.policy.burst)
            .finish_non_exhaustive()
    }
}

// =========================================================================
// Sliding Window Implementation
// =========================================================================

/// Sliding window rate limiter for smoother rate enforcement.
///
/// Admission timestamps are rounded down to milliseconds and `policy.period`
/// is rounded up to milliseconds, preserving the synchronous window's time
/// resolution. All callers must share a clock domain; backwards observations
/// cannot refill quota or reorder the expiry log.
/// [`Self::acquire_async_bounded`] adds cancellation-aware, bounded FIFO
/// waiting, while [`Self::acquire_permit`] returns refundable quota immediately.
pub struct SlidingWindowRateLimiter {
    policy: RateLimitPolicy,

    /// Recent operations and their summed cost, under one lock.
    window: RwLock<SlidingWindow>,
    changed: Notify,

    // Atomic counters
    total_allowed: AtomicU64,
    total_rejected: AtomicU64,
    total_waited: AtomicU64,
    total_wait_time_ms: AtomicU64,
    max_wait_time_ms: AtomicU64,
}

/// The operations a sliding window still counts, with their total cost.
struct SlidingWindow {
    /// Timestamps of recent operations: (timestamp_millis, cost).
    entries: VecDeque<(u64, u32)>,
    /// Sum of the entries' costs. It changes only with `entries`, under the
    /// same lock: an atomic shadow counter beside the lock used to race, and
    /// re-summing the entries cost O(rate) on every call.
    cost: u64,
    observed: Time,
    // Never reuse a reset generation. Exhaustion disables refunds rather
    // than allowing an old permit to credit a new reservation.
    generation: Option<u64>,
    queue: VecDeque<SlidingWindowQueueEntry>,
    next_id: Option<u64>,
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            cost: 0,
            observed: Time::ZERO,
            generation: Some(0),
            queue: VecDeque::new(),
            next_id: Some(0),
        }
    }
}

#[derive(Clone, Copy)]
struct SlidingWindowGrant {
    admitted_millis: u64,
    generation: Option<u64>,
}

struct SlidingWindowQueueEntry {
    id: u64,
    cost: u32,
    enqueued_at: Time,
    deadline: Option<Time>,
    result: Option<Result<SlidingWindowGrant, RejectionReason>>,
    waited: Duration,
}

enum SlidingWindowAdmission<'a> {
    Immediate(SlidingWindowRateLimitPermit<'a>),
    Queued(SlidingWindowQueueOwner<'a>),
}

struct SlidingWindowQueueOwner<'a> {
    limiter: &'a SlidingWindowRateLimiter,
    entry_id: Option<u64>,
    driver: crate::time::TimerDriverHandle,
}

/// A reservation charged at its original sliding-window admission time.
///
/// Drop refunds exactly its cost while its admission is still in the window.
/// Expiry or reset makes a later refund a no-op. [`Self::commit`] keeps the
/// charge until normal expiry; holding a permit never moves its charge to a
/// newer window. Admissions subsequently refunded still count in metrics.
#[must_use = "dropping the permit refunds its unexpired reservation"]
pub struct SlidingWindowRateLimitPermit<'a> {
    limiter: &'a SlidingWindowRateLimiter,
    cost: u32,
    grant: SlidingWindowGrant,
    refund: bool,
}

impl SlidingWindowRateLimitPermit<'_> {
    /// Consume the reservation for the protected operation.
    pub fn commit(mut self) {
        self.refund = false;
    }
}

impl Drop for SlidingWindowRateLimitPermit<'_> {
    fn drop(&mut self) {
        if self.refund {
            let changed = self.limiter.window.write().refund(self.cost, self.grant);
            if changed {
                self.limiter.notify_change();
            }
        }
    }
}

impl SlidingWindow {
    /// Drop the entries a window of `period_millis` no longer covers at
    /// `now_millis`. A zero period never expires anything.
    fn expire(&mut self, now_millis: u64, period_millis: u64) {
        while let Some(&(t, c)) = self.entries.front() {
            if period_millis > 0 && now_millis.saturating_sub(t) >= period_millis {
                self.entries.pop_front();
                self.cost -= u64::from(c);
            } else {
                break;
            }
        }
    }

    fn observe(&mut self, now: Time, period_millis: u64) {
        self.observed = self.observed.max(now);
        self.expire(self.observed.as_millis(), period_millis);
    }

    fn reserve(&mut self, cost: u32) -> SlidingWindowGrant {
        let admitted_millis = self.observed.as_millis();
        if cost != 0 {
            self.entries.push_back((admitted_millis, cost));
            self.cost += u64::from(cost);
        }
        SlidingWindowGrant {
            admitted_millis,
            generation: self.generation,
        }
    }

    fn refund(&mut self, cost: u32, grant: SlidingWindowGrant) -> bool {
        if cost == 0 || grant.generation.is_none() || grant.generation != self.generation {
            return false;
        }
        // Equal timestamp/cost records are interchangeable quota charges:
        // they expire together. Remove one record, never retain a tombstone.
        // Reset generations and monotone timestamps prevent an expired owner
        // from matching a later reservation. Cancellation alone pays this
        // scan; ordinary admission/expiry keep their existing O(1) accounting.
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| *entry == (grant.admitted_millis, cost))
        else {
            return false;
        };
        let _ = self.entries.remove(index);
        self.cost -= u64::from(cost);
        true
    }

    fn capacity_at(&self, cost: u32, rate: u32, period_millis: u64) -> Option<Time> {
        if cost > rate {
            return None;
        }
        if self.cost + u64::from(cost) <= u64::from(rate) {
            return Some(self.observed);
        }
        if period_millis == 0 {
            return None;
        }
        let needed = self.cost + u64::from(cost) - u64::from(rate);
        let mut freed = 0;
        for &(at, charged) in &self.entries {
            freed += u64::from(charged);
            if freed >= needed {
                return u64::try_from((u128::from(at) + u128::from(period_millis)) * 1_000_000)
                    .ok()
                    .map(Time::from_nanos);
            }
        }
        None
    }
}

impl SlidingWindowRateLimiter {
    /// Create a new sliding window rate limiter.
    #[must_use]
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self {
            policy,
            // Policy limits describe admitted work, not an allocation request.
            // Grow with actual accepted operations so extreme but valid limits
            // cannot force a multi-gigabyte constructor allocation.
            window: RwLock::new(SlidingWindow::default()),
            changed: Notify::new(),
            total_allowed: AtomicU64::new(0),
            total_rejected: AtomicU64::new(0),
            total_waited: AtomicU64::new(0),
            total_wait_time_ms: AtomicU64::new(0),
            max_wait_time_ms: AtomicU64::new(0),
        }
    }

    /// Get policy name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.policy.name
    }

    /// Try to acquire without waiting.
    #[must_use]
    #[allow(clippy::significant_drop_tightening, clippy::cast_possible_truncation)]
    pub fn try_acquire(&self, cost: u32, now: Time) -> bool {
        match self.acquire_permit(cost, now) {
            Ok(permit) => {
                permit.commit();
                true
            }
            Err(_) => false,
        }
    }

    /// Reserve quota without waiting, refunding on drop until committed.
    /// Positive-cost calls cannot bypass pending FIFO owners.
    pub fn acquire_permit(
        &self,
        cost: u32,
        now: Time,
    ) -> Result<SlidingWindowRateLimitPermit<'_>, RateLimitError<()>> {
        let mut window = self.window.write();
        window.observe(now, period_to_millis_ceil(self.policy.period));
        let changed = self.process_queue_locked(&mut window);
        let permit = self.try_reserve_locked(&mut window, cost);
        drop(window);
        if changed {
            self.notify_change();
        }
        permit.ok_or_else(|| {
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            RateLimitError::RateLimitExceeded
        })
    }

    /// Try to acquire with default cost.
    #[must_use]
    pub fn try_acquire_default(&self, now: Time) -> bool {
        self.try_acquire(self.policy.default_cost, now)
    }

    /// Estimate time until capacity is available after current FIFO demand.
    /// Refunds or reset can make admission earlier; new arrivals are excluded.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::significant_drop_tightening)]
    pub fn time_until_available(&self, cost: u32, now: Time) -> Duration {
        let period_millis = period_to_millis_ceil(self.policy.period);
        let mut window = self.window.write();
        window.observe(now, period_millis);
        let changed = self.process_queue_locked(&mut window);
        let observed = window.observed;
        let available = if cost == 0 || !window.queue.iter().any(|entry| entry.result.is_none()) {
            window.capacity_at(cost, self.policy.rate, period_millis)
        } else {
            // Retry estimates are off the admission hot path. Simulate only
            // the finite pending FIFO against the same expiry accounting.
            let mut future = SlidingWindow {
                entries: window.entries.clone(),
                cost: window.cost,
                observed: window.observed,
                ..SlidingWindow::default()
            };
            let mut possible = true;
            for entry in window.queue.iter().filter(|entry| entry.result.is_none()) {
                let at = future.capacity_at(entry.cost, self.policy.rate, period_millis);
                if let Some(deadline) = entry.deadline
                    && at.is_none_or(|at| at > deadline)
                {
                    future.observe(deadline, period_millis);
                    continue;
                }
                let Some(at) = at else {
                    possible = false;
                    break;
                };
                future.observe(at, period_millis);
                future.reserve(entry.cost);
            }
            possible
                .then(|| future.capacity_at(cost, self.policy.rate, period_millis))
                .flatten()
        };
        drop(window);
        if changed {
            self.notify_change();
        }
        available.map_or(Duration::MAX, |at| {
            if at == observed {
                Duration::ZERO
            } else {
                Duration::from_nanos(at.as_nanos().saturating_sub(now.as_nanos()))
            }
        })
    }

    /// Get retry-after duration.
    #[must_use]
    pub fn retry_after(&self, cost: u32, now: Time) -> Duration {
        self.time_until_available(cost, now)
    }

    /// Get metrics.
    #[must_use]
    pub fn metrics(&self) -> RateLimitMetrics {
        let total_waited = self.total_waited.load(Ordering::Relaxed);
        let waited_ms = self.total_wait_time_ms.load(Ordering::Relaxed);
        RateLimitMetrics {
            total_allowed: self.total_allowed.load(Ordering::Relaxed),
            total_rejected: self.total_rejected.load(Ordering::Relaxed),
            total_waited,
            total_wait_time: Duration::from_millis(waited_ms),
            avg_wait_time: waited_ms
                .checked_div(total_waited)
                .map_or(Duration::ZERO, Duration::from_millis),
            max_wait_time: Duration::from_millis(self.max_wait_time_ms.load(Ordering::Relaxed)),
            ..RateLimitMetrics::default()
        }
    }

    /// Reset quota without rewinding time, and invalidate queued acquisitions.
    /// Old permits remain usable but cannot refund into the new generation.
    pub fn reset(&self) {
        let mut window = self.window.write();
        window.entries.clear();
        window.cost = 0;
        window.generation = window.generation.and_then(|value| value.checked_add(1));
        window.queue.clear();
        drop(window);
        self.notify_change();
    }

    /// Retained queue entries, including grants and timeouts not yet claimed.
    #[must_use]
    pub fn queued_count(&self) -> usize {
        self.window.read().queue.len()
    }
}

impl SlidingWindowRateLimiter {
    fn try_reserve_locked(
        &self,
        window: &mut SlidingWindow,
        cost: u32,
    ) -> Option<SlidingWindowRateLimitPermit<'_>> {
        if window.cost + u64::from(cost) > u64::from(self.policy.rate)
            || (cost != 0 && window.queue.iter().any(|entry| entry.result.is_none()))
        {
            return None;
        }
        let grant = window.reserve(cost);
        self.total_allowed.fetch_add(1, Ordering::Relaxed);
        Some(SlidingWindowRateLimitPermit {
            limiter: self,
            cost,
            grant,
            refund: true,
        })
    }

    fn record_wait(&self, waited: Duration) {
        let millis = duration_to_millis_saturating(waited);
        let mut total = self.total_wait_time_ms.load(Ordering::Relaxed);
        loop {
            match self.total_wait_time_ms.compare_exchange_weak(
                total,
                total.saturating_add(millis),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => total = observed,
            }
        }
        self.max_wait_time_ms.fetch_max(millis, Ordering::Relaxed);
    }

    fn process_queue_locked(&self, window: &mut SlidingWindow) -> bool {
        let now = window.observed;
        let mut changed = false;
        let mut blocked = false;
        for index in 0..window.queue.len() {
            let entry = &window.queue[index];
            if entry.result.is_some() {
                continue;
            }
            let expired = entry.deadline.is_some_and(|deadline| now > deadline);
            let result = if !expired
                && !blocked
                && window.cost + u64::from(entry.cost) <= u64::from(self.policy.rate)
            {
                let cost = entry.cost;
                self.total_allowed.fetch_add(1, Ordering::Relaxed);
                Ok(window.reserve(cost))
            } else if entry.deadline.is_some_and(|deadline| now >= deadline) {
                Err(RejectionReason::Timeout)
            } else {
                blocked = true;
                continue;
            };
            let entry = &mut window.queue[index];
            entry.result = Some(result);
            entry.waited =
                Duration::from_nanos(now.as_nanos().saturating_sub(entry.enqueued_at.as_nanos()));
            self.record_wait(entry.waited);
            changed = true;
        }
        changed
    }

    fn notify_change(&self) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| self.changed.notify_waiters()))
            && let Err(secondary) = catch_unwind(AssertUnwindSafe(|| drop(payload)))
        {
            std::mem::forget(secondary);
        }
    }

    fn begin_async_acquire(
        &self,
        cost: u32,
        now: Time,
        max_queued: usize,
        driver: crate::time::TimerDriverHandle,
    ) -> Result<SlidingWindowAdmission<'_>, RateLimitError<()>> {
        let mut window = self.window.write();
        window.observe(now, period_to_millis_ceil(self.policy.period));
        let changed = self.process_queue_locked(&mut window);
        let admission = (|| {
            if let Some(permit) = self.try_reserve_locked(&mut window, cost) {
                return Ok(SlidingWindowAdmission::Immediate(permit));
            }
            if cost > self.policy.rate
                || matches!(self.policy.wait_strategy, WaitStrategy::Reject)
                || window.queue.len() >= max_queued
            {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::RateLimitExceeded);
            }
            let Some(id) = window.next_id else {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::QueueIdExhausted);
            };
            window.next_id = id.checked_add(1);
            let enqueued_at = window.observed;
            let deadline = match self.policy.wait_strategy {
                WaitStrategy::BlockWithTimeout(timeout) => {
                    u64::try_from(u128::from(enqueued_at.as_nanos()) + timeout.as_nanos())
                        .ok()
                        .map(Time::from_nanos)
                }
                WaitStrategy::Block | WaitStrategy::Reject => None,
            };
            window.queue.push_back(SlidingWindowQueueEntry {
                id,
                cost,
                enqueued_at,
                deadline,
                result: None,
                waited: Duration::ZERO,
            });
            self.total_waited.fetch_add(1, Ordering::Relaxed);
            Ok(SlidingWindowAdmission::Queued(SlidingWindowQueueOwner {
                limiter: self,
                entry_id: Some(id),
                driver,
            }))
        })();
        drop(window);
        if changed || matches!(&admission, Ok(SlidingWindowAdmission::Queued(_))) {
            self.notify_change();
        }
        admission
    }

    fn next_async_wake(&self) -> Option<Time> {
        let window = self.window.read();
        let head = window.queue.iter().find(|entry| entry.result.is_none())?;
        let capacity = window.capacity_at(
            head.cost,
            self.policy.rate,
            period_to_millis_ceil(self.policy.period),
        );
        let timeout = window
            .queue
            .iter()
            .filter(|entry| entry.result.is_none())
            .filter_map(|entry| entry.deadline)
            .min();
        capacity.into_iter().chain(timeout).min()
    }

    /// Reserve weighted sliding-window quota through a bounded FIFO.
    ///
    /// Waiting uses only the supplied context's timer and cancellation. Credit
    /// expires at the original admission's rolling-window boundary, rather
    /// than at an epoch boundary. Dropping a wait removes its entry and refunds
    /// an unclaimed grant; a returned permit refunds until committed.
    ///
    /// Immediate grants need no queue slot. Every retained entry, including
    /// granted or timed-out entries awaiting collection, counts against
    /// `max_queued`. Use the same bound on every call for a limiter-wide cap.
    /// Positive-cost synchronous acquisitions cannot bypass queued owners.
    /// `Reject` refuses without waiting; `BlockWithTimeout` bounds total queue
    /// residence. Quota available exactly at that deadline may be granted,
    /// while a late poll never creates a new expired grant. Reset invalidates
    /// queued owners without allowing their old permits to refund new quota.
    ///
    /// Without a timer, only recorded free capacity can be claimed and time
    /// never advances. Zero-period policies wait only for a refund, reset,
    /// cancellation or queue deadline. Boundaries beyond `Time::MAX` do not
    /// create a periodic poll or permanently-ready timer. Cancellation has
    /// precedence before handoff and respects the context's mask.
    ///
    /// # Errors
    /// Returns the queue refusal/timeout, typed caller cancellation, or
    /// [`RateLimitAcquireError::TimerUnavailable`] before parking without time
    /// authority. Costs above the full quota are refused immediately.
    pub async fn acquire_async_bounded<Caps>(
        &self,
        cx: &Cx<Caps>,
        cost: u32,
        max_queued: usize,
    ) -> Result<SlidingWindowRateLimitPermit<'_>, RateLimitAcquireError>
    where
        Caps: HasTime,
    {
        cx.checkpoint()
            .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
        let Some(driver) = cx.timer_driver() else {
            let permit = self.try_reserve_locked(&mut self.window.write(), cost);
            if let Some(permit) = permit {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            if cost > self.policy.rate {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::RateLimitExceeded.into());
            }
            return Err(RateLimitAcquireError::TimerUnavailable);
        };
        let now = driver.now();
        cx.checkpoint()
            .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
        let mut owner = match self.begin_async_acquire(cost, now, max_queued, driver.clone())? {
            SlidingWindowAdmission::Immediate(permit) => {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            SlidingWindowAdmission::Queued(owner) => owner,
        };
        let mut cancellation = super::AdmissionCancellation::new(cx);
        loop {
            let mut changed = std::pin::pin!(self.changed.notified());
            changed.as_mut().enable();
            let now = driver.now();
            cx.checkpoint()
                .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
            if let Some(permit) = owner.claim(now)? {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            let queue_wake = self.next_async_wake();
            if queue_wake.is_some_and(|deadline| deadline <= now) {
                continue;
            }
            let owner_deadline = cx.budget().deadline.filter(|deadline| *deadline > now);
            let wake_at = queue_wake.into_iter().chain(owner_deadline).min();
            let mut timer = std::pin::pin!(wake_at.map(|deadline| {
                crate::time::Sleep::with_timer_driver(deadline, driver.clone())
            }));
            poll_fn(|task| {
                cancellation.register(task.waker());
                if cx.checkpoint().is_err() || changed.as_mut().poll(task).is_ready() {
                    return Poll::Ready(());
                }
                if let Some(timer) = timer.as_mut().as_pin_mut()
                    && timer.poll_deadline(task).is_ready()
                {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }
    }
}

impl<'a> SlidingWindowQueueOwner<'a> {
    fn claim(
        &mut self,
        now: Time,
    ) -> Result<Option<SlidingWindowRateLimitPermit<'a>>, RateLimitError<()>> {
        let Some(id) = self.entry_id else {
            return Err(RateLimitError::Cancelled);
        };
        let mut window = self.limiter.window.write();
        window.observe(now, period_to_millis_ceil(self.limiter.policy.period));
        let changed = self.limiter.process_queue_locked(&mut window);
        let result = if let Some(index) = window.queue.iter().position(|entry| entry.id == id) {
            match window.queue[index].result {
                Some(result) => {
                    let entry = window
                        .queue
                        .remove(index)
                        .expect("located sliding-window entry");
                    self.entry_id = None;
                    match result {
                        Ok(grant) => Ok(Some(SlidingWindowRateLimitPermit {
                            limiter: self.limiter,
                            cost: entry.cost,
                            grant,
                            refund: true,
                        })),
                        Err(RejectionReason::Timeout) => Err(RateLimitError::Timeout {
                            waited: entry.waited,
                        }),
                    }
                }
                None => Ok(None),
            }
        } else {
            self.entry_id = None;
            Err(RateLimitError::Cancelled)
        };
        drop(window);
        if changed {
            self.limiter.notify_change();
        }
        result
    }
}

impl Drop for SlidingWindowQueueOwner<'_> {
    fn drop(&mut self) {
        let Some(id) = self.entry_id.take() else {
            return;
        };
        // Sample outside the lock. Even a panicking custom clock must not
        // strand the owner's entry or grant; without fresh time, wake followers
        // to recheck instead of granting from a stale timeout observation.
        let sampled = catch_unwind(AssertUnwindSafe(|| self.driver.now()));
        let mut window = self.limiter.window.write();
        if let Ok(now) = &sampled {
            window.observe(*now, period_to_millis_ceil(self.limiter.policy.period));
        }
        let removed = if let Some(index) = window.queue.iter().position(|entry| entry.id == id) {
            let entry = window
                .queue
                .remove(index)
                .expect("located sliding-window owner");
            match entry.result {
                Some(Ok(grant)) => {
                    window.refund(entry.cost, grant);
                }
                None => self.limiter.record_wait(Duration::from_nanos(
                    window
                        .observed
                        .as_nanos()
                        .saturating_sub(entry.enqueued_at.as_nanos()),
                )),
                Some(Err(_)) => {}
            }
            true
        } else {
            false
        };
        let changed = sampled.is_ok() && self.limiter.process_queue_locked(&mut window);
        drop(window);
        if removed || changed {
            self.limiter.notify_change();
        }
        if let Err(payload) = sampled {
            resume_unwind(payload);
        }
    }
}

impl fmt::Debug for SlidingWindowRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlidingWindowRateLimiter")
            .field("name", &self.policy.name)
            .field("rate", &self.policy.rate)
            .field("period", &self.policy.period)
            .finish_non_exhaustive()
    }
}

// =========================================================================
// Fixed Window Implementation
// =========================================================================

/// Weighted admission in fixed windows aligned to [`Time::ZERO`].
///
/// Each window admits at most `policy.rate` cost units. Its duration is
/// `policy.period`, rounded up to whole milliseconds, as for the other rate
/// limiters. `burst` and `algorithm` do not change this type's behavior. A zero
/// period provides one nonrefilling quota; a zero rate admits only zero-cost
/// work. Fixed windows permit a full quota on each side of a boundary; use
/// [`SlidingWindowRateLimiter`] when that boundary burst is undesirable.
///
/// Time is supplied explicitly. All callers must share a clock domain;
/// backwards observations never reopen an earlier window or replenish quota.
/// Refundable permits are tied to their original window and reset generation,
/// so dropping an old permit cannot enlarge a newer window's allowance.
pub struct FixedWindowRateLimiter {
    policy: RateLimitPolicy,
    state: Mutex<FixedWindowState>,
    changed: Notify,
    total_allowed: AtomicU64,
    total_rejected: AtomicU64,
    total_waited: AtomicU64,
    total_wait_time_ms: AtomicU64,
    max_wait_time_ms: AtomicU64,
}

struct FixedWindowState {
    start_millis: u64,
    observed: Time,
    used: u32,
    // None permanently disables refunds after generation exhaustion, rather
    // than wrapping and allowing an ancient permit to alias a later window.
    generation: Option<u64>,
    queue: VecDeque<FixedWindowQueueEntry>,
    next_id: Option<u64>,
}

struct FixedWindowQueueEntry {
    id: u64,
    cost: u32,
    enqueued_at: Time,
    deadline: Option<Time>,
    // An Ok value retains the original grant generation, including the
    // fail-closed None generation. An outer None is still waiting.
    result: Option<Result<Option<u64>, RejectionReason>>,
    waited: Duration,
}

enum FixedWindowAdmission<'a> {
    Immediate(FixedWindowRateLimitPermit<'a>),
    Queued(FixedWindowQueueOwner<'a>),
}

struct FixedWindowQueueOwner<'a> {
    limiter: &'a FixedWindowRateLimiter,
    entry_id: Option<u64>,
    driver: crate::time::TimerDriverHandle,
}

impl FixedWindowState {
    fn next_generation(&mut self) {
        self.generation = self.generation.and_then(|value| value.checked_add(1));
    }

    fn observe(&mut self, now: Time, period_millis: u64) {
        self.observed = self.observed.max(now);
        if period_millis != 0 {
            let start = self.observed.as_millis() / period_millis * period_millis;
            if start > self.start_millis {
                self.start_millis = start;
                self.used = 0;
                self.next_generation();
            }
        }
    }

    fn next_window(&self, period_millis: u64) -> Option<Time> {
        if period_millis == 0 {
            return None;
        }
        let millis = u128::from(self.start_millis) + u128::from(period_millis);
        u64::try_from(millis * 1_000_000).ok().map(Time::from_nanos)
    }
}

/// Refundable quota owned in one fixed window.
///
/// Drop returns the reserved cost only while that same window and reset
/// generation remain current. [`Self::commit`] consumes the reservation.
/// Quota is charged at admission, not when the protected work later executes.
/// Holding a permit across a boundary does not transfer its quota into the
/// next window. Admissions, including subsequently refunded ones, remain in
/// the limiter's cumulative `total_allowed` metric.
#[must_use = "dropping the permit refunds its cost in the original window"]
pub struct FixedWindowRateLimitPermit<'a> {
    limiter: &'a FixedWindowRateLimiter,
    cost: u32,
    generation: Option<u64>,
    refund: bool,
}

impl FixedWindowRateLimitPermit<'_> {
    /// Consume the quota reservation for the protected operation.
    pub fn commit(mut self) {
        self.refund = false;
    }
}

impl Drop for FixedWindowRateLimitPermit<'_> {
    fn drop(&mut self) {
        if self.refund {
            self.limiter.refund_window(self.cost, self.generation);
        }
    }
}

impl FixedWindowRateLimiter {
    /// Create a limiter without reading a clock or allocating from its quota.
    #[must_use]
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(FixedWindowState {
                start_millis: 0,
                observed: Time::ZERO,
                used: 0,
                generation: Some(0),
                queue: VecDeque::new(),
                next_id: Some(0),
            }),
            changed: Notify::new(),
            total_allowed: AtomicU64::new(0),
            total_rejected: AtomicU64::new(0),
            total_waited: AtomicU64::new(0),
            total_wait_time_ms: AtomicU64::new(0),
            max_wait_time_ms: AtomicU64::new(0),
        }
    }

    /// Get the policy name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.policy.name
    }

    /// Inspect the immutable policy; this type uses `rate` and `period`.
    #[must_use]
    pub fn policy(&self) -> &RateLimitPolicy {
        &self.policy
    }

    /// Immediately consume weighted quota if the current window has room.
    #[must_use]
    pub fn try_acquire(&self, cost: u32, now: Time) -> bool {
        if let Ok(permit) = self.acquire_permit(cost, now) {
            permit.commit();
            true
        } else {
            false
        }
    }

    /// Immediately consume the policy's default cost.
    #[must_use]
    pub fn try_acquire_default(&self, now: Time) -> bool {
        self.try_acquire(self.policy.default_cost, now)
    }

    /// Reserve refundable quota without waiting.
    ///
    /// An immediate refusal returns [`RateLimitError::RateLimitExceeded`],
    /// independently of `wait_strategy`. Quota is not partially reserved.
    pub fn acquire_permit(
        &self,
        cost: u32,
        now: Time,
    ) -> Result<FixedWindowRateLimitPermit<'_>, RateLimitError<()>> {
        let mut state = self.state.lock();
        state.observe(now, period_to_millis_ceil(self.policy.period));
        let changed = self.process_queue_locked(&mut state);
        if cost > self.policy.rate.saturating_sub(state.used)
            || (cost != 0 && state.queue.iter().any(|entry| entry.result.is_none()))
        {
            drop(state);
            if changed {
                self.notify_change();
            }
            self.total_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(RateLimitError::RateLimitExceeded);
        }
        state.used += cost;
        let generation = state.generation;
        drop(state);
        if changed {
            self.notify_change();
        }
        self.total_allowed.fetch_add(1, Ordering::Relaxed);
        Ok(FixedWindowRateLimitPermit {
            limiter: self,
            cost,
            generation,
            refund: true,
        })
    }

    /// Unreserved quota at the last explicit time observation.
    #[must_use]
    pub fn available_tokens(&self) -> u32 {
        self.policy.rate.saturating_sub(self.state.lock().used)
    }

    /// Time until this cost can fit, measured from the supplied time.
    ///
    /// A cost above the full quota, a depleted zero-period quota, or a next
    /// window outside [`Time`]'s representable range returns `Duration::MAX`.
    /// Backwards time includes the distance back to the current window, rather
    /// than advertising an earlier replenishment. Pending weighted FIFO demand
    /// is included in window order. This is an estimate: cancellations may make
    /// quota available sooner, and later admissions may consume it first.
    #[must_use]
    pub fn time_until_available(&self, cost: u32, now: Time) -> Duration {
        let period = period_to_millis_ceil(self.policy.period);
        let mut state = self.state.lock();
        state.observe(now, period);
        let changed = self.process_queue_locked(&mut state);
        let estimate = if cost > self.policy.rate {
            Duration::MAX
        } else if cost == 0 {
            Duration::ZERO
        } else {
            let mut available = self.policy.rate.saturating_sub(state.used);
            let mut windows = 0_u128;
            for demand in state
                .queue
                .iter()
                .filter(|entry| entry.result.is_none())
                .map(|entry| entry.cost)
                .chain(std::iter::once(cost))
            {
                if demand > available {
                    windows += 1;
                    available = self.policy.rate;
                }
                available -= demand;
            }
            if windows == 0 {
                Duration::ZERO
            } else if period == 0 {
                Duration::MAX
            } else {
                windows
                    .checked_mul(u128::from(period))
                    .and_then(|offset| u128::from(state.start_millis).checked_add(offset))
                    .and_then(|millis| millis.checked_mul(1_000_000))
                    .and_then(|nanos| u64::try_from(nanos).ok())
                    .map_or(Duration::MAX, |nanos| {
                        Duration::from_nanos(nanos.saturating_sub(now.as_nanos()))
                    })
            }
        };
        drop(state);
        if changed {
            self.notify_change();
        }
        estimate
    }

    /// Alias for [`Self::time_until_available`].
    #[must_use]
    pub fn retry_after(&self, cost: u32, now: Time) -> Duration {
        self.time_until_available(cost, now)
    }

    /// Retained queue entries, including grants and timeouts not yet claimed.
    #[must_use]
    pub fn queued_count(&self) -> usize {
        self.state.lock().queue.len()
    }

    /// Snapshot quota and cumulative admission counters without reading time.
    #[must_use]
    pub fn metrics(&self) -> RateLimitMetrics {
        let total_waited = self.total_waited.load(Ordering::Relaxed);
        let waited_ms = self.total_wait_time_ms.load(Ordering::Relaxed);
        RateLimitMetrics {
            available_tokens: self.available_tokens(),
            total_allowed: self.total_allowed.load(Ordering::Relaxed),
            total_rejected: self.total_rejected.load(Ordering::Relaxed),
            total_waited,
            total_wait_time: Duration::from_millis(waited_ms),
            avg_wait_time: waited_ms
                .checked_div(total_waited)
                .map_or(Duration::ZERO, Duration::from_millis),
            max_wait_time: Duration::from_millis(self.max_wait_time_ms.load(Ordering::Relaxed)),
            ..RateLimitMetrics::default()
        }
    }

    /// Restore the current window's quota without rewinding its clock.
    ///
    /// Outstanding permits remain valid for their owners, but their eventual
    /// drops cannot refund quota into this new reset generation. Queued owners
    /// are awakened and return `Admission(RateLimitError::Cancelled)`.
    pub fn reset(&self) {
        let mut state = self.state.lock();
        state.used = 0;
        state.next_generation();
        state.queue.clear();
        drop(state);
        self.notify_change();
    }
}

impl fmt::Debug for FixedWindowRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedWindowRateLimiter")
            .field("name", &self.policy.name)
            .field("rate", &self.policy.rate)
            .field("period", &self.policy.period)
            .finish_non_exhaustive()
    }
}

impl FixedWindowRateLimiter {
    fn record_wait(&self, waited: Duration) {
        let millis = duration_to_millis_saturating(waited);
        let mut total = self.total_wait_time_ms.load(Ordering::Relaxed);
        loop {
            match self.total_wait_time_ms.compare_exchange_weak(
                total,
                total.saturating_add(millis),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => total = observed,
            }
        }
        self.max_wait_time_ms.fetch_max(millis, Ordering::Relaxed);
    }

    /// Grant only the live FIFO prefix, while letting later owners time out.
    /// Every granted entry keeps the generation in which quota was consumed.
    fn process_queue_locked(&self, state: &mut FixedWindowState) -> bool {
        let now = state.observed;
        let mut changed = false;
        let mut blocked = false;
        for entry in &mut state.queue {
            if entry.result.is_some() {
                continue;
            }
            let expired = entry.deadline.is_some_and(|deadline| now > deadline);
            if !expired && !blocked && entry.cost <= self.policy.rate.saturating_sub(state.used) {
                state.used += entry.cost;
                entry.result = Some(Ok(state.generation));
                self.total_allowed.fetch_add(1, Ordering::Relaxed);
            } else if entry.deadline.is_some_and(|deadline| now >= deadline) {
                entry.result = Some(Err(RejectionReason::Timeout));
            } else {
                blocked = true;
                continue;
            }
            entry.waited =
                Duration::from_nanos(now.as_nanos().saturating_sub(entry.enqueued_at.as_nanos()));
            self.record_wait(entry.waited);
            changed = true;
        }
        changed
    }

    fn refund_window(&self, cost: u32, generation: Option<u64>) {
        if cost == 0 || generation.is_none() {
            return;
        }
        let mut state = self.state.lock();
        let refunded = state.generation == generation;
        if refunded {
            state.used = state.used.saturating_sub(cost);
        }
        drop(state);
        if refunded {
            self.notify_change();
        }
    }

    // Notification callbacks are external code. Publish after unlocking, and
    // preserve the quota/queue transition even if a wake callback panics.
    fn notify_change(&self) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| self.changed.notify_waiters()))
            && let Err(secondary) = catch_unwind(AssertUnwindSafe(|| drop(payload)))
        {
            std::mem::forget(secondary);
        }
    }

    fn begin_async_acquire(
        &self,
        cost: u32,
        now: Time,
        max_queued: usize,
        driver: crate::time::TimerDriverHandle,
    ) -> Result<FixedWindowAdmission<'_>, RateLimitError<()>> {
        let mut state = self.state.lock();
        state.observe(now, period_to_millis_ceil(self.policy.period));
        let changed = self.process_queue_locked(&mut state);
        let admission = (|| {
            if cost <= self.policy.rate.saturating_sub(state.used)
                && (cost == 0 || !state.queue.iter().any(|entry| entry.result.is_none()))
            {
                state.used += cost;
                self.total_allowed.fetch_add(1, Ordering::Relaxed);
                return Ok(FixedWindowAdmission::Immediate(
                    FixedWindowRateLimitPermit {
                        limiter: self,
                        cost,
                        generation: state.generation,
                        refund: true,
                    },
                ));
            }
            if cost > self.policy.rate
                || matches!(self.policy.wait_strategy, WaitStrategy::Reject)
                || state.queue.len() >= max_queued
            {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::RateLimitExceeded);
            }
            let Some(id) = state.next_id else {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::QueueIdExhausted);
            };
            state.next_id = id.checked_add(1);
            let enqueued_at = state.observed;
            let deadline = match self.policy.wait_strategy {
                WaitStrategy::BlockWithTimeout(timeout) => {
                    u64::try_from(u128::from(enqueued_at.as_nanos()) + timeout.as_nanos())
                        .ok()
                        .map(Time::from_nanos)
                }
                WaitStrategy::Block | WaitStrategy::Reject => None,
            };
            state.queue.push_back(FixedWindowQueueEntry {
                id,
                cost,
                enqueued_at,
                deadline,
                result: None,
                waited: Duration::ZERO,
            });
            self.total_waited.fetch_add(1, Ordering::Relaxed);
            Ok(FixedWindowAdmission::Queued(FixedWindowQueueOwner {
                limiter: self,
                entry_id: Some(id),
                driver,
            }))
        })();
        drop(state);
        if changed || matches!(&admission, Ok(FixedWindowAdmission::Queued(_))) {
            self.notify_change();
        }
        admission
    }

    fn try_existing_permit(&self, cost: u32) -> Option<FixedWindowRateLimitPermit<'_>> {
        let mut state = self.state.lock();
        if cost > self.policy.rate.saturating_sub(state.used)
            || (cost != 0 && state.queue.iter().any(|entry| entry.result.is_none()))
        {
            return None;
        }
        state.used += cost;
        let generation = state.generation;
        drop(state);
        self.total_allowed.fetch_add(1, Ordering::Relaxed);
        Some(FixedWindowRateLimitPermit {
            limiter: self,
            cost,
            generation,
            refund: true,
        })
    }

    fn next_async_wake(&self, now: Time) -> Option<Time> {
        let state = self.state.lock();
        let head = state.queue.iter().find(|entry| entry.result.is_none())?;
        let quota = if head.cost <= self.policy.rate.saturating_sub(state.used) {
            Some(now)
        } else {
            state.next_window(period_to_millis_ceil(self.policy.period))
        };
        let timeout = state
            .queue
            .iter()
            .filter(|entry| entry.result.is_none())
            .filter_map(|entry| entry.deadline)
            .min();
        quota.into_iter().chain(timeout).min()
    }

    /// Acquire refundable fixed-window quota using a bounded weighted FIFO.
    ///
    /// The supplied context owns cancellation and the timer. All callers must
    /// use one clock domain. Admission uses `wait_strategy`; `Reject` refuses
    /// immediately, and `BlockWithTimeout` measures the full queue residence.
    /// Quota available exactly at the queue deadline can be granted; an entry
    /// observed after its deadline cannot acquire a late reservation.
    ///
    /// Immediate grants require no queue slot. Every retained entry, including
    /// an unclaimed grant or timeout, counts toward `max_queued`. Use the same
    /// bound for all callers to enforce a limiter-wide cap. Synchronous positive
    /// cost acquisitions cannot bypass pending FIFO owners.
    ///
    /// Dropping the future removes its queue entry and refunds any unclaimed
    /// quota only in its original generation. Returned permits refund until
    /// committed. Reset wakes waiting owners with an admission cancellation.
    /// A zero-period window parks on refunds, reset, cancellation or its queue
    /// deadline; no periodic polling is used. Next windows beyond `Time::MAX`
    /// do not create an already-expired timer.
    ///
    /// Without a timer driver, already-available quota may still be claimed,
    /// but the method never reads an ambient clock or replenishes a window.
    /// Other attempts return [`RateLimitAcquireError::TimerUnavailable`], except
    /// a cost above the full quota, which is always refused. Cancellation is
    /// checked before admission and before returning a permit, and respects
    /// the context's cancellation mask.
    pub async fn acquire_async_bounded<Caps>(
        &self,
        cx: &Cx<Caps>,
        cost: u32,
        max_queued: usize,
    ) -> Result<FixedWindowRateLimitPermit<'_>, RateLimitAcquireError>
    where
        Caps: HasTime,
    {
        cx.checkpoint()
            .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
        let Some(driver) = cx.timer_driver() else {
            if let Some(permit) = self.try_existing_permit(cost) {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            if cost > self.policy.rate {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::RateLimitExceeded.into());
            }
            return Err(RateLimitAcquireError::TimerUnavailable);
        };
        let now = driver.now();
        cx.checkpoint()
            .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
        let mut owner = match self.begin_async_acquire(cost, now, max_queued, driver.clone())? {
            FixedWindowAdmission::Immediate(permit) => {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            FixedWindowAdmission::Queued(owner) => owner,
        };
        let mut cancellation = super::AdmissionCancellation::new(cx);

        loop {
            let mut changed = std::pin::pin!(self.changed.notified());
            changed.as_mut().enable();
            let now = driver.now();
            cx.checkpoint()
                .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
            if let Some(permit) = owner.claim(now)? {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            let queue_wake = self.next_async_wake(now);
            if queue_wake.is_some_and(|deadline| deadline <= now) {
                // A refund/admission changed state since claim. The next pass
                // consumes that transition; unreachable boundaries are None.
                continue;
            }
            let owner_deadline = cx.budget().deadline.filter(|deadline| *deadline > now);
            let wake_at = match (queue_wake, owner_deadline) {
                (Some(queue), Some(owner)) => Some(queue.min(owner)),
                (queue, owner) => queue.or(owner),
            };
            let mut timer = std::pin::pin!(
                wake_at.map(|deadline| crate::time::Sleep::with_timer_driver(
                    deadline,
                    driver.clone()
                ))
            );
            poll_fn(|task| {
                cancellation.register(task.waker());
                if cx.checkpoint().is_err() {
                    return Poll::Ready(());
                }
                if changed.as_mut().poll(task).is_ready() {
                    return Poll::Ready(());
                }
                if let Some(timer) = timer.as_mut().as_pin_mut()
                    && timer.poll_deadline(task).is_ready()
                {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }
    }
}

impl<'a> FixedWindowQueueOwner<'a> {
    fn claim(
        &mut self,
        now: Time,
    ) -> Result<Option<FixedWindowRateLimitPermit<'a>>, RateLimitError<()>> {
        let Some(id) = self.entry_id else {
            return Err(RateLimitError::Cancelled);
        };
        let mut state = self.limiter.state.lock();
        state.observe(now, period_to_millis_ceil(self.limiter.policy.period));
        let changed = self.limiter.process_queue_locked(&mut state);
        let result = if let Some(index) = state.queue.iter().position(|entry| entry.id == id) {
            match state.queue[index].result {
                Some(result) => {
                    let entry = state
                        .queue
                        .remove(index)
                        .expect("located fixed-window entry");
                    self.entry_id = None;
                    match result {
                        Ok(generation) => Ok(Some(FixedWindowRateLimitPermit {
                            limiter: self.limiter,
                            cost: entry.cost,
                            generation,
                            refund: true,
                        })),
                        Err(RejectionReason::Timeout) => Err(RateLimitError::Timeout {
                            waited: entry.waited,
                        }),
                    }
                }
                None => Ok(None),
            }
        } else {
            self.entry_id = None;
            Err(RateLimitError::Cancelled)
        };
        drop(state);
        if changed {
            self.limiter.notify_change();
        }
        result
    }
}

impl Drop for FixedWindowQueueOwner<'_> {
    fn drop(&mut self) {
        let Some(id) = self.entry_id.take() else {
            return;
        };
        // The captured clock is read before locking. A stale last-poll time
        // must not grant a follower whose queue timeout has already elapsed.
        let now = self.driver.now();
        let mut state = self.limiter.state.lock();
        state.observe(now, period_to_millis_ceil(self.limiter.policy.period));
        let removed = if let Some(index) = state.queue.iter().position(|entry| entry.id == id) {
            let entry = state
                .queue
                .remove(index)
                .expect("located fixed-window owner");
            match entry.result {
                Some(Ok(generation)) if generation.is_some() && generation == state.generation => {
                    state.used = state.used.saturating_sub(entry.cost);
                }
                None => self.limiter.record_wait(Duration::from_nanos(
                    state
                        .observed
                        .as_nanos()
                        .saturating_sub(entry.enqueued_at.as_nanos()),
                )),
                Some(Ok(_) | Err(_)) => {}
            }
            true
        } else {
            false
        };
        let changed = self.limiter.process_queue_locked(&mut state);
        drop(state);
        if removed || changed {
            self.limiter.notify_change();
        }
    }
}

// =========================================================================
// Error Types
// =========================================================================

/// Failures from cancellation-aware async rate-limit admission.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RateLimitAcquireError {
    /// The limiter refused or expired the owned queue entry.
    Admission(RateLimitError<()>),
    /// Cancellation was acknowledged before the permit was handed to the caller.
    Cancelled(CancelReason),
    /// Waiting or refilling requires the supplied context's time capability
    /// and timer driver.
    TimerUnavailable,
}

impl fmt::Display for RateLimitAcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => write!(f, "rate-limit admission failed: {error:?}"),
            Self::Cancelled(reason) => write!(f, "rate-limit admission cancelled: {reason:?}"),
            Self::TimerUnavailable => f.write_str(
                "waiting for rate-limit admission requires time capability and a timer driver",
            ),
        }
    }
}

impl std::error::Error for RateLimitAcquireError {}

impl From<RateLimitError<()>> for RateLimitAcquireError {
    fn from(error: RateLimitError<()>) -> Self {
        Self::Admission(error)
    }
}

impl RateLimitAcquireError {
    fn cancelled<Caps>(cx: &Cx<Caps>) -> Self {
        Self::Cancelled(
            cx.cancel_reason()
                .unwrap_or_else(|| CancelReason::user("rate-limit admission cancelled")),
        )
    }
}

impl RateLimiter {
    /// Acquire a refundable permit, parking until quota or a terminal event.
    ///
    /// Admission uses the existing weighted FIFO and counts every retained
    /// queue record against `max_queued`, including unclaimed grants and
    /// timeouts. An immediate grant needs no queue slot. Use the same bound
    /// for all callers to enforce a limiter-wide cap; the older unbounded
    /// queue APIs remain unbounded.
    ///
    /// The supplied context's timer drives token replenishment and queue
    /// deadlines. All timed users of this limiter must share its clock domain.
    /// With no authorized timer, only already-available tokens can be claimed;
    /// this path neither reads an ambient clock nor refills the bucket.
    /// Zero-rate or zero-period policies wait for refunds, reset, cancellation
    /// or a configured timeout without periodic polling.
    ///
    /// The queue entry remains owned across every wait. Dropping this future
    /// removes it and refunds any unclaimed grant. The returned permit also
    /// refunds on drop until committed. Cancellation is checked before the
    /// handoff and respects the context's cancellation mask.
    ///
    /// # Errors
    ///
    /// Returns the original queue refusal/timeout, a typed cancellation, or
    /// `TimerUnavailable` before queue admission when no timer is authorized.
    /// Reset invalidates the entry with `Admission(RateLimitError::Cancelled)`.
    pub async fn acquire_async_bounded<Caps>(
        &self,
        cx: &Cx<Caps>,
        cost: u32,
        max_queued: usize,
    ) -> Result<RateLimitPermit<'_>, RateLimitAcquireError>
    where
        Caps: HasTime,
    {
        cx.checkpoint()
            .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
        let Some(driver) = cx.timer_driver() else {
            if let Some(permit) = self.try_acquire_available(cost) {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }
            if cost > self.policy.burst {
                self.total_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(RateLimitError::RateLimitExceeded.into());
            }
            return Err(RateLimitAcquireError::TimerUnavailable);
        };
        let now = driver.now();
        cx.checkpoint()
            .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
        let mut queued = self.acquire_queued_bounded(cost, now, max_queued)?;
        queued.drop_timer = Some(driver.clone());
        let mut cancellation = super::AdmissionCancellation::new(cx);

        loop {
            let mut changed = std::pin::pin!(self.changed.notified());
            // Arm the broadcast generation before inspecting queue state.
            changed.as_mut().enable();
            let now = driver.now();
            // A deadline omitted below as already elapsed must have been
            // checked at an equal or later time, even across a clock tick.
            cx.checkpoint()
                .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
            if let Some(permit) = queued.poll_claim(now)? {
                cx.checkpoint()
                    .map_err(|_| RateLimitAcquireError::cancelled(cx))?;
                return Ok(permit);
            }

            let queue_wake = self.next_async_wake(now);
            if queue_wake.is_some_and(|deadline| deadline <= now) {
                // A concurrent refund or queue insertion made real progress
                // possible after poll_claim. The next pass grants or expires
                // that entry; unrepresentable future times never take this path.
                continue;
            }
            let owner_deadline = cx.budget().deadline.filter(|deadline| *deadline > now);
            let wake_at = match (queue_wake, owner_deadline) {
                (Some(queue), Some(owner)) => Some(queue.min(owner)),
                (queue, owner) => queue.or(owner),
            };
            let mut timer = std::pin::pin!(
                wake_at.map(|deadline| crate::time::Sleep::with_timer_driver(
                    deadline,
                    driver.clone()
                ))
            );
            poll_fn(|task| {
                cancellation.register(task.waker());
                if cx.checkpoint().is_err() {
                    return Poll::Ready(());
                }
                if changed.as_mut().poll(task).is_ready() {
                    return Poll::Ready(());
                }
                if let Some(timer) = timer.as_mut().as_pin_mut()
                    && timer.poll_deadline(task).is_ready()
                {
                    return Poll::Ready(());
                }
                Poll::Pending
            })
            .await;
        }
    }

    /// Claim only existing credit when no time authority is available.
    fn try_acquire_available(&self, cost: u32) -> Option<RateLimitPermit<'_>> {
        let queue = self.wait_queue.read();
        if queue.iter().any(|entry| entry.result.is_none()) {
            return None;
        }
        let mut state = self.state.lock();
        if state.tokens < cost {
            return None;
        }
        state.tokens -= cost;
        let generation = state.generation;
        drop(state);
        drop(queue);
        self.total_allowed.fetch_add(1, Ordering::Relaxed);
        Some(RateLimitPermit {
            limiter: self,
            cost,
            generation,
            refund: true,
        })
    }

    /// Next real queue transition, in the same whole-millisecond clock as
    /// refill_inner. A new request's retry_after includes all pending demand
    /// and must not be used to schedule an existing FIFO owner.
    fn next_async_wake(&self, now: Time) -> Option<Time> {
        let queue = self.wait_queue.read();
        let head = queue.iter().find(|entry| entry.result.is_none())?;
        let mut state = self.state.lock();
        self.refill_inner(&mut state, now.as_millis());

        let token_millis = if state.tokens >= head.cost {
            Some(u128::from(now.as_millis()))
        } else if self.policy.rate > 0 && !self.policy.period.is_zero() {
            let needed = u128::from(head.cost - state.tokens)
                * u128::from(period_to_millis_ceil(self.policy.period));
            let remaining = needed.saturating_sub(u128::from(state.fractional));
            Some(u128::from(state.last_refill) + remaining.div_ceil(u128::from(self.policy.rate)))
        } else {
            None
        };
        let timeout_millis = queue
            .iter()
            .filter(|entry| entry.result.is_none())
            .map(|entry| u128::from(entry.deadline_millis))
            .min();
        token_millis
            .into_iter()
            .chain(timeout_millis)
            .min()
            // Time stores u64 nanoseconds. Saturating an unreachable future
            // millisecond to Time::MAX would create a hot loop at that clock.
            .and_then(|millis| u64::try_from(millis * 1_000_000).ok())
            .map(Time::from_nanos)
    }

    /// Complete publication even if an external wake callback panics.
    fn notify_admission_change(&self) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
            self.changed.notify_waiters();
        })) {
            // A panic payload may itself panic on drop. Only the secondary
            // payload is leaked; queue/token ownership remains committed.
            if let Err(secondary) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                std::mem::forget(secondary);
            }
        }
    }
}

/// Errors from rate limiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitError<E> {
    /// Rate limit exceeded (reject strategy).
    RateLimitExceeded,

    /// Waiting entry ID space exhausted.
    ///
    /// This is fail-closed: queue IDs are not reused because stale handles
    /// would otherwise be able to alias later waiters after wraparound.
    QueueIdExhausted,

    /// Timed out waiting for rate limit.
    Timeout {
        /// How long we waited.
        waited: Duration,
    },

    /// Cancelled while waiting.
    Cancelled,

    /// Underlying operation error.
    Inner(E),
}

impl<E: fmt::Display> fmt::Display for RateLimitError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RateLimitExceeded => write!(f, "rate limit exceeded"),
            Self::QueueIdExhausted => write!(f, "rate limit queue ID space exhausted"),
            Self::Timeout { waited } => write!(f, "rate limit timeout after {waited:?}"),
            Self::Cancelled => write!(f, "cancelled while waiting for rate limit"),
            Self::Inner(e) => write!(f, "{e}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for RateLimitError<E> {}

// =========================================================================
// Policy-Selected Implementation
// =========================================================================

/// A rate limiter that honors [`RateLimitPolicy::algorithm`].
///
/// Token buckets use `rate`, `period`, and `burst`. Fixed windows allow `rate`
/// units per epoch-aligned `period`, and sliding windows allow `rate` units
/// in the algorithm's `window_size`. Both window algorithms ignore `burst`.
/// [`Self::policy`] exposes the effective policy, with its `period` set to
/// `window_size` for a sliding window. Zero periods retain the implementations'
/// nonrefilling quota semantics; fractional periods round up to milliseconds.
///
/// All timed calls must share a clock domain. Bounded async admission uses
/// the caller's authorized timer, preserves FIFO order, and refunds abandoned
/// reservations. This additive type leaves [`RateLimiter::new`] and the
/// explicit window constructors unchanged.
///
/// # Example
///
/// ```
/// use asupersync::combinator::{RateLimitAlgorithm, RateLimitPolicyBuilder};
/// use asupersync::types::Time;
/// use std::time::Duration;
///
/// let limiter = RateLimitPolicyBuilder::new()
///     .rate(10)
///     .algorithm(RateLimitAlgorithm::SlidingWindowLog {
///         window_size: Duration::from_secs(60),
///     })
///     .build_configured();
/// assert!(limiter.try_acquire(10, Time::ZERO));
/// assert!(!limiter.try_acquire(1, Time::from_secs(30)));
/// assert!(limiter.try_acquire(1, Time::from_secs(60)));
/// ```
pub struct ConfiguredRateLimiter {
    inner: ConfiguredRateLimiterInner,
}

enum ConfiguredRateLimiterInner {
    TokenBucket(RateLimiter),
    SlidingWindow(SlidingWindowRateLimiter),
    FixedWindow(FixedWindowRateLimiter),
}

/// A reservation from the algorithm selected by [`ConfiguredRateLimiter`].
///
/// Drop refunds quota according to the originating algorithm's window and
/// reset generation. [`Self::commit`] consumes the reservation. Keeping a
/// window permit across expiry does not move its charge into a later window.
#[must_use = "dropping the permit refunds its unexpired reservation"]
pub struct ConfiguredRateLimitPermit<'a> {
    inner: ConfiguredRateLimitPermitInner<'a>,
}

enum ConfiguredRateLimitPermitInner<'a> {
    TokenBucket(RateLimitPermit<'a>),
    SlidingWindow(SlidingWindowRateLimitPermit<'a>),
    FixedWindow(FixedWindowRateLimitPermit<'a>),
}

impl ConfiguredRateLimitPermit<'_> {
    /// Consume the reservation for the protected operation.
    pub fn commit(self) {
        match self.inner {
            ConfiguredRateLimitPermitInner::TokenBucket(permit) => permit.commit(),
            ConfiguredRateLimitPermitInner::SlidingWindow(permit) => permit.commit(),
            ConfiguredRateLimitPermitInner::FixedWindow(permit) => permit.commit(),
        }
    }
}

impl ConfiguredRateLimiter {
    /// Construct the algorithm named by the policy without reading a clock.
    #[must_use]
    pub fn new(mut policy: RateLimitPolicy) -> Self {
        let inner = match policy.algorithm {
            RateLimitAlgorithm::TokenBucket => {
                ConfiguredRateLimiterInner::TokenBucket(RateLimiter::new(policy))
            }
            RateLimitAlgorithm::SlidingWindowLog { window_size } => {
                policy.period = window_size;
                ConfiguredRateLimiterInner::SlidingWindow(SlidingWindowRateLimiter::new(policy))
            }
            RateLimitAlgorithm::FixedWindow => {
                ConfiguredRateLimiterInner::FixedWindow(FixedWindowRateLimiter::new(policy))
            }
        };
        Self { inner }
    }

    /// Inspect the effective policy, including the selected window period.
    #[must_use]
    pub fn policy(&self) -> &RateLimitPolicy {
        match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => &limiter.policy,
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => &limiter.policy,
            ConfiguredRateLimiterInner::FixedWindow(limiter) => &limiter.policy,
        }
    }

    /// Get the policy name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.policy().name
    }

    /// Immediately consume weighted quota, independently of the wait strategy.
    #[must_use]
    pub fn try_acquire(&self, cost: u32, now: Time) -> bool {
        match self.acquire_permit(cost, now) {
            Ok(permit) => {
                permit.commit();
                true
            }
            Err(_) => false,
        }
    }

    /// Immediately consume the policy's default operation cost.
    #[must_use]
    pub fn try_acquire_default(&self, now: Time) -> bool {
        self.try_acquire(self.policy().default_cost, now)
    }

    /// Reserve refundable quota without waiting or partially admitting work.
    pub fn acquire_permit(
        &self,
        cost: u32,
        now: Time,
    ) -> Result<ConfiguredRateLimitPermit<'_>, RateLimitError<()>> {
        let inner = match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => {
                ConfiguredRateLimitPermitInner::TokenBucket(limiter.acquire_permit(cost, now)?)
            }
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => {
                ConfiguredRateLimitPermitInner::SlidingWindow(limiter.acquire_permit(cost, now)?)
            }
            ConfiguredRateLimiterInner::FixedWindow(limiter) => {
                ConfiguredRateLimitPermitInner::FixedWindow(limiter.acquire_permit(cost, now)?)
            }
        };
        Ok(ConfiguredRateLimitPermit { inner })
    }

    /// Acquire refundable quota with cancellation-aware bounded FIFO waiting.
    ///
    /// The selected implementation honors `wait_strategy`. Use the same
    /// `max_queued` for every caller to bound retained queue entries. Dropping
    /// a pending future retires its queue entry and any unclaimed reservation.
    /// Cancellation is checked before handoff and honors the context's mask.
    /// Without an authorized timer, existing quota can be claimed but waiting
    /// returns [`RateLimitAcquireError::TimerUnavailable`].
    pub async fn acquire_async_bounded<Caps>(
        &self,
        cx: &Cx<Caps>,
        cost: u32,
        max_queued: usize,
    ) -> Result<ConfiguredRateLimitPermit<'_>, RateLimitAcquireError>
    where
        Caps: HasTime,
    {
        let inner = match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => {
                ConfiguredRateLimitPermitInner::TokenBucket(
                    limiter.acquire_async_bounded(cx, cost, max_queued).await?,
                )
            }
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => {
                ConfiguredRateLimitPermitInner::SlidingWindow(
                    limiter.acquire_async_bounded(cx, cost, max_queued).await?,
                )
            }
            ConfiguredRateLimiterInner::FixedWindow(limiter) => {
                ConfiguredRateLimitPermitInner::FixedWindow(
                    limiter.acquire_async_bounded(cx, cost, max_queued).await?,
                )
            }
        };
        Ok(ConfiguredRateLimitPermit { inner })
    }

    /// Estimate the time until the requested quota is available.
    ///
    /// This retains the selected algorithm's retry estimate and queue rules.
    /// Refunds or reset may make admission possible earlier.
    #[must_use]
    pub fn retry_after(&self, cost: u32, now: Time) -> Duration {
        match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => limiter.retry_after(cost, now),
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => limiter.retry_after(cost, now),
            ConfiguredRateLimiterInner::FixedWindow(limiter) => limiter.retry_after(cost, now),
        }
    }

    /// Estimate the wait for the policy's default cost.
    #[must_use]
    pub fn retry_after_default(&self, now: Time) -> Duration {
        self.retry_after(self.policy().default_cost, now)
    }

    /// Read the selected implementation's metrics without advancing time.
    #[must_use]
    pub fn metrics(&self) -> RateLimitMetrics {
        match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => limiter.metrics(),
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => limiter.metrics(),
            ConfiguredRateLimiterInner::FixedWindow(limiter) => limiter.metrics(),
        }
    }

    /// Retained queue entries, including grants and timeouts not yet claimed.
    #[must_use]
    pub fn queued_count(&self) -> usize {
        match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => limiter.wait_queue.read().len(),
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => limiter.queued_count(),
            ConfiguredRateLimiterInner::FixedWindow(limiter) => limiter.queued_count(),
        }
    }

    /// Reset quota and invalidate queued acquisitions and old refund rights.
    pub fn reset(&self) {
        match &self.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => limiter.reset(),
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => limiter.reset(),
            ConfiguredRateLimiterInner::FixedWindow(limiter) => limiter.reset(),
        }
    }
}

impl fmt::Debug for ConfiguredRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfiguredRateLimiter")
            .field("policy", self.policy())
            .finish_non_exhaustive()
    }
}

// =========================================================================
// Builder Pattern
// =========================================================================

/// Builder for `RateLimitPolicy`.
#[derive(Default)]
pub struct RateLimitPolicyBuilder {
    policy: RateLimitPolicy,
}

impl RateLimitPolicyBuilder {
    /// Create a new builder with default values.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the rate limiter name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.policy.name = name.into();
        self
    }

    /// Set the rate (operations per period).
    #[must_use]
    pub const fn rate(mut self, rate: u32) -> Self {
        self.policy.rate = rate;
        self
    }

    /// Set the time period.
    #[must_use]
    pub const fn period(mut self, period: Duration) -> Self {
        self.policy.period = period;
        self
    }

    /// Set the burst capacity.
    #[must_use]
    pub const fn burst(mut self, burst: u32) -> Self {
        self.policy.burst = burst;
        self
    }

    /// Set the wait strategy.
    #[must_use]
    pub fn wait_strategy(mut self, strategy: WaitStrategy) -> Self {
        self.policy.wait_strategy = strategy;
        self
    }

    /// Set the default cost per operation.
    #[must_use]
    pub const fn default_cost(mut self, cost: u32) -> Self {
        self.policy.default_cost = cost;
        self
    }

    /// Set the algorithm used by [`Self::build_configured`]. [`RateLimiter`]
    /// preserves its token-bucket behavior for every variant.
    #[must_use]
    pub fn algorithm(mut self, algorithm: RateLimitAlgorithm) -> Self {
        self.policy.algorithm = algorithm;
        self
    }

    /// Build the policy.
    #[must_use]
    pub fn build(self) -> RateLimitPolicy {
        self.policy
    }

    /// Build a limiter that honors the selected algorithm and window size.
    #[must_use]
    pub fn build_configured(self) -> ConfiguredRateLimiter {
        ConfiguredRateLimiter::new(self.policy)
    }
}

// =========================================================================
// Registry for Named Rate Limiters
// =========================================================================

/// Registry for managing multiple named rate limiters.
pub struct RateLimiterRegistry {
    limiters: RwLock<HashMap<String, Arc<RateLimiter>>>,
    default_policy: RateLimitPolicy,
}

impl RateLimiterRegistry {
    /// Create a new registry with a default policy.
    #[must_use]
    pub fn new(default_policy: RateLimitPolicy) -> Self {
        Self {
            limiters: RwLock::new(HashMap::with_capacity(8)),
            default_policy,
        }
    }

    /// Get or create a named rate limiter.
    pub fn get_or_create(&self, name: &str) -> Arc<RateLimiter> {
        // Fast path: read lock
        {
            let limiters = self.limiters.read();
            if let Some(l) = limiters.get(name) {
                return l.clone();
            }
        }

        // Slow path: write lock
        let mut limiters = self.limiters.write();
        limiters
            .entry(name.to_string())
            .or_insert_with(|| {
                Arc::new(RateLimiter::new(RateLimitPolicy {
                    name: name.to_string(),
                    ..self.default_policy.clone()
                }))
            })
            .clone()
    }

    /// Get or create with custom policy.
    pub fn get_or_create_with(&self, name: &str, policy: RateLimitPolicy) -> Arc<RateLimiter> {
        let mut limiters = self.limiters.write();
        limiters
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(RateLimiter::new(policy)))
            .clone()
    }

    /// Get metrics for all limiters, keyed by limiter name in a
    /// deterministic (lexicographic) iteration order.
    ///
    /// br-asupersync-sap5a9: returns [`std::collections::BTreeMap`]
    /// instead of `HashMap` so callers that fold this into a content
    /// hash (crashpack manifests, trace certificates, debug
    /// snapshots) get a stable result across replays. The internal
    /// `limiters` map remains a `HashMap` for O(1) named lookup; the
    /// public iteration view is sorted to close the determinism gap.
    /// Mirrors the closed asupersync-q6vujm /
    /// asupersync-ks0t6j fix-shape (deterministic iteration for any
    /// view a hash consumer might fold over).
    #[must_use]
    pub fn all_metrics(&self) -> std::collections::BTreeMap<String, RateLimitMetrics> {
        let limiters = self.limiters.read();
        limiters
            .iter()
            .map(|(name, l)| (name.clone(), l.metrics()))
            .collect()
    }

    /// Remove a named limiter.
    pub fn remove(&self, name: &str) -> Option<Arc<RateLimiter>> {
        let mut limiters = self.limiters.write();
        limiters.remove(name)
    }
}

impl fmt::Debug for RateLimiterRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let limiters = self.limiters.read();
        f.debug_struct("RateLimiterRegistry")
            .field("count", &limiters.len())
            .finish_non_exhaustive()
    }
}

// =========================================================================
// Tests
// =========================================================================

#[cfg(test)]
#[path = "rate_limit_inline_tests.rs"]
mod tests;
