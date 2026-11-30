//! NATS JetStream client with Cx integration.
//!
//! This module extends the NATS client with JetStream support for durable
//! streams, consumers, and exactly-once delivery semantics.
//!
//! # Overview
//!
//! JetStream is NATS' persistence layer providing:
//! - Durable message streams
//! - Pull and push consumers
//! - Exactly-once delivery with ack/nack
//! - Message deduplication
//!
//! # Example
//!
//! ```ignore
//! let client = NatsClient::connect(cx, "nats://localhost:4222").await?;
//! let js = JetStreamContext::new(client);
//!
//! // Create a stream
//! let stream = js.create_stream(cx, StreamConfig::new("ORDERS").subjects(&["orders.>"])).await?;
//!
//! // Publish with acknowledgement
//! let ack = js.publish(cx, "orders.new", b"order data").await?;
//!
//! // Create a consumer
//! let consumer = js.create_consumer(cx, "ORDERS", ConsumerConfig::new("processor")).await?;
//!
//! // Pull and process messages
//! for msg in consumer.pull(cx, 10).await? {
//!     process_order(&msg.payload);
//!     msg.ack(cx).await?;
//! }
//! ```

use super::nats::{
    Message, NatsClient, NatsError, Subscription, SubscriptionEvent, validate_nats_publish_subject,
    validate_nats_subscription_pattern,
};
use crate::cx::Cx;
use crate::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use crate::time::Sleep;
use crate::tracing_compat::warn;
use crate::types::Time;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use std::sync::Mutex;

#[path = "jetstream_stored.rs"]
mod stored;
pub use stored::StoredMessage;

/// br-asupersync-w7n2qx: client-side cap on stream and consumer name
/// length, in bytes. Mirrors the upstream `nats-server` 256-byte cap on
/// stream / consumer names so a buggy or hostile caller cannot smuggle
/// a megabyte-long name into the JSON request body or the
/// `format!()`-built NATS subject.
const MAX_NAME_BYTES: usize = 256;

/// JetStream spec requirement for durable consumer name length in characters.
/// Per JetStream specification, durable consumer names must be 1-128 characters.
const MAX_CONSUMER_NAME_CHARS: usize = 128;

/// JetStream stream subjects are regular NATS subscription patterns and share
/// the same practical size ceiling as the underlying NATS parser.
const MAX_STREAM_SUBJECT_BYTES: usize = 4 * 1024;

/// Pull rate limiting: minimum interval between consecutive pull requests per consumer (ms)
const MIN_PULL_INTERVAL_MS: u64 = 50; // 20 requests/second max per consumer

/// Pull rate limiting: exponential backoff base multiplier for rapid requests
const PULL_BACKOFF_MULTIPLIER: f64 = 1.5;

/// Pull rate limiting: maximum backoff interval (ms)
const MAX_PULL_BACKOFF_MS: u64 = 5000; // 5 seconds max

/// Dynamic batch sizing: memory pressure threshold to start reducing batch sizes
const MEMORY_PRESSURE_THRESHOLD_MB: u64 = 512; // Start reducing at 512MB consumer memory usage

/// Dynamic batch sizing: minimum batch size under memory pressure
const MIN_BATCH_SIZE_UNDER_PRESSURE: usize = 16;

/// System-wide pull request rate limiting: max pull requests per second across all consumers
const GLOBAL_PULL_RATE_LIMIT: u64 = 1000;

/// br-asupersync-w7n2qx: client-side cap on the `batch` argument to
/// pull-consumer requests. The pull path pre-allocates
/// `Vec::with_capacity(batch)` for received messages; without a cap a
/// caller passing `usize::MAX` would either panic the allocator or
/// silently consume gigabytes of resident memory while waiting for
/// responses that the server's own `max_ack_pending` will never let
/// arrive. 1024 matches the typical batch ceiling in the upstream
/// nats.go pull-consumer client and the NATS JetStream documented
/// recommendation.
const MAX_PULL_BATCH: usize = 1024;

/// Inbox room for a pull's status replies (404/408/409...) beyond its batch.
const PULL_INBOX_STATUS_SLACK: usize = 8;

/// Messages a pull's inbox buffers: the whole batch plus its status replies,
/// since a supervised client dispatches what the server sends before the pull
/// drains the inbox, and a full inbox drops messages.
fn pull_inbox_capacity(batch: usize) -> usize {
    batch.saturating_add(PULL_INBOX_STATUS_SLACK)
}

/// Pull request rate limiter to prevent DoS via rapid pull requests.
/// Implements per-consumer rate limiting with exponential backoff.
#[derive(Debug)]
struct PullRateLimiter {
    // A Consumer can be shared by callers using different NATS clients. The
    // interval check and its update must be one admission decision, otherwise
    // simultaneous callers can all observe the same expired interval.
    state: Mutex<PullRateState>,
}

#[derive(Debug, Default)]
struct PullRateState {
    /// Last accepted pull on the shared process monotonic clock.
    last_pull_ns: Option<u64>,
    /// Current backoff interval (milliseconds)
    current_backoff_ms: u64,
    /// Number of consecutive rapid requests
    rapid_request_count: u64,
    /// Whether rate limiting is currently active
    rate_limiting_active: bool,
}

/// System-wide pull rate tracker to prevent global DoS attacks
#[derive(Debug)]
struct GlobalPullRateTracker {
    /// Accepted pull timestamps in nanoseconds; at most the global rate cap.
    recent_pulls: VecDeque<u64>,
    /// Total system memory usage estimate (bytes)
    estimated_memory_usage: u64,
}

/// Global pull rate tracker for system-wide DoS protection
static GLOBAL_PULL_RATE_TRACKER: std::sync::LazyLock<Mutex<GlobalPullRateTracker>> =
    std::sync::LazyLock::new(|| Mutex::new(GlobalPullRateTracker::new()));

impl PullRateLimiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(PullRateState::default()),
        }
    }

    /// Admit against the process clock sampled at the serialized boundary.
    fn check_pull_request_now(&self) -> Result<(), Duration> {
        self.check_pull_request_with_clock(|| crate::time::raw_wall_now().as_nanos())
    }

    #[cfg(test)]
    fn check_pull_request(&self, now_ns: u64) -> Result<(), Duration> {
        self.check_pull_request_with_clock(|| now_ns)
    }

    /// Check if a pull request is allowed and update rate limiting state.
    /// Returns Ok(()) if allowed, Err with delay duration if rate limited.
    fn check_pull_request_with_clock(&self, clock: impl FnOnce() -> u64) -> Result<(), Duration> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Sampling before the lock would let a delayed caller enter with an
        // already-expired admission interval, or run behind a newer sample.
        let now_ns = clock();
        let Some(last_pull_ns) = state.last_pull_ns else {
            // Zero is a valid monotonic timestamp, not a previous request.
            state.last_pull_ns = Some(now_ns);
            return Ok(());
        };
        let time_since_last_ms = now_ns.saturating_sub(last_pull_ns) / 1_000_000;

        // Check minimum interval
        if time_since_last_ms < MIN_PULL_INTERVAL_MS {
            // Rapid request detected - apply exponential backoff
            let rapid_count = state.rapid_request_count;
            let backoff_ms = Self::calculate_backoff(rapid_count);
            state.rapid_request_count = rapid_count.saturating_add(1);
            state.current_backoff_ms = backoff_ms;
            state.rate_limiting_active = true;
            drop(state);

            warn!(
                "JetStream pull rate limit exceeded - backoff required: {}ms (rapid requests: {})",
                backoff_ms,
                rapid_count.saturating_add(1)
            );

            return Err(Duration::from_millis(backoff_ms));
        }

        // Check if we need to wait for backoff
        let current_backoff_ms = state.current_backoff_ms;
        if current_backoff_ms > 0 && time_since_last_ms < current_backoff_ms {
            let remaining_backoff = current_backoff_ms - time_since_last_ms;
            return Err(Duration::from_millis(remaining_backoff));
        }

        // Request is allowed - update state
        state.last_pull_ns = Some(now_ns);

        // Reset backoff if we've waited long enough
        if time_since_last_ms > current_backoff_ms * 2 {
            state.rapid_request_count = 0;
            state.current_backoff_ms = 0;
            state.rate_limiting_active = false;
        }

        Ok(())
    }

    fn calculate_backoff(rapid_count: u64) -> u64 {
        let base_backoff = MIN_PULL_INTERVAL_MS * 2; // Start with 2x minimum interval
        // 100 * 1.5^10 already exceeds the five-second cap. Bounding the
        // exponent also prevents a large counter wrapping to a negative i32
        // exponent and turning sustained pressure into a zero-delay retry.
        let exponent = i32::try_from(rapid_count.min(10)).unwrap_or(10);
        let exponential_backoff =
            (base_backoff as f64 * PULL_BACKOFF_MULTIPLIER.powi(exponent)) as u64;
        exponential_backoff.min(MAX_PULL_BACKOFF_MS)
    }

    fn is_rate_limiting_active(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rate_limiting_active
    }

    /// Paced callers wait without escalating backoff or spending either quota.
    /// Hold both admission locks until the process timestamp and both bounds
    /// have been checked, so a global refusal cannot consume the local interval.
    fn reserve_paced_pull(
        &self,
        global: &Mutex<GlobalPullRateTracker>,
        requested_batch: usize,
        max_bytes: Option<usize>,
        clock: impl FnOnce() -> u64,
    ) -> Result<(usize, u64), Duration> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut global = global
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ns = clock();
        let elapsed_ns = state
            .last_pull_ns
            .map_or(u64::MAX, |last| now_ns.saturating_sub(last));
        let interval_ns = state
            .current_backoff_ms
            .max(MIN_PULL_INTERVAL_MS)
            .saturating_mul(1_000_000);
        if elapsed_ns < interval_ns {
            return Err(Duration::from_nanos(interval_ns - elapsed_ns));
        }

        let reset_backoff = elapsed_ns / 1_000_000 > state.current_backoff_ms.saturating_mul(2);
        let effective_batch = clamp_pull_batch_for_pressure(
            requested_batch,
            state.rate_limiting_active && !reset_backoff,
            global.estimated_memory_usage / (1_024 * 1_024),
        );
        let estimated_batch_memory = pull_memory_estimate(effective_batch, max_bytes);
        global.check_global_pull_request_inner(now_ns, estimated_batch_memory, true)?;

        state.last_pull_ns = Some(now_ns);
        if reset_backoff {
            state.rapid_request_count = 0;
            state.current_backoff_ms = 0;
            state.rate_limiting_active = false;
        }
        Ok((effective_batch, estimated_batch_memory))
    }
}

impl GlobalPullRateTracker {
    fn new() -> Self {
        Self {
            recent_pulls: VecDeque::with_capacity(GLOBAL_PULL_RATE_LIMIT as usize),
            estimated_memory_usage: 0,
        }
    }

    /// Check if a global pull request is allowed and update tracking.
    fn check_global_pull_request(
        &mut self,
        now_ns: u64,
        estimated_batch_memory: u64,
    ) -> Result<(), Duration> {
        self.check_global_pull_request_inner(now_ns, estimated_batch_memory, false)
    }

    fn check_global_pull_request_inner(
        &mut self,
        now_ns: u64,
        estimated_batch_memory: u64,
        paced: bool,
    ) -> Result<(), Duration> {
        // Keep the FIFO ordered even if an injected clock regresses. Production
        // also samples its process clock while holding the global tracker lock.
        let now_ns = self
            .recent_pulls
            .back()
            .map_or(now_ns, |&last| now_ns.max(last));
        // Each timestamp is inserted and removed once. Unlike scanning a
        // zero-filled ring, this counts requests at time zero and does not
        // scan the entire quota for every normal pull.
        while self
            .recent_pulls
            .front()
            .is_some_and(|&at| now_ns.saturating_sub(at) >= 1_000_000_000)
        {
            let _ = self.recent_pulls.pop_front();
        }
        let recent_count = self.recent_pulls.len();

        // Check global rate limit
        if recent_count >= GLOBAL_PULL_RATE_LIMIT as usize {
            if paced {
                let oldest = self.recent_pulls.front().copied().unwrap_or(now_ns);
                return Err(Duration::from_nanos(
                    1_000_000_000 - now_ns.saturating_sub(oldest),
                ));
            }
            warn!(
                "JetStream global pull rate limit exceeded: {} requests/second (limit: {})",
                recent_count, GLOBAL_PULL_RATE_LIMIT
            );
            return Err(Duration::from_millis(100)); // Brief delay for global rate limit
        }

        // Check memory pressure
        let Some(new_memory_usage) = self
            .estimated_memory_usage
            .checked_add(estimated_batch_memory)
        else {
            return Err(Duration::from_millis(500));
        };
        if new_memory_usage > MEMORY_PRESSURE_THRESHOLD_MB * 1_024 * 1_024 {
            if !paced {
                warn!(
                    "JetStream memory pressure detected: {}MB estimated usage (threshold: {}MB)",
                    new_memory_usage / (1_024 * 1_024),
                    MEMORY_PRESSURE_THRESHOLD_MB
                );
            }
            return Err(Duration::from_millis(500)); // Longer delay for memory pressure
        }

        // Update tracking
        self.recent_pulls.push_back(now_ns);
        self.estimated_memory_usage = new_memory_usage;

        Ok(())
    }

    /// Give back a finished pull's estimate. The estimate used to be trimmed
    /// by only half a pull's worth per pull, so it grew without bound and,
    /// after a few thousand pulls, refused every pull in the process.
    fn release(&mut self, estimated_batch_memory: u64) {
        self.estimated_memory_usage = self
            .estimated_memory_usage
            .saturating_sub(estimated_batch_memory);
    }
}

/// The local flow-control bound for a consumer's `max_ack_pending`.
/// JetStream uses -1 for "unlimited" (and 0 for "server default"); clamping
/// those to 1 made each pull keep its first message and drop the rest
/// without a NAK.
fn local_max_ack_pending(server_value: i64) -> usize {
    usize::try_from(server_value)
        .ok()
        .filter(|&limit| limit > 0)
        .unwrap_or(usize::MAX)
}

/// A pull's share of the global memory estimate, released when the pull
/// completes, fails or is dropped.
struct GlobalPullReservation<'a> {
    tracker: &'a Mutex<GlobalPullRateTracker>,
    bytes: u64,
}

impl Drop for GlobalPullReservation<'_> {
    fn drop(&mut self) {
        self.tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release(self.bytes);
    }
}

fn pull_memory_estimate(batch: usize, max_bytes: Option<usize>) -> u64 {
    let per_message_estimate = batch as u64 * 2048;
    max_bytes.map_or(per_message_estimate, |bytes| {
        per_message_estimate.max(bytes as u64)
    })
}

fn redacted_name_fingerprint(value: &str) -> String {
    // Stable FNV-1a fingerprint for deterministic redaction/logging.
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("bytes={},fnv1a64={hash:016x}", value.len())
}

fn validate_pull_batch_size(batch: usize) -> Result<(), JsError> {
    // br-asupersync-w7n2qx: cap the batch argument client-side.
    // Vec::with_capacity(batch) below would otherwise allocate
    // proportional to a caller-controlled value; usize::MAX panics
    // the allocator and even moderate batches like 1_000_000 commit
    // multi-megabyte allocations whose backing memory the server's
    // own max_ack_pending will never let us fill. 1024 matches the
    // typical batch ceiling in the upstream nats.go pull client.
    if batch == 0 {
        return Err(JsError::InvalidConfig(
            "pull batch size must be > 0".to_string(),
        ));
    }
    if batch > MAX_PULL_BATCH {
        return Err(JsError::InvalidConfig(format!(
            "pull batch size {batch} exceeds {MAX_PULL_BATCH}-message cap; \
             issue multiple smaller pulls or raise the cap deliberately"
        )));
    }
    Ok(())
}

/// Enhanced pull batch size validation with dynamic sizing based on system pressure.
/// Returns the validated (and potentially clamped) batch size.
fn validate_and_clamp_pull_batch_size(
    requested_batch: usize,
    consumer: &Consumer,
) -> Result<usize, JsError> {
    // First apply basic validation
    validate_pull_batch_size(requested_batch)?;

    // Check if rate limiting is active - reduce batch size under pressure
    let clamped_batch = if consumer.pull_rate_limiter.is_rate_limiting_active() {
        let reduced_batch = clamp_pull_batch_for_pressure(requested_batch, true, 0);
        warn!(
            stream = %consumer.stream,
            consumer = %consumer.name,
            requested = requested_batch,
            clamped = reduced_batch,
            "JetStream batch size reduced due to rate limiting"
        );
        reduced_batch
    } else {
        // Check global memory pressure
        let global_tracker = GLOBAL_PULL_RATE_TRACKER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current_memory_mb = global_tracker.estimated_memory_usage / (1_024 * 1_024);
        drop(global_tracker);

        if current_memory_mb > MEMORY_PRESSURE_THRESHOLD_MB / 2 {
            let reduced_batch =
                clamp_pull_batch_for_pressure(requested_batch, false, current_memory_mb);

            if reduced_batch < requested_batch {
                warn!(
                    stream = %consumer.stream,
                    consumer = %consumer.name,
                    requested = requested_batch,
                    clamped = reduced_batch,
                    memory_mb = current_memory_mb,
                    "JetStream batch size reduced due to memory pressure"
                );
            }
            reduced_batch
        } else {
            requested_batch
        }
    };

    Ok(clamped_batch)
}

/// Pressure may reduce demand, but it must never increase the caller's maximum.
/// The minimum viable batch is only a floor for requests that already allow it.
fn clamp_pull_batch_for_pressure(
    requested_batch: usize,
    rate_limited: bool,
    current_memory_mb: u64,
) -> usize {
    let minimum = requested_batch.min(MIN_BATCH_SIZE_UNDER_PRESSURE);
    if rate_limited {
        (requested_batch / 2).max(minimum)
    } else if current_memory_mb > MEMORY_PRESSURE_THRESHOLD_MB / 2 {
        let pressure_factor =
            (current_memory_mb as f64 / MEMORY_PRESSURE_THRESHOLD_MB as f64).min(1.0);
        ((requested_batch as f64 * (1.0 - pressure_factor * 0.5)) as usize).max(minimum)
    } else {
        requested_batch
    }
}

/// br-asupersync-dpdmsy: a single `JetStreamContext` publishes through
/// `&mut self`, so the honest per-context default is one outstanding publish
/// request at a time. Anything broader needs an explicit multi-context
/// controller, not wishful thinking inside this type.
const DEFAULT_MAX_IN_FLIGHT_PUBLISHES: usize = 1;
/// br-asupersync-dpdmsy: foundation slice uses an explicit refusal policy
/// rather than queuing hidden waiters.
const DEFAULT_MAX_PUBLISH_WAITERS: usize = 0;
/// br-asupersync-dpdmsy: under emergency pressure, fail closed before opening a
/// new publish request.
const DEFAULT_EMERGENCY_MAX_IN_FLIGHT_PUBLISHES: usize = 0;

/// JetStream-specific errors.
#[derive(Debug)]
pub enum JsError {
    /// Underlying NATS error.
    Nats(NatsError),
    /// JetStream API error response.
    Api {
        /// Error code returned by the JetStream API.
        code: u32,
        /// Human-readable error description.
        description: String,
    },
    /// Stream not found.
    StreamNotFound(String),
    /// Consumer not found.
    ConsumerNotFound {
        /// Stream name where the consumer is expected.
        stream: String,
        /// Consumer name that was not found.
        consumer: String,
    },
    /// Message not acknowledged.
    NotAcked,
    /// Message was already acknowledged, nacked, or terminated.
    AlreadyAcknowledged,
    /// Invalid configuration.
    InvalidConfig(String),
    /// Parse error in API response.
    ParseError(String),
}

impl fmt::Display for JsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nats(e) => write!(f, "JetStream NATS error: {e}"),
            Self::Api { code, description } => {
                write!(f, "JetStream API error {code}: {description}")
            }
            Self::StreamNotFound(name) => write!(f, "JetStream stream not found: {name}"),
            Self::ConsumerNotFound { stream, consumer } => {
                write!(f, "JetStream consumer not found: {stream}/{consumer}")
            }
            Self::NotAcked => write!(f, "JetStream message not acknowledged"),
            Self::AlreadyAcknowledged => {
                write!(
                    f,
                    "JetStream message already acknowledged/nacked/terminated"
                )
            }
            Self::InvalidConfig(msg) => write!(f, "JetStream invalid config: {msg}"),
            Self::ParseError(msg) => write!(f, "JetStream parse error: {msg}"),
        }
    }
}

impl std::error::Error for JsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Nats(e) => Some(e),
            _ => None,
        }
    }
}

impl From<NatsError> for JsError {
    fn from(err: NatsError) -> Self {
        Self::Nats(err)
    }
}

impl JsError {
    /// Whether this error is transient and may succeed on retry.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Nats(e) => e.is_transient(),
            Self::Api { code, .. } => matches!(code, 503 | 408),
            Self::NotAcked => true,
            _ => false,
        }
    }

    /// Whether this error indicates a connection-level failure.
    #[must_use]
    pub fn is_connection_error(&self) -> bool {
        matches!(self, Self::Nats(e) if e.is_connection_error())
    }

    /// Whether this error indicates resource/capacity exhaustion.
    #[must_use]
    pub fn is_capacity_error(&self) -> bool {
        matches!(self, Self::Api { code: 429, .. })
    }

    /// Whether this error is a timeout.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Nats(e) => e.is_timeout(),
            Self::Api { code: 408, .. } | Self::NotAcked => true,
            _ => false,
        }
    }

    /// Whether the operation should be retried.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.is_transient()
    }
}

/// Stream configuration.
#[derive(Debug, Clone)]
pub struct StreamConfig {
    /// Stream name (must be alphanumeric + dash/underscore).
    pub name: String,
    /// Subjects this stream captures.
    pub subjects: Vec<String>,
    /// Retention policy.
    pub retention: RetentionPolicy,
    /// Storage type.
    pub storage: StorageType,
    /// Maximum messages in stream.
    pub max_msgs: Option<i64>,
    /// Maximum bytes in stream.
    pub max_bytes: Option<i64>,
    /// Maximum age of messages.
    pub max_age: Option<Duration>,
    /// Maximum message size.
    pub max_msg_size: Option<i32>,
    /// Discard policy when limits reached.
    pub discard: DiscardPolicy,
    /// Number of replicas (for clustering).
    pub replicas: u32,
    /// Duplicate detection window.
    pub duplicate_window: Option<Duration>,
}

impl StreamConfig {
    /// Create a new stream configuration with the given name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            subjects: Vec::new(),
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            max_msgs: None,
            max_bytes: None,
            max_age: None,
            max_msg_size: None,
            discard: DiscardPolicy::Old,
            replicas: 1,
            duplicate_window: None,
        }
    }

    /// Set subjects for this stream.
    #[must_use]
    pub fn subjects(mut self, subjects: &[&str]) -> Self {
        self.subjects = subjects.iter().map(|s| (*s).to_string()).collect();
        self
    }

    /// Set retention policy.
    #[must_use]
    pub fn retention(mut self, policy: RetentionPolicy) -> Self {
        self.retention = policy;
        self
    }

    /// Set storage type.
    #[must_use]
    pub fn storage(mut self, storage: StorageType) -> Self {
        self.storage = storage;
        self
    }

    /// Set maximum messages.
    #[must_use]
    pub fn max_messages(mut self, max: i64) -> Self {
        self.max_msgs = Some(max);
        self
    }

    /// Set maximum bytes.
    #[must_use]
    pub fn max_bytes(mut self, max: i64) -> Self {
        self.max_bytes = Some(max);
        self
    }

    /// Set maximum message age.
    #[must_use]
    pub fn max_age(mut self, age: Duration) -> Self {
        self.max_age = Some(age);
        self
    }

    /// Set replica count.
    #[must_use]
    pub fn replicas(mut self, count: u32) -> Self {
        self.replicas = count;
        self
    }

    /// Set duplicate detection window.
    #[must_use]
    pub fn duplicate_window(mut self, window: Duration) -> Self {
        self.duplicate_window = Some(window);
        self
    }

    fn validate(&self) -> Result<(), JsError> {
        ConsumerConfig::validate_stream_name(&self.name)?;

        for (index, subject) in self.subjects.iter().enumerate() {
            validate_stream_subject_pattern(subject).map_err(|reason| {
                JsError::InvalidConfig(format!("stream subjects[{index}] {reason}: {subject:?}"))
            })?;
        }

        if let Some(max_msgs) = self.max_msgs
            && max_msgs < 0
        {
            return Err(JsError::InvalidConfig(
                "stream max_msgs must be >= 0 when set".to_string(),
            ));
        }
        if let Some(max_bytes) = self.max_bytes
            && max_bytes < 0
        {
            return Err(JsError::InvalidConfig(
                "stream max_bytes must be >= 0 when set".to_string(),
            ));
        }
        if let Some(max_msg_size) = self.max_msg_size
            && max_msg_size < 0
        {
            return Err(JsError::InvalidConfig(
                "stream max_msg_size must be >= 0 when set".to_string(),
            ));
        }
        if self.replicas == 0 {
            return Err(JsError::InvalidConfig(
                "stream replicas must be >= 1".to_string(),
            ));
        }

        Ok(())
    }

    /// Encode to JSON for API request.
    fn to_json(&self) -> String {
        let mut json = String::from("{");
        write!(&mut json, "\"name\":\"{}\"", json_escape(&self.name)).expect("write to String");

        if !self.subjects.is_empty() {
            json.push_str(",\"subjects\":[");
            for (i, s) in self.subjects.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                write!(&mut json, "\"{}\"", json_escape(s)).expect("write to String");
            }
            json.push(']');
        }

        write!(&mut json, ",\"retention\":\"{}\"", self.retention.as_str())
            .expect("write to String");
        write!(&mut json, ",\"storage\":\"{}\"", self.storage.as_str()).expect("write to String");
        write!(&mut json, ",\"discard\":\"{}\"", self.discard.as_str()).expect("write to String");
        write!(&mut json, ",\"num_replicas\":{}", self.replicas).expect("write to String");

        if let Some(max) = self.max_msgs {
            write!(&mut json, ",\"max_msgs\":{max}").expect("write to String");
        }
        if let Some(max) = self.max_bytes {
            write!(&mut json, ",\"max_bytes\":{max}").expect("write to String");
        }
        if let Some(age) = self.max_age {
            write!(&mut json, ",\"max_age\":{}", age.as_nanos()).expect("write to String");
        }
        if let Some(size) = self.max_msg_size {
            write!(&mut json, ",\"max_msg_size\":{size}").expect("write to String");
        }
        if let Some(window) = self.duplicate_window {
            write!(&mut json, ",\"duplicate_window\":{}", window.as_nanos())
                .expect("write to String");
        }

        json.push('}');
        json
    }

    /// The configuration a server reports for a stream. A negative limit
    /// (the server's "unlimited") and a zero age or window become `None`; an
    /// enum value this crate does not model keeps its default.
    fn from_server_json(name: String, json: &str) -> Self {
        let limit = |key: &str| extract_json_i64_simple(json, key).filter(|value| *value >= 0);
        let nanos = |key: &str| {
            extract_json_u64(json, key)
                .filter(|value| *value > 0)
                .map(Duration::from_nanos)
        };
        Self {
            name,
            subjects: extract_json_string_array(json, "subjects").unwrap_or_default(),
            retention: match extract_json_string_simple(json, "retention").as_deref() {
                Some("interest") => RetentionPolicy::Interest,
                Some("workqueue") => RetentionPolicy::WorkQueue,
                _ => RetentionPolicy::Limits,
            },
            storage: match extract_json_string_simple(json, "storage").as_deref() {
                Some("memory") => StorageType::Memory,
                _ => StorageType::File,
            },
            max_msgs: limit("max_msgs"),
            max_bytes: limit("max_bytes"),
            max_age: nanos("max_age"),
            max_msg_size: limit("max_msg_size").and_then(|value| i32::try_from(value).ok()),
            discard: match extract_json_string_simple(json, "discard").as_deref() {
                Some("new") => DiscardPolicy::New,
                _ => DiscardPolicy::Old,
            },
            replicas: extract_json_u64(json, "num_replicas")
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value > 0)
                .unwrap_or(1),
            duplicate_window: nanos("duplicate_window"),
        }
    }
}

/// Retention policy for streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RetentionPolicy {
    /// Keep messages until limits are reached (default).
    #[default]
    Limits,
    /// Keep messages until acknowledged by all consumers.
    Interest,
    /// Keep messages until acknowledged by any consumer.
    WorkQueue,
}

impl RetentionPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Limits => "limits",
            Self::Interest => "interest",
            Self::WorkQueue => "workqueue",
        }
    }
}

/// Storage type for streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageType {
    /// File-based storage (default, persistent).
    #[default]
    File,
    /// Memory-based storage (faster, not persistent).
    Memory,
}

impl StorageType {
    fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Memory => "memory",
        }
    }
}

/// Discard policy when stream limits are reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiscardPolicy {
    /// Discard old messages (default).
    #[default]
    Old,
    /// Discard new messages.
    New,
}

impl DiscardPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Old => "old",
            Self::New => "new",
        }
    }
}

/// Stream information returned by JetStream API.
#[derive(Debug, Clone)]
pub struct StreamInfo {
    /// Stream configuration.
    pub config: StreamConfig,
    /// Current state.
    pub state: StreamState,
}

/// Current state of a stream.
#[derive(Debug, Clone, Default)]
pub struct StreamState {
    /// Total messages in stream.
    pub messages: u64,
    /// Total bytes in stream.
    pub bytes: u64,
    /// First sequence number.
    pub first_seq: u64,
    /// Last sequence number.
    pub last_seq: u64,
    /// Number of consumers.
    pub consumer_count: u32,
}

/// Consumer configuration.
#[derive(Debug, Clone)]
pub struct ConsumerConfig {
    /// Consumer name (durable consumers).
    pub name: Option<String>,
    /// Durable name (deprecated, use name).
    pub durable_name: Option<String>,
    /// Push-consumer delivery subject.
    pub deliver_subject: Option<String>,
    /// Delivery policy.
    pub deliver_policy: DeliverPolicy,
    /// Ack policy.
    pub ack_policy: AckPolicy,
    /// Ack wait timeout.
    pub ack_wait: Duration,
    /// Max deliveries before giving up.
    pub max_deliver: i64,
    /// Filter subject.
    pub filter_subject: Option<String>,
    /// Push-consumer delivery throttle in bits per second.
    pub rate_limit_bps: Option<u64>,
    /// Max ack pending.
    pub max_ack_pending: i64,
}

impl ConsumerConfig {
    /// Create a new consumer configuration.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            durable_name: None,
            deliver_subject: None,
            deliver_policy: DeliverPolicy::All,
            ack_policy: AckPolicy::Explicit,
            ack_wait: Duration::from_secs(30),
            max_deliver: -1,
            filter_subject: None,
            rate_limit_bps: None,
            max_ack_pending: 1000,
        }
    }

    /// Create an ephemeral consumer (no name).
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            name: None,
            durable_name: None,
            deliver_subject: None,
            deliver_policy: DeliverPolicy::All,
            ack_policy: AckPolicy::Explicit,
            ack_wait: Duration::from_secs(30),
            max_deliver: -1,
            filter_subject: None,
            rate_limit_bps: None,
            max_ack_pending: 1000,
        }
    }

    /// Set push-consumer delivery subject.
    #[must_use]
    pub fn deliver_subject(mut self, subject: impl Into<String>) -> Self {
        self.deliver_subject = Some(subject.into());
        self
    }

    /// Set delivery policy.
    #[must_use]
    pub fn deliver_policy(mut self, policy: DeliverPolicy) -> Self {
        self.deliver_policy = policy;
        self
    }

    /// Set ack policy.
    #[must_use]
    pub fn ack_policy(mut self, policy: AckPolicy) -> Self {
        self.ack_policy = policy;
        self
    }

    /// Set ack wait timeout.
    #[must_use]
    pub fn ack_wait(mut self, wait: Duration) -> Self {
        self.ack_wait = wait;
        self
    }

    /// Set max deliveries.
    #[must_use]
    pub fn max_deliver(mut self, max: i64) -> Self {
        self.max_deliver = max;
        self
    }

    /// Set filter subject.
    #[must_use]
    pub fn filter_subject(mut self, subject: impl Into<String>) -> Self {
        self.filter_subject = Some(subject.into());
        self
    }

    /// Set push-consumer delivery throttle in bits per second.
    #[must_use]
    pub fn rate_limit_bps(mut self, bits_per_second: u64) -> Self {
        self.rate_limit_bps = Some(bits_per_second);
        self
    }

    /// Set maximum unacknowledged messages the server should allow.
    #[must_use]
    pub fn max_ack_pending(mut self, max_ack_pending: i64) -> Self {
        self.max_ack_pending = max_ack_pending;
        self
    }

    fn validate(&mut self) -> Result<(), JsError> {
        self.normalize_identity()?;
        if let Some(deliver_subject) = self.deliver_subject.as_deref() {
            validate_nats_publish_subject(deliver_subject, "deliver_subject")
                .map_err(|err| JsError::InvalidConfig(err.to_string()))?;
        }
        if let Some(filter_subject) = self.filter_subject.as_deref() {
            validate_nats_subscription_pattern(filter_subject, "filter_subject")
                .map_err(|err| JsError::InvalidConfig(err.to_string()))?;
        }
        if self.rate_limit_bps.is_some() && self.deliver_subject.is_none() {
            return Err(JsError::InvalidConfig(
                "consumer rate_limit_bps requires deliver_subject for push consumers".to_string(),
            ));
        }
        Ok(())
    }

    /// Canonicalize the deprecated durable alias into one validated consumer identity.
    fn normalize_identity(&mut self) -> Result<(), JsError> {
        let name = Self::validate_consumer_name("name", self.name.as_deref())?;
        let durable_name =
            Self::validate_consumer_name("durable_name", self.durable_name.as_deref())?;

        let canonical_name = match (name, durable_name) {
            (Some(name), Some(durable_name)) if name != durable_name => {
                return Err(JsError::InvalidConfig(format!(
                    "consumer name mismatch: name '{name}' != durable_name '{durable_name}'"
                )));
            }
            (Some(name), _) => Some(name.to_string()),
            (None, Some(durable_name)) => Some(durable_name.to_string()),
            (None, None) => None,
        };

        self.name = canonical_name;
        self.durable_name = None;
        Ok(())
    }

    fn validate_consumer_name<'a>(
        field: &str,
        value: Option<&'a str>,
    ) -> Result<Option<&'a str>, JsError> {
        let Some(value) = value else {
            return Ok(None);
        };

        if value.is_empty() {
            return Err(JsError::InvalidConfig(format!(
                "consumer {field} must be non-empty when set"
            )));
        }

        // JetStream spec requirement: durable consumer names must be 1-128 characters
        let char_count = value.chars().count();
        if char_count > MAX_CONSUMER_NAME_CHARS {
            return Err(JsError::InvalidConfig(format!(
                "consumer {field} exceeds JetStream spec limit of {MAX_CONSUMER_NAME_CHARS} characters (got {char_count})"
            )));
        }

        // br-asupersync-w7n2qx: bound consumer-name length client-side.
        // The NATS server enforces its own cap (256 bytes per the
        // upstream nats-server defaults) but a buggy caller passing a
        // megabyte-long name would otherwise smuggle that string into
        // the JSON request body and the format!()-built subject before
        // the wire ever sees a server. A client-side cap turns that
        // into a typed configuration error at the call site.
        if value.len() > MAX_NAME_BYTES {
            return Err(JsError::InvalidConfig(format!(
                "consumer {field} exceeds {MAX_NAME_BYTES}-byte cap (got {} bytes)",
                value.len(),
            )));
        }

        // JetStream spec requirement: only valid UTF-8 alphanumeric + hyphen/underscore
        // Stricter validation per JetStream specification - only allow ASCII letters,
        // digits, hyphens, and underscores
        if value
            .chars()
            .any(|ch| !matches!(ch, 'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_'))
        {
            let fingerprint = redacted_name_fingerprint(value);
            return Err(JsError::InvalidConfig(format!(
                "consumer {field} must contain only ASCII letters, digits, '-' or '_' per JetStream spec (fingerprint {fingerprint}, {char_count} chars)"
            )));
        }

        Ok(Some(value))
    }

    /// br-asupersync-w7n2qx: validate a stream name with the same
    /// length + character-set rules that already apply to consumer
    /// names. Stream names flow through both the JSON request body
    /// (`json_escape`'d, so JSON-injection-safe) AND the NATS
    /// subject `format!("{}.STREAM.CREATE.{}", prefix, name)` — the
    /// subject path has no upstream escape, so a name containing
    /// `.`, `*`, `>` lands as a wildcard-bearing subject that the
    /// underlying NATS layer rejects with a confusing protocol
    /// error several layers down. Validating at the JetStream API
    /// boundary surfaces the typed `JsError::InvalidConfig` at the
    /// natural callsite and matches `ConsumerConfig::validate_consumer_name`.
    pub(crate) fn validate_stream_name(name: &str) -> Result<(), JsError> {
        if name.is_empty() {
            return Err(JsError::InvalidConfig(
                "stream name must be non-empty".to_string(),
            ));
        }
        if name.len() > MAX_NAME_BYTES {
            return Err(JsError::InvalidConfig(format!(
                "stream name exceeds {MAX_NAME_BYTES}-byte cap (got {} bytes)",
                name.len(),
            )));
        }
        if name
            .chars()
            .any(|ch| !matches!(ch, 'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_'))
        {
            let fingerprint = redacted_name_fingerprint(name);
            return Err(JsError::InvalidConfig(format!(
                "stream name must contain only ASCII letters, digits, '-' or '_' (fingerprint {fingerprint})"
            )));
        }
        Ok(())
    }

    /// Encode to JSON for API request.
    fn to_json(&self) -> String {
        let mut json = String::from("{");
        let mut parts = Vec::new();

        if let Some(ref name) = self.name {
            parts.push(format!("\"name\":\"{}\"", json_escape(name)));
        }
        // The server makes a consumer durable only when durable_name is set;
        // with name alone it is a named ephemeral consumer, deleted after its
        // inactivity threshold (5 s by default). A named consumer here is
        // documented as durable, so it carries durable_name too.
        if let Some(durable) = self.durable_name.as_ref().or(self.name.as_ref()) {
            parts.push(format!("\"durable_name\":\"{}\"", json_escape(durable)));
        }
        if let Some(ref deliver_subject) = self.deliver_subject {
            parts.push(format!(
                "\"deliver_subject\":\"{}\"",
                json_escape(deliver_subject)
            ));
        }
        parts.push(format!(
            "\"deliver_policy\":\"{}\"",
            self.deliver_policy.as_str()
        ));
        match self.deliver_policy {
            DeliverPolicy::ByStartSequence(seq) => {
                parts.push(format!("\"opt_start_seq\":{seq}"));
            }
            DeliverPolicy::ByStartTime(start_time) => {
                parts.push(format!(
                    "\"opt_start_time\":\"{}\"",
                    json_escape(&format_system_time_rfc3339(start_time))
                ));
            }
            DeliverPolicy::All
            | DeliverPolicy::New
            | DeliverPolicy::Last
            | DeliverPolicy::LastPerSubject => {}
        }
        parts.push(format!("\"ack_policy\":\"{}\"", self.ack_policy.as_str()));
        parts.push(format!("\"ack_wait\":{}", self.ack_wait.as_nanos()));
        parts.push(format!("\"max_deliver\":{}", self.max_deliver));
        if let Some(rate_limit_bps) = self.rate_limit_bps {
            parts.push(format!("\"rate_limit_bps\":{rate_limit_bps}"));
        }
        parts.push(format!("\"max_ack_pending\":{}", self.max_ack_pending));
        if let Some(ref filter) = self.filter_subject {
            parts.push(format!("\"filter_subject\":\"{}\"", json_escape(filter)));
        }

        json.push_str(&parts.join(","));
        json.push('}');
        json
    }
}

/// Delivery policy for consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeliverPolicy {
    /// Deliver all messages (default).
    #[default]
    All,
    /// Deliver only new messages.
    New,
    /// Deliver from a specific sequence.
    ByStartSequence(u64),
    /// Deliver from the first message on or after the given RFC3339 wall-clock time.
    ByStartTime(SystemTime),
    /// Deliver from last received.
    Last,
    /// Deliver from last per subject.
    LastPerSubject,
}

impl DeliverPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::New => "new",
            Self::ByStartSequence(_) => "by_start_sequence",
            Self::ByStartTime(_) => "by_start_time",
            Self::Last => "last",
            Self::LastPerSubject => "last_per_subject",
        }
    }
}

/// Ack policy for consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AckPolicy {
    /// Require explicit ack (default).
    #[default]
    Explicit,
    /// No ack required.
    None,
    /// Ack all messages up to this one.
    All,
}

impl AckPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::None => "none",
            Self::All => "all",
        }
    }
}

/// Conditions and deduplication identity for one JetStream publish.
///
/// The broker applies the supplied expectations to a new publication. Stream,
/// last-sequence and last-message-ID expectations require NATS 2.2 or later;
/// a last-subject-sequence expectation requires NATS 2.3.1 or later. These
/// requirements apply to every server reachable through reconnection.
///
/// Expectations may be combined. Sequence zero is an explicit condition, not
/// an omitted option. No client-side read/check/write race or retry is used.
///
/// A deduplication ID must identify the same immutable publication intent,
/// including its payload and conditions. A duplicate acknowledgement refers
/// to an earlier publication; it does not certify a new write or that every
/// expectation was evaluated again. Deduplication lasts only for the stream's
/// configured duplicate window.
/// A conditional retry may conflict even when the earlier write committed,
/// so callers must not assume it will return a duplicate acknowledgement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishOptions {
    message_id: Option<String>,
    expected_stream: Option<String>,
    expected_last_sequence: Option<u64>,
    expected_last_subject_sequence: Option<u64>,
    expected_last_message_id: Option<String>,
}

impl PublishOptions {
    /// Publish without conditions or a deduplication ID.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            message_id: None,
            expected_stream: None,
            expected_last_sequence: None,
            expected_last_subject_sequence: None,
            expected_last_message_id: None,
        }
    }

    /// Set the broker's `Nats-Msg-Id` deduplication identity.
    ///
    /// IDs must be nonempty, have no ASCII control characters, and have no
    /// surrounding whitespace. Validation occurs before publication.
    #[must_use]
    pub fn message_id(mut self, message_id: impl Into<String>) -> Self {
        self.message_id = Some(message_id.into());
        self
    }

    /// Require the destination stream to have this name.
    #[must_use]
    pub fn expected_stream(mut self, stream: impl Into<String>) -> Self {
        self.expected_stream = Some(stream.into());
        self
    }

    /// Require the stream's last sequence to equal `sequence`.
    ///
    /// Zero requires a stream with no previously assigned message sequence.
    #[must_use]
    pub const fn expected_last_sequence(mut self, sequence: u64) -> Self {
        self.expected_last_sequence = Some(sequence);
        self
    }

    /// Require the last sequence for the publication's subject to equal `sequence`.
    ///
    /// Zero requires no stored message for that subject. This condition requires
    /// NATS 2.3.1 or later, including after reconnection.
    #[must_use]
    pub const fn expected_last_subject_sequence(mut self, sequence: u64) -> Self {
        self.expected_last_subject_sequence = Some(sequence);
        self
    }

    /// Require the stream's last message ID to equal this value.
    ///
    /// The same validation as [`Self::message_id`] applies. An empty string is
    /// rejected because the broker treats an empty header as no condition.
    #[must_use]
    pub fn expected_last_message_id(mut self, message_id: impl Into<String>) -> Self {
        self.expected_last_message_id = Some(message_id.into());
        self
    }

    fn validate(&self) -> Result<(), JsError> {
        if let Some(stream) = &self.expected_stream {
            ConsumerConfig::validate_stream_name(stream)?;
        }
        for (field, value) in [
            ("message_id", self.message_id.as_deref()),
            (
                "expected_last_message_id",
                self.expected_last_message_id.as_deref(),
            ),
        ] {
            if let Some(value) = value
                && (value.is_empty()
                    || value.bytes().any(|byte| byte.is_ascii_control())
                    || value.trim() != value)
            {
                return Err(JsError::InvalidConfig(format!(
                    "publish {field} must be nonempty and contain no ASCII control characters or surrounding whitespace"
                )));
            }
        }
        Ok(())
    }
}

/// Publish acknowledgement from JetStream.
#[derive(Debug, Clone)]
pub struct PubAck {
    /// Stream the message was stored in.
    pub stream: String,
    /// Sequence number in the stream.
    pub seq: u64,
    /// Whether this was a duplicate.
    pub duplicate: bool,
}

/// A message from JetStream with ack capabilities.
pub struct JsMessage {
    /// Original NATS message.
    pub subject: String,
    /// Message payload.
    pub payload: Vec<u8>,
    /// Stream sequence number.
    pub sequence: u64,
    /// Delivery count.
    pub delivered: u32,
    /// Reply subject for ack.
    reply_subject: String,
    /// Terminal ack state for ack/nack/term transitions.
    ack_state: AtomicU8,
    /// Shared pending ack counter for flow control.
    pending_acks: Option<Arc<AtomicUsize>>,
}

impl fmt::Debug for JsMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsMessage")
            .field("subject", &self.subject)
            .field("sequence", &self.sequence)
            .field("delivered", &self.delivered)
            .field("payload_len", &self.payload.len())
            .field("reply_subject", &self.reply_subject)
            .field("acked", &self.is_acked())
            .finish()
    }
}

impl JsMessage {
    /// Check if the message has been acknowledged.
    ///
    /// This includes an acknowledgment currently in flight. Use
    /// [`Self::is_ack_confirmed`] to check for a successful broker reply.
    pub fn is_acked(&self) -> bool {
        self.ack_state.load(Ordering::Acquire) != ACK_STATE_PENDING
    }

    /// Check whether the broker confirmed this message's positive acknowledgment.
    ///
    /// Only a successful [`Self::ack_confirmed`] sets this flag. A plain
    /// [`Self::ack`] sends the acknowledgment without waiting for confirmation.
    pub fn is_ack_confirmed(&self) -> bool {
        self.ack_state.load(Ordering::Acquire) == ACK_STATE_ACK_CONFIRMED
    }
}

impl Drop for JsMessage {
    fn drop(&mut self) {
        if self.ack_state.load(Ordering::Acquire) == ACK_STATE_PENDING {
            warn!(
                subject = %self.subject,
                sequence = self.sequence,
                "JetStream message dropped without ack/nack - will be redelivered"
            );
            // Decrement pending ack count for flow control
            if let Some(ref pending) = self.pending_acks {
                decrement_pending_counter(pending);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JetStreamPublishBackpressurePolicy {
    max_in_flight_publishes: usize,
    max_waiters: usize,
    emergency_max_in_flight_publishes: usize,
}

impl Default for JetStreamPublishBackpressurePolicy {
    fn default() -> Self {
        Self {
            max_in_flight_publishes: DEFAULT_MAX_IN_FLIGHT_PUBLISHES,
            max_waiters: DEFAULT_MAX_PUBLISH_WAITERS,
            emergency_max_in_flight_publishes: DEFAULT_EMERGENCY_MAX_IN_FLIGHT_PUBLISHES,
        }
    }
}

#[derive(Debug)]
struct JetStreamPublishBackpressureGate {
    policy: JetStreamPublishBackpressurePolicy,
    in_flight_publishes: AtomicUsize,
    refused_publishes: AtomicUsize,
}

impl JetStreamPublishBackpressureGate {
    fn new(policy: JetStreamPublishBackpressurePolicy) -> Self {
        Self {
            policy,
            in_flight_publishes: AtomicUsize::new(0),
            refused_publishes: AtomicUsize::new(0),
        }
    }

    fn pressure_level_label(cx: &Cx) -> &'static str {
        cx.pressure()
            .map_or("detached", crate::types::SystemPressure::level_label)
    }

    fn effective_max_in_flight_publishes(&self, cx: &Cx) -> usize {
        if cx
            .pressure()
            .is_some_and(|pressure| pressure.degradation_level() >= 4)
        {
            self.policy
                .emergency_max_in_flight_publishes
                .min(self.policy.max_in_flight_publishes)
        } else {
            self.policy.max_in_flight_publishes
        }
    }

    fn refuse(&self, cx: &Cx, subject: &str, current: usize, limit: usize) -> JsError {
        self.refused_publishes.fetch_add(1, Ordering::Relaxed);
        JsError::Api {
            code: 429,
            description: format!(
                "local publish backpressure: subject={subject} in_flight={current} limit={limit} \
                 max_waiters={} pressure={}",
                self.policy.max_waiters,
                Self::pressure_level_label(cx),
            ),
        }
    }

    fn begin_publish<'a>(
        &'a self,
        cx: &Cx,
        subject: &str,
    ) -> Result<JetStreamPublishPermit<'a>, JsError> {
        let limit = self.effective_max_in_flight_publishes(cx);
        let mut current = self.in_flight_publishes.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return Err(self.refuse(cx, subject, current, limit));
            }
            match self.in_flight_publishes.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(JetStreamPublishPermit { gate: self });
                }
                Err(observed) => {
                    current = observed;
                }
            }
        }
    }
}

struct JetStreamPublishPermit<'a> {
    gate: &'a JetStreamPublishBackpressureGate,
}

impl Drop for JetStreamPublishPermit<'_> {
    fn drop(&mut self) {
        self.gate
            .in_flight_publishes
            .fetch_sub(1, Ordering::Release);
    }
}

fn decrement_pending_counter(counter: &AtomicUsize) {
    let mut current = counter.load(Ordering::Relaxed);
    while current > 0 {
        match counter.compare_exchange_weak(
            current,
            current - 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

/// JetStream context for stream and consumer operations.
pub struct JetStreamContext {
    client: NatsClient,
    prefix: String,
    publish_backpressure: JetStreamPublishBackpressureGate,
}

impl fmt::Debug for JetStreamContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JetStreamContext")
            .field("prefix", &self.prefix)
            .field(
                "publish_backpressure_policy",
                &self.publish_backpressure.policy,
            )
            .finish_non_exhaustive()
    }
}

impl JetStreamContext {
    /// Create a new JetStream context from a NATS client.
    pub fn new(client: NatsClient) -> Self {
        Self {
            client,
            prefix: "$JS.API".to_string(),
            publish_backpressure: JetStreamPublishBackpressureGate::new(Default::default()),
        }
    }

    /// Create with a custom API prefix (for account isolation).
    pub fn with_prefix(client: NatsClient, prefix: impl Into<String>) -> Self {
        Self {
            client,
            prefix: prefix.into(),
            publish_backpressure: JetStreamPublishBackpressureGate::new(Default::default()),
        }
    }

    /// Create a stream.
    ///
    /// The server returns the existing stream when one with this name has an
    /// identical configuration, and refuses a different one; change an existing
    /// stream with [`Self::update_stream`]. The returned [`StreamInfo`] holds
    /// the configuration the server applied, including its defaults.
    pub async fn create_stream(
        &mut self,
        cx: &Cx,
        config: StreamConfig,
    ) -> Result<StreamInfo, JsError> {
        self.stream_config_request(cx, "CREATE", config).await
    }

    /// Update an existing stream's configuration.
    ///
    /// The server refuses an unknown stream ([`JsError::StreamNotFound`]) and
    /// changes it cannot apply in place, such as the storage type. The returned
    /// [`StreamInfo`] holds the configuration the server applied.
    pub async fn update_stream(
        &mut self,
        cx: &Cx,
        config: StreamConfig,
    ) -> Result<StreamInfo, JsError> {
        self.stream_config_request(cx, "UPDATE", config).await
    }

    async fn stream_config_request(
        &mut self,
        cx: &Cx,
        operation: &str,
        config: StreamConfig,
    ) -> Result<StreamInfo, JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;
        config.validate()?;

        let subject = format!("{}.STREAM.{operation}.{}", self.prefix, config.name);
        let payload = config.to_json();

        let response = self
            .client
            .request(cx, &subject, payload.as_bytes())
            .await?;

        Self::parse_stream_info(&response.payload)
    }

    /// Get information about a stream.
    pub async fn get_stream(&mut self, cx: &Cx, name: &str) -> Result<StreamInfo, JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        ConsumerConfig::validate_stream_name(name)?;
        let subject = format!("{}.STREAM.INFO.{}", self.prefix, name);
        let response = self.client.request(cx, &subject, b"").await?;

        Self::parse_stream_info(&response.payload)
    }

    /// Delete a stream.
    pub async fn delete_stream(&mut self, cx: &Cx, name: &str) -> Result<(), JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        ConsumerConfig::validate_stream_name(name)?;
        let subject = format!("{}.STREAM.DELETE.{}", self.prefix, name);
        let response = self.client.request(cx, &subject, b"").await?;

        // Check for error in response
        let response_str = String::from_utf8_lossy(&response.payload);
        if has_json_api_error(&response_str) {
            return Err(Self::parse_api_error(&response_str));
        }

        Ok(())
    }

    /// Publish a message to a stream with acknowledgement.
    pub async fn publish(
        &mut self,
        cx: &Cx,
        subject: &str,
        payload: &[u8],
    ) -> Result<PubAck, JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        let _permit = self.publish_backpressure.begin_publish(cx, subject)?;
        // JetStream publishes go to regular subjects, ack comes via reply
        let response = self.client.request(cx, subject, payload).await?;
        Self::parse_pub_ack(&response.payload)
    }

    /// Publish with a message ID for server-side deduplication.
    ///
    /// JetStream uses the `Nats-Msg-Id` header to detect duplicate publishes
    /// within the stream's `duplicate_window`. Two publishes with the same
    /// `msg_id` to the same stream within that window are coalesced — the
    /// second response carries the original sequence number and a flag
    /// indicating it was a duplicate. This is the runtime's path to
    /// dedup / exactly-once-style delivery on top of JetStream's underlying
    /// at-least-once contract (br-asupersync-byc2d1).
    ///
    /// Requires the connected NATS server to advertise `headers:true` in
    /// its INFO frame (NATS 2.2+); older brokers cause an immediate
    /// `Protocol` error rather than a silent duplicate.
    pub async fn publish_with_id(
        &mut self,
        cx: &Cx,
        subject: &str,
        msg_id: &str,
        payload: &[u8],
    ) -> Result<PubAck, JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        if msg_id.is_empty() {
            return Err(JsError::InvalidConfig(
                "publish_with_id: msg_id must be non-empty".to_string(),
            ));
        }

        let _permit = self.publish_backpressure.begin_publish(cx, subject)?;
        let headers: [(&str, &[u8]); 1] = [("Nats-Msg-Id", msg_id.as_bytes())];
        let response = self
            .client
            .request_with_headers(cx, subject, &headers, payload)
            .await?;
        Self::parse_pub_ack(&response.payload)
    }

    /// Publish with broker-enforced expectations and an optional deduplication ID.
    ///
    /// An empty [`PublishOptions`] uses the ordinary PUB request path. Otherwise
    /// the exact configured conditions are sent as NATS headers; a server that
    /// does not advertise header support refuses before HPUB. See
    /// [`PublishOptions`] for the server versions each condition requires.
    ///
    /// The existing request timeout, cancellation, publish backpressure and
    /// reply-subscription cleanup apply. Broker refusal is returned as
    /// [`JsError::Api`]; this method never retries a refused or ambiguous publish.
    /// A timeout or cancellation after sending does not roll back a broker write.
    /// Inspect [`PubAck::duplicate`] when using a deduplication ID.
    ///
    /// # Errors
    ///
    /// Returns [`JsError::InvalidConfig`] for malformed conditions before
    /// publication, or the existing transport, admission and PubAck errors.
    pub async fn publish_with_options(
        &mut self,
        cx: &Cx,
        subject: &str,
        payload: &[u8],
        options: PublishOptions,
    ) -> Result<PubAck, JsError> {
        push_checkpoint(cx)?;
        options.validate()?;

        let sequence = options.expected_last_sequence.map(|value| value.to_string());
        let subject_sequence = options
            .expected_last_subject_sequence
            .map(|value| value.to_string());
        let mut headers: Vec<(&str, &[u8])> = Vec::with_capacity(5);
        for (name, value) in [
            ("Nats-Msg-Id", options.message_id.as_deref()),
            ("Nats-Expected-Stream", options.expected_stream.as_deref()),
            ("Nats-Expected-Last-Sequence", sequence.as_deref()),
            (
                "Nats-Expected-Last-Subject-Sequence",
                subject_sequence.as_deref(),
            ),
            (
                "Nats-Expected-Last-Msg-Id",
                options.expected_last_message_id.as_deref(),
            ),
        ] {
            if let Some(value) = value {
                headers.push((name, value.as_bytes()));
            }
        }

        let _permit = self.publish_backpressure.begin_publish(cx, subject)?;
        let response = if headers.is_empty() {
            self.client.request(cx, subject, payload).await?
        } else {
            self.client
                .request_with_headers(cx, subject, &headers, payload)
                .await?
        };
        let ack = Self::parse_pub_ack(&response.payload)?;
        if options
            .expected_stream
            .as_deref()
            .is_some_and(|expected| expected != ack.stream)
        {
            return Err(JsError::ParseError(
                "PubAck stream does not match the expected stream".to_string(),
            ));
        }
        Ok(ack)
    }

    /// Create a consumer on a stream.
    pub async fn create_consumer(
        &mut self,
        cx: &Cx,
        stream: &str,
        mut config: ConsumerConfig,
    ) -> Result<Consumer, JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        ConsumerConfig::validate_stream_name(stream)?;
        config.validate()?;
        let consumer_name = config.name.clone().unwrap_or_default();
        let subject = if consumer_name.is_empty() {
            format!("{}.CONSUMER.CREATE.{}", self.prefix, stream)
        } else {
            format!(
                "{}.CONSUMER.CREATE.{}.{}",
                self.prefix, stream, consumer_name
            )
        };

        let payload = format!(
            "{{\"stream_name\":\"{}\",\"config\":{}}}",
            json_escape(stream),
            config.to_json()
        );
        let response = self
            .client
            .request(cx, &subject, payload.as_bytes())
            .await?;

        let response_str = String::from_utf8_lossy(&response.payload);
        if has_json_api_error(&response_str) {
            return Err(Self::parse_api_error(&response_str));
        }

        // Extract consumer name from response
        let name = extract_json_string_simple(&response_str, "name")
            .unwrap_or_else(|| consumer_name.clone());

        Ok(Consumer {
            stream: stream.to_string(),
            name,
            prefix: self.prefix.clone(),
            pending_acks: Arc::new(AtomicUsize::new(0)),
            max_ack_pending: local_max_ack_pending(config.max_ack_pending),
            pull_delivery_reserved: Mutex::new(0),
            pull_rate_limiter: PullRateLimiter::new(),
        })
    }

    /// Create a push consumer and transfer this context to its delivery owner.
    ///
    /// This consumes the context, including on validation, setup failure, or
    /// cancellation: dropping the setup future closes its client. One
    /// [`PushConsumer`] owns this context/connection. Call [`PushConsumer::close`]
    /// to unsubscribe and recover it.
    ///
    /// Delivery is subscribed before the CREATE request, so initial messages
    /// cannot outrun local interest. A missing `deliver_subject` gets a fresh
    /// inbox. An explicit subject must be dedicated to this consumer.
    /// Explicit acknowledgements and a positive, bounded `max_ack_pending`
    /// are required. The request uses the server's `create` action; bind a
    /// retained durable with [`Self::into_bound_push_consumer`] instead.
    ///
    /// Neither setup cleanup nor owner shutdown sends a consumer DELETE.
    /// A create accepted by the server before a cancelled response can leave
    /// a durable behind; recover it by name. Ephemerals follow server policy.
    pub async fn into_push_consumer(
        self,
        cx: &Cx,
        stream: &str,
        config: ConsumerConfig,
    ) -> Result<PushConsumer, JsError> {
        self.into_push_consumer_with_options(cx, stream, config, PushConsumerOptions::default())
            .await
    }

    /// Create an owned push consumer with explicit buffering and heartbeat.
    ///
    /// Has the consuming lifecycle of [`Self::into_push_consumer`]. The server's
    /// response must confirm push delivery, explicit acknowledgements, finite
    /// pending credit, and the requested flow-control/heartbeat settings.
    pub async fn into_push_consumer_with_options(
        mut self,
        cx: &Cx,
        stream: &str,
        mut config: ConsumerConfig,
        options: PushConsumerOptions,
    ) -> Result<PushConsumer, JsError> {
        push_checkpoint(cx)?;
        ConsumerConfig::validate_stream_name(stream)?;
        options.validate()?;
        if config.deliver_subject.is_none() {
            config.deliver_subject = Some(format!("_INBOX.{}", random_id(cx)));
        }
        config.validate()?;
        if config.ack_policy != AckPolicy::Explicit {
            return Err(JsError::InvalidConfig(
                "owned push consumers require explicit acknowledgement".to_string(),
            ));
        }
        options.pending_limit(config.max_ack_pending)?;
        let deliver_subject = config
            .deliver_subject
            .as_deref()
            .expect("push delivery subject initialized");
        let subscription = self
            .client
            .subscribe_with_capacity(cx, deliver_subject, options.subscription_capacity())
            .await?;

        let subject = match config.name.as_deref() {
            Some(name) => format!("{}.CONSUMER.CREATE.{stream}.{name}", self.prefix),
            None => format!("{}.CONSUMER.CREATE.{stream}", self.prefix),
        };
        let mut config_json = config.to_json();
        let _ = config_json.pop();
        write!(
            &mut config_json,
            ",\"flow_control\":true,\"idle_heartbeat\":{}}}",
            options.idle_heartbeat.as_nanos()
        )
        .expect("write to String");
        let payload = format!(
            "{{\"stream_name\":\"{}\",\"config\":{config_json},\"action\":\"create\"}}",
            json_escape(stream)
        );
        let response = self.client.request(cx, &subject, payload.as_bytes()).await?;
        let info = PushConsumerInfo::parse(
            &response.payload,
            stream,
            config.name.as_deref(),
            &options,
        )?;
        if info.deliver_subject != deliver_subject
            || !info.flow_control
            || u128::from(info.idle_heartbeat) != options.idle_heartbeat.as_nanos()
        {
            return Err(JsError::InvalidConfig(
                "server did not confirm requested push delivery and flow control".to_string(),
            ));
        }
        let consumer = info.into_consumer(stream, self.prefix.clone());
        Ok(PushConsumer {
            context: self,
            subscription,
            consumer,
            pending_flow_control: None,
        })
    }

    /// Bind an existing, unbound, non-queue push consumer without changing it.
    ///
    /// The broker's delivery subject, explicit ack policy, and finite pending
    /// limit are validated before subscribing. A reported active push binding
    /// is refused. This check is not an atomic broker lease: callers must
    /// arrange exclusive use of the consumer and its delivery subject.
    ///
    /// This consumes and closes the client on failure or cancellation, just as
    /// [`Self::into_push_consumer`] does. Closing the resulting owner only
    /// unsubscribes; the existing consumer is never changed or deleted.
    pub async fn into_bound_push_consumer(
        self,
        cx: &Cx,
        stream: &str,
        consumer: &str,
    ) -> Result<PushConsumer, JsError> {
        self.into_bound_push_consumer_with_options(
            cx,
            stream,
            consumer,
            PushConsumerOptions::default(),
        )
        .await
    }

    /// Bind an existing push consumer with an explicit local buffer bound.
    ///
    /// The heartbeat option is not applied to the existing broker consumer.
    pub async fn into_bound_push_consumer_with_options(
        mut self,
        cx: &Cx,
        stream: &str,
        consumer: &str,
        options: PushConsumerOptions,
    ) -> Result<PushConsumer, JsError> {
        push_checkpoint(cx)?;
        ConsumerConfig::validate_stream_name(stream)?;
        ConsumerConfig::validate_consumer_name("name", Some(consumer))?;
        options.validate()?;
        let subject = format!("{}.CONSUMER.INFO.{stream}.{consumer}", self.prefix);
        let response = self.client.request(cx, &subject, b"").await?;
        let info = PushConsumerInfo::parse(&response.payload, stream, Some(consumer), &options)?;
        let json = std::str::from_utf8(&response.payload)
            .map_err(|_| JsError::ParseError("non-UTF-8 push consumer info".to_string()))?;
        if push_json_bool(json, "push_bound")?.unwrap_or(false) {
            return Err(JsError::InvalidConfig(
                "push consumer already has a delivery subscription".to_string(),
            ));
        }
        let subscription = self
            .client
            .subscribe_with_capacity(cx, &info.deliver_subject, options.subscription_capacity())
            .await?;
        let consumer = info.into_consumer(stream, self.prefix.clone());
        Ok(PushConsumer {
            context: self,
            subscription,
            consumer,
            pending_flow_control: None,
        })
    }

    /// Get an existing consumer.
    pub async fn get_consumer(
        &mut self,
        cx: &Cx,
        stream: &str,
        consumer: &str,
    ) -> Result<Consumer, JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        let subject = format!("{}.CONSUMER.INFO.{}.{}", self.prefix, stream, consumer);
        let response = self.client.request(cx, &subject, b"").await?;

        let response_str = String::from_utf8_lossy(&response.payload);
        if has_json_api_error(&response_str) {
            return Err(Self::parse_api_error(&response_str));
        }

        // Extract max_ack_pending from consumer info response, fallback to default
        let max_ack_pending = local_max_ack_pending(
            extract_json_i64_simple(&response_str, "max_ack_pending").unwrap_or(1000),
        );

        Ok(Consumer {
            stream: stream.to_string(),
            name: consumer.to_string(),
            prefix: self.prefix.clone(),
            pending_acks: Arc::new(AtomicUsize::new(0)),
            max_ack_pending,
            pull_delivery_reserved: Mutex::new(0),
            pull_rate_limiter: PullRateLimiter::new(),
        })
    }

    /// Delete a consumer.
    pub async fn delete_consumer(
        &mut self,
        cx: &Cx,
        stream: &str,
        consumer: &str,
    ) -> Result<(), JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        let subject = format!("{}.CONSUMER.DELETE.{}.{}", self.prefix, stream, consumer);
        let response = self.client.request(cx, &subject, b"").await?;

        let response_str = String::from_utf8_lossy(&response.payload);
        if has_json_api_error(&response_str) {
            return Err(Self::parse_api_error(&response_str));
        }

        Ok(())
    }

    /// Get the underlying NATS client (for direct operations).
    pub fn client(&mut self) -> &mut NatsClient {
        &mut self.client
    }

    fn parse_stream_info(payload: &[u8]) -> Result<StreamInfo, JsError> {
        let json = String::from_utf8_lossy(payload);

        if has_json_api_error(&json) {
            return Err(Self::parse_api_error(&json));
        }

        // The server reports the configuration it applied under `config` and
        // the counters under `state` (k6pxks item 19); a reply without them is
        // read flat, as before.
        let config_json = extract_json_object(&json, "config").unwrap_or(&*json);
        let state_json = extract_json_object(&json, "state").unwrap_or(&*json);
        let name = extract_json_string_simple(config_json, "name")
            .ok_or_else(|| JsError::ParseError("missing stream name".to_string()))?;

        let state = StreamState {
            messages: extract_json_u64(state_json, "messages").unwrap_or(0),
            bytes: extract_json_u64(state_json, "bytes").unwrap_or(0),
            first_seq: extract_json_u64(state_json, "first_seq").unwrap_or(0),
            last_seq: extract_json_u64(state_json, "last_seq").unwrap_or(0),
            consumer_count: extract_json_u64(state_json, "consumer_count")
                .unwrap_or(0)
                .min(u64::from(u32::MAX)) as u32,
        };

        Ok(StreamInfo {
            config: StreamConfig::from_server_json(name, config_json),
            state,
        })
    }

    fn parse_pub_ack(payload: &[u8]) -> Result<PubAck, JsError> {
        let json = String::from_utf8_lossy(payload);

        if has_json_api_error(&json) {
            return Err(Self::parse_api_error(&json));
        }

        let stream = extract_json_string_simple(&json, "stream")
            .ok_or_else(|| JsError::ParseError("missing stream in PubAck".to_string()))?;
        let seq = extract_json_u64(&json, "seq")
            .ok_or_else(|| JsError::ParseError("missing seq in PubAck".to_string()))?;
        let duplicate = extract_json_bool(&json, "duplicate").unwrap_or(false);

        Ok(PubAck {
            stream,
            seq,
            duplicate,
        })
    }

    fn parse_api_error(json: &str) -> JsError {
        let error_json = extract_json_object(json, "error").unwrap_or(json);
        let code = extract_json_u64(error_json, "code").unwrap_or(0) as u32;
        // JetStream uses `err_code` for application-level error codes (e.g.,
        // 10059 = stream not found).  The `code` field is the HTTP-style
        // status (404, 500, etc.).
        let err_code = extract_json_u64(error_json, "err_code").unwrap_or(0) as u32;
        let description = extract_json_string_simple(error_json, "description")
            .unwrap_or_else(|| "unknown error".to_string());

        if err_code == 10059 {
            // Stream not found
            return JsError::StreamNotFound(description);
        }

        JsError::Api { code, description }
    }
}

/// Local bounds and server heartbeat for an owned push consumer.
///
/// The default buffers 1024 delivery frames plus eight control frames and
/// requests flow control with a five-second heartbeat. Message size is bounded
/// separately by the underlying NATS connection's payload limits.
#[derive(Debug, Clone)]
pub struct PushConsumerOptions {
    inbox_capacity: usize,
    idle_heartbeat: Duration,
}

impl Default for PushConsumerOptions {
    fn default() -> Self {
        Self {
            inbox_capacity: 1024,
            idle_heartbeat: Duration::from_secs(5),
        }
    }
}

impl PushConsumerOptions {
    /// Maximum buffered delivery frames, from 1 through 65536.
    ///
    /// The consumer's positive `max_ack_pending` must fit this bound. Eight
    /// additional slots absorb control frames; overflow is reported by
    /// [`PushConsumerError::Lagged`], including overflow caused by redeliveries.
    #[must_use]
    pub fn inbox_capacity(mut self, capacity: usize) -> Self {
        self.inbox_capacity = capacity;
        self
    }

    /// Heartbeat requested when creating a consumer; at least 100 ms.
    ///
    /// Flow control is always enabled on creation and requires heartbeats to
    /// recover a lost flow-control request. Binding an existing consumer
    /// preserves its server settings instead of applying this interval.
    #[must_use]
    pub fn idle_heartbeat(mut self, interval: Duration) -> Self {
        self.idle_heartbeat = interval;
        self
    }

    fn validate(&self) -> Result<(), JsError> {
        if !(1..=65_536).contains(&self.inbox_capacity) {
            return Err(JsError::InvalidConfig(
                "push inbox_capacity must be between 1 and 65536".to_string(),
            ));
        }
        if self.idle_heartbeat < Duration::from_millis(100)
            || self.idle_heartbeat.as_nanos() > i64::MAX as u128
        {
            return Err(JsError::InvalidConfig(
                "push idle_heartbeat must be at least 100 ms and fit i64 nanoseconds".to_string(),
            ));
        }
        Ok(())
    }

    fn pending_limit(&self, max_ack_pending: i64) -> Result<usize, JsError> {
        let limit = usize::try_from(max_ack_pending).ok();
        match limit {
            Some(limit) if limit > 0 && limit <= self.inbox_capacity => Ok(limit),
            _ => Err(JsError::InvalidConfig(
                "push max_ack_pending must be positive and fit inbox_capacity".to_string(),
            )),
        }
    }

    fn subscription_capacity(&self) -> usize {
        self.inbox_capacity + PULL_INBOX_STATUS_SLACK
    }
}

/// A push receive error, including local delivery loss and exhausted credit.
#[derive(Debug)]
#[non_exhaustive]
pub enum PushConsumerError {
    /// A transport, server, or protocol error.
    JetStream(JsError),
    /// Frames discarded by the bounded subscription since its last loss report.
    ///
    /// These are observed local losses, not inferred gaps in stream sequences.
    /// Unacknowledged data remains subject to the broker's redelivery policy.
    Lagged {
        /// Number of newly observed discarded frames, including control frames.
        dropped: u64,
    },
    /// All local acknowledgement slots are held by delivered messages.
    ///
    /// Acknowledge, negatively acknowledge, terminate, or drop a previously
    /// returned message before receiving again. No queued message was consumed.
    PendingAcknowledgements {
        /// Maximum number of outstanding messages.
        limit: usize,
    },
}

impl fmt::Display for PushConsumerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JetStream(error) => write!(f, "{error}"),
            Self::Lagged { dropped } => {
                write!(f, "JetStream push subscription discarded {dropped} frames")
            }
            Self::PendingAcknowledgements { limit } => {
                write!(f, "JetStream push consumer has {limit} outstanding messages")
            }
        }
    }
}

impl std::error::Error for PushConsumerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JetStream(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsError> for PushConsumerError {
    fn from(error: JsError) -> Self {
        Self::JetStream(error)
    }
}

impl From<NatsError> for PushConsumerError {
    fn from(error: NatsError) -> Self {
        Self::JetStream(JsError::Nats(error))
    }
}

/// One push subscription and the JetStream context that drives it.
///
/// Construct with [`JetStreamContext::into_push_consumer`] or bind an existing
/// consumer with [`JetStreamContext::into_bound_push_consumer`]. This owner uses
/// one context/connection; it does not spawn a second transport pump. It drives
/// direct clients while receiving and reuses an existing supervised driver.
///
/// Dropping this owner closes its NATS client. [`Self::close`] unsubscribes and
/// returns the context on success. Neither operation deletes the broker
/// consumer: durables can be bound again, and ephemerals follow the broker's
/// inactivity policy. Use the returned context to delete a consumer explicitly.
#[derive(Debug)]
pub struct PushConsumer {
    context: JetStreamContext,
    subscription: Subscription,
    consumer: Consumer,
    // Installed before an asynchronous publish. Dropping next() cannot forget
    // a flow-control request that has already left the subscription FIFO.
    pending_flow_control: Option<String>,
}

impl PushConsumer {
    /// Server-assigned consumer name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.consumer.name()
    }

    /// Stream supplying this consumer.
    #[must_use]
    pub fn stream(&self) -> &str {
        self.consumer.stream()
    }

    /// Subject subscribed before consumer creation, or discovered when binding.
    #[must_use]
    pub fn deliver_subject(&self) -> &str {
        self.subscription.subject()
    }

    /// Number of returned messages still holding local acknowledgement credit.
    #[must_use]
    pub fn pending_acks(&self) -> usize {
        self.consumer.pending_acks()
    }

    /// Cumulative local delivery/control-frame overflow.
    #[must_use]
    pub fn dropped_messages(&self) -> u64 {
        self.subscription.dropped_messages()
    }

    /// Client for [`JsMessage::ack`], [`JsMessage::ack_confirmed`], and other
    /// message acknowledgement operations.
    ///
    /// Acknowledgements keep the existing message's cancellation and
    /// exactly-once local credit accounting. Closing this client also ends the
    /// push subscription.
    pub fn client(&mut self) -> &mut NatsClient {
        &mut self.context.client
    }

    /// Receive the next data message, handling heartbeats and flow control.
    ///
    /// Controls are consumed in FIFO order, so a flow-control response is sent
    /// only after preceding buffered data has been returned to the caller.
    /// A pending response survives cancellation of this future and is retried
    /// on the next call if the transport remains usable. Direct transport
    /// cancellation during a partial write still fails closed, as in NATS.
    ///
    /// Dropping a pending receive does not consume a data message. Local
    /// overflow is reported before queued data, and exhausted acknowledgement
    /// credit returns immediately without draining another delivery. `None`
    /// means the subscription has closed and its buffered events are drained.
    pub async fn next(&mut self, cx: &Cx) -> Result<Option<JsMessage>, PushConsumerError> {
        push_checkpoint(cx)?;
        let mut control_streak = 0usize;
        loop {
            if let Some(reply) = self.pending_flow_control.as_deref() {
                self.context.client.publish(cx, reply, b"").await?;
                self.pending_flow_control = None;
            }
            if !self.consumer.can_accept_message() {
                return Err(PushConsumerError::PendingAcknowledgements {
                    limit: self.consumer.max_ack_pending,
                });
            }

            let event = self
                .context
                .client
                .next_subscription_event(cx, &mut self.subscription)
                .await?;
            match event {
                Some(SubscriptionEvent::Lagged { dropped }) => {
                    return Err(PushConsumerError::Lagged { dropped });
                }
                Some(SubscriptionEvent::Message(message)) => {
                    if let Some(control) = push_control(&message)? {
                        if let PushControl::Reply(reply) = control {
                            self.pending_flow_control = Some(reply);
                        }
                    } else {
                        return self.admit_message(message).map(Some).map_err(Into::into);
                    }
                }
                None => return Ok(None),
            }

            control_streak += 1;
            if control_streak == 32 {
                // Bound work per poll even when the broker floods heartbeats.
                crate::runtime::yield_now().await;
                control_streak = 0;
                push_checkpoint(cx)?;
            }
        }
    }

    fn admit_message(&self, message: Message) -> Result<JsMessage, JsError> {
        let reply = message.reply_to.as_deref().unwrap_or_default();
        validate_nats_publish_subject(reply, "push ACK reply")
            .map_err(|error| JsError::ParseError(error.to_string()))?;
        let parts: Vec<_> = reply.split('.').collect();
        // These are the server's v1 and v2 ACK formats. Stream/consumer names
        // cannot contain dots. Reject deliveries for another consumer sharing
        // the subject, instead of acknowledging them under this owner's credit.
        let counters = if parts.starts_with(&["$JS", "ACK"]) && parts.len() == 9 {
            (parts[2] == self.stream() && parts[3] == self.name()).then_some(&parts[4..9])
        } else if parts.starts_with(&["$JS", "ACK"]) && parts.len() >= 12 {
            (parts[4] == self.stream() && parts[5] == self.name()).then_some(&parts[6..11])
        } else {
            None
        };
        let Some(counters) = counters else {
            return Err(JsError::ParseError(
                "push delivery has missing, malformed, or foreign ACK metadata".to_string(),
            ));
        };
        if counters[0].parse::<u32>().is_err()
            || counters[1].parse::<u64>().is_err()
            || counters[2].parse::<u64>().is_err()
            || counters[3].parse::<i64>().is_err()
            || counters[4].parse::<u64>().is_err()
        {
            return Err(JsError::ParseError("invalid push ACK counters".to_string()));
        }
        let message = Consumer::parse_js_message(message, None)
            .ok_or_else(|| JsError::ParseError("invalid push ACK counters".to_string()))?;
        // Attach credit only after admission. A rejected or malformed message
        // must never release a slot owned by another returned message.
        if !self.consumer.increment_pending() {
            return Err(JsError::InvalidConfig(
                "push acknowledgement credit changed during exclusive receive".to_string(),
            ));
        }
        let mut message = message;
        message.pending_acks = Some(Arc::clone(&self.consumer.pending_acks));
        Ok(message)
    }

    /// Unsubscribe and recover the context, preserving the server consumer.
    ///
    /// Queued deliveries are discarded locally without acknowledgement.
    /// Outstanding `JsMessage` values can still be acknowledged through the
    /// returned context. On failure or cancellation this consuming operation
    /// closes the client; a partially written unsubscribe cannot be reused.
    pub async fn close(mut self, cx: &Cx) -> Result<JetStreamContext, JsError> {
        self.context
            .client
            .unsubscribe(cx, self.subscription.sid())
            .await?;
        Ok(self.context)
    }
}

#[derive(Debug)]
struct PushConsumerInfo {
    name: String,
    deliver_subject: String,
    max_ack_pending: usize,
    flow_control: bool,
    idle_heartbeat: u64,
}

impl PushConsumerInfo {
    fn parse(
        payload: &[u8],
        stream: &str,
        expected_name: Option<&str>,
        options: &PushConsumerOptions,
    ) -> Result<Self, JsError> {
        let json = std::str::from_utf8(payload)
            .map_err(|_| JsError::ParseError("non-UTF-8 push consumer info".to_string()))?;
        if has_json_api_error(json) {
            return Err(JetStreamContext::parse_api_error(json));
        }
        let config = push_json_value(json, "config")?
            .and_then(json_object_prefix)
            .ok_or_else(|| JsError::ParseError("missing push consumer config".to_string()))?;
        let name = push_json_string(json, "name")?
            .ok_or_else(|| JsError::ParseError("missing push consumer name".to_string()))?;
        ConsumerConfig::validate_consumer_name("name", Some(&name))?;
        if expected_name.is_some_and(|expected| expected != name)
            || push_json_string(json, "stream_name")?.as_deref() != Some(stream)
        {
            return Err(JsError::ParseError(
                "push consumer info has a different stream or consumer identity".to_string(),
            ));
        }
        if push_json_string(config, "ack_policy")?.as_deref() != Some("explicit") {
            return Err(JsError::InvalidConfig(
                "owned push consumers require explicit acknowledgement".to_string(),
            ));
        }
        if push_json_string(config, "deliver_group")?.is_some_and(|group| !group.is_empty())
        {
            return Err(JsError::InvalidConfig(
                "owned push consumers do not support queue delivery groups".to_string(),
            ));
        }
        let deliver_subject = push_json_string(config, "deliver_subject")?
            .ok_or_else(|| JsError::InvalidConfig("consumer is not a push consumer".to_string()))?;
        validate_nats_publish_subject(&deliver_subject, "deliver_subject")
            .map_err(|error| JsError::InvalidConfig(error.to_string()))?;
        let max_ack_pending = options.pending_limit(
            push_json_i64(config, "max_ack_pending")?
                .ok_or_else(|| JsError::ParseError("missing push max_ack_pending".to_string()))?,
        )?;
        let flow_control = push_json_bool(config, "flow_control")?.unwrap_or(false);
        let idle_heartbeat = u64::try_from(
            push_json_i64(config, "idle_heartbeat")?.unwrap_or(0),
        )
        .map_err(|_| JsError::ParseError("invalid push idle_heartbeat".to_string()))?;
        if (flow_control && idle_heartbeat == 0)
            || (idle_heartbeat > 0 && idle_heartbeat < 100_000_000)
        {
            return Err(JsError::InvalidConfig(
                "push flow control requires a valid heartbeat".to_string(),
            ));
        }
        Ok(Self {
            name,
            deliver_subject,
            max_ack_pending,
            flow_control,
            idle_heartbeat,
        })
    }

    fn into_consumer(self, stream: &str, prefix: String) -> Consumer {
        Consumer {
            stream: stream.to_string(),
            name: self.name,
            prefix,
            pending_acks: Arc::new(AtomicUsize::new(0)),
            max_ack_pending: self.max_ack_pending,
            pull_delivery_reserved: Mutex::new(0),
            pull_rate_limiter: PullRateLimiter::new(),
        }
    }
}

// Consumer-info identity and config fields must come from their containing
// object, not from nested metadata. Legacy parsers retain their existing
// recursive lookup; this stricter accessor is local to the new push API.
fn push_json_value<'a>(json: &'a str, key: &str) -> Result<Option<&'a str>, JsError> {
    let malformed = || JsError::ParseError("invalid push consumer info object".to_string());
    let json = json.trim();
    if !json.starts_with('{') {
        return Err(malformed());
    }
    let bytes = json.as_bytes();
    let mut depth = 0usize;
    let mut offset = 0usize;
    let mut value = None;
    while offset < bytes.len() {
        match bytes[offset] {
            b'"' => {
                let (matches, after) =
                    scan_json_string_literal(json, offset, key).ok_or_else(malformed)?;
                if depth == 1
                    && matches
                    && let Some(rest) = json[after..].trim_start().strip_prefix(':')
                {
                    if value.is_some() {
                        return Err(JsError::ParseError(format!(
                            "duplicate push consumer info field: {key}"
                        )));
                    }
                    value = Some(rest.trim_start());
                }
                offset = after;
            }
            b'{' | b'[' => {
                depth = depth.checked_add(1).ok_or_else(malformed)?;
                offset += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1).ok_or_else(malformed)?;
                offset += 1;
                if depth == 0 {
                    return if offset == bytes.len() {
                        Ok(value)
                    } else {
                        Err(malformed())
                    };
                }
            }
            _ => offset += 1,
        }
    }
    Err(malformed())
}

fn push_json_string(json: &str, key: &str) -> Result<Option<String>, JsError> {
    push_json_value(json, key)?
        .map(|value| {
            parse_json_string_literal(value)
                .map(|(value, _)| value)
                .ok_or_else(|| JsError::ParseError(format!("invalid push string: {key}")))
        })
        .transpose()
}

fn push_json_i64(json: &str, key: &str) -> Result<Option<i64>, JsError> {
    push_json_value(json, key)?
        .map(|value| {
            value
                .split([',', '}', ']'])
                .next()
                .unwrap_or_default()
                .trim()
                .parse()
                .map_err(|_| JsError::ParseError(format!("invalid push integer: {key}")))
        })
        .transpose()
}

fn push_json_bool(json: &str, key: &str) -> Result<Option<bool>, JsError> {
    push_json_value(json, key)?
        .map(|value| {
            match value
                .split([',', '}', ']'])
                .next()
                .unwrap_or_default()
                .trim()
            {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => Err(JsError::ParseError(format!("invalid push boolean: {key}"))),
            }
        })
        .transpose()
}

enum PushControl {
    Heartbeat,
    Reply(String),
}

fn push_checkpoint(cx: &Cx) -> Result<(), JsError> {
    // Match the NATS driver's explicit-owner checkpoint without holding the
    // temporary context across I/O or another asynchronous suspension.
    let _owner = (!cx.has_timer()).then(|| Cx::set_current(Some(cx.clone())));
    cx.checkpoint().map_err(|_| JsError::Nats(NatsError::Cancelled))
}

fn push_control(message: &Message) -> Result<Option<PushControl>, JsError> {
    // A stored zero-byte user message may itself carry Status headers. Its
    // JetStream ACK reply identifies it as data, not a transport control.
    if !message.payload.is_empty()
        || message
            .reply_to
            .as_deref()
            .is_some_and(|reply| reply.starts_with("$JS.ACK."))
    {
        return Ok(None);
    }
    if let Some((_, error)) = super::nats::status_reply(message) {
        return Err(error.into());
    }
    let Some(headers) = message.headers.as_deref() else {
        return Ok(None);
    };
    let text = std::str::from_utf8(headers)
        .map_err(|_| JsError::ParseError("non-UTF-8 push control headers".to_string()))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut status = None;
    let mut description = None;
    if let Some(tail) = first.strip_prefix("NATS/1.0 ") {
        let mut parts = tail.trim().splitn(2, char::is_whitespace);
        status = parts.next().and_then(|value| value.parse::<u16>().ok());
        description = parts.next().map(str::trim);
    } else if first != "NATS/1.0" {
        return Err(JsError::ParseError("invalid push control headers".to_string()));
    }
    let mut stalled = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("Status") {
                status = value.parse::<u16>().ok();
            } else if name.eq_ignore_ascii_case("Description") {
                description = Some(value);
            } else if name.eq_ignore_ascii_case("Nats-Consumer-Stalled") {
                stalled = Some(value);
            }
        }
    }
    if status != Some(100) {
        return Ok(None);
    }
    let description = description.unwrap_or_default();
    let reply = if description.eq_ignore_ascii_case("Idle Heartbeat") {
        if message.reply_to.is_some() {
            return Err(JsError::ParseError(
                "push heartbeat unexpectedly has a reply subject".to_string(),
            ));
        }
        stalled
    } else if description.eq_ignore_ascii_case("FlowControl Request") {
        Some(message.reply_to.as_deref().ok_or_else(|| {
            JsError::ParseError("push flow control is missing its reply subject".to_string())
        })?)
    } else {
        return Err(JsError::ParseError("unknown push status 100 control".to_string()));
    };
    if let Some(reply) = reply {
        validate_nats_publish_subject(reply, "flow-control reply")
            .map_err(|error| JsError::ParseError(error.to_string()))?;
        Ok(Some(PushControl::Reply(reply.to_string())))
    } else {
        Ok(Some(PushControl::Heartbeat))
    }
}

/// Bounds for one JetStream pull request.
///
/// A request ends when its message count or optional byte allowance is reached,
/// or its timeout expires. The byte allowance counts the original subject, ack
/// reply subject, raw headers and payload, as the broker does; it is not just a
/// payload limit. A message that does not fit the remaining allowance ends the
/// request and is left for a later pull. An empty result may therefore require a
/// larger allowance to make progress.
///
/// The allowance bounds broker delivery and the messages returned by this call.
/// It is not a hard allocator limit: the NATS transport may already have buffered
/// frames, and a misbehaving peer is still bounded by the connection's separate
/// frame and read-buffer limits. A peer response exceeding the remaining byte
/// allowance fails the pull with a protocol error.
#[derive(Debug, Clone, Copy)]
pub struct PullRequestOptions {
    batch: usize,
    timeout: Duration,
    total_timeout: Option<Duration>,
    max_bytes: Option<usize>,
}

impl PullRequestOptions {
    /// Largest byte allowance: the existing process-wide 512 MiB pull budget.
    ///
    /// Larger requests could never acquire the process-wide reservation, even
    /// with no other pulls running, so they are rejected before admission.
    pub const MAX_BYTES: usize = (MEMORY_PRESSURE_THRESHOLD_MB * 1_024 * 1_024) as usize;

    /// Request at most `batch` messages with the default 30-second timeout.
    ///
    /// `batch` must be from 1 through 1024. Limits are checked by the pull API
    /// before spending admission credit or creating a response subscription.
    #[must_use]
    pub const fn new(batch: usize) -> Self {
        Self {
            batch,
            timeout: Consumer::DEFAULT_PULL_TIMEOUT,
            total_timeout: None,
            max_bytes: None,
        }
    }

    /// Set the broker wait after admission. Zero disables request expiry.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Bound admission, request setup, response collection and cleanup waiting.
    ///
    /// The nonzero duration starts when the pull future is first polled and
    /// uses the supplied context's clock, or the process clock when it has no
    /// public timer driver. It never restarts between phases. The broker wait
    /// set by [`Self::timeout`] remains independent, including zero disabling
    /// broker expiry; this option is a client-side operation deadline.
    ///
    /// Expiry before request setup completes is a timeout error. Once setup
    /// completes, expiry returns messages already collected with their normal
    /// acknowledgement credits. Cleanup cannot replace that partial result.
    /// The local inbox is retired before cleanup waits for the supervisor.
    /// If cleanup cannot enter the command queue before expiry, its lease
    /// transfers remote retirement to the supervisor's existing cleanup queue.
    /// This bounds the call's wait, not a full connection drain or server-side
    /// rollback. A partial wire write may close the affected transport. Dropping
    /// an unfinished direct pull closes that client and its transport to retire
    /// the remote inbox;
    /// supervised pulls transfer abandoned inboxes to their supervisor.
    #[must_use]
    pub const fn total_timeout(mut self, total_timeout: Duration) -> Self {
        self.total_timeout = Some(total_timeout);
        self
    }

    /// Set the response byte allowance, from 1 through [`Self::MAX_BYTES`].
    ///
    /// The process-wide memory reservation is at least this allowance. The
    /// existing two-KiB estimate per admitted message remains a floor, since
    /// small byte allowances still need inbox and collection metadata. The
    /// reservation is released on completion, error, cancellation or drop.
    /// This estimate does not track memory retained by the caller after the
    /// completed pull returns.
    #[must_use]
    pub const fn max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    fn validate(&self) -> Result<(), JsError> {
        validate_pull_batch_size(self.batch)?;
        if self.total_timeout.is_some_and(|timeout| timeout.is_zero()) {
            return Err(JsError::InvalidConfig(
                "pull total_timeout must be nonzero".to_string(),
            ));
        }
        if let Some(max_bytes) = self.max_bytes
            && !(1..=Self::MAX_BYTES).contains(&max_bytes)
        {
            return Err(JsError::InvalidConfig(format!(
                "pull max_bytes must be between 1 and {}",
                Self::MAX_BYTES
            )));
        }
        Ok(())
    }
}

/// A JetStream consumer for pulling messages.
pub struct Consumer {
    stream: String,
    name: String,
    prefix: String,
    /// Client-side pending ack counter for flow control (shared with messages).
    pending_acks: Arc<AtomicUsize>,
    /// Maximum pending acks allowed (from ConsumerConfig).
    max_ack_pending: usize,
    /// Reserved slots for in-flight pulls, not yet returned as messages.
    /// All increments of pending_acks and reservation changes use this lock.
    /// Acknowledgment and Drop only decrement pending_acks.
    pull_delivery_reserved: Mutex<usize>,
    /// Pull rate limiter to prevent DoS via rapid pull requests.
    pull_rate_limiter: PullRateLimiter,
}

/// A pull's unused delivery credits. Conversion into a delivered message
/// transfers one slot from reserved to pending without an admission gap.
/// No lock is held across I/O, and dropping an unfinished request releases
/// only the slots it has not transferred to messages.
struct PullDeliveryCredit<'a> {
    consumer: &'a Consumer,
    remaining: usize,
}

impl PullDeliveryCredit<'_> {
    fn admit(&mut self, mut message: JsMessage) -> Result<JsMessage, JsError> {
        if self.remaining == 0 {
            return Err(JsError::Nats(NatsError::Protocol(
                "JetStream response exceeded reserved delivery credit".to_string(),
            )));
        }
        debug_assert!(message.pending_acks.is_none());
        let mut reserved = self
            .consumer
            .pull_delivery_reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.consumer.pending_acks.fetch_add(1, Ordering::AcqRel);
        *reserved -= 1;
        self.remaining -= 1;
        message.pending_acks = Some(Arc::clone(&self.consumer.pending_acks));
        Ok(message)
    }
}

impl Drop for PullDeliveryCredit<'_> {
    fn drop(&mut self) {
        if self.remaining != 0 {
            let mut reserved = self
                .consumer
                .pull_delivery_reserved
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *reserved -= self.remaining;
        }
    }
}

impl fmt::Debug for Consumer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Consumer")
            .field("stream", &self.stream)
            .field("name", &self.name)
            .field("prefix", &self.prefix)
            .field("pending_acks", &self.pending_acks.load(Ordering::Relaxed))
            .field("max_ack_pending", &self.max_ack_pending)
            .field(
                "rate_limiting_active",
                &self.pull_rate_limiter.is_rate_limiting_active(),
            )
            .finish()
    }
}

impl Consumer {
    /// Default timeout for pull operations.
    pub const DEFAULT_PULL_TIMEOUT: Duration = Duration::from_secs(30);
    /// Extra time to allow server-side expiry/status messages to arrive.
    const CLIENT_TIMEOUT_SLACK: Duration = Duration::from_millis(100);

    // DoS Protection Implementation (asupersync-uculjz):
    //
    // This Consumer implementation includes comprehensive protection against
    // DoS attacks via pull batch size manipulation:
    //
    // 1. Per-Consumer Rate Limiting:
    //    - Enforces minimum 50ms interval between pull requests per consumer
    //    - Applies exponential backoff for rapid requests (1.5x multiplier, max 5s)
    //    - Tracks request history and activates rate limiting on abuse
    //
    // 2. Dynamic Batch Size Clamping:
    //    - Reduces batch sizes by up to 50% under rate limiting pressure
    //    - Monitors global memory usage and clamps batches under memory pressure
    //    - Keeps the 16-message pressure floor within the caller's batch limit
    //
    // 3. Global Rate Limiting:
    //    - System-wide limit of 1000 pull requests/second across all consumers
    //    - Tracks recent request timestamps in circular buffer
    //    - Prevents cascade failure from overwhelming the JetStream cluster
    //
    // 4. Memory Pressure Monitoring:
    //    - Reserves at least 2KB per message, or a larger explicit byte allowance
    //    - Triggers progressive batch size reduction above 256MB threshold
    //    - Rejects requests that would exceed 512MB total memory usage
    //
    // 5. Exponential Backoff Strategy:
    //    - Rapid requests trigger progressively longer delays
    //    - Automatic recovery when request rate normalizes
    //    - Prevents both rapid-fire attacks and legitimate traffic starvation

    /// Get the consumer name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get the stream name.
    #[must_use]
    pub fn stream(&self) -> &str {
        &self.stream
    }

    /// Get current pending acks count.
    #[must_use]
    pub fn pending_acks(&self) -> usize {
        self.pending_acks.load(Ordering::Relaxed)
    }

    /// Check whether there is unreserved capacity for another delivery.
    ///
    /// Outstanding pull requests hold credit until they return or retire.
    /// This is a snapshot, not a reservation.
    #[must_use]
    pub fn can_accept_message(&self) -> bool {
        let reserved = self
            .pull_delivery_reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.available_delivery_credit(*reserved) > 0
    }

    fn available_delivery_credit(&self, reserved: usize) -> usize {
        self.max_ack_pending
            .saturating_sub(self.pending_acks.load(Ordering::Acquire))
            .saturating_sub(reserved)
    }

    fn pull_credit_exhausted(&self) -> JsError {
        JsError::Api {
            code: 429,
            description: format!(
                "local JetStream delivery credit exhausted: max_ack_pending={}",
                self.max_ack_pending
            ),
        }
    }

    /// Reserve capacity before creating a response inbox or asking the broker
    /// to deliver data. Concurrent pulls of the same Consumer cannot promise
    /// the same slot, even when they use different NATS connections.
    fn reserve_pull_delivery(&self, requested: usize) -> Result<PullDeliveryCredit<'_>, JsError> {
        let mut reserved = self
            .pull_delivery_reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remaining = requested.min(self.available_delivery_credit(*reserved));
        if remaining == 0 {
            return Err(self.pull_credit_exhausted());
        }
        *reserved += remaining;
        Ok(PullDeliveryCredit {
            consumer: self,
            remaining,
        })
    }

    /// Increment pending ack count for an individually admitted push delivery.
    /// Check against reservations too, without a speculative counter increment.
    fn increment_pending(&self) -> bool {
        let reserved = self
            .pull_delivery_reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.available_delivery_credit(*reserved) == 0 {
            return false;
        }
        self.pending_acks.fetch_add(1, Ordering::AcqRel);
        true
    }

    /// Decrement pending ack count (called when ack/nack).
    #[cfg(any(test, feature = "test-internals"))]
    fn decrement_pending(&self) {
        decrement_pending_counter(&self.pending_acks);
    }

    /// Acknowledge a message and update pending ack count.
    ///
    /// This is the flow-control-aware version of `JsMessage::ack()`.
    pub async fn ack_message(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        msg: &JsMessage,
    ) -> Result<(), JsError> {
        msg.ack(client, cx).await
    }

    /// Acknowledge a message and wait for the broker to confirm receipt.
    ///
    /// Pending consumer credit is released only after confirmation, unless a
    /// previous plain acknowledgment already released it. See
    /// [`JsMessage::ack_confirmed`] for retry and cancellation behavior.
    pub async fn ack_message_confirmed(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        msg: &JsMessage,
    ) -> Result<(), JsError> {
        msg.ack_confirmed(client, cx).await
    }

    /// Negative acknowledge a message and update pending ack count.
    ///
    /// This is the flow-control-aware version of `JsMessage::nack()`.
    pub async fn nack_message(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        msg: &JsMessage,
    ) -> Result<(), JsError> {
        msg.nack(client, cx).await
    }

    /// Negative acknowledge a message with delay and update pending ack count.
    ///
    /// This is the flow-control-aware version of `JsMessage::nack_with_delay()`.
    pub async fn nack_message_with_delay(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        msg: &JsMessage,
        delay: Duration,
    ) -> Result<(), JsError> {
        msg.nack_with_delay(client, cx, delay).await
    }

    /// Pull a batch of messages.
    pub async fn pull(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        batch: usize,
    ) -> Result<Vec<JsMessage>, JsError> {
        self.pull_with_timeout(client, cx, batch, Self::DEFAULT_PULL_TIMEOUT)
            .await
    }

    /// Pull a batch, waiting for local and process-wide admission capacity.
    ///
    /// Unlike [`Self::pull`], ordinary repeated calls wait for the existing
    /// per-consumer interval, backoff, global rate limit and memory allowance
    /// instead of returning a rate-limit error. The batch cap and pressure
    /// clamping are unchanged. Waiting does not increase the backoff, reserve
    /// memory, subscribe an inbox or publish a request.
    ///
    /// Cancellation and budget deadlines are observed while admission is
    /// pending. Use [`Self::pull_paced_with_timeout`] to select the broker wait
    /// after admission; the default is the same as [`Self::pull`].
    pub async fn pull_paced(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        batch: usize,
    ) -> Result<Vec<JsMessage>, JsError> {
        self.pull_paced_with_timeout(client, cx, batch, Self::DEFAULT_PULL_TIMEOUT)
            .await
    }

    /// Pull with cancellation-aware pacing before the request reaches NATS.
    ///
    /// `pull_timeout` begins after admission and has the same meaning as in
    /// [`Self::pull_with_timeout`], including zero disabling request expiry.
    /// A context budget deadline bounds admission as well as the transport
    /// operation. Each context's cancellation deadline stays on its own clock.
    /// Shared rate quotas and their wake timers use the monotonic process
    /// clock, so advancing an unrelated or virtual clock cannot bypass them
    /// or create a virtual-time retry loop. All pacing timers share the
    /// existing process timer; no thread is created per waiting pull.
    ///
    /// Callers compete for capacity when awakened; admission is not FIFO.
    /// Global rate pressure waits until the oldest admission expires; memory
    /// pressure is rechecked every 500 ms. Dropping or cancelling a waiting
    /// call spends no admission or memory credit. Once admitted, the request
    /// counts against rate limits, and its memory reservation is released on
    /// completion, error, cancellation or drop, as with the immediate APIs.
    pub async fn pull_paced_with_timeout(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        batch: usize,
        pull_timeout: Duration,
    ) -> Result<Vec<JsMessage>, JsError> {
        self.pull_paced_with_options(
            client,
            cx,
            PullRequestOptions::new(batch).timeout(pull_timeout),
        )
        .await
    }

    /// Pull with explicit message/byte bounds and cancellation-aware pacing.
    ///
    /// Admission follows [`Self::pull_paced_with_timeout`]. Invalid bounds fail
    /// before waiting or spending credit. The requested batch is a maximum:
    /// local delivery credit can reduce it further. With no free slot, returns
    /// a capacity error (429) rather than sending a pull or waiting for ACKs.
    /// A byte allowance remains unchanged when the batch is reduced. An optional
    /// [`PullRequestOptions::total_timeout`] starts before admission and includes
    /// every later transport phase.
    pub async fn pull_paced_with_options(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        options: PullRequestOptions,
    ) -> Result<Vec<JsMessage>, JsError> {
        let total_deadline = options.total_timeout.map(|timeout| pull_now(cx) + timeout);
        let (effective_batch, reservation) = if let Some(deadline) = total_deadline {
            super::nats::nats_io(cx, async { Ok::<(), NatsError>(()) }).await?;
            options.validate()?;
            check_pull_total_deadline(cx, deadline)?;
            super::nats::nats_timeout_at(
                cx,
                deadline,
                super::nats::request_timeout_error,
                async { Ok::<_, NatsError>(self.reserve_paced_pull(cx, options).await) },
            )
            .await??
        } else {
            self.reserve_paced_pull(cx, options).await?
        };
        self.pull_reserved(
            client,
            cx,
            PullRequestOptions {
                batch: effective_batch,
                ..options
            },
            reservation,
            total_deadline,
        )
        .await
    }

    async fn reserve_paced_pull(
        &self,
        cx: &Cx,
        options: PullRequestOptions,
    ) -> Result<(usize, GlobalPullReservation<'static>), JsError> {
        super::nats::nats_io(cx, async {
            // nats_io checks the explicit owner's clock and cancellation
            // before validation, including driverless owners polled by a
            // different runtime. Keep the existing typed validation error.
            if let Err(error) = options.validate() {
                return Ok::<_, NatsError>(Err(error));
            }
            loop {
                if !self.can_accept_message() {
                    return Ok(Err(self.pull_credit_exhausted()));
                }
                match self.pull_rate_limiter.reserve_paced_pull(
                    &GLOBAL_PULL_RATE_TRACKER,
                    options.batch,
                    options.max_bytes,
                    || crate::time::raw_wall_now().as_nanos(),
                ) {
                    Ok((effective_batch, estimated_batch_memory)) => {
                        return Ok(Ok((
                            effective_batch,
                            GlobalPullReservation {
                                tracker: &GLOBAL_PULL_RATE_TRACKER,
                                bytes: estimated_batch_memory,
                            },
                        )));
                    }
                    Err(delay) => {
                        // Quotas are shared by unrelated runtimes. Their wake
                        // must not borrow an ambient virtual clock; nats_io
                        // separately arms each owner's budget and cancellation.
                        let mut timer = std::pin::pin!(crate::time::Sleep::with_wall_clock(
                            crate::time::raw_wall_now() + delay,
                        ));
                        std::future::poll_fn(|task| timer.as_mut().poll_deadline(task)).await;
                    }
                }
            }
        })
        .await?
    }

    /// Pull a batch of messages with a timeout.
    ///
    /// A zero duration disables the client-side timeout and sets JetStream
    /// `expires` to 0 (no expiry). A non-zero duration bounds response collection
    /// on `cx`'s clock, including the client timeout slack. Request dispatch and
    /// subscription cleanup use `cx`'s normal I/O budget and cancellation.
    pub async fn pull_with_timeout(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        batch: usize,
        pull_timeout: Duration,
    ) -> Result<Vec<JsMessage>, JsError> {
        self.pull_with_options(
            client,
            cx,
            PullRequestOptions::new(batch).timeout(pull_timeout),
        )
        .await
    }

    /// Pull with explicit message/byte bounds, using immediate admission.
    ///
    /// This has the same rate-limit behavior as [`Self::pull_with_timeout`].
    /// Use [`Self::pull_paced_with_options`] to wait for admission instead.
    /// Byte-limit completion, server expiry and the client timeout preserve
    /// any messages already collected; unrelated server errors still fail.
    /// The batch is capped by unreserved acknowledgment credit for this
    /// Consumer. If no slot is free, returns a capacity error (429) before
    /// dispatch. Release returned messages or let another pull retire before
    /// retrying. Separate Consumer handles are not a shared local quota.
    /// Set [`PullRequestOptions::total_timeout`] to bound admission, setup and
    /// cleanup waiting as well as collection.
    pub async fn pull_with_options(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        options: PullRequestOptions,
    ) -> Result<Vec<JsMessage>, JsError> {
        let total_deadline = options.total_timeout.map(|timeout| pull_now(cx) + timeout);
        // NATS checks driverless owners on the process clock and preserves
        // the polling task's separate cancellation and capability boundary.
        super::nats::nats_io(cx, async { Ok::<(), NatsError>(()) }).await?;
        // Invalid input must not spend a consumer's next admission interval.
        options.validate()?;
        if let Some(deadline) = total_deadline {
            check_pull_total_deadline(cx, deadline)?;
        }

        if !self.can_accept_message() {
            return Err(self.pull_credit_exhausted());
        }

        // DoS Protection Step 1: Rate limiting check
        // Both quotas are shared across clients and runtimes, so they require
        // one monotonic process clock. An unrelated caller's virtual clock
        // must not expire another consumer's global window. Collection below
        // retains the request's own timer/deadline semantics.
        if let Err(delay) = self.pull_rate_limiter.check_pull_request_now() {
            return Err(JsError::InvalidConfig(format!(
                "JetStream pull request rate limited - retry after {}ms",
                delay.as_millis()
            )));
        }

        // DoS Protection Step 2: Enhanced batch size validation with dynamic clamping
        let effective_batch = validate_and_clamp_pull_batch_size(options.batch, self)?;

        // DoS Protection Step 3: Global rate limiting and memory pressure check
        let estimated_batch_memory = pull_memory_estimate(effective_batch, options.max_bytes);
        {
            let mut global_tracker = GLOBAL_PULL_RATE_TRACKER
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now_ns = crate::time::raw_wall_now().as_nanos();
            if let Err(delay) =
                global_tracker.check_global_pull_request(now_ns, estimated_batch_memory)
            {
                return Err(JsError::InvalidConfig(format!(
                    "JetStream global rate limit or memory pressure - retry after {}ms",
                    delay.as_millis()
                )));
            }
        }
        let reservation = GlobalPullReservation {
            tracker: &GLOBAL_PULL_RATE_TRACKER,
            bytes: estimated_batch_memory,
        };

        self.pull_reserved(
            client,
            cx,
            PullRequestOptions {
                batch: effective_batch,
                ..options
            },
            reservation,
            total_deadline,
        )
        .await
    }

    async fn pull_reserved(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        options: PullRequestOptions,
        _reservation: GlobalPullReservation<'_>,
        total_deadline: Option<Time>,
    ) -> Result<Vec<JsMessage>, JsError> {
        // Pressure/rate admission has already bounded options.batch. Reserve
        // actual acknowledgment slots before any wire effect. The global byte
        // estimate may now be conservative; its guard still releases it.
        let mut delivery_credit = self.reserve_pull_delivery(options.batch)?;
        let effective_batch = delivery_credit.remaining;
        let pull_timeout = options.timeout;
        let subject = format!(
            "{}.CONSUMER.MSG.NEXT.{}.{}",
            self.prefix, self.stream, self.name
        );
        let expires = if pull_timeout.is_zero() {
            0_i64
        } else {
            let nanos = pull_timeout.as_nanos();
            let max = i64::MAX as u128;
            let clamped = if nanos > max { max } else { nanos };
            clamped as i64
        };
        let request = build_pull_request_json(effective_batch, expires, options.max_bytes);

        // Subscribe to get batch responses. A message dropped by a full inbox
        // is redelivered only after ack_wait, or lost with AckNone.
        let mut sub = if let Some(deadline) = total_deadline {
            client
                .request_subscription_until(
                    cx,
                    &subject,
                    request.as_bytes(),
                    pull_inbox_capacity(effective_batch),
                    deadline,
                )
                .await?
        } else {
            let sub = client
                .subscribe_with_capacity(
                    cx,
                    &format!("_INBOX.{}", random_id(cx)),
                    pull_inbox_capacity(effective_batch),
                )
                .await?;
            if let Err(err) = client
                .publish_request(cx, &subject, sub.subject(), request.as_bytes())
                .await
            {
                let _ = client.unsubscribe(cx, sub.sid()).await;
                return Err(err.into());
            }
            sub
        };
        let sid = sub.sid();
        let mut request_guard =
            super::nats::NatsRequestCollectionGuard::new(client, total_deadline.is_some());
        let client = request_guard.client();

        let mut messages = Vec::with_capacity(effective_batch);
        let mut pull_state = PullSubscriberState::new(effective_batch);
        let mut remaining_bytes = options.max_bytes;
        let now = pull_now(cx);
        let collection_deadline =
            compute_client_deadline(now, pull_timeout, Self::CLIENT_TIMEOUT_SLACK);
        let client_deadline = match (collection_deadline, total_deadline) {
            (Some(collection), Some(total)) => Some(collection.min(total)),
            (collection, total) => collection.or(total),
        };

        // Receive through the actual transport owner. A supervised client
        // can dispatch the last response after an empty inbox check but
        // before process() captures its epoch. Waiting for a newer epoch
        // then strands that already-buffered response until another frame
        // arrives. The event receiver checks and arms the inbox atomically;
        // direct clients still finish their protocol writes before delivery.
        while pull_state.is_active() && pull_state.received() < effective_batch {
            let event =
                next_pull_event(client, cx, &mut sub, client_deadline, total_deadline).await;

            match event {
                Ok(PullReceive::Event(Some(SubscriptionEvent::Message(msg)))) => {
                    // Status replies carry no reply subject, so they were taken
                    // for foreign messages and the pull waited out its timeout,
                    // returning no error even for a deleted consumer.
                    match super::nats::status_reply(&msg) {
                        // No messages (404), or the request expired on the server
                        // (408): the pull is over and returns what it has.
                        Some((404 | 408, _)) => {
                            pull_state.observe_request_end();
                            continue;
                        }
                        Some((409, ref error))
                            if options.max_bytes.is_some() && is_pull_byte_limit_status(error) =>
                        {
                            pull_state.observe_request_end();
                            continue;
                        }
                        // 409 (consumer deleted, a pull limit exceeded), 503 (no
                        // JetStream responders) and the rest fail the pull.
                        Some((_, error)) => {
                            pull_state.observe_error(JsError::Nats(error));
                            continue;
                        }
                        None => {}
                    }
                    if let Some(remaining) = remaining_bytes.as_mut() {
                        let size = pull_message_bytes(&msg);
                        if size > *remaining {
                            pull_state.observe_error(JsError::Nats(NatsError::Protocol(
                                "JetStream pull response exceeds requested max_bytes".to_string(),
                            )));
                            continue;
                        }
                        *remaining -= size;
                    }
                    // Attach acknowledgment ownership only when the already
                    // reserved slot transfers to a returned message. Never
                    // discard a valid broker delivery due to local credit.
                    if let Some(js_msg) = Self::parse_js_message(msg, None) {
                        match delivery_credit.admit(js_msg) {
                            Ok(js_msg) => {
                                messages.push(js_msg);
                                pull_state.observe_parsed_message();
                            }
                            Err(error) => pull_state.observe_error(error),
                        }
                    } else {
                        pull_state.observe_ignored_message();
                    }
                    // The broker can finish an exactly-full byte request
                    // without a terminal status. Count every consumed byte,
                    // including bytes of an unparseable frame.
                    if remaining_bytes == Some(0) {
                        pull_state.observe_request_end();
                    }
                }
                Ok(PullReceive::Event(Some(SubscriptionEvent::Lagged { dropped }))) => {
                    pull_state.observe_error(JsError::Nats(NatsError::Protocol(format!(
                        "JetStream pull inbox overflow: {dropped} messages dropped"
                    ))));
                }
                Ok(PullReceive::Event(None)) | Err(NatsError::Closed) => pull_state.observe_closed(),
                Ok(PullReceive::TimedOut) => pull_state.observe_timeout(),
                Err(err) => pull_state.observe_error(err.into()),
            }
        }

        if let Some(deadline) = total_deadline {
            client
                .retire_request_subscription_until(cx, sub, deadline)
                .await;
        } else {
            #[allow(unused_variables)] // err used by warn! macro when tracing is enabled
            if let Err(err) = client.unsubscribe(cx, sid).await {
                warn!(
                    subject = %sub.subject(),
                    sid,
                    error = ?err,
                    "JetStream pull unsubscribe failed"
                );
                #[cfg(not(feature = "tracing-integration"))]
                let _ = &err;
            }
        }

        request_guard.disarm();
        finish_pull(messages, pull_state)
    }

    fn parse_js_message(msg: Message, pending_acks: Option<Arc<AtomicUsize>>) -> Option<JsMessage> {
        // JetStream messages have metadata in headers (reply subject format)
        // Format: $JS.ACK.<stream>.<consumer>.<delivered>.<stream_seq>.<consumer_seq>.<timestamp>.<pending>
        // Note: stream and consumer names may contain dots, so we parse
        // the 5 trailing numeric fields from the right rather than using
        // fixed left-hand indices.
        let reply = msg.reply_to?;

        if !reply.starts_with("$JS.ACK.") {
            return None;
        }

        let parts: Vec<&str> = reply.split('.').collect();
        // $JS (0), ACK (1), <stream..> , <consumer..>, delivered, stream_seq,
        // consumer_seq, timestamp, pending => at least 9 tokens when stream
        // and consumer are each a single segment; with dotted names there
        // will be more. The last 5 tokens are always the numeric fields.
        if parts.len() < 9 {
            return None;
        }

        // The v2 form, $JS.ACK.<domain>.<account hash>.<stream>.<consumer>.
        // <delivered>.<stream_seq>.<consumer_seq>.<timestamp>.<pending>.<token>,
        // has at least 12 tokens and ends in a random token. Read from the tail,
        // it put the stream sequence in `delivered` (dropping the message once
        // it no longer fit a u32) and the consumer sequence in `sequence`. As
        // nats.go does, 12 or more tokens are read by position. Shorter
        // subjects are read from the tail: pending(-1), timestamp(-2),
        // consumer_seq(-3), stream_seq(-4), delivered(-5).
        let (delivered, sequence) = if parts.len() >= 12 {
            (parts[6], parts[7])
        } else {
            (parts[parts.len() - 5], parts[parts.len() - 4])
        };
        let delivered: u32 = delivered.parse().ok()?;
        let sequence: u64 = sequence.parse().ok()?;

        Some(JsMessage {
            subject: msg.subject,
            payload: msg.payload,
            sequence,
            delivered,
            reply_subject: reply,
            ack_state: AtomicU8::new(ACK_STATE_PENDING),
            pending_acks,
        })
    }
}

enum PullReceive {
    Event(Option<SubscriptionEvent>),
    TimedOut,
}

fn pull_now(cx: &Cx) -> Time {
    cx.timer_driver()
        .map_or_else(crate::time::raw_wall_now, |driver| driver.now())
}

fn check_pull_total_deadline(cx: &Cx, deadline: Time) -> Result<(), JsError> {
    if pull_now(cx) >= deadline {
        Err(super::nats::request_timeout_error().into())
    } else {
        Ok(())
    }
}

async fn next_pull_event(
    client: &mut NatsClient,
    cx: &Cx,
    subscription: &mut Subscription,
    deadline: Option<Time>,
    total_deadline: Option<Time>,
) -> Result<PullReceive, NatsError> {
    super::nats::nats_io(cx, async {
        // An explicit total bound also stops an always-ready buffered stream.
        // Legacy collection timeouts keep their existing buffered precedence.
        if total_deadline.is_some_and(|deadline| pull_now(cx) > deadline) {
            return Ok(PullReceive::TimedOut);
        }
        // Keep responses already in the inbox ahead of request expiry, but
        // only after nats_io checks the owner and poller's cancellation.
        if let Some(event) = subscription.try_next_event() {
            return Ok(PullReceive::Event(Some(event)));
        }
        // The deadline and its wake source must share the explicit owner's clock.
        // A generic timeout borrows the poller's driver, which may be unrelated.
        let mut timer = deadline.map(|deadline| match cx.timer_driver() {
            Some(driver) => Sleep::with_timer_driver(deadline, driver),
            None => Sleep::with_wall_clock(deadline),
        });
        let mut receive = std::pin::pin!(client.next_subscription_event(cx, subscription));
        std::future::poll_fn(|task| {
            // As in NATS request waits, ready work wins at the exact boundary,
            // but a late poll must not begin another transport operation.
            if deadline.is_some_and(|deadline| pull_now(cx) > deadline) {
                return Poll::Ready(Ok(PullReceive::TimedOut));
            }
            if let Poll::Ready(event) = receive.as_mut().poll(task) {
                return Poll::Ready(event.map(PullReceive::Event));
            }
            if timer
                .as_mut()
                .is_some_and(|timer| std::pin::Pin::new(timer).poll_deadline(task).is_ready())
            {
                Poll::Ready(Ok(PullReceive::TimedOut))
            } else {
                Poll::Pending
            }
        })
        .await
    })
    .await
}

fn pull_message_bytes(message: &Message) -> usize {
    // JetStream ADR-37: the server counts original subject, ack reply,
    // raw headers and payload, excluding the NATS transport framing.
    message
        .subject
        .len()
        .saturating_add(message.reply_to.as_ref().map_or(0, String::len))
        .saturating_add(message.headers.as_ref().map_or(0, Vec::len))
        .saturating_add(message.payload.len())
}

fn is_pull_byte_limit_status(error: &NatsError) -> bool {
    // status_reply normalizes both NATS status-line and Description headers
    // into this exact form. Do not swallow other 409 failures such as a
    // deleted consumer or an exceeded consumer configuration limit.
    matches!(error, NatsError::Server(detail)
        if detail.eq_ignore_ascii_case("status 409: Message Size Exceeds MaxBytes")
            || detail.eq_ignore_ascii_case("status 409: Batch Completed"))
}

fn finish_pull(
    messages: Vec<JsMessage>,
    pull_state: PullSubscriberState,
) -> Result<Vec<JsMessage>, JsError> {
    // A client-side fetch timeout only bounds this pull request. It is not
    // enough evidence to classify the consumer or stream as invalid.
    pull_state.result().map(|()| messages)
}

#[derive(Debug)]
struct PullSubscriberState {
    batch: usize,
    received: usize,
    termination: PullSubscriberTermination,
    error: Option<JsError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PullSubscriberTermination {
    Active,
    Completed,
    Closed,
    TimedOut,
    Error,
}

impl PullSubscriberState {
    fn new(batch: usize) -> Self {
        debug_assert!(batch > 0);
        Self {
            batch,
            received: 0,
            termination: PullSubscriberTermination::Active,
            error: None,
        }
    }

    fn received(&self) -> usize {
        self.received
    }

    fn is_active(&self) -> bool {
        matches!(self.termination, PullSubscriberTermination::Active)
    }

    #[cfg(any(test, feature = "test-internals"))]
    fn termination(&self) -> PullSubscriberTermination {
        self.termination
    }

    fn observe_parsed_message(&mut self) {
        if !self.is_active() {
            return;
        }
        self.received = self.received.saturating_add(1).min(self.batch);
        if self.received >= self.batch {
            self.termination = PullSubscriberTermination::Completed;
        }
    }

    fn observe_ignored_message(&mut self) {}

    /// The server ended the pull request (no messages, or it expired).
    fn observe_request_end(&mut self) {
        if self.is_active() {
            self.termination = PullSubscriberTermination::Completed;
        }
    }

    #[cfg(any(test, feature = "test-internals"))]
    fn observe_process_ready(&mut self) {}

    fn observe_closed(&mut self) {
        if self.is_active() {
            self.termination = PullSubscriberTermination::Closed;
        }
    }

    fn observe_timeout(&mut self) {
        if self.is_active() {
            self.termination = PullSubscriberTermination::TimedOut;
        }
    }

    fn observe_error(&mut self, err: JsError) {
        if self.is_active() {
            self.termination = PullSubscriberTermination::Error;
            self.error = Some(err);
        }
    }

    fn result(self) -> Result<(), JsError> {
        match self.error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

const ACK_STATE_PENDING: u8 = 0;
const ACK_STATE_ACK_IN_FLIGHT: u8 = 1;
const ACK_STATE_ACKED: u8 = 2;
const ACK_STATE_NAK_IN_FLIGHT: u8 = 3;
const ACK_STATE_NAKED: u8 = 4;
const ACK_STATE_TERM_IN_FLIGHT: u8 = 5;
const ACK_STATE_TERMED: u8 = 6;
const ACK_STATE_ACK_CONFIRM_IN_FLIGHT: u8 = 7;
const ACK_STATE_ACK_CONFIRM_UPGRADE_IN_FLIGHT: u8 = 8;
const ACK_STATE_ACK_CONFIRMED: u8 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalAckKind {
    Ack,
    Nak,
    Term,
}

impl TerminalAckKind {
    const fn in_flight_state(self) -> u8 {
        match self {
            Self::Ack => ACK_STATE_ACK_IN_FLIGHT,
            Self::Nak => ACK_STATE_NAK_IN_FLIGHT,
            Self::Term => ACK_STATE_TERM_IN_FLIGHT,
        }
    }

    const fn committed_state(self) -> u8 {
        match self {
            Self::Ack => ACK_STATE_ACKED,
            Self::Nak => ACK_STATE_NAKED,
            Self::Term => ACK_STATE_TERMED,
        }
    }

    const fn is_idempotent(self) -> bool {
        matches!(self, Self::Ack)
    }
}

/// br-asupersync-c2gquz — compact JetStream ACK metadata returned by the real
/// reply-subject parser for fuzz harnesses.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzJsAckMetadata {
    /// Original published subject.
    pub subject: String,
    /// Parsed JetStream stream sequence number.
    pub sequence: u64,
    /// Parsed JetStream delivery count.
    pub delivered: u32,
    /// Payload length carried by the source NATS message.
    pub payload_len: usize,
}

/// br-asupersync-c2gquz — fuzz-target re-exporter for the StreamInfo parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_stream_info(payload: &[u8]) -> Result<StreamInfo, JsError> {
    JetStreamContext::parse_stream_info(payload)
}

/// br-asupersync-c2gquz — fuzz-target re-exporter for the PubAck parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_pub_ack(payload: &[u8]) -> Result<PubAck, JsError> {
    JetStreamContext::parse_pub_ack(payload)
}

/// br-asupersync-c2gquz — fuzz-target re-exporter for the API error parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_api_error(json: &str) -> JsError {
    JetStreamContext::parse_api_error(json)
}

/// br-asupersync-c2gquz — fuzz-target re-exporter for the JetStream ACK reply
/// subject parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_js_message(msg: Message) -> Option<FuzzJsAckMetadata> {
    Consumer::parse_js_message(msg, None).map(|parsed| FuzzJsAckMetadata {
        subject: parsed.subject.clone(),
        sequence: parsed.sequence,
        delivered: parsed.delivered,
        payload_len: parsed.payload.len(),
    })
}

/// br-asupersync-6ba4qs — compact control-token classification for JetStream
/// ack payload fuzzing.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzJsAckControl {
    Ack,
    Nak,
    InProgress,
    Term,
    Unknown,
}

/// br-asupersync-6ba4qs — fuzz-target re-exporter for JetStream ack control
/// payload parsing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_ack_control(payload: &[u8]) -> FuzzJsAckControl {
    match payload {
        b"+ACK" => FuzzJsAckControl::Ack,
        b"-NAK" => FuzzJsAckControl::Nak,
        b"+WPI" => FuzzJsAckControl::InProgress,
        b"+TERM" => FuzzJsAckControl::Term,
        _ => FuzzJsAckControl::Unknown,
    }
}

/// Fuzz-target re-exporter for durable consumer-name validation and alias
/// canonicalization.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_normalize_consumer_identity(
    name: Option<&str>,
    durable_name: Option<&str>,
) -> Result<Option<String>, JsError> {
    let mut config = ConsumerConfig::ephemeral();
    config.name = name.map(ToOwned::to_owned);
    config.durable_name = durable_name.map(ToOwned::to_owned);
    config.normalize_identity()?;
    Ok(config.name)
}

/// Conformance-target re-exporter for the full JetStream ConsumerConfig
/// validation boundary used by `create_consumer`.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_validate_consumer_config(
    name: Option<&str>,
    durable_name: Option<&str>,
    filter_subject: Option<&str>,
) -> Result<Option<String>, String> {
    let mut config = ConsumerConfig::ephemeral();
    config.name = name.map(ToOwned::to_owned);
    config.durable_name = durable_name.map(ToOwned::to_owned);
    config.filter_subject = filter_subject.map(ToOwned::to_owned);
    config.validate().map_err(|err| err.to_string())?;
    Ok(config.name)
}

/// Conformance-target re-exporter for push-consumer validation boundaries.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_validate_push_consumer_config(
    name: Option<&str>,
    durable_name: Option<&str>,
    deliver_subject: Option<&str>,
    filter_subject: Option<&str>,
    rate_limit_bps: Option<u64>,
) -> Result<Option<String>, String> {
    let mut config = ConsumerConfig::ephemeral();
    config.name = name.map(ToOwned::to_owned);
    config.durable_name = durable_name.map(ToOwned::to_owned);
    config.deliver_subject = deliver_subject.map(ToOwned::to_owned);
    config.filter_subject = filter_subject.map(ToOwned::to_owned);
    config.rate_limit_bps = rate_limit_bps;
    config.validate().map_err(|err| err.to_string())?;
    Ok(config.name)
}

/// Fuzz-target re-exporter for the JetStream stream-name length cap.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub const fn fuzz_stream_name_max_bytes() -> usize {
    MAX_NAME_BYTES
}

/// Fuzz-target re-exporter for JetStream stream-name validation.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_validate_stream_name(name: &str) -> Result<(), String> {
    ConsumerConfig::validate_stream_name(name).map_err(|err| err.to_string())
}

/// Fuzz-target re-exporter for the JetStream stream subject byte cap.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub const fn fuzz_stream_subject_max_bytes() -> usize {
    MAX_STREAM_SUBJECT_BYTES
}

/// Fuzz-target re-exporter for whole-stream configuration validation.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_validate_stream_config(config: &StreamConfig) -> Result<String, String> {
    config.validate().map_err(|err| err.to_string())?;
    Ok(config.to_json())
}

/// Fuzz-target formatter export for DeliverByStartTime wall-clock serialization.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_format_deliver_by_start_time_rfc3339(time: SystemTime) -> String {
    format_system_time_rfc3339(time)
}

/// Fuzz-target JSON export for DeliverByStartTime consumer configuration.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_consumer_config_deliver_by_start_time_json(time: SystemTime) -> String {
    ConsumerConfig::ephemeral()
        .deliver_policy(DeliverPolicy::ByStartTime(time))
        .to_json()
}

/// Compact snapshot of the publish-side backpressure gate for audit and fuzz
/// harnesses.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzJetStreamPublishBackpressureSnapshot {
    pub effective_max_in_flight_publishes: usize,
    pub max_waiters: usize,
    pub acquired: bool,
    pub in_flight_publishes_after: usize,
    pub refused_publishes: usize,
    pub pressure_level: Option<String>,
    pub error: Option<String>,
}

#[cfg(feature = "test-internals")]
fn quantile_from_sorted_micros(samples: &[u64], numerator: usize, denominator: usize) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let span = samples.len().saturating_sub(1);
    let rank = (span.saturating_mul(numerator) + denominator.saturating_sub(1)) / denominator;
    samples[rank]
}

/// Deterministic tail-evidence snapshot for the current refusal-only publish
/// policy. The modeled wait is exact because this controller never parks
/// waiters: each attempt either acquires immediately or is refused immediately.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzJetStreamPublishBackpressureTailSnapshot {
    pub tail_sample_count: usize,
    pub accepted_count: usize,
    pub refused_count: usize,
    pub waiter_queue_absent: bool,
    pub waiter_fairness_mode: String,
    pub refusal_only_policy: bool,
    pub tail_evidence_mode: String,
    pub pressure_level: Option<String>,
    pub publish_wait_latency_p95_micros: u64,
    pub publish_wait_latency_p99_micros: u64,
    pub publish_wait_latency_p999_micros: u64,
}

/// Deterministic cohort-tail snapshot for the current refusal-only publish
/// policy across many independent JetStream contexts. This is a finite-capacity
/// M/G/1/1 loss-system certificate per publisher: no waiter queue exists, so
/// each publisher either acquires immediately or is refused immediately.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzJetStreamPublishBackpressureCohortSnapshot {
    pub publisher_count: usize,
    pub occupied_publisher_count: usize,
    pub accepted_count: usize,
    pub refused_count: usize,
    pub waiter_queue_absent: bool,
    pub waiter_fairness_mode: String,
    pub refusal_only_policy: bool,
    pub queueing_model: String,
    pub multi_publisher_tail_evidence_present: bool,
    pub publish_wait_latency_p95_micros: u64,
    pub publish_wait_latency_p99_micros: u64,
    pub publish_wait_latency_p999_micros: u64,
}

/// Test-internals probe for the publish-side backpressure controller.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_probe_publish_backpressure(
    pressure_headroom: Option<f32>,
    preexisting_in_flight_publishes: usize,
) -> FuzzJetStreamPublishBackpressureSnapshot {
    let gate = JetStreamPublishBackpressureGate::new(Default::default());
    gate.in_flight_publishes
        .store(preexisting_in_flight_publishes, Ordering::Relaxed);

    let mut cx = Cx::new(
        crate::types::RegionId::new_for_test(0, 1),
        crate::types::TaskId::testing_default(),
        crate::types::Budget::INFINITE,
    );
    let pressure_level = if let Some(headroom) = pressure_headroom {
        let pressure = Arc::new(crate::types::SystemPressure::with_headroom(headroom));
        let label = pressure.level_label().to_string();
        cx = cx.with_pressure(pressure);
        Some(label)
    } else {
        None
    };

    let effective_max_in_flight_publishes = gate.effective_max_in_flight_publishes(&cx);
    let probe = gate.begin_publish(&cx, "audit.subject");
    let (acquired, error) = match probe {
        Ok(permit) => {
            drop(permit);
            (true, None)
        }
        Err(err) => (false, Some(err.to_string())),
    };

    FuzzJetStreamPublishBackpressureSnapshot {
        effective_max_in_flight_publishes,
        max_waiters: gate.policy.max_waiters,
        acquired,
        in_flight_publishes_after: gate.in_flight_publishes.load(Ordering::Relaxed),
        refused_publishes: gate.refused_publishes.load(Ordering::Relaxed),
        pressure_level,
        error,
    }
}

/// Deterministic tail-evidence probe for the current publish-side refusal
/// controller.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_probe_publish_backpressure_tail_evidence(
    pressure_headroom: Option<f32>,
    preexisting_in_flight_publishes: usize,
    attempts: usize,
) -> FuzzJetStreamPublishBackpressureTailSnapshot {
    let gate = JetStreamPublishBackpressureGate::new(Default::default());
    gate.in_flight_publishes
        .store(preexisting_in_flight_publishes, Ordering::Relaxed);

    let mut cx = Cx::new(
        crate::types::RegionId::new_for_test(0, 1),
        crate::types::TaskId::testing_default(),
        crate::types::Budget::INFINITE,
    );
    let pressure_level = if let Some(headroom) = pressure_headroom {
        let pressure = Arc::new(crate::types::SystemPressure::with_headroom(headroom));
        let label = pressure.level_label().to_string();
        cx = cx.with_pressure(pressure);
        Some(label)
    } else {
        None
    };

    let attempts = attempts.max(1);
    let mut accepted_count = 0usize;
    let mut wait_samples_micros = Vec::with_capacity(attempts);
    for _ in 0..attempts {
        match gate.begin_publish(&cx, "audit.subject") {
            Ok(permit) => {
                accepted_count += 1;
                wait_samples_micros.push(0);
                drop(permit);
            }
            Err(_) => {
                wait_samples_micros.push(0);
            }
        }
    }
    wait_samples_micros.sort_unstable();

    FuzzJetStreamPublishBackpressureTailSnapshot {
        tail_sample_count: wait_samples_micros.len(),
        accepted_count,
        refused_count: gate.refused_publishes.load(Ordering::Relaxed),
        waiter_queue_absent: DEFAULT_MAX_PUBLISH_WAITERS == 0,
        waiter_fairness_mode: "vacuous_zero_wait_refusal".to_string(),
        refusal_only_policy: DEFAULT_MAX_PUBLISH_WAITERS == 0,
        tail_evidence_mode: "zero_wait_refusal_only".to_string(),
        pressure_level,
        publish_wait_latency_p95_micros: quantile_from_sorted_micros(&wait_samples_micros, 95, 100),
        publish_wait_latency_p99_micros: quantile_from_sorted_micros(&wait_samples_micros, 99, 100),
        publish_wait_latency_p999_micros: quantile_from_sorted_micros(
            &wait_samples_micros,
            999,
            1000,
        ),
    }
}

/// Deterministic multi-publisher tail-evidence probe for the current
/// conservative refusal-only controller.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_probe_publish_backpressure_cohort_tail_evidence(
    publisher_count: usize,
    occupied_publisher_count: usize,
) -> FuzzJetStreamPublishBackpressureCohortSnapshot {
    let publisher_count = publisher_count.max(1);
    let occupied_publisher_count = occupied_publisher_count.min(publisher_count);
    let mut wait_samples_micros = Vec::with_capacity(publisher_count);
    let mut accepted_count = 0usize;
    let mut refused_count = 0usize;

    for publisher_index in 0..publisher_count {
        let gate = JetStreamPublishBackpressureGate::new(Default::default());
        if publisher_index < occupied_publisher_count {
            gate.in_flight_publishes.store(1, Ordering::Relaxed);
        }
        let cx = Cx::new(
            crate::types::RegionId::new_for_test(0, 1),
            crate::types::TaskId::testing_default(),
            crate::types::Budget::INFINITE,
        );
        match gate.begin_publish(&cx, "audit.subject") {
            Ok(permit) => {
                accepted_count += 1;
                wait_samples_micros.push(0);
                drop(permit);
            }
            Err(_) => {
                refused_count += 1;
                wait_samples_micros.push(0);
            }
        }
    }

    wait_samples_micros.sort_unstable();
    FuzzJetStreamPublishBackpressureCohortSnapshot {
        publisher_count,
        occupied_publisher_count,
        accepted_count,
        refused_count,
        waiter_queue_absent: DEFAULT_MAX_PUBLISH_WAITERS == 0,
        waiter_fairness_mode: "vacuous_zero_wait_refusal".to_string(),
        refusal_only_policy: DEFAULT_MAX_PUBLISH_WAITERS == 0,
        queueing_model: "mg11_loss_system".to_string(),
        multi_publisher_tail_evidence_present: true,
        publish_wait_latency_p95_micros: quantile_from_sorted_micros(&wait_samples_micros, 95, 100),
        publish_wait_latency_p99_micros: quantile_from_sorted_micros(&wait_samples_micros, 99, 100),
        publish_wait_latency_p999_micros: quantile_from_sorted_micros(
            &wait_samples_micros,
            999,
            1000,
        ),
    }
}

/// Test-internals constructor for a minimal consumer with a configurable
/// `max_ack_pending` budget.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_create_test_consumer(max_ack_pending: usize) -> Consumer {
    Consumer {
        stream: "TEST_STREAM".to_string(),
        name: "test_consumer".to_string(),
        prefix: "$JS.API".to_string(),
        pending_acks: Arc::new(AtomicUsize::new(0)),
        max_ack_pending: max_ack_pending.max(1),
        pull_delivery_reserved: Mutex::new(0),
        pull_rate_limiter: PullRateLimiter::new(),
    }
}

/// Test-internals getter for the consumer-side `max_ack_pending` limit.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_consumer_max_ack_pending(consumer: &Consumer) -> usize {
    consumer.max_ack_pending
}

/// Test-internals shim for incrementing the pending-ack counter.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_consumer_increment_pending(consumer: &Consumer) -> bool {
    consumer.increment_pending()
}

/// Test-internals shim for decrementing the pending-ack counter.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_consumer_decrement_pending(consumer: &Consumer) {
    consumer.decrement_pending();
}

/// Test-internals constructor for a pending JetStream message that shares the
/// consumer's flow-control counter.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_create_test_js_message(sequence: u64, consumer: Option<&Consumer>) -> JsMessage {
    JsMessage {
        subject: "orders.new".to_string(),
        payload: b"test payload".to_vec(),
        sequence,
        delivered: 1,
        reply_subject: "$JS.ACK.TEST_STREAM.test_consumer.1.1.1.1234567890.0".to_string(),
        ack_state: AtomicU8::new(ACK_STATE_PENDING),
        pending_acks: consumer.map(|consumer| Arc::clone(&consumer.pending_acks)),
    }
}

/// Compact termination classes for the pull-subscriber loop state machine.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzPullSubscriberTerminal {
    Active,
    Completed,
    Closed,
    TimedOut,
    Error,
}

/// Step kinds accepted by the pull-subscriber loop reducer.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzPullSubscriberStep {
    ParsedMessage,
    IgnoredMessage,
    ProcessReady,
    ProcessClosed,
    ProcessTimedOut,
    ProcessError,
}

/// Snapshot of the pull-subscriber loop state for fuzzing.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzPullSubscriberState {
    pub batch: usize,
    pub received: usize,
    pub ignored: usize,
    pub terminal: FuzzPullSubscriberTerminal,
}

/// Fuzz-target reducer for the JetStream pull-subscriber loop state machine.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_apply_pull_subscriber_step(
    state: &mut FuzzPullSubscriberState,
    step: FuzzPullSubscriberStep,
) {
    let batch = state.batch.max(1);
    let mut inner = PullSubscriberState {
        batch,
        received: state.received.min(batch),
        termination: match state.terminal {
            FuzzPullSubscriberTerminal::Active => PullSubscriberTermination::Active,
            FuzzPullSubscriberTerminal::Completed => PullSubscriberTermination::Completed,
            FuzzPullSubscriberTerminal::Closed => PullSubscriberTermination::Closed,
            FuzzPullSubscriberTerminal::TimedOut => PullSubscriberTermination::TimedOut,
            FuzzPullSubscriberTerminal::Error => PullSubscriberTermination::Error,
        },
        error: None,
    };

    match step {
        FuzzPullSubscriberStep::ParsedMessage => inner.observe_parsed_message(),
        FuzzPullSubscriberStep::IgnoredMessage => {
            if inner.is_active() {
                state.ignored = state.ignored.saturating_add(1);
            }
            inner.observe_ignored_message();
        }
        FuzzPullSubscriberStep::ProcessReady => inner.observe_process_ready(),
        FuzzPullSubscriberStep::ProcessClosed => inner.observe_closed(),
        FuzzPullSubscriberStep::ProcessTimedOut => inner.observe_timeout(),
        FuzzPullSubscriberStep::ProcessError => {
            inner.observe_error(JsError::InvalidConfig("fuzz-process-error".to_string()));
        }
    }

    state.batch = batch;
    state.received = inner.received();
    state.terminal = match inner.termination() {
        PullSubscriberTermination::Active => FuzzPullSubscriberTerminal::Active,
        PullSubscriberTermination::Completed => FuzzPullSubscriberTerminal::Completed,
        PullSubscriberTermination::Closed => FuzzPullSubscriberTerminal::Closed,
        PullSubscriberTermination::TimedOut => FuzzPullSubscriberTerminal::TimedOut,
        PullSubscriberTermination::Error => FuzzPullSubscriberTerminal::Error,
    };
}

/// Ordered-consumer reducer phases for reset-on-gap handling.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzOrderedConsumerPhase {
    Tracking,
    ResetPending,
}

/// Step kinds accepted by the ordered-consumer gap-reset reducer.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzOrderedConsumerStep {
    Observe { sequence: u64, delivered: u32 },
    CompleteReset,
}

/// Snapshot of ordered-consumer sequence tracking state for fuzzing.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzOrderedConsumerState {
    pub phase: FuzzOrderedConsumerPhase,
    pub last_sequence: Option<u64>,
    pub accepted_messages: u64,
    pub reset_count: u32,
    pub pending_gap_from: Option<u64>,
}

/// Fuzz-target reducer for ordered-consumer reset-on-gap sequencing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_apply_ordered_consumer_step(
    state: &mut FuzzOrderedConsumerState,
    step: FuzzOrderedConsumerStep,
) {
    match step {
        FuzzOrderedConsumerStep::Observe {
            sequence,
            delivered,
        } => match state.phase {
            FuzzOrderedConsumerPhase::Tracking => {
                let contiguous = state
                    .last_sequence
                    .is_none_or(|last| sequence == last.saturating_add(1));
                if delivered == 1 && contiguous {
                    state.last_sequence = Some(sequence);
                    state.accepted_messages = state.accepted_messages.saturating_add(1);
                } else {
                    state.phase = FuzzOrderedConsumerPhase::ResetPending;
                    state.reset_count = state.reset_count.saturating_add(1);
                    state.pending_gap_from = state.last_sequence.map(|last| last.saturating_add(1));
                }
            }
            FuzzOrderedConsumerPhase::ResetPending => {}
        },
        FuzzOrderedConsumerStep::CompleteReset => {
            if matches!(state.phase, FuzzOrderedConsumerPhase::ResetPending) {
                state.phase = FuzzOrderedConsumerPhase::Tracking;
                state.last_sequence = None;
                state.pending_gap_from = None;
            }
        }
    }
}

/// Terminal states for local MaxDeliver-per-message enforcement fuzzing.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzMaxDeliverTerminal {
    Pending,
    Acked,
    DeadLettered,
}

/// Step kinds accepted by the MaxDeliver enforcement reducer.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzMaxDeliverStep {
    Redeliver,
    Ack,
    ResetMessage,
}

/// Snapshot of per-message MaxDeliver enforcement state for fuzzing.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzMaxDeliverState {
    pub max_deliver: i64,
    pub delivered: u32,
    pub accepted_deliveries: u32,
    pub rejected_deliveries: u32,
    pub dlq_messages: u32,
    pub terminal: FuzzMaxDeliverTerminal,
}

/// Fuzz-target reducer for local MaxDeliver-per-message poison routing.
///
/// JetStream itself keeps maxed-out messages in the stream and emits an
/// advisory when `MaxDeliver` is exceeded. This reducer models the runtime's
/// local policy seam: once a message arrives with `delivered > max_deliver`,
/// stop surfacing it to worker code and classify it for dead-letter handling.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_apply_max_deliver_step(state: &mut FuzzMaxDeliverState, step: FuzzMaxDeliverStep) {
    let max_deliver = state.max_deliver.max(-1);

    match step {
        FuzzMaxDeliverStep::Redeliver => match state.terminal {
            FuzzMaxDeliverTerminal::Pending => {
                let delivered = state.delivered.saturating_add(1);
                state.delivered = delivered;

                if max_deliver >= 0 && i64::from(delivered) > max_deliver {
                    state.rejected_deliveries = state.rejected_deliveries.saturating_add(1);
                    state.dlq_messages = state.dlq_messages.saturating_add(1);
                    state.terminal = FuzzMaxDeliverTerminal::DeadLettered;
                } else {
                    state.accepted_deliveries = state.accepted_deliveries.saturating_add(1);
                }
            }
            FuzzMaxDeliverTerminal::Acked | FuzzMaxDeliverTerminal::DeadLettered => {
                state.rejected_deliveries = state.rejected_deliveries.saturating_add(1);
            }
        },
        FuzzMaxDeliverStep::Ack => {
            if matches!(state.terminal, FuzzMaxDeliverTerminal::Pending) && state.delivered > 0 {
                state.terminal = FuzzMaxDeliverTerminal::Acked;
            }
        }
        FuzzMaxDeliverStep::ResetMessage => {
            state.delivered = 0;
            state.terminal = FuzzMaxDeliverTerminal::Pending;
        }
    }
}

impl JsMessage {
    /// Acknowledge the message (marks as processed).
    ///
    /// Repeating `ack()` after a successful explicit ack is a no-op:
    /// JetStream treats `+ACK` as idempotent, so the client returns
    /// `Ok(())` without sending a second wire frame. On a transient
    /// publish failure the message is **not** marked acknowledged, so
    /// the caller can retry (br-asupersync-vl5agi).
    ///
    /// This does not wait for the broker to confirm receipt. Use
    /// [`Self::ack_confirmed`] when that confirmation is required.
    pub async fn ack(&self, client: &mut NatsClient, cx: &Cx) -> Result<(), JsError> {
        self.publish_terminal_ack(client, cx, Cow::Borrowed(b"+ACK"), TerminalAckKind::Ack)
            .await
    }

    /// Acknowledge the message and wait for the broker to confirm receipt.
    ///
    /// Sends `+ACK` to the delivered reply subject with a temporary reply
    /// inbox, then waits for the broker's acknowledgment response. The
    /// wait uses the client's configured request timeout and observes `cx`
    /// cancellation. Pending consumer credit is released once the response
    /// arrives, and [`Self::is_ack_confirmed`] then returns `true`.
    ///
    /// Calling this after a successful plain [`Self::ack`] still sends a
    /// confirmation request; it does not release consumer credit a second
    /// time. Repeating it after successful confirmation is a no-op. Other
    /// terminal acknowledgments already in flight, negative acknowledgments,
    /// and termination return [`JsError::AlreadyAcknowledged`].
    ///
    /// On error, cancellation, or a dropped future, the previous local state
    /// and pending credit are preserved. The broker may already have processed
    /// the acknowledgment even if its response was lost; retrying this method
    /// is safe because `+ACK` is idempotent. Confirmation covers the broker's
    /// acknowledgment, not side effects performed while processing the message.
    ///
    /// ```ignore
    /// process_order(&message.payload);
    /// message.ack_confirmed(&mut client, &cx).await?;
    /// assert!(message.is_ack_confirmed());
    /// ```
    pub async fn ack_confirmed(&self, client: &mut NatsClient, cx: &Cx) -> Result<(), JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        let (previous_state, in_flight) = loop {
            let previous_state = self.ack_state.load(Ordering::Acquire);
            let in_flight = match previous_state {
                ACK_STATE_PENDING => ACK_STATE_ACK_CONFIRM_IN_FLIGHT,
                ACK_STATE_ACKED => ACK_STATE_ACK_CONFIRM_UPGRADE_IN_FLIGHT,
                ACK_STATE_ACK_CONFIRMED => return Ok(()),
                _ => return Err(JsError::AlreadyAcknowledged),
            };
            if self
                .ack_state
                .compare_exchange(
                    previous_state,
                    in_flight,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                break (previous_state, in_flight);
            }
        };

        let _reservation = InFlightAck {
            state: &self.ack_state,
            in_flight,
            previous_state,
        };
        let reply = client.request(cx, &self.reply_subject, b"+ACK").await?;
        validate_ack_confirmation(&reply)?;

        self.ack_state
            .store(ACK_STATE_ACK_CONFIRMED, Ordering::Release);
        if previous_state == ACK_STATE_PENDING {
            if let Some(ref pending) = self.pending_acks {
                decrement_pending_counter(pending);
            }
        }
        Ok(())
    }

    /// Negative acknowledge (request redelivery).
    ///
    /// Returns `Err(JsError::AlreadyAcknowledged)` if the message was
    /// previously acknowledged, nacked, or terminated. On a transient
    /// publish failure the message is **not** marked acknowledged.
    /// (br-asupersync-vl5agi)
    pub async fn nack(&self, client: &mut NatsClient, cx: &Cx) -> Result<(), JsError> {
        self.publish_terminal_ack(
            client,
            cx,
            build_nak_payload(Duration::ZERO),
            TerminalAckKind::Nak,
        )
        .await
    }

    /// Negative acknowledge with a delayed redelivery request.
    ///
    /// Matches the nats.go JetStream reference wire format:
    /// `-NAK {"delay": <nanoseconds>}` for positive delays and bare
    /// `-NAK` for zero delay.
    pub async fn nack_with_delay(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        delay: Duration,
    ) -> Result<(), JsError> {
        self.publish_terminal_ack(client, cx, build_nak_payload(delay), TerminalAckKind::Nak)
            .await
    }

    /// Acknowledge in progress (extend ack deadline).
    ///
    /// Does **not** transition the terminal ack state — `+WPI` is a
    /// keepalive, multiple in-progress signals per message are legal.
    pub async fn in_progress(&self, client: &mut NatsClient, cx: &Cx) -> Result<(), JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        client.publish(cx, &self.reply_subject, b"+WPI").await?;
        Ok(())
    }

    /// Terminate processing (do not redeliver).
    ///
    /// Returns `Err(JsError::AlreadyAcknowledged)` if the message was
    /// previously acknowledged, nacked, or terminated. On a transient
    /// publish failure the message is **not** marked acknowledged.
    /// (br-asupersync-vl5agi)
    pub async fn term(&self, client: &mut NatsClient, cx: &Cx) -> Result<(), JsError> {
        self.publish_terminal_ack(client, cx, Cow::Borrowed(b"+TERM"), TerminalAckKind::Term)
            .await
    }

    /// Shared body for `ack` / `nack` / `term`.
    ///
    /// Reserves the terminal-ack slot via an in-flight state, publishes the
    /// ack frame, and commits the final terminal state on success. Publish
    /// failure rolls the state back to pending so the caller can retry.
    /// Previously the ack flag was set unconditionally before publish, which
    /// meant a transient `client.publish` error left the message permanently
    /// \"acked\" with no path back. (br-asupersync-vl5agi)
    ///
    /// A concurrent terminal acknowledgment sees `AlreadyAcknowledged`
    /// while a first acknowledgment is in flight. An `ack()` remains a no-op
    /// after a successful positive acknowledgment, including while a later
    /// confirmation request is upgrading that acknowledgment.
    async fn publish_terminal_ack(
        &self,
        client: &mut NatsClient,
        cx: &Cx,
        payload: Cow<'_, [u8]>,
        kind: TerminalAckKind,
    ) -> Result<(), JsError> {
        cx.checkpoint().map_err(|_| NatsError::Cancelled)?;

        let in_flight = kind.in_flight_state();
        let committed = kind.committed_state();

        loop {
            match self.ack_state.load(Ordering::Acquire) {
                ACK_STATE_PENDING => {
                    if self
                        .ack_state
                        .compare_exchange(
                            ACK_STATE_PENDING,
                            in_flight,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        break;
                    }
                }
                state
                    if kind.is_idempotent()
                        && matches!(
                            state,
                            ACK_STATE_ACKED
                                | ACK_STATE_ACK_CONFIRM_UPGRADE_IN_FLIGHT
                                | ACK_STATE_ACK_CONFIRMED
                        ) =>
                {
                    return Ok(());
                }
                _ => return Err(JsError::AlreadyAcknowledged),
            }
        }

        // If this future is dropped mid-publish (a timeout, a cancelled
        // select), the reservation is rolled back: left in flight, every later
        // ack returned AlreadyAcknowledged and the pending credit was never
        // released.
        let _reservation = InFlightAck {
            state: &self.ack_state,
            in_flight,
            previous_state: ACK_STATE_PENDING,
        };

        // The server takes acks only on the reply subject exactly as delivered:
        // it subscribes `$JS.ACK.<stream>.<consumer>` plus five tokens. A
        // subject with anything appended matched no subscription, so every
        // ack, nak and term was dropped while this call returned Ok.
        match client
            .publish(cx, &self.reply_subject, payload.as_ref())
            .await
        {
            Ok(()) => {
                self.ack_state.store(committed, Ordering::Release);
                // Decrement pending ack count for flow control
                if let Some(ref pending) = self.pending_acks {
                    decrement_pending_counter(pending);
                }
                Ok(())
            }
            Err(err) => Err(JsError::Nats(err)),
        }
    }
}

/// Restores the previous terminal-ack state on error or a dropped future.
/// A finished operation has already stored its outcome, so the guard then
/// does nothing. Only this guard publishes rollback: an earlier rollback
/// would let a racing retry reserve the same state before this guard drops.
struct InFlightAck<'a> {
    state: &'a AtomicU8,
    in_flight: u8,
    previous_state: u8,
}

impl Drop for InFlightAck<'_> {
    fn drop(&mut self) {
        let _ = self.state.compare_exchange(
            self.in_flight,
            self.previous_state,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Informational and error status frames do not prove that the broker
/// accepted the acknowledgment, even if generic NATS request/reply delivered
/// them to the temporary inbox. Successful response bodies are left opaque,
/// matching the NATS reference client's DoubleAck behavior.
fn validate_ack_confirmation(reply: &Message) -> Result<(), JsError> {
    let Some(headers) = reply.headers.as_deref() else {
        return Ok(());
    };
    let header_text = std::str::from_utf8(headers).map_err(|_| {
        NatsError::Protocol("invalid JetStream acknowledgment confirmation headers".to_string())
    })?;
    let validate_status = |value: &str| {
        if matches!(value.parse::<u16>(), Ok(200..=299)) {
            Ok(())
        } else {
            Err(NatsError::Protocol(format!(
                "unexpected JetStream acknowledgment confirmation status: {value}"
            )))
        }
    };
    let mut lines = header_text.split("\r\n");
    let first_line = lines.next().unwrap_or_default();
    if let Some(status) = first_line.strip_prefix("NATS/1.0 ") {
        validate_status(status.split_whitespace().next().unwrap_or_default())?;
    } else if first_line != "NATS/1.0" {
        return Err(NatsError::Protocol(
            "invalid JetStream acknowledgment confirmation status line".to_string(),
        )
        .into());
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("Status") {
                validate_status(value.trim())?;
            }
        }
    }
    Ok(())
}

fn build_nak_payload(delay: Duration) -> Cow<'static, [u8]> {
    if delay.is_zero() {
        Cow::Borrowed(b"-NAK")
    } else {
        Cow::Owned(format!("-NAK {{\"delay\": {}}}", delay.as_nanos()).into_bytes())
    }
}

// Helper functions

/// Escape a string for safe embedding in JSON values.
/// Handles `"`, `\`, and control characters.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                // \uXXXX for the Unicode code point (not per-byte)
                write!(&mut out, "\\u{:04x}", c as u32).expect("write to String");
            }
            c => out.push(c),
        }
    }
    out
}

fn has_json_api_error(json: &str) -> bool {
    extract_json_object(json, "error")
        .is_some_and(|error_json| extract_json_u64(error_json, "code").is_some())
}

fn json_value_after_key<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let mut search_start = 0;

    while search_start < json.len() {
        let quote_start = search_start + json[search_start..].find('"')?;
        let (matches_key, after_quote) = scan_json_string_literal(json, quote_start, key)?;
        search_start = after_quote;

        if !matches_key {
            continue;
        }

        if let Some(after_colon) = json[after_quote..].trim_start().strip_prefix(':') {
            return Some(after_colon.trim_start());
        }
    }

    None
}

fn scan_json_string_literal(json: &str, quote_start: usize, key: &str) -> Option<(bool, usize)> {
    // Ensure quote_start + 1 doesn't overflow or go out of bounds
    if quote_start.saturating_add(1) >= json.len() {
        return None;
    }

    let mut key_chars = key.chars();
    let mut matches_key = true;
    let mut escaped = false;

    for (offset, ch) in json[quote_start + 1..].char_indices() {
        let idx = quote_start.saturating_add(1).saturating_add(offset);

        if escaped {
            matches_key = false;
            escaped = false;
            continue;
        }

        match ch {
            '\\' => {
                matches_key = false;
                escaped = true;
            }
            '"' => return Some((matches_key && key_chars.next().is_none(), idx + 1)),
            _ => {
                if key_chars.next() != Some(ch) {
                    matches_key = false;
                }
            }
        }
    }

    None
}

fn extract_json_object<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    json_object_prefix(json_value_after_key(json, key)?)
}

fn json_object_prefix(rest: &str) -> Option<&str> {
    if !rest.starts_with('{') {
        return None;
    }

    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }

        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&rest[..=idx]);
                }
            }
            _ => {}
        }
    }

    None
}

fn extract_json_string_simple(json: &str, key: &str) -> Option<String> {
    let rest = json_value_after_key(json, key)?;
    parse_json_string_literal(rest).map(|(value, _)| value)
}

/// A JSON array of strings, such as a stream's `subjects`.
fn extract_json_string_array(json: &str, key: &str) -> Option<Vec<String>> {
    let mut rest = json_value_after_key(json, key)?
        .strip_prefix('[')?
        .trim_start();
    let mut values = Vec::new();
    if rest.starts_with(']') {
        return Some(values);
    }
    loop {
        let (value, after) = parse_json_string_literal(rest)?;
        values.push(value);
        let after = after.trim_start();
        if after.starts_with(']') {
            return Some(values);
        }
        rest = after.strip_prefix(',')?.trim_start();
    }
}

/// Decodes the JSON string literal at the start of `rest`; returns it and the
/// text after its closing quote.
fn parse_json_string_literal(rest: &str) -> Option<(String, &str)> {
    let slice = rest.strip_prefix('"')?;
    // Walk forward, respecting backslash escapes and building unescaped string
    let mut chars = slice.char_indices();
    let mut result = String::new();
    loop {
        match chars.next()? {
            (idx, '"') => return Some((result, &slice[idx + 1..])),
            (_, '\\') => {
                let (_, esc) = chars.next()?;
                match esc {
                    'b' => result.push('\x08'),
                    'f' => result.push('\x0C'),
                    'n' => result.push('\n'),
                    'r' => result.push('\r'),
                    't' => result.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            let (_, h) = chars.next()?;
                            hex.push(h);
                        }
                        if let Ok(val) = u32::from_str_radix(&hex, 16) {
                            if let Some(c) = std::char::from_u32(val) {
                                result.push(c);
                            } else {
                                result.push(std::char::REPLACEMENT_CHARACTER);
                            }
                        } else {
                            result.push(std::char::REPLACEMENT_CHARACTER);
                        }
                    }
                    _ => result.push(esc),
                }
            }
            (_, c) => result.push(c),
        }
    }
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let rest = json_value_after_key(json, key)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn extract_json_i64_simple(json: &str, key: &str) -> Option<i64> {
    let rest = json_value_after_key(json, key)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let rest = json_value_after_key(json, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
fn base64_encode(data: &[u8]) -> String {
    // Simple base64 encoding
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();

    for chunk in data.chunks(3) {
        let n = match chunk.len() {
            1 => (u32::from(chunk[0]) << 16, 2),
            2 => ((u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8), 3),
            3 => (
                (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]),
                4,
            ),
            _ => continue,
        };

        for i in 0..n.1 {
            let idx = ((n.0 >> (18 - 6 * i)) & 0x3F) as usize;
            result.push(ALPHABET[idx] as char);
        }
    }

    // Padding
    let padding = (3 - data.len() % 3) % 3;
    for _ in 0..padding {
        result.push('=');
    }

    result
}

fn random_id(cx: &Cx) -> String {
    format!("{:016x}", cx.random_u64())
}

fn duration_to_nanos_saturating(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

fn validate_stream_subject_pattern(subject: &str) -> Result<(), &'static str> {
    if subject.is_empty() {
        return Err("must be non-empty");
    }
    if subject.len() > MAX_STREAM_SUBJECT_BYTES {
        return Err("exceeds the 4096-byte NATS subject bound");
    }

    let tokens: Vec<_> = subject.split('.').collect();
    let token_count = tokens.len();
    if tokens.iter().any(|token| {
        token.is_empty()
            || token
                .chars()
                .any(|ch| ch.is_ascii_control() || ch.is_whitespace())
    }) {
        return Err("contains empty tokens, whitespace, or control characters");
    }

    for (index, token) in tokens.into_iter().enumerate() {
        match token {
            "*" => {}
            ">" if index.saturating_add(1) == token_count => {}
            ">" => return Err("contains an invalid NATS wildcard placement"),
            _ if token.contains('*') || token.contains('>') => {
                return Err("contains an invalid NATS wildcard placement");
            }
            _ => {}
        }
    }

    Ok(())
}

fn format_system_time_rfc3339(time: SystemTime) -> String {
    const NANOS_PER_SEC: i128 = 1_000_000_000;
    const SECS_PER_DAY: i128 = 86_400;

    let total_nanos = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
        Err(err) => -i128::try_from(err.duration().as_nanos()).unwrap_or(i128::MAX),
    };
    let total_secs = total_nanos.div_euclid(NANOS_PER_SEC);
    let nanos = total_nanos.rem_euclid(NANOS_PER_SEC) as u32;
    let days = total_secs.div_euclid(SECS_PER_DAY);
    let secs_of_day = total_secs.rem_euclid(SECS_PER_DAY) as u32;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096).div_euclid(365);
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2).div_euclid(153);
    let day = doy - (153 * mp + 2).div_euclid(5) + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z",
        month = month as u32,
        day = day as u32
    )
}

fn compute_client_deadline(now: Time, pull_timeout: Duration, slack: Duration) -> Option<Time> {
    if pull_timeout.is_zero() {
        None
    } else {
        let timeout_dur = pull_timeout.saturating_add(slack);
        Some(now.saturating_add_nanos(duration_to_nanos_saturating(timeout_dur)))
    }
}

fn build_pull_request_json(batch: usize, expires: i64, max_bytes: Option<usize>) -> String {
    let mut request = format!("{{\"batch\":{batch},\"expires\":{expires}");
    if let Some(max_bytes) = max_bytes {
        write!(&mut request, ",\"max_bytes\":{max_bytes}").expect("write to String");
    }
    request.push('}');
    request
}

#[cfg(test)]
#[path = "jetstream_inline_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "jetstream_dedup_boundary_audit.rs"]
mod jetstream_dedup_boundary_audit;

#[cfg(test)]
#[path = "jetstream_flow_control_audit.rs"]
mod jetstream_flow_control_audit;
