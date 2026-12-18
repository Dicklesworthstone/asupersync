//! Request-level TLS 1.3 0-RTT early-data provenance, anti-replay stores,
//! bounded audit metadata, and pre-dispatch enforcement.
//!
//! TLS 1.3 0-RTT early data is replayable within the resumption ticket window
//! (RFC 8446 §8, RFC 8470). To prevent replay attacks without losing safe 0-RTT
//! capability:
//!
//! 1. [`EarlyDataTrackerHandle`] binds each accepted [`super::TlsStream`] to its
//!    exact cryptographic early-data byte boundary (`[0, early_data_bytes_total)`
//!    vs `[early_data_bytes_total, ∞)`).
//! 2. [`EarlyDataProvenance`] distinguishes pure post-handshake requests
//!    (`PostHandshake`), pure 0-RTT requests (`EarlyData`), requests spanning
//!    the 0-RTT/1-RTT boundary (`MixedEarlyAndPostHandshake`, treated as
//!    replay-exposed per RFC 8470 §5), and `Ambiguous` provenance (always
//!    failed closed).
//! 3. [`EarlyDataEnforcer`] screens every request BEFORE application dispatch
//!    according to [`EarlyDataReplayProtection`], consulting a configured
//!    [`EarlyDataReplayStore`] for `IdempotencyKeys` and `NonceValidation`, and
//!    records bounded [`EarlyDataAuditEvent`] metadata in [`EarlyDataAuditLog`].

use super::acceptor::EarlyDataReplayProtection;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default HTTP header carrying an idempotency key for 0-RTT replay screening.
pub const DEFAULT_IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Default HTTP header carrying a single-use anti-replay nonce for 0-RTT screening.
pub const DEFAULT_EARLY_DATA_NONCE_HEADER: &str = "x-early-data-nonce";

/// Default capacity of the bounded early-data audit ring buffer.
pub const DEFAULT_AUDIT_LOG_CAPACITY: usize = 256;

/// Hard upper bound on the audit ring buffer capacity to prevent unbounded growth.
pub const MAX_AUDIT_LOG_CAPACITY: usize = 4096;

/// Maximum token length accepted for idempotency keys and nonces.
const MAX_REPLAY_TOKEN_BYTES: usize = 256;

/// Maximum method string bytes retained inside an audit event.
const MAX_AUDIT_METHOD_BYTES: usize = 32;

/// Cryptographic transport provenance for an HTTP request arriving over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EarlyDataProvenance {
    /// Every byte of the request arrived strictly after TLS handshake completion (1-RTT).
    PostHandshake,
    /// Every byte of the request arrived in TLS 1.3 0-RTT early data.
    EarlyData,
    /// The request began in TLS 1.3 0-RTT early data and continued into 1-RTT bytes.
    ///
    /// Per RFC 8470 §5, any request containing early-data bytes is replay-exposed
    /// and MUST be screened identically to pure early data.
    MixedEarlyAndPostHandshake,
    /// Transport provenance could not be established reliably (e.g., byte-cursor
    /// inconsistency or an untrusted transport wrapper). Always fails closed.
    Ambiguous,
}

impl EarlyDataProvenance {
    /// Whether every byte of the request arrived strictly post-handshake (1-RTT).
    #[must_use]
    pub const fn is_post_handshake(self) -> bool {
        matches!(self, Self::PostHandshake)
    }

    /// Whether the request contains any replay-exposed early data or ambiguous bytes.
    #[must_use]
    pub const fn is_replay_exposed(self) -> bool {
        !self.is_post_handshake()
    }

    /// Whether provenance could not be established reliably.
    #[must_use]
    pub const fn is_ambiguous(self) -> bool {
        matches!(self, Self::Ambiguous)
    }

    /// Stable machine-readable label for audit metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostHandshake => "post_handshake",
            Self::EarlyData => "early_data",
            Self::MixedEarlyAndPostHandshake => "mixed_early_and_post_handshake",
            Self::Ambiguous => "ambiguous",
        }
    }
}

impl fmt::Display for EarlyDataProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lock-free atomic transport provenance tracker owned by a [`super::TlsStream`]
/// and shared with the HTTP request boundary via [`EarlyDataTrackerHandle`].
#[derive(Debug, Default)]
struct EarlyDataTrackerInner {
    early_data_accepted: AtomicBool,
    early_data_bytes_total: AtomicU64,
    plaintext_bytes_read: AtomicU64,
    ambiguous: AtomicBool,
}

/// Cloneable handle to a live transport's trustworthy early-data provenance.
#[derive(Debug, Clone, Default)]
pub struct EarlyDataTrackerHandle {
    inner: Arc<EarlyDataTrackerInner>,
}

impl EarlyDataTrackerHandle {
    /// Create a fresh tracker starting at zero read bytes and no accepted early data.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a tracker that is immediately marked ambiguous (for fail-closed testing
    /// or transports that cannot supply a trustworthy early-data byte boundary).
    #[must_use]
    pub fn ambiguous() -> Self {
        let handle = Self::new();
        handle.mark_ambiguous();
        handle
    }

    /// Record that TLS 1.3 0-RTT early data was accepted with an exact total byte count.
    #[cfg(any(feature = "tls", test))]
    pub(crate) fn record_early_data_accepted(&self, total_early_bytes: u64) {
        self.inner
            .early_data_bytes_total
            .store(total_early_bytes, Ordering::Release);
        self.inner
            .early_data_accepted
            .store(true, Ordering::Release);
    }

    /// Advance the cumulative plaintext byte cursor yielded by `AsyncRead::poll_read`.
    #[cfg(any(feature = "tls", test))]
    pub(crate) fn record_plaintext_read(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let prev = self
            .inner
            .plaintext_bytes_read
            .fetch_add(bytes, Ordering::AcqRel);
        if prev.checked_add(bytes).is_none() {
            self.mark_ambiguous();
        }
    }

    /// Permanently mark this connection's early-data provenance as ambiguous so all
    /// subsequent screened requests fail closed with `425 Too Early`.
    pub fn mark_ambiguous(&self) {
        self.inner.ambiguous.store(true, Ordering::Release);
    }

    /// Whether this connection's provenance has been marked ambiguous.
    #[must_use]
    pub fn is_ambiguous(&self) -> bool {
        self.inner.ambiguous.load(Ordering::Acquire)
    }

    /// Whether TLS 1.3 early data was accepted during the handshake.
    #[must_use]
    pub fn early_data_accepted(&self) -> bool {
        self.inner.early_data_accepted.load(Ordering::Acquire)
    }

    /// Whether any non-empty 0-RTT early-data bytes were received on this connection.
    #[must_use]
    pub fn received_early_data(&self) -> bool {
        self.early_data_accepted() && self.early_data_bytes_total() > 0
    }

    /// Exact number of 0-RTT early-data bytes accepted prior to `EndOfEarlyData`.
    #[must_use]
    pub fn early_data_bytes_total(&self) -> u64 {
        self.inner.early_data_bytes_total.load(Ordering::Acquire)
    }

    /// Cumulative plaintext bytes yielded so far from the TLS stream.
    #[must_use]
    pub fn plaintext_bytes_read(&self) -> u64 {
        self.inner.plaintext_bytes_read.load(Ordering::Acquire)
    }

    /// Classify the exact half-open plaintext byte interval `[start, end)` of a request.
    #[must_use]
    pub fn classify_byte_range(&self, start: u64, end: u64) -> EarlyDataProvenance {
        if self.is_ambiguous() {
            return EarlyDataProvenance::Ambiguous;
        }
        if start > end {
            self.mark_ambiguous();
            return EarlyDataProvenance::Ambiguous;
        }
        if !self.early_data_accepted() {
            return EarlyDataProvenance::PostHandshake;
        }
        let boundary = self.early_data_bytes_total();
        if boundary == 0 {
            return EarlyDataProvenance::PostHandshake;
        }
        if end <= boundary {
            EarlyDataProvenance::EarlyData
        } else if start >= boundary {
            EarlyDataProvenance::PostHandshake
        } else {
            EarlyDataProvenance::MixedEarlyAndPostHandshake
        }
    }

    /// Classify a streaming request whose head occupied `[head_start, head_end)` and
    /// which may have additional body bytes following `head_end`.
    #[must_use]
    pub fn classify_streaming_head(
        &self,
        head_start: u64,
        head_end: u64,
        has_body: bool,
    ) -> EarlyDataProvenance {
        let base = self.classify_byte_range(head_start, head_end);
        if base == EarlyDataProvenance::EarlyData
            && has_body
            && head_end == self.early_data_bytes_total()
        {
            // Head ended exactly on the 0-RTT boundary while body bytes follow in 1-RTT.
            EarlyDataProvenance::MixedEarlyAndPostHandshake
        } else {
            base
        }
    }
}

/// Result of checking and recording an early-data replay token (idempotency key or nonce).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EarlyDataReplayCheck {
    /// Token passed syntax/window checks and was not previously seen; atomically recorded.
    Fresh,
    /// Token was already seen within the active anti-replay window.
    Duplicate,
    /// Token failed syntax, timestamp, or anti-replay window validation.
    Invalid(&'static str),
}

/// Failure when consulting a replay-protection backing store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EarlyDataStoreError {
    /// Replay state is unavailable, degraded, poisoned, or at bounded capacity.
    Unavailable(&'static str),
}

impl fmt::Display for EarlyDataStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(reason) => write!(f, "early-data replay store unavailable: {reason}"),
        }
    }
}

impl std::error::Error for EarlyDataStoreError {}

/// Backing anti-replay state used by [`EarlyDataReplayProtection::IdempotencyKeys`]
/// and [`EarlyDataReplayProtection::NonceValidation`].
///
/// Implementations MUST atomically check and record tokens and fail closed with
/// [`EarlyDataStoreError::Unavailable`] whenever state cannot be verified.
pub trait EarlyDataReplayStore: Send + Sync + fmt::Debug {
    /// Validate `token` and atomically record it as consumed if fresh.
    fn check_and_record(&self, token: &str) -> Result<EarlyDataReplayCheck, EarlyDataStoreError>;
}

/// Validate a generic single-line ASCII replay token (idempotency key or nonce).
fn is_valid_token_syntax(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_REPLAY_TOKEN_BYTES
        && token
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b',' && b != b';')
}

/// Bounded in-memory idempotency-key store for `EarlyDataReplayProtection::IdempotencyKeys`.
///
/// Never silently evicts unexpired keys: if the store is full after pruning expired
/// keys, it fails closed with [`EarlyDataStoreError::Unavailable`].
pub struct InMemoryIdempotencyStore {
    max_entries: usize,
    ttl: Duration,
    available: AtomicBool,
    clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    entries: Mutex<HashMap<String, u64>>,
}

impl fmt::Debug for InMemoryIdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryIdempotencyStore")
            .field("max_entries", &self.max_entries)
            .field("ttl", &self.ttl)
            .field("available", &self.available.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl InMemoryIdempotencyStore {
    /// Create a bounded store using a monotonic process clock.
    #[must_use]
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        let origin = Instant::now();
        Self::with_clock_ms(
            max_entries,
            ttl,
            Arc::new(move || u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)),
        )
    }

    /// Create a bounded store with an explicit deterministic millisecond clock.
    #[must_use]
    pub fn with_clock_ms(
        max_entries: usize,
        ttl: Duration,
        clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            available: AtomicBool::new(true),
            clock_ms,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Toggle store availability (primarily for fault-injection and degradation tests).
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::Release);
    }

    /// Current count of retained unexpired keys (for observability/tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Whether the store currently holds no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EarlyDataReplayStore for InMemoryIdempotencyStore {
    fn check_and_record(&self, token: &str) -> Result<EarlyDataReplayCheck, EarlyDataStoreError> {
        let token = token.trim();
        if !is_valid_token_syntax(token) {
            return Ok(EarlyDataReplayCheck::Invalid(
                "idempotency key must be 1..=256 printable ASCII bytes",
            ));
        }
        if !self.available.load(Ordering::Acquire) {
            return Err(EarlyDataStoreError::Unavailable(
                "idempotency store marked unavailable",
            ));
        }

        let now_ms = (self.clock_ms)();
        let ttl_ms = u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX);
        let mut map = self
            .entries
            .lock()
            .map_err(|_| EarlyDataStoreError::Unavailable("idempotency store lock poisoned"))?;

        map.retain(|_, expires_at| *expires_at > now_ms);

        if map.contains_key(token) {
            return Ok(EarlyDataReplayCheck::Duplicate);
        }
        if map.len() >= self.max_entries {
            return Err(EarlyDataStoreError::Unavailable(
                "idempotency store bounded capacity exhausted",
            ));
        }
        map.insert(token.to_owned(), now_ms.saturating_add(ttl_ms));
        Ok(EarlyDataReplayCheck::Fresh)
    }
}

/// Bounded-window in-memory nonce store for `EarlyDataReplayProtection::NonceValidation`.
///
/// Expects nonces formatted as `<unix_timestamp_secs>:<opaque_token>`, where the
/// timestamp is within `±window` of the store's clock and the full nonce has not
/// been seen within the active window. Never silently evicts unexpired nonces.
pub struct InMemoryNonceStore {
    max_entries: usize,
    window: Duration,
    available: AtomicBool,
    clock_secs: Arc<dyn Fn() -> u64 + Send + Sync>,
    entries: Mutex<HashMap<String, u64>>,
}

impl fmt::Debug for InMemoryNonceStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryNonceStore")
            .field("max_entries", &self.max_entries)
            .field("window", &self.window)
            .field("available", &self.available.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl InMemoryNonceStore {
    /// Create a bounded nonce store using the system Unix clock.
    #[must_use]
    pub fn new(max_entries: usize, window: Duration) -> Self {
        Self::with_clock_secs(
            max_entries,
            window,
            Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            }),
        )
    }

    /// Create a bounded nonce store with an explicit deterministic Unix-seconds clock.
    #[must_use]
    pub fn with_clock_secs(
        max_entries: usize,
        window: Duration,
        clock_secs: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            max_entries: max_entries.max(1),
            window,
            available: AtomicBool::new(true),
            clock_secs,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Toggle store availability (for fault-injection and degradation tests).
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::Release);
    }

    /// Current count of retained unexpired nonces.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Whether the store currently holds no nonces.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EarlyDataReplayStore for InMemoryNonceStore {
    fn check_and_record(&self, token: &str) -> Result<EarlyDataReplayCheck, EarlyDataStoreError> {
        let token = token.trim();
        if !is_valid_token_syntax(token) {
            return Ok(EarlyDataReplayCheck::Invalid(
                "nonce must be 1..=256 printable ASCII bytes",
            ));
        }
        let Some((ts_str, random_part)) = token.split_once(':') else {
            return Ok(EarlyDataReplayCheck::Invalid(
                "nonce must be formatted as <unix_secs>:<token>",
            ));
        };
        if random_part.len() < 8 {
            return Ok(EarlyDataReplayCheck::Invalid(
                "nonce random component must be at least 8 characters",
            ));
        }
        let Ok(ts_secs) = ts_str.parse::<u64>() else {
            return Ok(EarlyDataReplayCheck::Invalid(
                "nonce timestamp prefix is not a valid u64",
            ));
        };

        if !self.available.load(Ordering::Acquire) {
            return Err(EarlyDataStoreError::Unavailable(
                "nonce store marked unavailable",
            ));
        }

        let now_secs = (self.clock_secs)();
        let window_secs = self.window.as_secs();
        let diff = now_secs.abs_diff(ts_secs);
        if diff > window_secs {
            return Ok(EarlyDataReplayCheck::Invalid(
                "nonce timestamp outside anti-replay window",
            ));
        }

        let mut map = self
            .entries
            .lock()
            .map_err(|_| EarlyDataStoreError::Unavailable("nonce store lock poisoned"))?;
        map.retain(|_, expires_at| *expires_at >= now_secs);

        if map.contains_key(token) {
            return Ok(EarlyDataReplayCheck::Duplicate);
        }
        if map.len() >= self.max_entries {
            return Err(EarlyDataStoreError::Unavailable(
                "nonce store bounded capacity exhausted",
            ));
        }
        let expires_at = ts_secs.saturating_add(window_secs);
        map.insert(token.to_owned(), expires_at);
        Ok(EarlyDataReplayCheck::Fresh)
    }
}

/// Outcome recorded by [`EarlyDataEnforcer`] for every screened request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EarlyDataDecisionKind {
    /// Request arrived strictly post-handshake (1-RTT) and bypassed early-data restriction.
    AdmittedPostHandshake,
    /// Request contained early data and satisfied the configured replay policy.
    AdmittedEarlyData,
    /// Refused because `EarlyDataReplayProtection::None` forbids all early data.
    RefusedPolicyNone,
    /// Refused under `SafeMethodsOnly` because HTTP method is not safe.
    RefusedUnsafeMethod,
    /// Refused because required idempotency key or nonce header was missing.
    RefusedMissingCredential,
    /// Refused because idempotency key or nonce failed validation or had duplicate headers.
    RefusedInvalidCredential,
    /// Refused because the idempotency key or nonce was already consumed (replay).
    RefusedReplayDetected,
    /// Refused because the replay store was missing, unavailable, poisoned, or full.
    RefusedReplayStateUnavailable,
    /// Refused because transport provenance was ambiguous.
    RefusedAmbiguousProvenance,
}

impl EarlyDataDecisionKind {
    /// Whether this decision refused the request before application dispatch.
    #[must_use]
    pub const fn is_refused(self) -> bool {
        !matches!(self, Self::AdmittedPostHandshake | Self::AdmittedEarlyData)
    }
}

/// One bounded audit entry emitted by [`EarlyDataEnforcer`].
///
/// Never retains raw client secrets, idempotency keys, nonces, or bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyDataAuditEvent {
    pub provenance: EarlyDataProvenance,
    pub strategy: &'static str,
    pub method: String,
    pub decision: EarlyDataDecisionKind,
    pub http_status: Option<u16>,
    pub reason: &'static str,
}

/// Snapshot of bounded early-data audit state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyDataAuditSnapshot {
    pub capacity: usize,
    pub events: Vec<EarlyDataAuditEvent>,
    pub total_recorded: u64,
    pub dropped_count: u64,
    pub admitted_early_count: u64,
    pub admitted_post_handshake_count: u64,
    pub refused_count: u64,
}

#[derive(Debug)]
struct AuditLogState {
    capacity: usize,
    events: VecDeque<EarlyDataAuditEvent>,
    total_recorded: u64,
    dropped_count: u64,
    admitted_early_count: u64,
    admitted_post_handshake_count: u64,
    refused_count: u64,
}

/// Bounded ring-buffer audit log for early-data enforcement decisions.
#[derive(Debug)]
pub struct EarlyDataAuditLog {
    state: Mutex<AuditLogState>,
}

impl Default for EarlyDataAuditLog {
    fn default() -> Self {
        Self::new(DEFAULT_AUDIT_LOG_CAPACITY)
    }
}

impl EarlyDataAuditLog {
    /// Create a bounded audit log retaining at most `capacity` most recent events
    /// (clamped to `1..=MAX_AUDIT_LOG_CAPACITY`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, MAX_AUDIT_LOG_CAPACITY);
        Self {
            state: Mutex::new(AuditLogState {
                capacity,
                events: VecDeque::with_capacity(capacity.min(256)),
                total_recorded: 0,
                dropped_count: 0,
                admitted_early_count: 0,
                admitted_post_handshake_count: 0,
                refused_count: 0,
            }),
        }
    }

    /// Record one bounded audit event, evicting the oldest event when full.
    pub fn record(&self, mut event: EarlyDataAuditEvent) {
        if event.method.len() > MAX_AUDIT_METHOD_BYTES {
            event.method.truncate(MAX_AUDIT_METHOD_BYTES);
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.total_recorded = guard.total_recorded.saturating_add(1);
        match event.decision {
            EarlyDataDecisionKind::AdmittedEarlyData => {
                guard.admitted_early_count = guard.admitted_early_count.saturating_add(1);
            }
            EarlyDataDecisionKind::AdmittedPostHandshake => {
                guard.admitted_post_handshake_count =
                    guard.admitted_post_handshake_count.saturating_add(1);
            }
            _ => {
                guard.refused_count = guard.refused_count.saturating_add(1);
            }
        }
        if guard.events.len() >= guard.capacity {
            guard.events.pop_front();
            guard.dropped_count = guard.dropped_count.saturating_add(1);
        }
        guard.events.push_back(event);
    }

    /// Take an immutable snapshot of bounded audit events and counters.
    #[must_use]
    pub fn snapshot(&self) -> EarlyDataAuditSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        EarlyDataAuditSnapshot {
            capacity: guard.capacity,
            events: guard.events.iter().cloned().collect(),
            total_recorded: guard.total_recorded,
            dropped_count: guard.dropped_count,
            admitted_early_count: guard.admitted_early_count,
            admitted_post_handshake_count: guard.admitted_post_handshake_count,
            refused_count: guard.refused_count,
        }
    }
}

/// Typed pre-dispatch rejection returned when an early-data request violates policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyDataRejection {
    pub status: u16,
    pub reason_phrase: &'static str,
    pub decision: EarlyDataDecisionKind,
    pub provenance: EarlyDataProvenance,
    pub message: &'static str,
}

impl fmt::Display for EarlyDataRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} ({}, {:?}): {}",
            self.status, self.reason_phrase, self.provenance, self.decision, self.message
        )
    }
}

impl std::error::Error for EarlyDataRejection {}

/// Per-request early-data policy enforcer invoked before any application dispatch.
#[derive(Debug, Clone)]
pub struct EarlyDataEnforcer {
    strategy: EarlyDataReplayProtection,
    replay_store: Option<Arc<dyn EarlyDataReplayStore>>,
    audit_log: Arc<EarlyDataAuditLog>,
    idempotency_header: String,
    nonce_header: String,
}

impl EarlyDataEnforcer {
    /// Construct an enforcer for `strategy`, optional replay store, and bounded audit log.
    #[must_use]
    pub fn new(
        strategy: EarlyDataReplayProtection,
        replay_store: Option<Arc<dyn EarlyDataReplayStore>>,
        audit_log: Arc<EarlyDataAuditLog>,
    ) -> Self {
        Self {
            strategy,
            replay_store,
            audit_log,
            idempotency_header: DEFAULT_IDEMPOTENCY_KEY_HEADER.to_string(),
            nonce_header: DEFAULT_EARLY_DATA_NONCE_HEADER.to_string(),
        }
    }

    /// Configured replay protection strategy.
    #[must_use]
    pub fn strategy(&self) -> &EarlyDataReplayProtection {
        &self.strategy
    }

    /// Bounded audit log shared with this enforcer.
    #[must_use]
    pub fn audit_log(&self) -> &Arc<EarlyDataAuditLog> {
        &self.audit_log
    }

    /// Override the HTTP header inspected for `IdempotencyKeys`.
    #[must_use]
    pub fn with_idempotency_header(mut self, header: impl Into<String>) -> Self {
        self.idempotency_header = header.into().to_ascii_lowercase();
        self
    }

    /// Override the HTTP header inspected for `NonceValidation`.
    #[must_use]
    pub fn with_nonce_header(mut self, header: impl Into<String>) -> Self {
        self.nonce_header = header.into().to_ascii_lowercase();
        self
    }

    /// Screen one HTTP request BEFORE any application handler is invoked.
    pub fn screen_request(
        &self,
        method: &str,
        headers: &[(String, String)],
        provenance: EarlyDataProvenance,
    ) -> Result<(), EarlyDataRejection> {
        let strategy_name = strategy_label(&self.strategy);

        if provenance.is_ambiguous() {
            return self.reject(
                method,
                provenance,
                strategy_name,
                425,
                "Too Early",
                EarlyDataDecisionKind::RefusedAmbiguousProvenance,
                "0-RTT rejected: transport early-data provenance is ambiguous",
            );
        }

        if provenance.is_post_handshake() {
            self.audit_log.record(EarlyDataAuditEvent {
                provenance,
                strategy: strategy_name,
                method: bounded_method(method),
                decision: EarlyDataDecisionKind::AdmittedPostHandshake,
                http_status: None,
                reason: "admitted post-handshake 1-RTT request",
            });
            return Ok(());
        }

        // Request arrived in pure 0-RTT early data or mixed early + post-handshake bytes.
        match self.strategy {
            EarlyDataReplayProtection::None => self.reject(
                method,
                provenance,
                strategy_name,
                425,
                "Too Early",
                EarlyDataDecisionKind::RefusedPolicyNone,
                "0-RTT rejected: no replay protection strategy configured",
            ),
            EarlyDataReplayProtection::UnprotectedForTesting => {
                self.audit_log.record(EarlyDataAuditEvent {
                    provenance,
                    strategy: strategy_name,
                    method: bounded_method(method),
                    decision: EarlyDataDecisionKind::AdmittedEarlyData,
                    http_status: None,
                    reason: "admitted 0-RTT request under UnprotectedForTesting",
                });
                Ok(())
            }
            EarlyDataReplayProtection::SafeMethodsOnly => {
                match self
                    .strategy
                    .validate_request_for_early_data(method, false, false)
                {
                    Ok(()) => {
                        self.audit_log.record(EarlyDataAuditEvent {
                            provenance,
                            strategy: strategy_name,
                            method: bounded_method(method),
                            decision: EarlyDataDecisionKind::AdmittedEarlyData,
                            http_status: None,
                            reason: "admitted safe-method 0-RTT request",
                        });
                        Ok(())
                    }
                    Err(reason) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedUnsafeMethod,
                        reason,
                    ),
                }
            }
            EarlyDataReplayProtection::IdempotencyKeys => {
                let token = match extract_single_header(headers, &self.idempotency_header) {
                    HeaderLookup::Present(v) => v,
                    HeaderLookup::Missing => {
                        return self.reject(
                            method,
                            provenance,
                            strategy_name,
                            425,
                            "Too Early",
                            EarlyDataDecisionKind::RefusedMissingCredential,
                            "idempotency key required for 0-RTT requests",
                        );
                    }
                    HeaderLookup::Multiple => {
                        return self.reject(
                            method,
                            provenance,
                            strategy_name,
                            425,
                            "Too Early",
                            EarlyDataDecisionKind::RefusedInvalidCredential,
                            "multiple idempotency key headers are forbidden for 0-RTT requests",
                        );
                    }
                };
                let Some(store) = &self.replay_store else {
                    return self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedReplayStateUnavailable,
                        "idempotency replay store unavailable",
                    );
                };
                match store.check_and_record(token) {
                    Ok(EarlyDataReplayCheck::Fresh) => {
                        self.audit_log.record(EarlyDataAuditEvent {
                            provenance,
                            strategy: strategy_name,
                            method: bounded_method(method),
                            decision: EarlyDataDecisionKind::AdmittedEarlyData,
                            http_status: None,
                            reason: "admitted 0-RTT request with fresh idempotency key",
                        });
                        Ok(())
                    }
                    Ok(EarlyDataReplayCheck::Duplicate) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        409,
                        "Conflict",
                        EarlyDataDecisionKind::RefusedReplayDetected,
                        "duplicate idempotency key rejected for 0-RTT request",
                    ),
                    Ok(EarlyDataReplayCheck::Invalid(reason)) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedInvalidCredential,
                        reason,
                    ),
                    Err(EarlyDataStoreError::Unavailable(reason)) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedReplayStateUnavailable,
                        reason,
                    ),
                }
            }
            EarlyDataReplayProtection::NonceValidation => {
                let token = match extract_single_header(headers, &self.nonce_header) {
                    HeaderLookup::Present(v) => v,
                    HeaderLookup::Missing => {
                        return self.reject(
                            method,
                            provenance,
                            strategy_name,
                            425,
                            "Too Early",
                            EarlyDataDecisionKind::RefusedMissingCredential,
                            "valid nonce required for 0-RTT requests",
                        );
                    }
                    HeaderLookup::Multiple => {
                        return self.reject(
                            method,
                            provenance,
                            strategy_name,
                            425,
                            "Too Early",
                            EarlyDataDecisionKind::RefusedInvalidCredential,
                            "multiple nonce headers are forbidden for 0-RTT requests",
                        );
                    }
                };
                let Some(store) = &self.replay_store else {
                    return self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedReplayStateUnavailable,
                        "nonce replay store unavailable",
                    );
                };
                match store.check_and_record(token) {
                    Ok(EarlyDataReplayCheck::Fresh) => {
                        self.audit_log.record(EarlyDataAuditEvent {
                            provenance,
                            strategy: strategy_name,
                            method: bounded_method(method),
                            decision: EarlyDataDecisionKind::AdmittedEarlyData,
                            http_status: None,
                            reason: "admitted 0-RTT request with fresh valid nonce",
                        });
                        Ok(())
                    }
                    Ok(EarlyDataReplayCheck::Duplicate) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedReplayDetected,
                        "replayed nonce rejected for 0-RTT request",
                    ),
                    Ok(EarlyDataReplayCheck::Invalid(reason)) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedInvalidCredential,
                        reason,
                    ),
                    Err(EarlyDataStoreError::Unavailable(reason)) => self.reject(
                        method,
                        provenance,
                        strategy_name,
                        425,
                        "Too Early",
                        EarlyDataDecisionKind::RefusedReplayStateUnavailable,
                        reason,
                    ),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reject(
        &self,
        method: &str,
        provenance: EarlyDataProvenance,
        strategy: &'static str,
        status: u16,
        reason_phrase: &'static str,
        decision: EarlyDataDecisionKind,
        message: &'static str,
    ) -> Result<(), EarlyDataRejection> {
        self.audit_log.record(EarlyDataAuditEvent {
            provenance,
            strategy,
            method: bounded_method(method),
            decision,
            http_status: Some(status),
            reason: message,
        });
        Err(EarlyDataRejection {
            status,
            reason_phrase,
            decision,
            provenance,
            message,
        })
    }
}

/// Connection-scoped gate combining a live transport's [`EarlyDataTrackerHandle`]
/// with the server's [`EarlyDataEnforcer`].
#[derive(Debug, Clone)]
pub struct EarlyDataRequestGate {
    enforcer: EarlyDataEnforcer,
    tracker: EarlyDataTrackerHandle,
}

impl EarlyDataRequestGate {
    /// Pair an [`EarlyDataEnforcer`] with a connection's [`EarlyDataTrackerHandle`].
    #[must_use]
    pub fn new(enforcer: EarlyDataEnforcer, tracker: EarlyDataTrackerHandle) -> Self {
        Self { enforcer, tracker }
    }

    /// Access the underlying enforcer.
    #[must_use]
    pub fn enforcer(&self) -> &EarlyDataEnforcer {
        &self.enforcer
    }

    /// Access the underlying transport tracker.
    #[must_use]
    pub fn tracker(&self) -> &EarlyDataTrackerHandle {
        &self.tracker
    }

    /// Access the bounded audit log.
    #[must_use]
    pub fn audit_log(&self) -> &Arc<EarlyDataAuditLog> {
        self.enforcer.audit_log()
    }

    /// Compute the exact number of plaintext bytes consumed so far by the HTTP parser,
    /// given the current unconsumed `buffered_len` sitting in the parser's read buffer.
    ///
    /// Returns `None` (causing fail-closed `Ambiguous` classification) if buffer length
    /// ever exceeds the transport's recorded read byte count.
    #[must_use]
    pub fn current_consumed_offset(&self, buffered_len: usize) -> Option<u64> {
        let read_total = self.tracker.plaintext_bytes_read();
        let buffered = u64::try_from(buffered_len).ok()?;
        let offset = read_total.checked_sub(buffered);
        if offset.is_none() {
            self.tracker.mark_ambiguous();
        }
        offset
    }

    /// Classify a complete buffered request spanning `[start, end)`.
    #[must_use]
    pub fn classify_request(&self, start: Option<u64>, end: Option<u64>) -> EarlyDataProvenance {
        match (start, end) {
            (Some(s), Some(e)) => self.tracker.classify_byte_range(s, e),
            _ => {
                self.tracker.mark_ambiguous();
                EarlyDataProvenance::Ambiguous
            }
        }
    }

    /// Classify a streaming request whose head spanned `[head_start, head_end)`.
    #[must_use]
    pub fn classify_streaming_head(
        &self,
        head_start: Option<u64>,
        head_end: Option<u64>,
        has_body: bool,
    ) -> EarlyDataProvenance {
        match (head_start, head_end) {
            (Some(s), Some(e)) => self.tracker.classify_streaming_head(s, e, has_body),
            _ => {
                self.tracker.mark_ambiguous();
                EarlyDataProvenance::Ambiguous
            }
        }
    }

    /// Invoke the configured early-data policy before any application dispatch.
    pub fn screen_request(
        &self,
        method: &str,
        headers: &[(String, String)],
        provenance: EarlyDataProvenance,
    ) -> Result<(), EarlyDataRejection> {
        self.enforcer.screen_request(method, headers, provenance)
    }
}

enum HeaderLookup<'a> {
    Missing,
    Present(&'a str),
    Multiple,
}

fn extract_single_header<'a>(
    headers: &'a [(String, String)],
    target_lower: &str,
) -> HeaderLookup<'a> {
    let mut found: Option<&'a str> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case(target_lower) {
            if found.is_some() {
                return HeaderLookup::Multiple;
            }
            found = Some(value.as_str());
        }
    }
    match found {
        Some(v) => HeaderLookup::Present(v),
        None => HeaderLookup::Missing,
    }
}

fn bounded_method(method: &str) -> String {
    let truncated: String = method.chars().take(MAX_AUDIT_METHOD_BYTES).collect();
    truncated
}

const fn strategy_label(strategy: &EarlyDataReplayProtection) -> &'static str {
    match strategy {
        EarlyDataReplayProtection::None => "none",
        EarlyDataReplayProtection::SafeMethodsOnly => "safe_methods_only",
        EarlyDataReplayProtection::IdempotencyKeys => "idempotency_keys",
        EarlyDataReplayProtection::NonceValidation => "nonce_validation",
        EarlyDataReplayProtection::UnprotectedForTesting => "unprotected_for_testing",
    }
}
