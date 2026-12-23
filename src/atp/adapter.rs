//! ATP Compatibility Adapters for alternative transports.
//!
//! Provides ATP-over-WebTransport, MASQUE/CONNECT-UDP, and TCP/TLS 443 fallback
//! adapters while preserving ATP's core guarantees. Native QUIC remains the
//! foundation; these are compatibility adapters for constrained environments.

pub mod integration_tests;
#[cfg(not(target_arch = "wasm32"))]
pub mod live;
pub mod masque;
pub mod tcptls;
pub mod webtransport;

use crate::atp::object::ObjectId;
use crate::error::{Error, ErrorKind, Result};
use crate::types::TraceId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Injectable wall-clock source for deterministic ATP adapter observations.
#[derive(Clone)]
pub(crate) struct AdapterClock(Arc<dyn Fn() -> SystemTime + Send + Sync>);

impl AdapterClock {
    pub(crate) fn custom<F>(clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self(Arc::new(clock))
    }

    pub(crate) fn now(&self) -> SystemTime {
        (self.0)()
    }
}

impl fmt::Debug for AdapterClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdapterClock(..)")
    }
}

/// Owned monotonic ID allocator independent of absolute wall-clock time.
#[derive(Debug, Clone)]
pub(crate) struct SessionIdAllocator {
    next: Option<u64>,
}

impl SessionIdAllocator {
    pub(crate) const fn new() -> Self {
        Self { next: Some(1) }
    }

    pub(crate) const fn peek(&self) -> Option<u64> {
        self.next
    }

    pub(crate) fn commit(&mut self, allocated: u64) {
        debug_assert_eq!(self.next, Some(allocated));
        self.next = allocated.checked_add(1);
    }

    #[cfg(test)]
    pub(crate) fn set_next(&mut self, next: Option<u64>) {
        self.next = next;
    }
}

pub(crate) fn saturating_elapsed_since(now: SystemTime, earlier: SystemTime) -> Duration {
    now.duration_since(earlier).unwrap_or(Duration::ZERO)
}

pub(crate) fn update_average_duration(
    current_avg: Duration,
    new_value: Duration,
    count: u64,
) -> Duration {
    if count <= 1 {
        return new_value;
    }

    let avg_nanos = ((current_avg.as_nanos() * u128::from(count - 1)) + new_value.as_nanos())
        .checked_div(u128::from(count))
        .unwrap_or_default();
    Duration::from_nanos(u64::try_from(avg_nanos).unwrap_or(u64::MAX))
}

/// ATP adapter types for alternative transport protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdapterType {
    /// Native ATP over native QUIC (baseline)
    #[serde(rename = "native-quic")]
    NativeQuic,
    /// ATP over HTTP/3 with WebTransport streams/datagrams
    #[serde(rename = "webtransport")]
    WebTransport,
    /// ATP over MASQUE/CONNECT-UDP for proxy traversal
    #[serde(rename = "masque-connect-udp")]
    MasqueConnectUdp,
    /// ATP over TCP/TLS 443 fallback for hostile networks
    #[serde(rename = "tcp-tls-443")]
    TcpTlsFallback,
}

/// Adapter feature compatibility matrix showing supported/downgraded capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterParity {
    /// Object verification and manifest support
    pub object_support: FeatureSupport,
    /// Stream protocol support
    pub stream_support: FeatureSupport,
    /// Proof generation and verification
    pub proof_support: FeatureSupport,
    /// Path establishment and selection
    pub path_support: FeatureSupport,
    /// RaptorQ repair capabilities
    pub repair_support: FeatureSupport,
    /// Datagram transmission support
    pub datagram_support: FeatureSupport,
    /// Mailbox and inbox support
    pub mailbox_support: FeatureSupport,
    /// Swarm coordination support
    pub swarm_support: FeatureSupport,
    /// Diagnostic and telemetry support
    pub diagnostic_support: FeatureSupport,
}

/// Feature support levels for adapter capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FeatureSupport {
    /// Full feature support with no limitations
    Full,
    /// Partial support with documented limitations
    Partial,
    /// Feature is downgraded with fallback behavior
    Downgraded,
    /// Feature is not supported
    Unsupported,
}

/// Adapter configuration for transport selection and policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterConfig {
    /// Preferred adapter types in order of preference
    pub preferred_adapters: Vec<AdapterType>,
    /// Downgrade policy when preferred adapters fail
    pub downgrade_policy: DowngradePolicy,
    /// Feature requirements that must be satisfied
    pub required_features: Vec<RequiredFeature>,
    /// Adapter-specific configurations
    pub adapter_configs: HashMap<AdapterType, AdapterSpecificConfig>,
    /// Performance caveat reporting configuration
    pub caveat_reporting: CaveatReporting,
}

/// Policy for adapter downgrading when preferred options fail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DowngradePolicy {
    /// Fail if preferred adapter cannot be used
    Strict,
    /// Allow downgrade to any compatible adapter
    AllowDowngrade,
    /// Allow downgrade only to specified adapters
    AllowSpecific(Vec<AdapterType>),
    /// Use fallback adapter as last resort
    FallbackOnly(AdapterType),
}

/// Required feature that must be supported by chosen adapter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RequiredFeature {
    /// Object verification must be supported
    ObjectVerification,
    /// Stream protocol must be supported
    StreamProtocol,
    /// Proof generation must be supported
    ProofGeneration,
    /// Repair capabilities must be supported
    RepairCapabilities,
    /// Swarm coordination must be supported
    SwarmCoordination,
}

/// Adapter-specific configuration parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterSpecificConfig {
    /// Connection timeout for this adapter
    pub connection_timeout: Duration,
    /// Maximum concurrent streams/connections
    pub max_concurrent: usize,
    /// Adapter-specific feature flags
    pub feature_flags: HashMap<String, bool>,
    /// Performance tuning parameters
    pub performance_config: PerformanceConfig,
}

/// Performance configuration and caveat reporting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    /// Buffer sizes for this adapter
    pub buffer_sizes: BufferSizes,
    /// Retry policy configuration
    pub retry_policy: RetryPolicy,
    /// Keep-alive settings
    pub keep_alive: KeepAliveConfig,
}

/// Buffer size configuration for adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BufferSizes {
    /// Send buffer size in bytes
    pub send_buffer: usize,
    /// Receive buffer size in bytes
    pub recv_buffer: usize,
    /// Maximum frame size
    pub max_frame_size: usize,
}

/// Retry policy for adapter connections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Maximum retry attempts
    pub max_attempts: usize,
    /// Base retry delay
    pub base_delay: Duration,
    /// Maximum retry delay
    pub max_delay: Duration,
    /// Exponential backoff factor
    pub backoff_factor: f64,
}

/// Keep-alive configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeepAliveConfig {
    /// Keep-alive interval
    pub interval: Duration,
    /// Keep-alive timeout
    pub timeout: Duration,
    /// Enable keep-alive
    pub enabled: bool,
}

/// Caveat reporting configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaveatReporting {
    /// Report nested transport performance issues
    pub report_performance: bool,
    /// Report head-of-line blocking issues
    pub report_hol_blocking: bool,
    /// Report diagnostic limitations
    pub report_diagnostic_limits: bool,
    /// Include detailed timing information
    pub include_timing: bool,
}

/// Provenance distinguishing deterministic in-memory models from live
/// transport providers that negotiated a session with a real peer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExecutionProvenance {
    /// Deterministic in-memory adapter model; local session allocation and
    /// frame queueing never establish peer acceptance or wire delivery.
    #[default]
    #[serde(rename = "simulated-model")]
    SimulatedModel,
    /// Real transport provider backed by a live negotiated peer session.
    #[serde(rename = "live-provider")]
    LiveProvider,
}

impl fmt::Display for ExecutionProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SimulatedModel => write!(f, "simulated-model"),
            Self::LiveProvider => write!(f, "live-provider"),
        }
    }
}

/// Separated byte-progress accounting across local queuing, provider
/// admission, wire transmission, peer acknowledgement, and independent digest
/// verification.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterByteAccounting {
    /// Bytes currently held in local adapter queues (never counted as delivered).
    pub queued_bytes: u64,
    /// Payload bytes accepted by the transport provider send path.
    pub accepted_bytes: u64,
    /// Payload bytes actually written to the live transport wire.
    pub written_bytes: u64,
    /// Payload bytes explicitly acknowledged by the remote peer.
    pub acknowledged_bytes: u64,
    /// Payload bytes independently verified against an authenticated commit receipt.
    pub verified_bytes: u64,
    /// Actual measured wire overhead bytes (TLS/H3/CONNECT-UDP/AEAD framing),
    /// kept strictly separate from deterministic model estimates.
    pub wire_overhead_bytes: u64,
    /// Optional deterministic model overhead ratio estimate for comparison only.
    pub model_estimated_overhead_ratio: Option<f64>,
}

impl AdapterByteAccounting {
    /// Measured overhead ratio relative to independently verified payload bytes.
    #[must_use]
    pub fn measured_overhead_ratio(&self) -> Option<f64> {
        if self.verified_bytes == 0 {
            return None;
        }
        Some(self.wire_overhead_bytes as f64 / self.verified_bytes as f64)
    }

    /// Measured overhead ratio relative to wire-written payload bytes.
    #[must_use]
    pub fn measured_wire_overhead_ratio(&self) -> Option<f64> {
        if self.written_bytes == 0 {
            return None;
        }
        Some(self.wire_overhead_bytes as f64 / self.written_bytes as f64)
    }

    /// Returns `true` when progress stages satisfy the monotonic delivery chain
    /// (`verified <= acknowledged <= written <= accepted`).
    #[must_use]
    pub const fn is_monotonically_consistent(&self) -> bool {
        self.verified_bytes <= self.acknowledged_bytes
            && self.acknowledged_bytes <= self.written_bytes
            && self.written_bytes <= self.accepted_bytes
    }
}

/// Availability status for a concrete live adapter route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RouteAvailability {
    /// A real provider is compiled and observed ready for this route.
    #[serde(rename = "available")]
    Available,
    /// No live provider is available or negotiation failed; callers must not
    /// synthesize a live session for this route.
    #[serde(rename = "unavailable")]
    Unavailable {
        /// Human-readable diagnostic explaining why the route is unavailable.
        reason: String,
    },
}

impl RouteAvailability {
    /// Returns `true` only when the route is backed by an available live provider.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Capabilities actually observed from a live transport provider or probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProviderCapabilities {
    /// Adapter route represented by this observation.
    pub adapter_type: AdapterType,
    /// Execution provenance (`LiveProvider` for real providers).
    pub provenance: ExecutionProvenance,
    /// Observed route availability.
    pub availability: RouteAvailability,
    /// Concrete provider implementation name (e.g. `rustls-tcp`, `asupersync-h3-webtransport`).
    pub provider_name: String,
    /// Observed local socket endpoint, if bound/connected.
    pub local_endpoint: Option<String>,
    /// Observed remote peer or proxy endpoint, if connected.
    pub remote_endpoint: Option<String>,
    /// Negotiated wire protocol (e.g. `TLSv1.3`, `h3/webtransport`, `h3/connect-udp`).
    pub negotiated_protocol: Option<String>,
    /// Negotiated TLS cipher suite reported by the TLS provider.
    pub negotiated_cipher_suite: Option<String>,
    /// Negotiated ALPN protocol reported by the peer handshake.
    pub negotiated_alpn: Option<String>,
    /// SHA-256 hex fingerprint of the verified peer leaf certificate DER.
    pub peer_cert_sha256: Option<String>,
    /// Whether bidirectional byte streams were negotiated/supported by the provider.
    pub supports_streams: bool,
    /// Whether datagram or capsule-datagram transport was negotiated/supported.
    pub supports_datagrams: bool,
    /// Maximum frame or capsule payload size observed from the provider.
    pub observed_max_frame_bytes: Option<usize>,
    /// Structured diagnostic notes captured from real negotiation/probe checks.
    pub diagnostics: Vec<String>,
}

/// Eligibility verdict computed from [`ObservedProviderCapabilities`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEligibilityDecision {
    /// Adapter route evaluated.
    pub adapter_type: AdapterType,
    /// Whether the route is eligible for live delivery.
    pub eligible: bool,
    /// Provenance of the evaluated observation.
    pub provenance: ExecutionProvenance,
    /// Observed availability status.
    pub availability: RouteAvailability,
    /// Requirements not satisfied by observed provider capabilities.
    pub missing_requirements: Vec<RequiredFeature>,
    /// Feature parity derived from observed capabilities when available.
    pub observed_parity: Option<AdapterParity>,
    /// Explanation of eligibility or refusal.
    pub reason: String,
}

/// Explicit comparison between actual measured wire overhead on a live route
/// and the deterministic model estimate, keeping both values separate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverheadComparison {
    /// Adapter route measured.
    pub adapter_type: AdapterType,
    /// Provenance of the measurement (always `LiveProvider` for measured routes).
    pub provenance: ExecutionProvenance,
    /// Verified application payload bytes transferred.
    pub payload_bytes: u64,
    /// Actual wire bytes observed over the underlying transport socket.
    pub measured_wire_bytes: u64,
    /// Actual overhead bytes (`measured_wire_bytes.saturating_sub(payload_bytes)`).
    pub measured_overhead_bytes: u64,
    /// Actual measured overhead ratio (`measured_overhead_bytes / payload_bytes`).
    pub measured_overhead_ratio: f64,
    /// Deterministic model estimate for the same adapter family.
    pub model_estimated_overhead_ratio: f64,
    /// Signed difference (`measured_overhead_ratio - model_estimated_overhead_ratio`).
    pub overhead_delta_ratio: f64,
}

impl OverheadComparison {
    /// Construct a measured-vs-model overhead comparison.
    #[must_use]
    pub fn from_measured(
        adapter_type: AdapterType,
        payload_bytes: u64,
        measured_wire_bytes: u64,
        model_estimated_overhead_ratio: f64,
    ) -> Self {
        let measured_overhead_bytes = measured_wire_bytes.saturating_sub(payload_bytes);
        let measured_overhead_ratio = if payload_bytes == 0 {
            0.0
        } else {
            measured_overhead_bytes as f64 / payload_bytes as f64
        };
        Self {
            adapter_type,
            provenance: ExecutionProvenance::LiveProvider,
            payload_bytes,
            measured_wire_bytes,
            measured_overhead_bytes,
            measured_overhead_ratio,
            model_estimated_overhead_ratio,
            overhead_delta_ratio: measured_overhead_ratio - model_estimated_overhead_ratio,
        }
    }
}

/// Adapter negotiation result with selected transport and capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterNegotiation {
    /// Selected adapter type
    pub selected_adapter: AdapterType,
    /// Negotiated feature parity
    pub feature_parity: AdapterParity,
    /// Downgrade reasons if applicable
    pub downgrade_reasons: Vec<DowngradeReason>,
    /// Performance caveats for this adapter
    pub performance_caveats: Vec<PerformanceCaveat>,
    /// Adapter-specific metadata
    pub adapter_metadata: AdapterMetadata,
    /// Negotiation timestamp
    pub negotiated_at: SystemTime,
}

/// A route that [`AdapterManager::negotiate_from_observed_providers`] chose.
///
/// It is as reliable as the capabilities that the caller handed in. Start it with
/// [`AdapterManager::start_live_session`].
#[derive(Debug, Clone)]
pub struct LiveAdapterNegotiation {
    negotiation: AdapterNegotiation,
}

impl LiveAdapterNegotiation {
    /// The selected route, its features and its metadata.
    #[must_use]
    pub const fn negotiation(&self) -> &AdapterNegotiation {
        &self.negotiation
    }
}

/// Reason for adapter downgrading.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DowngradeReason {
    /// Preferred adapter not available
    AdapterUnavailable,
    /// Feature requirements not met
    FeatureRequirementsNotMet(Vec<RequiredFeature>),
    /// Connection failed
    ConnectionFailed(String),
    /// Performance below threshold
    PerformanceBelowThreshold,
    /// Policy-enforced downgrade
    PolicyEnforced,
    /// Network conditions require fallback
    NetworkConditions,
}

/// Performance caveat for adapter selection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PerformanceCaveat {
    /// Head-of-line blocking may occur
    HeadOfLineBlocking,
    /// Increased latency expected
    IncreasedLatency(Duration),
    /// Reduced throughput expected
    ReducedThroughput(f64),
    /// No multiplexing support
    NoMultiplexing,
    /// Limited concurrent streams
    LimitedConcurrency(usize),
    /// Nested transport overhead
    NestedTransportOverhead,
    /// Reliability concerns
    ReliabilityConcerns(String),
}

/// Adapter-specific metadata and configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterMetadata {
    /// Adapter version
    pub version: String,
    /// Transport path information
    pub path_info: TransportPath,
    /// Relay/proxy information if applicable
    pub relay_info: Option<RelayInfo>,
    /// Security parameters
    pub security_params: SecurityParams,
    /// Replay pointer for deterministic testing
    pub replay_pointer: Option<String>,
}

/// Transport path information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportPath {
    /// Local endpoint
    pub local_endpoint: String,
    /// Remote endpoint
    pub remote_endpoint: String,
    /// Intermediate hops if known
    pub intermediate_hops: Vec<String>,
    /// Path MTU if available
    pub path_mtu: Option<usize>,
}

/// Relay/proxy information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    /// Relay/proxy address
    pub relay_address: String,
    /// Relay type (MASQUE, CONNECT, etc.)
    pub relay_type: String,
    /// Relay capabilities
    pub relay_capabilities: Vec<String>,
    /// Relay path ID for diagnostics
    pub relay_path_id: String,
}

/// Security parameters for adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityParams {
    /// TLS version if applicable
    pub tls_version: Option<String>,
    /// Cipher suite
    pub cipher_suite: Option<String>,
    /// Certificate validation mode
    pub cert_validation: CertValidationMode,
    /// Additional security flags
    pub security_flags: Vec<String>,
}

/// Certificate validation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertValidationMode {
    /// Full certificate validation
    Full,
    /// Relaxed validation for testing
    Relaxed,
    /// Custom validation logic
    Custom,
}

/// ATP compatibility adapter manager.
#[derive(Debug)]
pub struct AdapterManager {
    /// Adapter configuration
    config: AdapterConfig,
    /// Adapter parity matrix
    parity_matrix: HashMap<AdapterType, AdapterParity>,
    /// Active adapter sessions
    active_sessions: HashMap<String, AdapterSession>,
    /// The active sessions that were started on an observed route.
    live_sessions: HashSet<String>,
    /// Owned monotonic session ID allocator independent of wall-clock time.
    id_allocator: SessionIdAllocator,
    /// Injectable observation clock for timestamps and durations.
    clock: AdapterClock,
    /// Completed session counts per adapter for average duration tracking.
    closed_sessions_by_adapter: HashMap<AdapterType, u64>,
    /// Adapter metrics
    metrics: AdapterMetrics,
}

/// Active adapter session.
#[derive(Debug, Clone)]
pub struct AdapterSession {
    /// Session identifier
    pub session_id: String,
    /// Negotiated adapter
    pub negotiation: AdapterNegotiation,
    /// Session start time
    pub started_at: SystemTime,
    /// Last activity time
    pub last_activity: SystemTime,
    /// Session statistics
    pub stats: SessionStats,
}

/// Session statistics for adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStats {
    /// Bytes sent
    pub bytes_sent: u64,
    /// Bytes received
    pub bytes_received: u64,
    /// Objects transferred
    pub objects_transferred: u64,
    /// Streams created
    pub streams_created: u64,
    /// Connection errors
    pub connection_errors: u64,
    /// Average latency
    pub avg_latency: Duration,
}

/// Adapter metrics for monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterMetrics {
    /// Sessions per adapter type
    pub sessions_by_adapter: HashMap<AdapterType, u64>,
    /// Downgrade frequency
    pub downgrade_frequency: HashMap<DowngradeReason, u64>,
    /// Performance caveat frequency
    pub caveat_frequency: HashMap<String, u64>,
    /// Average session duration by adapter
    pub avg_session_duration: HashMap<AdapterType, Duration>,
    /// Success rates by adapter
    pub success_rates: HashMap<AdapterType, f64>,
    /// Last updated timestamp
    pub last_updated: SystemTime,
}

impl AdapterManager {
    /// Create a new adapter manager with configuration.
    pub fn new(config: AdapterConfig) -> Self {
        Self::with_clock(config, SystemTime::now)
    }

    /// Create a new adapter manager with an injected observation clock.
    pub fn with_clock<F>(config: AdapterConfig, clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        let parity_matrix = Self::build_parity_matrix();
        Self {
            config,
            parity_matrix,
            active_sessions: HashMap::new(),
            live_sessions: HashSet::new(),
            id_allocator: SessionIdAllocator::new(),
            clock: AdapterClock::custom(clock),
            closed_sessions_by_adapter: HashMap::new(),
            metrics: AdapterMetrics::new(),
        }
    }

    /// Negotiate adapter for new connection based on requirements and policy.
    ///
    /// The result may be a model: this compares the requirements with a fixed table of what each
    /// adapter supports, and contacts nobody. To choose among routes that were observed, use
    /// [`Self::negotiate_from_observed_providers`].
    pub async fn negotiate_adapter(
        &mut self,
        requirements: &[RequiredFeature],
        trace_id: TraceId,
    ) -> Result<AdapterNegotiation> {
        let effective_requirements = self.effective_requirements(requirements);
        let requirements = effective_requirements.as_slice();

        // Try preferred adapters in order
        for &adapter_type in &self.config.preferred_adapters {
            if let Ok(negotiation) = self.try_adapter(adapter_type, requirements, trace_id).await {
                return Ok(negotiation);
            }
        }

        // Apply downgrade policy
        match &self.config.downgrade_policy {
            DowngradePolicy::Strict => Err(Error::new(ErrorKind::ConnectionRefused)),
            DowngradePolicy::AllowDowngrade => {
                self.try_fallback_adapters(requirements, trace_id).await
            }
            DowngradePolicy::AllowSpecific(allowed) => {
                self.try_specific_adapters(allowed, requirements, trace_id)
                    .await
            }
            DowngradePolicy::FallbackOnly(fallback) => {
                self.try_adapter(*fallback, requirements, trace_id).await
            }
        }
    }

    /// Start adapter session with negotiated parameters.
    ///
    /// This records the session and opens no connection. The session counts as
    /// [`ExecutionProvenance::SimulatedModel`], see [`Self::start_live_session`].
    pub async fn start_session(
        &mut self,
        negotiation: AdapterNegotiation,
        object_id: ObjectId,
    ) -> Result<String> {
        self.insert_session(negotiation, object_id)
    }

    /// Start a session on an observed route.
    ///
    /// This records the session. The provider moves the bytes, not the manager.
    pub fn start_live_session(
        &mut self,
        route: LiveAdapterNegotiation,
        object_id: ObjectId,
    ) -> Result<String> {
        let session_id = self.insert_session(route.negotiation, object_id)?;
        self.live_sessions.insert(session_id.clone());
        Ok(session_id)
    }

    fn insert_session(
        &mut self,
        negotiation: AdapterNegotiation,
        object_id: ObjectId,
    ) -> Result<String> {
        let adapter_type = negotiation.selected_adapter;
        self.ensure_adapter_capacity(adapter_type)?;

        let (sequence, session_id) = self.peek_session_id(adapter_type, &object_id)?;
        let started_at = negotiation.negotiated_at;

        match self.active_sessions.entry(session_id.clone()) {
            Entry::Occupied(_) => Err(Error::new(ErrorKind::Internal)
                .with_message(format!("ATP adapter session ID collision for {session_id}"))),
            Entry::Vacant(vacant) => {
                let session = AdapterSession {
                    session_id: session_id.clone(),
                    negotiation,
                    started_at,
                    last_activity: started_at,
                    stats: SessionStats::new(),
                };

                vacant.insert(session);
                self.id_allocator.commit(sequence);
                self.record_session_started(adapter_type, started_at);

                Ok(session_id)
            }
        }
    }

    /// Inspect a live adapter session by its handle.
    pub fn session(&self, session_id: &str) -> Option<&AdapterSession> {
        self.active_sessions.get(session_id)
    }

    /// Whether an active session runs on an observed route or on a model.
    #[must_use]
    pub fn session_provenance(&self, session_id: &str) -> Option<ExecutionProvenance> {
        if self.live_sessions.contains(session_id) {
            Some(ExecutionProvenance::LiveProvider)
        } else if self.active_sessions.contains_key(session_id) {
            Some(ExecutionProvenance::SimulatedModel)
        } else {
            None
        }
    }

    /// Byte accounting of an active session, from what [`Self::record_session_activity`] was told.
    ///
    /// The bytes sent on a model are only queued. On an observed route they count as accepted and
    /// written. The manager sees neither acknowledgements nor commit receipts, so it reports no
    /// acknowledged or verified bytes; the receipt of a live transfer has them.
    #[must_use]
    pub fn session_byte_accounting(&self, session_id: &str) -> Option<AdapterByteAccounting> {
        let sent = self.session(session_id)?.stats.bytes_sent;
        Some(match self.session_provenance(session_id)? {
            ExecutionProvenance::SimulatedModel => AdapterByteAccounting {
                queued_bytes: sent,
                ..AdapterByteAccounting::default()
            },
            ExecutionProvenance::LiveProvider => AdapterByteAccounting {
                accepted_bytes: sent,
                written_bytes: sent,
                ..AdapterByteAccounting::default()
            },
        })
    }

    /// Number of currently active adapter sessions.
    pub fn active_session_count(&self) -> usize {
        self.active_sessions.len()
    }

    /// Record transfer activity on a live session handle.
    ///
    /// Fails with [`ErrorKind::ConnectionLost`] if the handle is unknown or has
    /// already been closed.
    pub fn record_session_activity(
        &mut self,
        session_id: &str,
        bytes_sent: u64,
        bytes_received: u64,
    ) -> Result<()> {
        let session = self.active_sessions.get_mut(session_id).ok_or_else(|| {
            Error::new(ErrorKind::ConnectionLost)
                .with_message(format!("ATP adapter session not found: {session_id}"))
        })?;
        session.stats.bytes_sent = session.stats.bytes_sent.saturating_add(bytes_sent);
        session.stats.bytes_received = session.stats.bytes_received.saturating_add(bytes_received);
        session.last_activity = self.clock.now();
        Ok(())
    }

    /// Close a live adapter session by its exact handle.
    ///
    /// Returns [`ErrorKind::ConnectionLost`] if the handle is unknown or was
    /// already closed, preventing stale handles from closing a replacement
    /// session.
    pub fn close_session(&mut self, session_id: &str) -> Result<AdapterSession> {
        let session = self.active_sessions.remove(session_id).ok_or_else(|| {
            Error::new(ErrorKind::ConnectionLost)
                .with_message(format!("ATP adapter session not found: {session_id}"))
        })?;
        self.live_sessions.remove(session_id);

        let now = self.clock.now();
        let adapter_type = session.negotiation.selected_adapter;
        let duration = saturating_elapsed_since(now, session.started_at);
        let closed_count = {
            let entry = self
                .closed_sessions_by_adapter
                .entry(adapter_type)
                .or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        let current_avg = self
            .metrics
            .avg_session_duration
            .get(&adapter_type)
            .copied()
            .unwrap_or(Duration::ZERO);
        let updated_avg = update_average_duration(current_avg, duration, closed_count);
        self.metrics
            .avg_session_duration
            .insert(adapter_type, updated_avg);
        self.metrics.last_updated = now;

        Ok(session)
    }

    /// Build feature parity strictly from observed live provider capabilities.
    #[must_use]
    pub fn build_parity_from_observed_capabilities(
        observed: &ObservedProviderCapabilities,
    ) -> AdapterParity {
        if observed.provenance != ExecutionProvenance::LiveProvider
            || !observed.availability.is_available()
        {
            return AdapterParity {
                object_support: FeatureSupport::Unsupported,
                stream_support: FeatureSupport::Unsupported,
                proof_support: FeatureSupport::Unsupported,
                path_support: FeatureSupport::Unsupported,
                repair_support: FeatureSupport::Unsupported,
                datagram_support: FeatureSupport::Unsupported,
                mailbox_support: FeatureSupport::Unsupported,
                swarm_support: FeatureSupport::Unsupported,
                diagnostic_support: FeatureSupport::Partial,
            };
        }

        let stream_support = match (observed.adapter_type, observed.supports_streams) {
            (AdapterType::NativeQuic | AdapterType::WebTransport, true) => FeatureSupport::Full,
            (AdapterType::TcpTlsFallback | AdapterType::MasqueConnectUdp, true) => {
                FeatureSupport::Downgraded
            }
            (_, false) => FeatureSupport::Unsupported,
        };
        let datagram_support = if observed.supports_datagrams {
            FeatureSupport::Full
        } else {
            FeatureSupport::Unsupported
        };

        AdapterParity {
            object_support: FeatureSupport::Full,
            stream_support,
            proof_support: FeatureSupport::Full,
            path_support: match observed.adapter_type {
                AdapterType::NativeQuic => FeatureSupport::Full,
                AdapterType::WebTransport => FeatureSupport::Partial,
                AdapterType::MasqueConnectUdp | AdapterType::TcpTlsFallback => {
                    FeatureSupport::Downgraded
                }
            },
            repair_support: match observed.adapter_type {
                AdapterType::NativeQuic => FeatureSupport::Full,
                AdapterType::WebTransport | AdapterType::MasqueConnectUdp => {
                    FeatureSupport::Partial
                }
                AdapterType::TcpTlsFallback => FeatureSupport::Downgraded,
            },
            datagram_support,
            mailbox_support: match observed.adapter_type {
                AdapterType::TcpTlsFallback => FeatureSupport::Downgraded,
                _ => FeatureSupport::Full,
            },
            swarm_support: match observed.adapter_type {
                AdapterType::NativeQuic => FeatureSupport::Full,
                AdapterType::WebTransport => FeatureSupport::Partial,
                AdapterType::MasqueConnectUdp | AdapterType::TcpTlsFallback => {
                    FeatureSupport::Downgraded
                }
            },
            diagnostic_support: FeatureSupport::Full,
        }
    }

    /// Evaluate live route eligibility strictly from observed provider capabilities.
    ///
    /// Simulated models or unavailable providers are never marked eligible for
    /// live delivery.
    #[must_use]
    pub fn evaluate_live_route_eligibility(
        &self,
        observed: &ObservedProviderCapabilities,
        requirements: &[RequiredFeature],
    ) -> RouteEligibilityDecision {
        let effective = self.effective_requirements(requirements);
        if observed.provenance != ExecutionProvenance::LiveProvider {
            return RouteEligibilityDecision {
                adapter_type: observed.adapter_type,
                eligible: false,
                provenance: observed.provenance,
                availability: RouteAvailability::Unavailable {
                    reason: "simulated model cannot satisfy live route eligibility".to_string(),
                },
                missing_requirements: effective,
                observed_parity: None,
                reason: "simulated-model provenance is excluded from live route selection"
                    .to_string(),
            };
        }

        if let RouteAvailability::Unavailable { reason } = &observed.availability {
            return RouteEligibilityDecision {
                adapter_type: observed.adapter_type,
                eligible: false,
                provenance: observed.provenance,
                availability: observed.availability.clone(),
                missing_requirements: effective,
                observed_parity: None,
                reason: reason.clone(),
            };
        }

        let parity = Self::build_parity_from_observed_capabilities(observed);
        let missing: Vec<RequiredFeature> = effective
            .into_iter()
            .filter(|req| !self.check_feature_requirement(&parity, req))
            .collect();
        let eligible = missing.is_empty();
        let reason = if eligible {
            format!(
                "live provider '{}' observed available ({:?})",
                observed.provider_name, observed.negotiated_protocol
            )
        } else {
            format!(
                "live provider '{}' missing required features: {:?}",
                observed.provider_name, missing
            )
        };

        RouteEligibilityDecision {
            adapter_type: observed.adapter_type,
            eligible,
            provenance: observed.provenance,
            availability: observed.availability.clone(),
            missing_requirements: missing,
            observed_parity: Some(parity),
            reason,
        }
    }

    /// Negotiate a live adapter strictly from observed live provider capabilities.
    ///
    /// Returns [`ErrorKind::ConnectionRefused`] when no preferred/allowed route
    /// has an available live provider satisfying all requirements, never
    /// falling back to a simulated model.
    pub fn negotiate_from_observed_providers(
        &mut self,
        observed: &[ObservedProviderCapabilities],
        requirements: &[RequiredFeature],
        trace_id: TraceId,
    ) -> Result<LiveAdapterNegotiation> {
        let mut candidate_order = self.config.preferred_adapters.clone();
        match &self.config.downgrade_policy {
            DowngradePolicy::Strict => {}
            DowngradePolicy::AllowDowngrade => {
                for fallback in [
                    AdapterType::WebTransport,
                    AdapterType::MasqueConnectUdp,
                    AdapterType::TcpTlsFallback,
                ] {
                    if !candidate_order.contains(&fallback) {
                        candidate_order.push(fallback);
                    }
                }
            }
            DowngradePolicy::AllowSpecific(allowed) => {
                for &adapter_type in allowed {
                    if !candidate_order.contains(&adapter_type) {
                        candidate_order.push(adapter_type);
                    }
                }
            }
            DowngradePolicy::FallbackOnly(fallback) => {
                candidate_order = vec![*fallback];
            }
        }

        let mut refusal_reasons = Vec::new();
        for adapter_type in candidate_order {
            let Some(cap) = observed.iter().find(|c| c.adapter_type == adapter_type) else {
                refusal_reasons.push(format!("{adapter_type}: route unavailable (no provider)"));
                continue;
            };
            let decision = self.evaluate_live_route_eligibility(cap, requirements);
            if !decision.eligible {
                refusal_reasons.push(format!("{adapter_type}: {}", decision.reason));
                continue;
            }
            let parity = decision
                .observed_parity
                .unwrap_or_else(|| Self::build_parity_from_observed_capabilities(cap));
            let mut caveats = Vec::new();
            self.add_adapter_caveats(adapter_type, &mut caveats);
            let metadata = AdapterMetadata {
                version: "1.0.0".to_string(),
                path_info: TransportPath {
                    local_endpoint: cap
                        .local_endpoint
                        .clone()
                        .unwrap_or_else(|| "unobserved".to_string()),
                    remote_endpoint: cap
                        .remote_endpoint
                        .clone()
                        .unwrap_or_else(|| "unobserved".to_string()),
                    intermediate_hops: cap.diagnostics.clone(),
                    path_mtu: cap.observed_max_frame_bytes,
                },
                relay_info: if adapter_type == AdapterType::MasqueConnectUdp {
                    cap.remote_endpoint.as_ref().map(|addr| RelayInfo {
                        relay_address: addr.clone(),
                        relay_type: "CONNECT-UDP".to_string(),
                        relay_capabilities: cap.diagnostics.clone(),
                        relay_path_id: format!("live-masque-{}", trace_id.as_u128()),
                    })
                } else {
                    None
                },
                security_params: SecurityParams {
                    tls_version: cap.negotiated_protocol.clone(),
                    cipher_suite: cap.negotiated_cipher_suite.clone(),
                    cert_validation: CertValidationMode::Full,
                    security_flags: cap
                        .negotiated_alpn
                        .iter()
                        .map(|alpn| format!("ALPN:{alpn}"))
                        .chain(
                            cap.peer_cert_sha256
                                .iter()
                                .map(|fp| format!("PEER_CERT_SHA256:{fp}")),
                        )
                        .collect(),
                },
                replay_pointer: Some(format!("live-trace-{}", trace_id.as_u128())),
            };

            return Ok(LiveAdapterNegotiation {
                negotiation: AdapterNegotiation {
                    selected_adapter: adapter_type,
                    feature_parity: parity,
                    downgrade_reasons: Vec::new(),
                    performance_caveats: caveats,
                    adapter_metadata: metadata,
                    negotiated_at: self.clock.now(),
                },
            });
        }

        Err(Error::new(ErrorKind::ConnectionRefused).with_message(format!(
            "no eligible live ATP adapter route available: {}",
            refusal_reasons.join("; ")
        )))
    }

    /// Get adapter feature parity for specific adapter type.
    pub fn get_adapter_parity(&self, adapter_type: AdapterType) -> Option<&AdapterParity> {
        self.parity_matrix.get(&adapter_type)
    }

    /// Get current adapter metrics.
    pub fn metrics(&self) -> &AdapterMetrics {
        &self.metrics
    }

    /// Build feature parity matrix for all adapter types.
    fn build_parity_matrix() -> HashMap<AdapterType, AdapterParity> {
        let mut matrix = HashMap::new();

        // Native QUIC - full support baseline
        matrix.insert(
            AdapterType::NativeQuic,
            AdapterParity {
                object_support: FeatureSupport::Full,
                stream_support: FeatureSupport::Full,
                proof_support: FeatureSupport::Full,
                path_support: FeatureSupport::Full,
                repair_support: FeatureSupport::Full,
                datagram_support: FeatureSupport::Full,
                mailbox_support: FeatureSupport::Full,
                swarm_support: FeatureSupport::Full,
                diagnostic_support: FeatureSupport::Full,
            },
        );

        // WebTransport - good support with some limitations
        matrix.insert(
            AdapterType::WebTransport,
            AdapterParity {
                object_support: FeatureSupport::Full,
                stream_support: FeatureSupport::Full,
                proof_support: FeatureSupport::Partial, // Limited by browser sandbox
                path_support: FeatureSupport::Partial,  // Limited path control
                repair_support: FeatureSupport::Partial, // Limited repair strategies
                datagram_support: FeatureSupport::Full,
                mailbox_support: FeatureSupport::Full,
                swarm_support: FeatureSupport::Partial, // Limited coordination
                diagnostic_support: FeatureSupport::Partial, // Limited diagnostics
            },
        );

        // MASQUE/CONNECT-UDP - proxy limitations
        matrix.insert(
            AdapterType::MasqueConnectUdp,
            AdapterParity {
                object_support: FeatureSupport::Full,
                stream_support: FeatureSupport::Downgraded, // Through UDP simulation
                proof_support: FeatureSupport::Full,
                path_support: FeatureSupport::Downgraded, // Via proxy path
                repair_support: FeatureSupport::Partial,  // Limited by proxy
                datagram_support: FeatureSupport::Full,
                mailbox_support: FeatureSupport::Full,
                swarm_support: FeatureSupport::Downgraded, // Proxy coordination limits
                diagnostic_support: FeatureSupport::Partial, // Proxy visibility limits
            },
        );

        // TCP/TLS 443 - significant limitations
        matrix.insert(
            AdapterType::TcpTlsFallback,
            AdapterParity {
                object_support: FeatureSupport::Full,
                stream_support: FeatureSupport::Downgraded, // Single stream, HOL blocking
                proof_support: FeatureSupport::Full,
                path_support: FeatureSupport::Downgraded, // Limited path establishment
                repair_support: FeatureSupport::Downgraded, // Serialized repair only
                datagram_support: FeatureSupport::Unsupported, // TCP doesn't support datagrams
                mailbox_support: FeatureSupport::Downgraded, // Polling-based only
                swarm_support: FeatureSupport::Downgraded, // Limited swarm coordination
                diagnostic_support: FeatureSupport::Partial, // TCP-level diagnostics only
            },
        );

        matrix
    }

    fn effective_requirements(&self, requirements: &[RequiredFeature]) -> Vec<RequiredFeature> {
        let mut effective = self.config.required_features.clone();
        for requirement in requirements {
            if !effective.contains(requirement) {
                effective.push(requirement.clone());
            }
        }
        effective
    }

    fn ensure_adapter_capacity(&self, adapter_type: AdapterType) -> Result<()> {
        let Some(adapter_config) = self.config.adapter_configs.get(&adapter_type) else {
            return Ok(());
        };

        if adapter_config.max_concurrent == 0 {
            return Err(Error::new(ErrorKind::AdmissionDenied).with_message(format!(
                "{adapter_type} adapter has zero configured session capacity"
            )));
        }

        let active_for_adapter = self
            .active_sessions
            .values()
            .filter(|session| {
                Self::adapter_types_match(session.negotiation.selected_adapter, adapter_type)
            })
            .count();

        if active_for_adapter >= adapter_config.max_concurrent {
            return Err(Error::new(ErrorKind::AdmissionDenied).with_message(format!(
                "{adapter_type} adapter session capacity exhausted: active={active_for_adapter}, max={}",
                adapter_config.max_concurrent
            )));
        }

        Ok(())
    }

    fn peek_session_id(
        &self,
        adapter_type: AdapterType,
        object_id: &ObjectId,
    ) -> Result<(u64, String)> {
        let sequence = self.id_allocator.peek().ok_or_else(|| {
            Error::new(ErrorKind::Internal).with_message("ATP adapter session sequence exhausted")
        })?;

        let object_hex = object_id.as_hex();
        let object_prefix = object_hex.get(..16).unwrap_or(object_hex.as_str());
        Ok((
            sequence,
            format!("adapter-{adapter_type}-{sequence:016x}-{object_prefix}"),
        ))
    }

    fn adapter_types_match(left: AdapterType, right: AdapterType) -> bool {
        matches!(
            (left, right),
            (AdapterType::NativeQuic, AdapterType::NativeQuic)
                | (AdapterType::WebTransport, AdapterType::WebTransport)
                | (AdapterType::MasqueConnectUdp, AdapterType::MasqueConnectUdp)
                | (AdapterType::TcpTlsFallback, AdapterType::TcpTlsFallback)
        )
    }

    /// Try to negotiate specific adapter type.
    async fn try_adapter(
        &self,
        adapter_type: AdapterType,
        requirements: &[RequiredFeature],
        trace_id: TraceId,
    ) -> Result<AdapterNegotiation> {
        let parity = self
            .parity_matrix
            .get(&adapter_type)
            .ok_or_else(|| Error::new(ErrorKind::ConfigError))?;

        // Check if adapter meets requirements
        let mut downgrade_reasons = Vec::new();
        let mut performance_caveats = Vec::new();

        for requirement in requirements {
            if !self.check_feature_requirement(parity, requirement) {
                downgrade_reasons.push(DowngradeReason::FeatureRequirementsNotMet(vec![
                    requirement.clone(),
                ]));
            }
        }

        if !downgrade_reasons.is_empty() {
            return Err(Error::new(ErrorKind::ConnectionRefused).with_message(format!(
                "{adapter_type} does not satisfy required ATP adapter features: {downgrade_reasons:?}"
            )));
        }

        // Add adapter-specific performance caveats
        self.add_adapter_caveats(adapter_type, &mut performance_caveats);

        let negotiation = AdapterNegotiation {
            selected_adapter: adapter_type,
            feature_parity: parity.clone(),
            downgrade_reasons,
            performance_caveats,
            adapter_metadata: self.build_adapter_metadata(adapter_type, trace_id),
            negotiated_at: self.clock.now(),
        };

        Ok(negotiation)
    }

    /// Try fallback adapters when preferred options fail.
    async fn try_fallback_adapters(
        &self,
        requirements: &[RequiredFeature],
        trace_id: TraceId,
    ) -> Result<AdapterNegotiation> {
        // Try adapters in capability order: WebTransport, MASQUE, TCP/TLS
        let fallback_order = [
            AdapterType::WebTransport,
            AdapterType::MasqueConnectUdp,
            AdapterType::TcpTlsFallback,
        ];

        for &adapter_type in &fallback_order {
            if let Ok(negotiation) = self.try_adapter(adapter_type, requirements, trace_id).await {
                return Ok(negotiation);
            }
        }

        Err(Error::new(ErrorKind::ConnectionRefused))
    }

    /// Try specific allowed adapters.
    async fn try_specific_adapters(
        &self,
        allowed: &[AdapterType],
        requirements: &[RequiredFeature],
        trace_id: TraceId,
    ) -> Result<AdapterNegotiation> {
        for &adapter_type in allowed {
            if let Ok(negotiation) = self.try_adapter(adapter_type, requirements, trace_id).await {
                return Ok(negotiation);
            }
        }

        Err(Error::new(ErrorKind::ConnectionRefused))
    }

    /// Check if adapter feature parity meets requirement.
    fn check_feature_requirement(
        &self,
        parity: &AdapterParity,
        requirement: &RequiredFeature,
    ) -> bool {
        match requirement {
            RequiredFeature::ObjectVerification => matches!(
                parity.object_support,
                FeatureSupport::Full | FeatureSupport::Partial
            ),
            RequiredFeature::StreamProtocol => matches!(
                parity.stream_support,
                FeatureSupport::Full | FeatureSupport::Partial | FeatureSupport::Downgraded
            ),
            RequiredFeature::ProofGeneration => matches!(
                parity.proof_support,
                FeatureSupport::Full | FeatureSupport::Partial
            ),
            RequiredFeature::RepairCapabilities => matches!(
                parity.repair_support,
                FeatureSupport::Full | FeatureSupport::Partial | FeatureSupport::Downgraded
            ),
            RequiredFeature::SwarmCoordination => matches!(
                parity.swarm_support,
                FeatureSupport::Full | FeatureSupport::Partial | FeatureSupport::Downgraded
            ),
        }
    }

    /// Add adapter-specific performance caveats.
    fn add_adapter_caveats(&self, adapter_type: AdapterType, caveats: &mut Vec<PerformanceCaveat>) {
        let reporting = &self.config.caveat_reporting;
        match adapter_type {
            AdapterType::NativeQuic => {
                // No caveats for native implementation
            }
            AdapterType::WebTransport => {
                if reporting.report_performance {
                    caveats.push(PerformanceCaveat::NestedTransportOverhead);
                }
            }
            AdapterType::MasqueConnectUdp => {
                if reporting.report_performance {
                    caveats.push(PerformanceCaveat::NestedTransportOverhead);
                    if reporting.include_timing {
                        caveats.push(PerformanceCaveat::IncreasedLatency(Duration::from_millis(
                            50,
                        )));
                    }
                }
            }
            AdapterType::TcpTlsFallback => {
                if reporting.report_hol_blocking {
                    caveats.push(PerformanceCaveat::HeadOfLineBlocking);
                }
                if reporting.report_performance {
                    caveats.push(PerformanceCaveat::NoMultiplexing);
                    if reporting.include_timing {
                        caveats.push(PerformanceCaveat::IncreasedLatency(Duration::from_millis(
                            100,
                        )));
                    }
                    caveats.push(PerformanceCaveat::ReducedThroughput(0.7)); // 30% throughput reduction
                }
            }
        }
    }

    /// Build adapter metadata.
    fn build_adapter_metadata(
        &self,
        _adapter_type: AdapterType,
        trace_id: TraceId,
    ) -> AdapterMetadata {
        AdapterMetadata {
            version: "1.0.0".to_string(),
            path_info: TransportPath {
                local_endpoint: "0.0.0.0:0".to_string(),
                remote_endpoint: "example.com:443".to_string(),
                intermediate_hops: Vec::new(),
                path_mtu: Some(1500),
            },
            relay_info: None, // Would be populated for MASQUE adapters
            security_params: SecurityParams {
                tls_version: Some("TLS 1.3".to_string()),
                cipher_suite: Some("TLS_AES_128_GCM_SHA256".to_string()),
                cert_validation: CertValidationMode::Full,
                security_flags: vec!["ALPN".to_string()],
            },
            replay_pointer: Some(format!("trace-{}", trace_id.as_u128())),
        }
    }

    /// Record a started session for metrics.
    fn record_session_started(&mut self, adapter_type: AdapterType, started_at: SystemTime) {
        *self
            .metrics
            .sessions_by_adapter
            .entry(adapter_type)
            .or_insert(0) += 1;
        self.metrics.last_updated = started_at;
    }
}

impl Default for AdapterConfig {
    fn default() -> Self {
        Self {
            preferred_adapters: vec![
                AdapterType::NativeQuic,
                AdapterType::WebTransport,
                AdapterType::MasqueConnectUdp,
                AdapterType::TcpTlsFallback,
            ],
            downgrade_policy: DowngradePolicy::AllowDowngrade,
            required_features: vec![RequiredFeature::ObjectVerification],
            adapter_configs: HashMap::new(),
            caveat_reporting: CaveatReporting {
                report_performance: true,
                report_hol_blocking: true,
                report_diagnostic_limits: true,
                include_timing: true,
            },
        }
    }
}

impl SessionStats {
    fn new() -> Self {
        Self {
            bytes_sent: 0,
            bytes_received: 0,
            objects_transferred: 0,
            streams_created: 0,
            connection_errors: 0,
            avg_latency: Duration::from_millis(0),
        }
    }
}

impl AdapterMetrics {
    fn new() -> Self {
        Self {
            sessions_by_adapter: HashMap::new(),
            downgrade_frequency: HashMap::new(),
            caveat_frequency: HashMap::new(),
            avg_session_duration: HashMap::new(),
            success_rates: HashMap::new(),
            last_updated: SystemTime::UNIX_EPOCH,
        }
    }
}

impl fmt::Display for AdapterType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdapterType::NativeQuic => write!(f, "native-quic"),
            AdapterType::WebTransport => write!(f, "webtransport"),
            AdapterType::MasqueConnectUdp => write!(f, "masque-connect-udp"),
            AdapterType::TcpTlsFallback => write!(f, "tcp-tls-443"),
        }
    }
}

impl fmt::Display for FeatureSupport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeatureSupport::Full => write!(f, "full"),
            FeatureSupport::Partial => write!(f, "partial"),
            FeatureSupport::Downgraded => write!(f, "downgraded"),
            FeatureSupport::Unsupported => write!(f, "unsupported"),
        }
    }
}

#[cfg(test)]
#[path = "adapter_inline_tests.rs"]
mod tests;
