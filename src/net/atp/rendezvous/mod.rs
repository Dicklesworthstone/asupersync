//! Rendezvous exchange model for ATP candidate sharing.

use crate::cx::Cx;
use crate::net::atp::stun::{EndpointObservation, ObservedEndpoint};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

const RELAY_UNCONDITIONAL_IO_BYTES: u64 = 1_048_576;
const IPV6_UNCONDITIONAL_IO_BYTES: u64 = 262_144;
const CANDIDATE_TTL_MIN_MICROS: u64 = 30_000_000;
const CANDIDATE_TTL_DEFAULT_MICROS: u64 = 60_000_000;
const CANDIDATE_TTL_MEDIUM_MICROS: u64 = 120_000_000;
const CANDIDATE_TTL_MAX_MICROS: u64 = 300_000_000;

/// ATP peer identity used by rendezvous candidate exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId([u8; 32]);

impl PeerId {
    /// Construct a peer id from canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedPeerId`] when all bytes are zero.
    pub fn new(bytes: [u8; 32]) -> Result<Self, Error> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(Error::MalformedPeerId);
        }
        Ok(Self(bytes))
    }

    /// Return canonical peer id bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Transfer-scoped nonce for one rendezvous session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransferNonce(u128);

impl TransferNonce {
    /// Construct a non-zero transfer nonce.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ZeroNonce`] when `raw` is zero.
    pub const fn new(raw: u128) -> Result<Self, Error> {
        if raw == 0 {
            return Err(Error::ZeroNonce);
        }
        Ok(Self(raw))
    }

    /// Return the raw nonce value.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }
}

/// Candidate-scoped nonce used for replay protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidateNonce(u128);

impl CandidateNonce {
    /// Construct a non-zero candidate nonce.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ZeroNonce`] when `raw` is zero.
    pub const fn new(raw: u128) -> Result<Self, Error> {
        if raw == 0 {
            return Err(Error::ZeroNonce);
        }
        Ok(Self(raw))
    }

    /// Return the raw nonce value.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }
}

/// Candidate transport advertised through rendezvous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateTransport {
    /// Direct UDP candidate.
    Udp,
    /// Relay candidate.
    Relay,
    /// IPv6 direct candidate.
    Ipv6,
}

/// Capability context integrated with the asupersync `Cx` authority surface.
///
/// ATP rendezvous decisions are derived from explicit I/O authority and the
/// resource envelopes carried by `Cx`, so candidate admission remains bounded
/// even when callers construct sessions through generic runtime APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityContext {
    /// Capability context label for tracing and audit
    label: String,
    /// Cached capability decisions for performance
    relay_capability: RelayCapability,
    ipv6_capability: Ipv6Capability,
    /// TTL constraints from capability grants
    max_candidate_ttl_micros: u64,
}

/// Relay capability grant status.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RelayCapability {
    /// Relay operations are granted
    Allowed,
    /// Relay operations are denied
    Denied,
    /// Conditional relay based on peer/destination
    Conditional,
}

/// IPv6 capability grant status.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ipv6Capability {
    /// IPv6 operations are granted
    Allowed,
    /// IPv6 operations are denied
    Denied,
    /// Conditional IPv6 based on network policy
    Conditional,
}

impl CapabilityContext {
    /// Construct a capability context with explicit parameters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyCapabilityContext`] for blank labels and
    /// [`Error::InvalidCapabilityContext`] when TTL is zero.
    pub fn new(
        label: impl Into<String>,
        max_ttl_micros: u64,
        relay_allowed: bool,
        ipv6_allowed: bool,
    ) -> Result<Self, Error> {
        let label = label.into();
        if label.trim().is_empty() {
            return Err(Error::EmptyCapabilityContext);
        }
        if max_ttl_micros == 0 {
            return Err(Error::InvalidCapabilityContext);
        }

        Ok(Self {
            label,
            relay_capability: if relay_allowed {
                RelayCapability::Allowed
            } else {
                RelayCapability::Denied
            },
            ipv6_capability: if ipv6_allowed {
                Ipv6Capability::Allowed
            } else {
                Ipv6Capability::Denied
            },
            max_candidate_ttl_micros: max_ttl_micros,
        })
    }

    /// Construct a capability context from a `Cx`.
    ///
    /// The derived context admits relay and IPv6 candidates only when the
    /// caller has I/O authority ([`Cx::capabilities`], not the optional
    /// virtual provider that [`Cx::has_io`] reports: a native task has none)
    /// and a non-exhausted resource envelope. Tight
    /// envelopes downgrade broad authority to per-destination conditional
    /// checks rather than granting unbounded network reachability.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyCapabilityContext`] for blank labels and
    /// [`Error::InvalidCapabilityContext`] when capabilities are insufficient.
    pub async fn from_cx(cx: &Cx, label: impl Into<String>) -> Result<Self, Error> {
        let label = label.into();
        if label.trim().is_empty() {
            return Err(Error::EmptyCapabilityContext);
        }

        // Query Cx for ATP-specific capability grants
        let relay_capability = Self::query_relay_capability(cx).await?;
        let ipv6_capability = Self::query_ipv6_capability(cx).await?;
        let max_candidate_ttl_micros = Self::query_ttl_capability(cx).await?;

        if max_candidate_ttl_micros == 0 {
            return Err(Error::InvalidCapabilityContext);
        }

        Ok(Self {
            label,
            relay_capability,
            ipv6_capability,
            max_candidate_ttl_micros,
        })
    }

    /// Create a default capability context for testing/fallback.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCapabilityContext`] if default grants fail.
    pub fn default_testing() -> Result<Self, Error> {
        Ok(Self {
            label: "default-atp-rendezvous-testing".to_owned(),
            relay_capability: RelayCapability::Allowed,
            ipv6_capability: Ipv6Capability::Allowed,
            max_candidate_ttl_micros: 60_000_000, // 60 seconds
        })
    }

    /// Query relay capability from Cx.
    async fn query_relay_capability(cx: &Cx) -> Result<RelayCapability, Error> {
        if !cx.capabilities().io {
            return Ok(RelayCapability::Denied);
        }

        let budget = cx.capability_budget();
        if matches!(budget.io_bytes, Some(0))
            || budget.cleanup_budget.is_some_and(|b| b.is_exhausted())
        {
            return Ok(RelayCapability::Denied);
        }

        if budget
            .io_bytes
            .is_some_and(|bytes| bytes >= RELAY_UNCONDITIONAL_IO_BYTES)
        {
            Ok(RelayCapability::Allowed)
        } else {
            Ok(RelayCapability::Conditional)
        }
    }

    /// Query IPv6 capability from Cx.
    async fn query_ipv6_capability(cx: &Cx) -> Result<Ipv6Capability, Error> {
        if !cx.capabilities().io {
            return Ok(Ipv6Capability::Denied);
        }

        let budget = cx.capability_budget();
        if matches!(budget.io_bytes, Some(0))
            || matches!(budget.cpu_units, Some(0))
            || budget.cleanup_budget.is_some_and(|b| b.is_exhausted())
        {
            return Ok(Ipv6Capability::Denied);
        }

        if budget
            .io_bytes
            .is_some_and(|bytes| bytes >= IPV6_UNCONDITIONAL_IO_BYTES)
        {
            Ok(Ipv6Capability::Allowed)
        } else {
            Ok(Ipv6Capability::Conditional)
        }
    }

    /// Query TTL capability constraints from Cx.
    async fn query_ttl_capability(cx: &Cx) -> Result<u64, Error> {
        let budget = cx.capability_budget();
        let mut ttl = match budget.io_bytes {
            Some(0) => CANDIDATE_TTL_MIN_MICROS,
            Some(bytes) if bytes >= 8_388_608 => CANDIDATE_TTL_MAX_MICROS,
            Some(bytes) if bytes >= 1_048_576 => CANDIDATE_TTL_MEDIUM_MICROS,
            Some(_) | None => CANDIDATE_TTL_DEFAULT_MICROS,
        };

        if budget.memory_bytes.is_some_and(|bytes| bytes < 65_536) {
            ttl = ttl.min(CANDIDATE_TTL_MIN_MICROS);
        }
        if budget.artifact_bytes.is_some_and(|bytes| bytes < 4_096) {
            ttl = ttl.min(CANDIDATE_TTL_MIN_MICROS);
        }
        if let Some(cleanup_budget) = budget.cleanup_budget {
            if cleanup_budget.is_exhausted() {
                return Err(Error::InvalidCapabilityContext);
            }
            if cleanup_budget.deadline.is_some() {
                // A deadline is a point in time. The time left until then is
                // what bounds a lifetime.
                let left = cleanup_budget
                    .remaining_time(cx.now())
                    .ok_or(Error::InvalidCapabilityContext)?;
                ttl = ttl.min(u64::try_from(left.as_micros()).unwrap_or(u64::MAX));
            }
        }

        Ok(ttl.clamp(CANDIDATE_TTL_MIN_MICROS, CANDIDATE_TTL_MAX_MICROS))
    }

    /// Stable context label for path logs.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Maximum candidate TTL accepted under this context.
    #[must_use]
    pub const fn max_candidate_ttl_micros(&self) -> u64 {
        self.max_candidate_ttl_micros
    }

    /// Whether relay candidates are authorized by this context.
    #[must_use]
    pub fn relay_allowed(&self) -> bool {
        match &self.relay_capability {
            RelayCapability::Allowed => true,
            RelayCapability::Denied => false,
            RelayCapability::Conditional => true,
        }
    }

    /// Whether IPv6 direct candidates are authorized by this context.
    #[must_use]
    pub fn ipv6_direct_allowed(&self) -> bool {
        match &self.ipv6_capability {
            Ipv6Capability::Allowed => true,
            Ipv6Capability::Denied => false,
            Ipv6Capability::Conditional => true,
        }
    }

    /// Check if relay to specific destination is allowed.
    ///
    /// For conditional relay capabilities, this provides fine-grained control
    /// based on destination and peer context.
    pub async fn check_relay_to(&self, cx: &Cx, destination: &str) -> bool {
        match &self.relay_capability {
            RelayCapability::Allowed => true,
            RelayCapability::Denied => false,
            RelayCapability::Conditional => {
                cx.capabilities().io && relay_destination_allowed(destination)
            }
        }
    }

    /// Check if IPv6 direct connect to specific endpoint is allowed.
    ///
    /// For conditional IPv6 capabilities, this provides network-policy-aware
    /// decisions based on endpoint and routing context.
    pub async fn check_ipv6_direct_to(&self, cx: &Cx, endpoint: &str) -> bool {
        match &self.ipv6_capability {
            Ipv6Capability::Allowed => true,
            Ipv6Capability::Denied => false,
            Ipv6Capability::Conditional => {
                cx.capabilities().io && ipv6_direct_endpoint_allowed(endpoint)
            }
        }
    }
}

impl Default for CapabilityContext {
    fn default() -> Self {
        Self::default_testing().unwrap_or_else(|_| Self {
            label: "fallback-atp-rendezvous".to_owned(),
            relay_capability: RelayCapability::Denied,
            ipv6_capability: Ipv6Capability::Denied,
            max_candidate_ttl_micros: CANDIDATE_TTL_MIN_MICROS,
        })
    }
}

fn relay_destination_allowed(destination: &str) -> bool {
    let Some(destination) = parse_destination(destination) else {
        return false;
    };

    match destination {
        ParsedDestination::Ip(ip) => routable_relay_destination_ip(ip),
        ParsedDestination::Host(host) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            !host.is_empty()
                && host != "localhost"
                && !host.ends_with(".localhost")
                && !host
                    .rsplit_once('.')
                    .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("local"))
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        }
    }
}

fn ipv6_direct_endpoint_allowed(endpoint: &str) -> bool {
    match parse_destination(endpoint) {
        Some(ParsedDestination::Ip(IpAddr::V6(addr))) => routable_ipv6_direct_address(addr),
        Some(ParsedDestination::Host(host)) => host
            .parse::<Ipv6Addr>()
            .is_ok_and(routable_ipv6_direct_address),
        Some(ParsedDestination::Ip(IpAddr::V4(_))) | None => false,
    }
}

enum ParsedDestination<'a> {
    Ip(IpAddr),
    Host(&'a str),
}

fn parse_destination(destination: &str) -> Option<ParsedDestination<'_>> {
    let destination = destination.trim();
    if destination.is_empty() {
        return None;
    }
    if let Ok(socket_addr) = destination.parse::<SocketAddr>() {
        return Some(ParsedDestination::Ip(socket_addr.ip()));
    }
    if let Some(rest) = destination.strip_prefix('[') {
        let (host, after_bracket) = rest.split_once(']')?;
        if after_bracket.is_empty() || valid_port_suffix(after_bracket) {
            return parse_host_or_ip(host);
        }
        return None;
    }
    if destination.matches(':').count() == 1 {
        let (host, port_suffix) = destination.rsplit_once(':')?;
        if !port_suffix.chars().all(|ch| ch.is_ascii_digit()) {
            return None;
        }
        return parse_host_or_ip(host);
    }
    parse_host_or_ip(destination)
}

fn parse_host_or_ip(value: &str) -> Option<ParsedDestination<'_>> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some(match value.parse::<IpAddr>() {
        Ok(ip) => ParsedDestination::Ip(ip),
        Err(_) => ParsedDestination::Host(value),
    })
}

fn valid_port_suffix(suffix: &str) -> bool {
    suffix
        .strip_prefix(':')
        .is_some_and(|port| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()))
}

fn routable_relay_destination_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            !(addr.is_loopback()
                || addr.is_unspecified()
                || addr.is_multicast()
                || octets[0] == 10
                || octets[0] == 172 && (16..=31).contains(&octets[1])
                || octets[0] == 192 && octets[1] == 168
                || octets[0] == 169 && octets[1] == 254)
        }
        IpAddr::V6(addr) => routable_ipv6_direct_address(addr),
    }
}

fn routable_ipv6_direct_address(addr: Ipv6Addr) -> bool {
    let segments = addr.segments();
    let first_segment = segments[0];
    !(addr.is_loopback()
        || addr.is_unspecified()
        || addr.is_multicast()
        || first_segment & 0xfe00 == 0xfc00
        || first_segment & 0xffc0 == 0xfe80
        || segments[0] == 0x2001 && segments[1] == 0x0db8)
}

/// Path candidate advertised to peers through rendezvous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    endpoint: ObservedEndpoint,
    transport: CandidateTransport,
    expires_at_micros: u64,
    relay_authorization: Option<RelayAuthorization>,
}

impl Candidate {
    /// Build a candidate endpoint.
    #[must_use]
    pub fn new(
        endpoint: ObservedEndpoint,
        transport: CandidateTransport,
        expires_at_micros: u64,
    ) -> Self {
        Self {
            endpoint,
            transport,
            expires_at_micros,
            relay_authorization: None,
        }
    }

    /// Advertised endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &ObservedEndpoint {
        &self.endpoint
    }

    /// Transport for the candidate.
    #[must_use]
    pub const fn transport(&self) -> CandidateTransport {
        self.transport
    }

    /// Expiry timestamp.
    #[must_use]
    pub const fn expires_at_micros(&self) -> u64 {
        self.expires_at_micros
    }

    /// Attach relay authorization to a relay candidate.
    #[must_use]
    pub fn with_relay_authorization(mut self, authorization: RelayAuthorization) -> Self {
        self.relay_authorization = Some(authorization);
        self
    }

    /// Relay authorization bound to this candidate, if any.
    #[must_use]
    pub fn relay_authorization(&self) -> Option<&RelayAuthorization> {
        self.relay_authorization.as_ref()
    }
}

/// Opaque candidate signature bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSignature(Vec<u8>);

impl CandidateSignature {
    /// Construct a non-empty opaque signature.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] when `bytes` is empty.
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::InvalidSignature);
        }
        Ok(Self(bytes))
    }

    /// Signature bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Relay-issued authorization binding a relay identity to one transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAuthorization {
    relay_peer_id: PeerId,
    subject_peer_id: PeerId,
    transfer_nonce: TransferNonce,
    expires_at_micros: u64,
    signature: CandidateSignature,
}

impl RelayAuthorization {
    /// Build relay authorization.
    #[must_use]
    pub fn new(
        relay_peer_id: PeerId,
        subject_peer_id: PeerId,
        transfer_nonce: TransferNonce,
        expires_at_micros: u64,
        signature: CandidateSignature,
    ) -> Self {
        Self {
            relay_peer_id,
            subject_peer_id,
            transfer_nonce,
            expires_at_micros,
            signature,
        }
    }

    /// Relay peer that issued this authorization.
    #[must_use]
    pub const fn relay_peer_id(&self) -> PeerId {
        self.relay_peer_id
    }

    /// Peer allowed to advertise the relay candidate.
    #[must_use]
    pub const fn subject_peer_id(&self) -> PeerId {
        self.subject_peer_id
    }

    /// Transfer nonce this authorization is scoped to.
    #[must_use]
    pub const fn transfer_nonce(&self) -> TransferNonce {
        self.transfer_nonce
    }

    /// Authorization expiry timestamp.
    #[must_use]
    pub const fn expires_at_micros(&self) -> u64 {
        self.expires_at_micros
    }

    /// Relay authorization signature.
    #[must_use]
    pub const fn signature(&self) -> &CandidateSignature {
        &self.signature
    }
}

/// Signed rendezvous candidate from one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCandidate {
    peer_id: PeerId,
    transfer_nonce: TransferNonce,
    candidate_nonce: CandidateNonce,
    candidate: Candidate,
    capability_context: CapabilityContext,
    signature: CandidateSignature,
}

impl SignedCandidate {
    /// Build a signed candidate value.
    #[must_use]
    pub fn new(
        peer_id: PeerId,
        transfer_nonce: TransferNonce,
        candidate_nonce: CandidateNonce,
        candidate: Candidate,
        signature: CandidateSignature,
    ) -> Self {
        Self {
            peer_id,
            transfer_nonce,
            candidate_nonce,
            candidate,
            capability_context: CapabilityContext::default(),
            signature,
        }
    }

    /// Bind a redaction-safe capability context to this signed candidate.
    #[must_use]
    pub fn with_capability_context(mut self, capability_context: CapabilityContext) -> Self {
        self.capability_context = capability_context;
        self
    }

    /// Peer that signed the candidate.
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Transfer nonce this candidate belongs to.
    #[must_use]
    pub const fn transfer_nonce(&self) -> TransferNonce {
        self.transfer_nonce
    }

    /// Candidate replay nonce.
    #[must_use]
    pub const fn candidate_nonce(&self) -> CandidateNonce {
        self.candidate_nonce
    }

    /// Candidate endpoint and transport.
    #[must_use]
    pub const fn candidate(&self) -> &Candidate {
        &self.candidate
    }

    /// Capability context carried by this candidate.
    #[must_use]
    pub const fn capability_context(&self) -> &CapabilityContext {
        &self.capability_context
    }

    /// Opaque candidate signature.
    #[must_use]
    pub const fn signature(&self) -> &CandidateSignature {
        &self.signature
    }
}

/// Signature verifier used by the rendezvous service.
pub trait CandidateSignatureVerifier {
    /// Return true when the candidate signature is accepted.
    fn verify(&self, candidate: &SignedCandidate) -> bool;

    /// Return true when relay authorization is accepted.
    fn verify_relay_authorization(
        &self,
        candidate: &SignedCandidate,
        authorization: &RelayAuthorization,
    ) -> bool {
        let _ = (candidate, authorization);
        false
    }
}

impl<F> CandidateSignatureVerifier for F
where
    F: Fn(&SignedCandidate) -> bool,
{
    fn verify(&self, candidate: &SignedCandidate) -> bool {
        self(candidate)
    }
}

/// Quotas for one rendezvous session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quotas {
    /// Maximum candidates accepted per peer.
    pub max_candidates_per_peer: usize,
    /// Maximum total candidates accepted in one session.
    pub max_total_candidates: usize,
    /// Maximum endpoint observations accepted per peer.
    pub max_observations_per_peer: usize,
    /// Maximum total endpoint observations accepted in one session.
    pub max_total_observations: usize,
    /// Maximum hole-punch attempts granted per peer.
    pub max_attempts_per_peer: u32,
}

impl Default for Quotas {
    fn default() -> Self {
        Self {
            max_candidates_per_peer: 8,
            max_total_candidates: 32,
            max_observations_per_peer: 4,
            max_total_observations: 32,
            max_attempts_per_peer: 8,
        }
    }
}

/// Self-hosted rendezvous service configuration.
///
/// The service coordinates metadata only: peer ids, nonces, endpoint
/// observations, candidates, relay authorizations, quotas, and bounded attempt
/// grants. It must not receive plaintext transfer content or long-lived peer
/// secrets. Logs intentionally carry event kinds and peer ids, not endpoint
/// addresses or object identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    service_id: String,
    default_quotas: Quotas,
    log_peer_ids: bool,
    retain_state_on_restart: bool,
}

impl ServiceConfig {
    /// Construct rendezvous service configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyServiceId`] when the service id is blank.
    pub fn new(service_id: impl Into<String>, default_quotas: Quotas) -> Result<Self, Error> {
        let service_id = service_id.into();
        if service_id.trim().is_empty() {
            return Err(Error::EmptyServiceId);
        }

        Ok(Self {
            service_id,
            default_quotas,
            log_peer_ids: true,
            retain_state_on_restart: true,
        })
    }

    /// Stable service id for operator logs.
    #[must_use]
    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    /// Default quotas used by callers that do not provide session-specific
    /// quotas.
    #[must_use]
    pub const fn default_quotas(&self) -> Quotas {
        self.default_quotas
    }

    /// Whether event logs include peer ids.
    #[must_use]
    pub const fn log_peer_ids(&self) -> bool {
        self.log_peer_ids
    }

    /// Configure whether restart snapshots retain active rendezvous state.
    #[must_use]
    pub const fn with_retain_state_on_restart(mut self, retain: bool) -> Self {
        self.retain_state_on_restart = retain;
        self
    }

    /// Configure whether event logs include peer ids.
    #[must_use]
    pub const fn with_log_peer_ids(mut self, enabled: bool) -> Self {
        self.log_peer_ids = enabled;
        self
    }

    /// Whether restart snapshots retain active state.
    #[must_use]
    pub const fn retain_state_on_restart(&self) -> bool {
        self.retain_state_on_restart
    }
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            service_id: "local-atp-rendezvous".to_owned(),
            default_quotas: Quotas::default(),
            log_peer_ids: true,
            retain_state_on_restart: true,
        }
    }
}

/// Redaction-safe rendezvous service event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEventKind {
    /// Session opened or replaced.
    SessionOpened,
    /// Endpoint observation accepted.
    EndpointObservationAccepted,
    /// Candidate accepted.
    CandidateAccepted,
    /// Candidate rejected before it entered the rendezvous set.
    CandidateRejected,
    /// Hole-punch attempt granted.
    AttemptGranted,
}

/// Redaction-safe rendezvous service event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEvent {
    kind: ServiceEventKind,
    transfer_nonce: TransferNonce,
    peer_id: Option<PeerId>,
    at_micros: u64,
    error: Option<Error>,
}

impl ServiceEvent {
    /// Event kind.
    #[must_use]
    pub const fn kind(&self) -> ServiceEventKind {
        self.kind
    }

    /// Transfer nonce associated with the event.
    #[must_use]
    pub const fn transfer_nonce(&self) -> TransferNonce {
        self.transfer_nonce
    }

    /// Peer id, when logging policy permits it.
    #[must_use]
    pub const fn peer_id(&self) -> Option<PeerId> {
        self.peer_id
    }

    /// Deterministic event timestamp supplied by the caller.
    #[must_use]
    pub const fn at_micros(&self) -> u64 {
        self.at_micros
    }

    /// Public, redaction-safe rejection error associated with this event.
    #[must_use]
    pub fn error(&self) -> Option<&Error> {
        self.error.as_ref()
    }
}

/// Receipt returned after endpoint observation registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationReceipt {
    peer_id: PeerId,
    transfer_nonce: TransferNonce,
    observed_endpoint: ObservedEndpoint,
    observed_at_micros: u64,
}

impl ObservationReceipt {
    /// Peer whose endpoint was observed.
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Transfer nonce for the observation.
    #[must_use]
    pub const fn transfer_nonce(&self) -> TransferNonce {
        self.transfer_nonce
    }

    /// Public endpoint reported by the rendezvous observer.
    #[must_use]
    pub const fn observed_endpoint(&self) -> &ObservedEndpoint {
        &self.observed_endpoint
    }

    /// Observation timestamp.
    #[must_use]
    pub const fn observed_at_micros(&self) -> u64 {
        self.observed_at_micros
    }
}

/// Hole-punch attempt grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptGrant {
    /// Number of attempts already consumed by this peer.
    pub used_attempts: u32,
    /// Remaining attempts in the session budget.
    pub remaining_attempts: u32,
    /// Session expiry timestamp.
    pub expires_at_micros: u64,
}

/// Candidate and observation view returned to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousExchange {
    observed_public_endpoints: Vec<ObservedEndpoint>,
    peer_candidates: Vec<SignedCandidate>,
    remaining_attempts: u32,
    session_expires_at_micros: u64,
}

impl RendezvousExchange {
    /// Endpoints observed for the requesting peer.
    #[must_use]
    pub fn observed_public_endpoints(&self) -> &[ObservedEndpoint] {
        &self.observed_public_endpoints
    }

    /// Other peers' non-expired signed candidates.
    #[must_use]
    pub fn peer_candidates(&self) -> &[SignedCandidate] {
        &self.peer_candidates
    }

    /// Remaining attempt budget for the requesting peer.
    #[must_use]
    pub const fn remaining_attempts(&self) -> u32 {
        self.remaining_attempts
    }

    /// Session expiry timestamp.
    #[must_use]
    pub const fn session_expires_at_micros(&self) -> u64 {
        self.session_expires_at_micros
    }
}

/// Restart snapshot for a self-hosted rendezvous service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartSnapshot {
    config: ServiceConfig,
    sessions: BTreeMap<TransferNonce, Session>,
}

impl RestartSnapshot {
    /// Configuration included in the snapshot.
    #[must_use]
    pub const fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Active sessions retained by the snapshot.
    #[must_use]
    pub const fn sessions(&self) -> &BTreeMap<TransferNonce, Session> {
        &self.sessions
    }
}

/// One transfer rendezvous session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    nonce: TransferNonce,
    expires_at_micros: u64,
    quotas: Quotas,
    trusted_relays: BTreeSet<PeerId>,
    candidates: Vec<SignedCandidate>,
    observations: BTreeMap<PeerId, Vec<EndpointObservation>>,
    seen_candidate_nonces: BTreeSet<(PeerId, CandidateNonce)>,
    seen_observation_nonces: BTreeSet<(PeerId, u64)>,
    attempts_by_peer: BTreeMap<PeerId, u32>,
}

impl Session {
    /// Open a rendezvous session.
    #[must_use]
    pub fn new(nonce: TransferNonce, expires_at_micros: u64, quotas: Quotas) -> Self {
        Self {
            nonce,
            expires_at_micros,
            quotas,
            trusted_relays: BTreeSet::new(),
            candidates: Vec::new(),
            observations: BTreeMap::new(),
            seen_candidate_nonces: BTreeSet::new(),
            seen_observation_nonces: BTreeSet::new(),
            attempts_by_peer: BTreeMap::new(),
        }
    }

    /// Trust relay peers for relay candidate authorization.
    #[must_use]
    pub fn with_trusted_relays(mut self, relays: &[PeerId]) -> Self {
        self.trusted_relays = relays.iter().copied().collect();
        self
    }

    /// Transfer nonce for this session.
    #[must_use]
    pub const fn nonce(&self) -> TransferNonce {
        self.nonce
    }

    /// Session expiry timestamp.
    #[must_use]
    pub const fn expires_at_micros(&self) -> u64 {
        self.expires_at_micros
    }

    /// Accepted candidates.
    #[must_use]
    pub fn candidates(&self) -> &[SignedCandidate] {
        &self.candidates
    }

    /// Endpoint observations recorded for a peer.
    #[must_use]
    pub fn observations(&self, peer_id: PeerId) -> &[EndpointObservation] {
        self.observations.get(&peer_id).map_or(&[], Vec::as_slice)
    }

    /// Number of hole-punch attempts consumed by a peer.
    #[must_use]
    pub fn attempts_used(&self, peer_id: PeerId) -> u32 {
        self.attempts_by_peer.get(&peer_id).copied().unwrap_or(0)
    }

    /// Session quotas.
    #[must_use]
    pub const fn quotas(&self) -> Quotas {
        self.quotas
    }

    fn is_expired(&self, now_micros: u64) -> bool {
        now_micros >= self.expires_at_micros
    }

    fn peer_candidate_count(&self, peer_id: PeerId) -> usize {
        self.candidates
            .iter()
            .filter(|candidate| candidate.peer_id == peer_id)
            .count()
    }

    fn total_observation_count(&self) -> usize {
        self.observations.values().map(Vec::len).sum()
    }
}

/// In-memory rendezvous validator for deterministic tests and service logic.
#[derive(Debug)]
pub struct Service {
    config: ServiceConfig,
    sessions: BTreeMap<TransferNonce, Session>,
    events: Vec<ServiceEvent>,
}

impl Default for Service {
    fn default() -> Self {
        Self::new()
    }
}

impl Service {
    /// Construct an empty service.
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: ServiceConfig::default(),
            sessions: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Construct an empty service from explicit configuration.
    #[must_use]
    pub fn with_config(config: ServiceConfig) -> Self {
        Self {
            config,
            sessions: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Service configuration.
    #[must_use]
    pub const fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Redaction-safe event log.
    #[must_use]
    pub fn events(&self) -> &[ServiceEvent] {
        &self.events
    }

    /// Open or replace a session.
    pub fn open_session(&mut self, session: Session) {
        let nonce = session.nonce;
        self.sessions.insert(session.nonce, session);
        self.record_event(ServiceEventKind::SessionOpened, nonce, None, 0, None);
    }

    /// Return a session by nonce.
    #[must_use]
    pub fn session(&self, nonce: TransferNonce) -> Option<&Session> {
        self.sessions.get(&nonce)
    }

    /// Snapshot active service state for restart.
    #[must_use]
    pub fn snapshot(&self) -> RestartSnapshot {
        RestartSnapshot {
            config: self.config.clone(),
            sessions: if self.config.retain_state_on_restart {
                self.sessions.clone()
            } else {
                BTreeMap::new()
            },
        }
    }

    /// Restore service state after restart. Event logs start empty after
    /// restore so operators can distinguish pre- and post-restart activity.
    #[must_use]
    pub fn restore(snapshot: RestartSnapshot) -> Self {
        Self {
            config: snapshot.config,
            sessions: snapshot.sessions,
            events: Vec::new(),
        }
    }

    /// Record one STUN-like endpoint observation and return the observed public
    /// endpoint to the peer.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the session is missing or expired, the probe
    /// nonce was replayed for this peer, or observation quotas would be
    /// exceeded.
    pub fn record_endpoint_observation(
        &mut self,
        now_micros: u64,
        peer_id: PeerId,
        transfer_nonce: TransferNonce,
        observation: EndpointObservation,
    ) -> Result<ObservationReceipt, Error> {
        let observed_endpoint = observation.observed_endpoint().clone();
        let observed_at_micros = observation.observed_at_micros();
        let probe_nonce = observation.probe_nonce();
        {
            let session = self
                .sessions
                .get_mut(&transfer_nonce)
                .ok_or(Error::UnknownSession)?;

            if session.is_expired(now_micros) {
                return Err(Error::ExpiredSession);
            }
            if session
                .seen_observation_nonces
                .contains(&(peer_id, probe_nonce))
            {
                return Err(Error::NonceReplay);
            }
            if session.total_observation_count() >= session.quotas.max_total_observations {
                return Err(Error::QuotaExceeded);
            }
            let peer_observations = session.observations.entry(peer_id).or_default();
            if peer_observations.len() >= session.quotas.max_observations_per_peer {
                return Err(Error::QuotaExceeded);
            }

            session
                .seen_observation_nonces
                .insert((peer_id, probe_nonce));
            peer_observations.push(observation);
        }

        self.record_event(
            ServiceEventKind::EndpointObservationAccepted,
            transfer_nonce,
            Some(peer_id),
            now_micros,
            None,
        );

        Ok(ObservationReceipt {
            peer_id,
            transfer_nonce,
            observed_endpoint,
            observed_at_micros,
        })
    }

    /// Reserve one bounded hole-punch attempt for a peer.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the session is missing or expired, or the
    /// peer has exhausted its attempt budget.
    pub fn grant_attempt(
        &mut self,
        now_micros: u64,
        peer_id: PeerId,
        transfer_nonce: TransferNonce,
    ) -> Result<AttemptGrant, Error> {
        let grant = {
            let session = self
                .sessions
                .get_mut(&transfer_nonce)
                .ok_or(Error::UnknownSession)?;

            if session.is_expired(now_micros) {
                return Err(Error::ExpiredSession);
            }

            let used = session.attempts_by_peer.entry(peer_id).or_default();
            if *used >= session.quotas.max_attempts_per_peer {
                return Err(Error::QuotaExceeded);
            }
            *used += 1;
            AttemptGrant {
                used_attempts: *used,
                remaining_attempts: session.quotas.max_attempts_per_peer - *used,
                expires_at_micros: session.expires_at_micros,
            }
        };

        self.record_event(
            ServiceEventKind::AttemptGranted,
            transfer_nonce,
            Some(peer_id),
            now_micros,
            None,
        );

        Ok(grant)
    }

    /// Return a peer's current rendezvous view: its observed public endpoints,
    /// other peers' non-expired candidates, and remaining attempt budget.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the session is missing or expired.
    pub fn exchange_for_peer(
        &self,
        now_micros: u64,
        transfer_nonce: TransferNonce,
        peer_id: PeerId,
    ) -> Result<RendezvousExchange, Error> {
        let session = self
            .sessions
            .get(&transfer_nonce)
            .ok_or(Error::UnknownSession)?;

        if session.is_expired(now_micros) {
            return Err(Error::ExpiredSession);
        }

        let observed_public_endpoints = session
            .observations(peer_id)
            .iter()
            .map(|observation| observation.observed_endpoint().clone())
            .collect();
        let peer_candidates = session
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.peer_id != peer_id && now_micros < candidate.candidate.expires_at_micros
            })
            .cloned()
            .collect();
        let used_attempts = session.attempts_used(peer_id);
        let remaining_attempts = session
            .quotas
            .max_attempts_per_peer
            .saturating_sub(used_attempts);

        Ok(RendezvousExchange {
            observed_public_endpoints,
            peer_candidates,
            remaining_attempts,
            session_expires_at_micros: session.expires_at_micros,
        })
    }

    /// Validate and record one signed candidate.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the session is missing or expired, the
    /// candidate is expired, the signature verifier rejects it, relay
    /// authorization fails, the candidate nonce was already used for this peer,
    /// or quotas would be exceeded.
    pub fn register_candidate<V>(
        &mut self,
        now_micros: u64,
        signed: SignedCandidate,
        verifier: &V,
    ) -> Result<(), Error>
    where
        V: CandidateSignatureVerifier,
    {
        let transfer_nonce = signed.transfer_nonce;
        let peer_id = signed.peer_id;
        let result = if let Some(session) = self.sessions.get_mut(&transfer_nonce) {
            if session.is_expired(now_micros) {
                Err(Error::ExpiredSession)
            } else if now_micros >= signed.candidate.expires_at_micros {
                Err(Error::ExpiredCandidate)
            } else if signed.candidate.expires_at_micros > session.expires_at_micros {
                Err(Error::CandidateOutlivesSession)
            } else if let Err(error) = validate_capability_context(now_micros, &signed) {
                Err(error)
            } else if !verifier.verify(&signed) {
                Err(Error::InvalidSignature)
            } else if let Err(error) =
                validate_relay_candidate(now_micros, &signed, session, verifier)
            {
                Err(error.public_error())
            } else if session
                .seen_candidate_nonces
                .contains(&(peer_id, signed.candidate_nonce))
            {
                Err(Error::NonceReplay)
            } else if session.candidates.len() >= session.quotas.max_total_candidates
                || session.peer_candidate_count(peer_id) >= session.quotas.max_candidates_per_peer
            {
                Err(Error::QuotaExceeded)
            } else {
                session
                    .seen_candidate_nonces
                    .insert((peer_id, signed.candidate_nonce));
                session.candidates.push(signed);
                Ok(())
            }
        } else {
            Err(Error::UnknownSession)
        };

        match result {
            Ok(()) => {
                self.record_event(
                    ServiceEventKind::CandidateAccepted,
                    transfer_nonce,
                    Some(peer_id),
                    now_micros,
                    None,
                );
                Ok(())
            }
            Err(error) => {
                self.record_event(
                    ServiceEventKind::CandidateRejected,
                    transfer_nonce,
                    Some(peer_id),
                    now_micros,
                    Some(error.clone()),
                );
                Err(error)
            }
        }
    }

    fn record_event(
        &mut self,
        kind: ServiceEventKind,
        transfer_nonce: TransferNonce,
        peer_id: Option<PeerId>,
        at_micros: u64,
        error: Option<Error>,
    ) {
        self.events.push(ServiceEvent {
            kind,
            transfer_nonce,
            peer_id: peer_id.filter(|_| self.config.log_peer_ids),
            at_micros,
            error,
        });
    }
}

/// Private relay authorization detail for internal diagnostics.
///
/// Public callers only receive [`Error::RelayAuthorizationFailed`] so they
/// cannot distinguish valid peers, relay trust relationships, or expiry windows
/// by probing the rendezvous service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayCandidateValidationError {
    UnexpectedAuthorization,
    MissingAuthorization,
    BindingMismatch,
    ExpiredAuthorization,
    UntrustedRelay,
    InvalidSignature,
}

impl RelayCandidateValidationError {
    const fn public_error(self) -> Error {
        match self {
            Self::UnexpectedAuthorization => Error::UnexpectedRelayAuthorization,
            Self::MissingAuthorization
            | Self::BindingMismatch
            | Self::ExpiredAuthorization
            | Self::UntrustedRelay
            | Self::InvalidSignature => Error::RelayAuthorizationFailed,
        }
    }
}

fn validate_relay_candidate<V>(
    now_micros: u64,
    signed: &SignedCandidate,
    session: &Session,
    verifier: &V,
) -> Result<(), RelayCandidateValidationError>
where
    V: CandidateSignatureVerifier,
{
    if !matches!(signed.candidate.transport, CandidateTransport::Relay) {
        if signed.candidate.relay_authorization.is_some() {
            return Err(RelayCandidateValidationError::UnexpectedAuthorization);
        }
        return Ok(());
    }

    let authorization = signed
        .candidate
        .relay_authorization
        .as_ref()
        .ok_or(RelayCandidateValidationError::MissingAuthorization)?;
    let mut mismatch = 0_u8;
    mismatch |= u8::from(!constant_time_peer_id_eq(
        authorization.subject_peer_id,
        signed.peer_id,
    ));
    mismatch |= u8::from(!constant_time_transfer_nonce_eq(
        authorization.transfer_nonce,
        session.nonce,
    ));
    mismatch |= u8::from(constant_time_peer_id_eq(
        authorization.relay_peer_id,
        signed.peer_id,
    ));
    if mismatch != 0 {
        return Err(RelayCandidateValidationError::BindingMismatch);
    }
    if now_micros >= authorization.expires_at_micros {
        return Err(RelayCandidateValidationError::ExpiredAuthorization);
    }
    if !session
        .trusted_relays
        .contains(&authorization.relay_peer_id)
    {
        return Err(RelayCandidateValidationError::UntrustedRelay);
    }
    if !verifier.verify_relay_authorization(signed, authorization) {
        return Err(RelayCandidateValidationError::InvalidSignature);
    }
    Ok(())
}

#[inline]
fn constant_time_peer_id_eq(left: PeerId, right: PeerId) -> bool {
    let left_bytes = left.bytes();
    let right_bytes = right.bytes();
    constant_time_eq(&left_bytes, &right_bytes)
}

#[inline]
fn constant_time_transfer_nonce_eq(left: TransferNonce, right: TransferNonce) -> bool {
    let left_bytes = left.get().to_be_bytes();
    let right_bytes = right.get().to_be_bytes();
    constant_time_eq(&left_bytes, &right_bytes)
}

#[inline]
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let max_len = left.len().max(right.len());
    let mut diff = left.len() ^ right.len();
    for index in 0..max_len {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(left_byte ^ right_byte);
    }
    diff == 0
}

fn validate_capability_context(now_micros: u64, signed: &SignedCandidate) -> Result<(), Error> {
    let context = signed.capability_context();
    if context.label().trim().is_empty() || context.max_candidate_ttl_micros() == 0 {
        return Err(Error::InvalidCapabilityContext);
    }

    match signed.candidate.transport {
        CandidateTransport::Relay if !context.relay_allowed() => {
            return Err(Error::CapabilityMismatch);
        }
        CandidateTransport::Ipv6 if !context.ipv6_direct_allowed() => {
            return Err(Error::CapabilityMismatch);
        }
        CandidateTransport::Udp | CandidateTransport::Relay | CandidateTransport::Ipv6 => {}
    }

    let candidate_ttl = signed
        .candidate
        .expires_at_micros
        .saturating_sub(now_micros);
    if candidate_ttl > context.max_candidate_ttl_micros() {
        return Err(Error::CandidateTtlExceeded);
    }

    Ok(())
}

/// Rendezvous validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Peer id was malformed.
    #[error("malformed peer id")]
    MalformedPeerId,
    /// Nonce value was zero.
    #[error("nonce is zero")]
    ZeroNonce,
    /// Service id was empty.
    #[error("rendezvous service id is empty")]
    EmptyServiceId,
    /// Capability context label was empty.
    #[error("capability context is empty")]
    EmptyCapabilityContext,
    /// Capability context fields are invalid.
    #[error("capability context is invalid")]
    InvalidCapabilityContext,
    /// Candidate transport is not allowed by the capability context.
    #[error("candidate capability context mismatch")]
    CapabilityMismatch,
    /// Candidate TTL exceeds the capability context bound.
    #[error("candidate ttl exceeds capability context")]
    CandidateTtlExceeded,
    /// Candidate signature was invalid.
    #[error("invalid candidate signature")]
    InvalidSignature,
    /// Candidate transfer nonce did not match an open session.
    #[error("unknown rendezvous session")]
    UnknownSession,
    /// Rendezvous session has expired.
    #[error("rendezvous session expired")]
    ExpiredSession,
    /// Candidate has expired.
    #[error("candidate expired")]
    ExpiredCandidate,
    /// Candidate expiry exceeds the rendezvous session expiry.
    #[error("candidate outlives rendezvous session")]
    CandidateOutlivesSession,
    /// Candidate nonce was replayed by the same peer.
    #[error("candidate nonce replay")]
    NonceReplay,
    /// Non-relay candidate carried relay authorization.
    #[error("unexpected relay authorization")]
    UnexpectedRelayAuthorization,
    /// Relay authorization failed. Detailed reasons are kept internal to avoid
    /// exposing valid peer ids, timing windows, or trust relationships.
    #[error("authorization failed")]
    RelayAuthorizationFailed,
    /// Session or peer quota would be exceeded.
    #[error("rendezvous quota exceeded")]
    QuotaExceeded,
}

#[cfg(test)]
#[path = "mod_inline_tests.rs"]
mod tests;
