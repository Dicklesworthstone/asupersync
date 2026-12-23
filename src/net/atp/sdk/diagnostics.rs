//! ATP diagnostics and path troubleshooting.
//!
//! [`AtpSdk::path_diagnose_addr`] probes an address: every value it returns was measured, or is
//! absent. [`AtpSdk::path_diagnose`] and [`AtpSession::start_path_monitoring`] contact nobody.
//! They estimate from the local interfaces.

#![allow(dead_code)]

use super::{AtpSdk, AtpSession, SdkMode};
use crate::atp::path::PathCandidateId;
use crate::cx::Cx;
use crate::net::atp::protocol::{AtpError, AtpOutcome, PeerId, PlatformError};
use crate::net::quic_core::ProtectedHeaderPrefix;
use crate::net::stun::{
    STUN_MAX_MESSAGE_LEN, STUN_TRANSACTION_ID_LEN, StunError, encode_binding_request,
    parse_binding_response,
};
use crate::types::{CancelReason, Time};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::ops::ControlFlow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Path estimate of [`AtpSdk::path_diagnose`]. Its numbers are not measured; those of a
/// [`PathMeasurement`] are.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathDiagnosis {
    /// Target peer being diagnosed.
    pub peer_id: PeerId,
    /// Diagnosis timestamp.
    pub timestamp_nanos: u64,
    /// Overall path connectivity result.
    pub connectivity: ConnectivityResult,
    /// Discovered path candidates.
    pub path_candidates: Vec<PathCandidate>,
    /// NAT traversal results.
    pub nat_traversal: NatTraversalResult,
    /// Relay availability and performance.
    pub relay_info: RelayInfo,
    /// STUN/TURN server results.
    pub stun_results: Vec<StunResult>,
    /// Network quality metrics.
    pub network_quality: NetworkQuality,
    /// Recommended transfer strategy.
    pub recommended_strategy: TransferStrategy,
    /// Diagnostic warnings and issues.
    pub warnings: Vec<DiagnosticWarning>,
}

/// Overall connectivity assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ConnectivityResult {
    /// Direct connection is possible.
    DirectConnectable,
    /// Connection requires relay.
    RelayRequired,
    /// Connection requires mailbox delivery.
    MailboxRequired,
    /// No connectivity possible.
    Unreachable,
}

/// Path candidate discovered during diagnosis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathCandidate {
    /// Path candidate identifier.
    pub id: PathCandidateId,
    /// Local endpoint for this path.
    pub local_endpoint: SocketAddr,
    /// Remote endpoint (if known).
    pub remote_endpoint: Option<SocketAddr>,
    /// Path type.
    pub path_type: PathType,
    /// Path quality metrics.
    pub quality: PathQuality,
    /// Whether this path is currently usable.
    pub usable: bool,
    /// Path-specific issues.
    pub issues: Vec<String>,
}

/// Type of network path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathType {
    /// Direct local network path.
    LocalDirect,
    /// Internet direct path.
    InternetDirect,
    /// STUN-discovered reflexive path.
    StunReflexive,
    /// UPnP port-mapped path.
    UpnpMapped,
    /// Relay-mediated path.
    Relay,
    /// TURN-allocated path.
    Turn,
}

/// Path quality metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathQuality {
    /// Round-trip time in milliseconds.
    pub rtt_ms: f64,
    /// Packet loss percentage (0.0-100.0).
    pub packet_loss_percent: f64,
    /// Available bandwidth in bits per second.
    pub bandwidth_bps: u64,
    /// Jitter in milliseconds.
    pub jitter_ms: f64,
    /// Path reliability score (0.0-1.0).
    pub reliability_score: f64,
}

/// NAT traversal assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NatTraversalResult {
    /// Local NAT type.
    pub local_nat_type: NatType,
    /// Remote NAT type (if detectable).
    pub remote_nat_type: Option<NatType>,
    /// Whether hole punching is likely to succeed.
    pub hole_punching_feasible: bool,
    /// Predicted success probability (0.0-1.0).
    pub success_probability: f64,
    /// NAT traversal strategies to try.
    pub recommended_strategies: Vec<NatStrategy>,
}

/// NAT type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatType {
    /// Open internet (no NAT).
    Open,
    /// Full cone NAT.
    FullCone,
    /// Restricted cone NAT.
    RestrictedCone,
    /// Port-restricted cone NAT.
    PortRestrictedCone,
    /// Symmetric NAT.
    Symmetric,
    /// Blocked or unknown.
    Blocked,
}

/// NAT traversal strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatStrategy {
    /// Direct connection attempt.
    Direct,
    /// STUN binding discovery.
    StunBinding,
    /// UPnP port mapping.
    UpnpMapping,
    /// ICE candidate gathering.
    IceCandidates,
    /// UDP hole punching.
    UdpHolePunch,
    /// TCP hole punching.
    TcpHolePunch,
    /// TURN relay allocation.
    TurnRelay,
}

/// Relay server information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayInfo {
    /// Available relay servers.
    pub available_relays: Vec<RelayServer>,
    /// Best relay for this peer pair.
    pub recommended_relay: Option<RelayServer>,
    /// Overall relay availability.
    pub availability_score: f64,
}

/// Relay server details.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayServer {
    /// Relay server address.
    pub address: SocketAddr,
    /// Server identifier.
    pub server_id: String,
    /// Geographic region.
    pub region: Option<String>,
    /// Whether the relay is currently online.
    pub online: bool,
    /// Relay performance metrics.
    pub performance: Option<RelayPerformance>,
}

/// Relay performance metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayPerformance {
    /// Latency to relay server.
    pub latency_ms: f64,
    /// Available bandwidth through relay.
    pub bandwidth_bps: u64,
    /// Current load percentage.
    pub load_percent: f64,
    /// Reliability score.
    pub reliability_score: f64,
}

/// STUN server test result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StunResult {
    /// STUN server address.
    pub server_address: SocketAddr,
    /// Whether the server responded.
    pub responsive: bool,
    /// Response time in milliseconds.
    pub response_time_ms: Option<u64>,
    /// Discovered public address.
    pub public_address: Option<SocketAddr>,
    /// Error message if any.
    pub error: Option<String>,
}

/// Network quality assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkQuality {
    /// Overall quality score (0.0-1.0).
    pub overall_score: f64,
    /// Connection stability.
    pub stability_score: f64,
    /// Throughput capability.
    pub throughput_score: f64,
    /// Latency score.
    pub latency_score: f64,
    /// Network congestion level.
    pub congestion_level: CongestionLevel,
    /// Quality-affecting factors.
    pub affecting_factors: Vec<String>,
}

/// Network congestion level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CongestionLevel {
    /// No congestion detected.
    None,
    /// Light congestion.
    Light,
    /// Moderate congestion.
    Moderate,
    /// Heavy congestion.
    Heavy,
    /// Severe congestion.
    Severe,
}

/// Recommended transfer strategy based on diagnosis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferStrategy {
    /// Primary transfer method.
    pub primary_method: TransferMethod,
    /// Fallback methods in order of preference.
    pub fallback_methods: Vec<TransferMethod>,
    /// Recommended chunk size.
    pub chunk_size_bytes: u32,
    /// Whether to enable compression.
    pub enable_compression: bool,
    /// Whether to enable repair symbols.
    pub enable_repair: bool,
    /// Parallelization factor.
    pub parallel_streams: u32,
    /// Estimated transfer time for 1MB.
    pub estimated_mb_transfer_time_ms: u64,
}

/// Transfer method recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferMethod {
    /// Direct peer-to-peer.
    DirectP2P,
    /// Via relay server.
    Relay,
    /// Store-and-forward mailbox.
    Mailbox,
    /// Multi-source swarm.
    Swarm,
}

/// Diagnostic warning or issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
    /// Warning severity.
    pub severity: WarningSeverity,
    /// Warning category.
    pub category: WarningCategory,
    /// Human-readable warning message.
    pub message: String,
    /// Suggested remediation.
    pub suggested_action: Option<String>,
}

/// Warning severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WarningSeverity {
    /// Informational notice.
    Info,
    /// Warning about suboptimal conditions.
    Warning,
    /// Error that may prevent transfer.
    Error,
    /// Critical error that will prevent transfer.
    Critical,
}

/// Warning category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WarningCategory {
    /// Network connectivity issues.
    Connectivity,
    /// NAT traversal problems.
    NatTraversal,
    /// Firewall blocking.
    Firewall,
    /// Performance concerns.
    Performance,
    /// Security considerations.
    Security,
    /// Configuration issues.
    Configuration,
}

impl AtpSdk {
    /// Estimate the path to a peer from the local interfaces.
    ///
    /// **Nothing here is measured, and the peer is not contacted.** `DirectConnectable` means that
    /// this host has a route to the internet. Round-trip times, loss, reliability and the odds of
    /// NAT traversal are fixed numbers for the kind of local address, and a relay counts as online
    /// when its address can be parsed. Use [`Self::path_diagnose_addr`] for measured values.
    pub async fn path_diagnose(&self, cx: &Cx, target_peer: PeerId) -> AtpOutcome<PathDiagnosis> {
        let timestamp_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        // Helper macro to extract Ok value or early return with the outcome error
        macro_rules! try_outcome {
            ($expr:expr) => {
                match $expr {
                    AtpOutcome::Ok(v) => v,
                    AtpOutcome::Err(e) => return AtpOutcome::Err(e),
                    AtpOutcome::Cancelled(r) => return AtpOutcome::Cancelled(r),
                    AtpOutcome::Panicked(p) => return AtpOutcome::Panicked(p),
                }
            };
        }

        let connectivity = try_outcome!(self.assess_connectivity(cx, target_peer).await);
        let path_candidates = try_outcome!(self.discover_path_candidates(cx, target_peer).await);
        let nat_traversal = try_outcome!(self.assess_nat_traversal(cx, target_peer).await);
        let relay_info = try_outcome!(self.assess_relay_availability(cx).await);
        let stun_results = try_outcome!(self.test_stun_servers(cx).await);
        let network_quality = self.assess_network_quality_from(&path_candidates, &relay_info);
        let recommended_strategy =
            TransferStrategy::for_diagnosis(&connectivity, &network_quality, &relay_info);
        let warnings = diagnostic_warnings(
            &connectivity,
            &path_candidates,
            &nat_traversal,
            &relay_info,
            &stun_results,
            &network_quality,
        );

        let diagnosis = PathDiagnosis {
            peer_id: target_peer,
            timestamp_nanos,
            connectivity,
            path_candidates,
            nat_traversal,
            relay_info,
            stun_results,
            network_quality,
            recommended_strategy,
            warnings,
        };

        AtpOutcome::ok(diagnosis)
    }

    async fn assess_connectivity(
        &self,
        _cx: &Cx,
        _target_peer: PeerId,
    ) -> AtpOutcome<ConnectivityResult> {
        if !discover_local_path_candidates().is_empty() {
            return AtpOutcome::ok(ConnectivityResult::DirectConnectable);
        }

        match self.mode() {
            SdkMode::DaemonDelegated {
                daemon_endpoint, ..
            } if parse_daemon_endpoint(daemon_endpoint).is_some() => {
                AtpOutcome::ok(ConnectivityResult::RelayRequired)
            }
            _ => AtpOutcome::ok(ConnectivityResult::MailboxRequired),
        }
    }

    async fn discover_path_candidates(
        &self,
        _cx: &Cx,
        _target_peer: PeerId,
    ) -> AtpOutcome<Vec<PathCandidate>> {
        AtpOutcome::ok(discover_local_path_candidates())
    }

    async fn assess_nat_traversal(
        &self,
        _cx: &Cx,
        _target_peer: PeerId,
    ) -> AtpOutcome<NatTraversalResult> {
        let candidates = discover_local_path_candidates();
        let has_private = candidates
            .iter()
            .any(|candidate| is_private_or_local(candidate.local_endpoint.ip()));
        let has_path = !candidates.is_empty();
        let local_nat_type = if !has_path {
            NatType::Blocked
        } else if has_private {
            NatType::PortRestrictedCone
        } else {
            NatType::Open
        };

        AtpOutcome::ok(NatTraversalResult {
            local_nat_type,
            remote_nat_type: None,
            hole_punching_feasible: has_path,
            success_probability: if !has_path {
                0.0
            } else if has_private {
                0.65
            } else {
                0.95
            },
            recommended_strategies: nat_strategies_for(local_nat_type),
        })
    }

    async fn assess_relay_availability(&self, _cx: &Cx) -> AtpOutcome<RelayInfo> {
        let relays = match self.mode() {
            SdkMode::DaemonDelegated {
                daemon_endpoint, ..
            } => parse_daemon_endpoint(daemon_endpoint)
                .map(|address| RelayServer {
                    address,
                    server_id: format!("atpd:{address}"),
                    region: None,
                    online: true,
                    performance: None,
                })
                .into_iter()
                .collect(),
            SdkMode::InProcess => Vec::new(),
        };

        AtpOutcome::ok(RelayInfo {
            recommended_relay: relays.first().cloned(),
            availability_score: if relays.is_empty() { 0.0 } else { 1.0 },
            available_relays: relays,
        })
    }

    async fn test_stun_servers(&self, _cx: &Cx) -> AtpOutcome<Vec<StunResult>> {
        AtpOutcome::ok(Vec::new())
    }

    fn assess_network_quality_from(
        &self,
        candidates: &[PathCandidate],
        relay_info: &RelayInfo,
    ) -> NetworkQuality {
        network_quality_from_candidates(candidates, relay_info)
    }
}

fn discover_local_path_candidates() -> Vec<PathCandidate> {
    let mut candidates = Vec::new();

    for target in ["1.1.1.1:53", "[2001:4860:4860::8888]:53"] {
        if let Some(endpoint) = local_endpoint_for_route(target) {
            let id = PathCandidateId::new(candidates.len() as u64 + 1);
            candidates.push(PathCandidate {
                id,
                local_endpoint: endpoint,
                remote_endpoint: None,
                path_type: if is_private_or_local(endpoint.ip()) {
                    PathType::LocalDirect
                } else {
                    PathType::InternetDirect
                },
                quality: quality_for_endpoint(endpoint),
                usable: true,
                issues: endpoint_issues(endpoint),
            });
        }
    }

    candidates
}

fn local_endpoint_for_route(target: &str) -> Option<SocketAddr> {
    let bind_addr = if target.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).ok()?;
    socket.connect(target).ok()?;
    socket.local_addr().ok()
}

fn quality_for_endpoint(endpoint: SocketAddr) -> PathQuality {
    let private_or_local = is_private_or_local(endpoint.ip());
    let loopback = endpoint.ip().is_loopback();
    let reliability_score = if loopback {
        0.99
    } else if private_or_local {
        0.80
    } else {
        0.90
    };
    let rtt_ms = if loopback {
        1.0
    } else if private_or_local {
        40.0
    } else {
        25.0
    };

    PathQuality {
        rtt_ms,
        packet_loss_percent: 0.0,
        bandwidth_bps: interface_speed_bps(endpoint.ip()).unwrap_or(0),
        jitter_ms: 0.0,
        reliability_score,
    }
}

fn endpoint_issues(endpoint: SocketAddr) -> Vec<String> {
    let mut issues = Vec::new();
    if endpoint.ip().is_unspecified() {
        issues.push("Route probe returned an unspecified local address".to_string());
    }
    if is_private_or_local(endpoint.ip()) && !endpoint.ip().is_loopback() {
        issues.push("Local endpoint is behind a private or local address boundary".to_string());
    }
    issues
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => {
            ipv4.is_private() || ipv4.is_loopback() || ipv4.is_link_local() || ipv4.is_unspecified()
        }
        IpAddr::V6(ipv6) => {
            ipv6.is_loopback()
                || ipv6.is_unspecified()
                || ((ipv6.segments()[0] & 0xfe00) == 0xfc00)
                || ((ipv6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn interface_speed_bps(_ip: IpAddr) -> Option<u64> {
    std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "lo" {
                return None;
            }
            let speed_path = entry.path().join("speed");
            let speed_mbps = std::fs::read_to_string(speed_path)
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()?;
            Some(speed_mbps.saturating_mul(1_000_000))
        })
        .max()
}

fn parse_daemon_endpoint(endpoint: &str) -> Option<SocketAddr> {
    endpoint
        .strip_prefix("tcp://")
        .unwrap_or(endpoint)
        .parse()
        .ok()
}

fn nat_strategies_for(nat_type: NatType) -> Vec<NatStrategy> {
    match nat_type {
        NatType::Open => vec![NatStrategy::Direct],
        NatType::FullCone | NatType::RestrictedCone | NatType::PortRestrictedCone => vec![
            NatStrategy::Direct,
            NatStrategy::StunBinding,
            NatStrategy::UdpHolePunch,
            NatStrategy::TurnRelay,
        ],
        NatType::Symmetric => vec![NatStrategy::StunBinding, NatStrategy::TurnRelay],
        NatType::Blocked => vec![NatStrategy::TurnRelay],
    }
}

fn latency_score(rtt_ms: f64) -> f64 {
    (1.0 - (rtt_ms.max(0.0) / 250.0)).clamp(0.0, 1.0)
}

fn bandwidth_score(bandwidth_bps: u64) -> f64 {
    if bandwidth_bps == 0 {
        0.5
    } else {
        ((bandwidth_bps as f64) / 1_000_000_000.0).clamp(0.0, 1.0)
    }
}

fn congestion_from_score(score: f64) -> CongestionLevel {
    if score >= 0.85 {
        CongestionLevel::None
    } else if score >= 0.65 {
        CongestionLevel::Light
    } else if score >= 0.45 {
        CongestionLevel::Moderate
    } else if score >= 0.25 {
        CongestionLevel::Heavy
    } else {
        CongestionLevel::Severe
    }
}

fn quality_factors(candidates: &[PathCandidate], relay_info: &RelayInfo) -> Vec<String> {
    let mut factors = Vec::new();

    if candidates.is_empty() {
        factors.push("No local UDP route candidates were discovered".to_string());
    }
    if candidates
        .iter()
        .any(|candidate| candidate.quality.bandwidth_bps == 0)
    {
        factors.push("Interface speed was not reported by the operating system".to_string());
    }
    if relay_info.available_relays.is_empty() {
        factors.push("No daemon relay endpoint is configured".to_string());
    }

    factors
}

fn diagnostic_warnings(
    connectivity: &ConnectivityResult,
    candidates: &[PathCandidate],
    nat: &NatTraversalResult,
    relay_info: &RelayInfo,
    stun_results: &[StunResult],
    network_quality: &NetworkQuality,
) -> Vec<DiagnosticWarning> {
    let mut warnings = Vec::new();

    if candidates.is_empty() {
        warnings.push(DiagnosticWarning {
            severity: WarningSeverity::Error,
            category: WarningCategory::Connectivity,
            message: "No local UDP path candidates were discovered".to_string(),
            suggested_action: Some(
                "Check local network interfaces and socket permissions".to_string(),
            ),
        });
    }
    if matches!(connectivity, ConnectivityResult::MailboxRequired) {
        warnings.push(DiagnosticWarning {
            severity: WarningSeverity::Warning,
            category: WarningCategory::Connectivity,
            message: "Direct connectivity is unavailable without a configured relay".to_string(),
            suggested_action: Some(
                "Configure atpd daemon delegation or mailbox delivery".to_string(),
            ),
        });
    }
    if nat.local_nat_type != NatType::Open && stun_results.is_empty() {
        warnings.push(DiagnosticWarning {
            severity: WarningSeverity::Info,
            category: WarningCategory::NatTraversal,
            message: "NAT classification is local-only because no STUN servers are configured"
                .to_string(),
            suggested_action: Some(
                "Provide STUN/TURN configuration for public reflexive address checks".to_string(),
            ),
        });
    }
    if relay_info.available_relays.is_empty() {
        warnings.push(DiagnosticWarning {
            severity: WarningSeverity::Info,
            category: WarningCategory::Configuration,
            message: "No relay endpoint is configured for fallback transfer".to_string(),
            suggested_action: Some(
                "Use daemon-delegated SDK mode with a tcp://host:port relay endpoint".to_string(),
            ),
        });
    }
    if network_quality.overall_score < 0.45 {
        warnings.push(DiagnosticWarning {
            severity: WarningSeverity::Warning,
            category: WarningCategory::Performance,
            message: "Observed path evidence indicates weak transfer quality".to_string(),
            suggested_action: Some(
                "Prefer relay/mailbox fallback or reduce parallelism".to_string(),
            ),
        });
    }

    warnings
}

impl AtpSession {
    /// Repeat the estimate of [`AtpSdk::path_diagnose`] for this session.
    ///
    /// Nothing is measured. Use [`Self::start_path_monitoring_addr`] for measured values.
    pub async fn start_path_monitoring(
        &self,
        cx: &Cx,
        interval_ms: u64,
    ) -> AtpOutcome<PathMonitor> {
        PathMonitor::start(self.clone(), cx.clone(), interval_ms).await
    }
}

fn diagnose_session_path(session: &AtpSession) -> PathDiagnosis {
    let timestamp_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let path_candidates = discover_local_path_candidates();
    let relay_info = relay_info_for_mode(&session.mode);
    let nat_traversal = nat_result_for_candidates(&path_candidates);
    let connectivity = connectivity_for_session(session, &path_candidates, &relay_info);
    let network_quality = network_quality_from_candidates(&path_candidates, &relay_info);
    let stun_results = Vec::new();
    let recommended_strategy =
        TransferStrategy::for_diagnosis(&connectivity, &network_quality, &relay_info);
    let warnings = diagnostic_warnings(
        &connectivity,
        &path_candidates,
        &nat_traversal,
        &relay_info,
        &stun_results,
        &network_quality,
    );

    PathDiagnosis {
        peer_id: session.remote_peer(),
        timestamp_nanos,
        connectivity,
        path_candidates,
        nat_traversal,
        relay_info,
        stun_results,
        network_quality,
        recommended_strategy,
        warnings,
    }
}

fn connectivity_for_session(
    session: &AtpSession,
    candidates: &[PathCandidate],
    relay_info: &RelayInfo,
) -> ConnectivityResult {
    match session.context() {
        crate::net::atp::protocol::SessionContextKind::Direct if !candidates.is_empty() => {
            ConnectivityResult::DirectConnectable
        }
        crate::net::atp::protocol::SessionContextKind::Relay
            if !relay_info.available_relays.is_empty() =>
        {
            ConnectivityResult::RelayRequired
        }
        crate::net::atp::protocol::SessionContextKind::Mailbox => {
            ConnectivityResult::MailboxRequired
        }
        crate::net::atp::protocol::SessionContextKind::Swarm if !candidates.is_empty() => {
            ConnectivityResult::DirectConnectable
        }
        _ if !candidates.is_empty() => ConnectivityResult::DirectConnectable,
        _ if !relay_info.available_relays.is_empty() => ConnectivityResult::RelayRequired,
        _ => ConnectivityResult::MailboxRequired,
    }
}

fn relay_info_for_mode(mode: &SdkMode) -> RelayInfo {
    let relays = match mode {
        SdkMode::DaemonDelegated {
            daemon_endpoint, ..
        } => parse_daemon_endpoint(daemon_endpoint)
            .map(|address| RelayServer {
                address,
                server_id: format!("atpd:{address}"),
                region: None,
                online: true,
                performance: None,
            })
            .into_iter()
            .collect(),
        SdkMode::InProcess => Vec::new(),
    };

    RelayInfo {
        recommended_relay: relays.first().cloned(),
        availability_score: if relays.is_empty() { 0.0 } else { 1.0 },
        available_relays: relays,
    }
}

fn nat_result_for_candidates(candidates: &[PathCandidate]) -> NatTraversalResult {
    let has_private = candidates
        .iter()
        .any(|candidate| is_private_or_local(candidate.local_endpoint.ip()));
    let has_path = !candidates.is_empty();
    let local_nat_type = if !has_path {
        NatType::Blocked
    } else if has_private {
        NatType::PortRestrictedCone
    } else {
        NatType::Open
    };

    NatTraversalResult {
        local_nat_type,
        remote_nat_type: None,
        hole_punching_feasible: has_path,
        success_probability: if !has_path {
            0.0
        } else if has_private {
            0.65
        } else {
            0.95
        },
        recommended_strategies: nat_strategies_for(local_nat_type),
    }
}

fn network_quality_from_candidates(
    candidates: &[PathCandidate],
    relay_info: &RelayInfo,
) -> NetworkQuality {
    if candidates.is_empty() && relay_info.available_relays.is_empty() {
        return NetworkQuality {
            overall_score: 0.0,
            stability_score: 0.0,
            throughput_score: 0.0,
            latency_score: 0.0,
            congestion_level: CongestionLevel::Severe,
            affecting_factors: vec!["No local UDP path or configured relay".to_string()],
        };
    }

    let usable_candidates = candidates
        .iter()
        .filter(|candidate| candidate.usable)
        .collect::<Vec<_>>();
    let reliability = usable_candidates
        .iter()
        .map(|candidate| candidate.quality.reliability_score)
        .fold(0.0, f64::max);
    let latency_score = usable_candidates
        .iter()
        .map(|candidate| latency_score(candidate.quality.rtt_ms))
        .fold(0.0, f64::max);
    let throughput_score = usable_candidates
        .iter()
        .map(|candidate| bandwidth_score(candidate.quality.bandwidth_bps))
        .fold(0.0, f64::max);
    let relay_bonus = relay_info.availability_score * 0.15;
    let overall_score =
        ((reliability * 0.40) + (latency_score * 0.25) + (throughput_score * 0.20) + relay_bonus)
            .clamp(0.0, 1.0);

    NetworkQuality {
        overall_score,
        stability_score: reliability.clamp(0.0, 1.0),
        throughput_score: throughput_score.clamp(0.0, 1.0),
        latency_score: latency_score.clamp(0.0, 1.0),
        congestion_level: congestion_from_score(overall_score),
        affecting_factors: quality_factors(candidates, relay_info),
    }
}

/// Continuous path monitoring for active sessions.
#[derive(Debug)]
pub struct PathMonitor {
    session: AtpSession,
    monitoring: bool,
    interval_ms: u64,
    last_diagnosis: Option<PathDiagnosis>,
}

impl PathMonitor {
    async fn start(session: AtpSession, cx: Cx, interval_ms: u64) -> AtpOutcome<Self> {
        if cx.checkpoint().is_err() {
            return AtpOutcome::Err(AtpError::Platform(PlatformError::OperatingSystemError));
        }

        crate::runtime::yield_now().await;

        AtpOutcome::ok(Self {
            session,
            monitoring: true,
            interval_ms,
            last_diagnosis: None,
        })
    }

    /// Sample the session path state once and update the latest diagnosis.
    pub async fn tick(&mut self, cx: &Cx) -> AtpOutcome<PathDiagnosis> {
        if cx.checkpoint().is_err() {
            return AtpOutcome::Err(AtpError::Platform(PlatformError::OperatingSystemError));
        }

        let diagnosis = diagnose_session_path(&self.session);
        self.last_diagnosis = Some(diagnosis.clone());
        AtpOutcome::ok(diagnosis)
    }

    /// Run monitoring in the current task until stopped or cancelled.
    pub async fn run_until_stopped(&mut self, cx: &Cx) -> AtpOutcome<()> {
        while self.monitoring {
            crate::time::sleep(
                crate::time::wall_now(),
                Duration::from_millis(self.interval_ms),
            )
            .await;

            match self.tick(cx).await {
                AtpOutcome::Ok(_) => {}
                AtpOutcome::Err(error) => return AtpOutcome::Err(error),
                AtpOutcome::Cancelled(reason) => return AtpOutcome::Cancelled(reason),
                AtpOutcome::Panicked(panic) => return AtpOutcome::Panicked(panic),
            }
        }

        AtpOutcome::ok(())
    }

    /// Get the latest path diagnosis.
    #[must_use]
    pub const fn last_diagnosis(&self) -> Option<&PathDiagnosis> {
        self.last_diagnosis.as_ref()
    }

    /// Stop path monitoring.
    pub fn stop(&mut self) {
        self.monitoring = false;
    }
}

impl Clone for PathMonitor {
    fn clone(&self) -> Self {
        Self {
            session: self.session.clone(),
            monitoring: self.monitoring,
            interval_ms: self.interval_ms,
            last_diagnosis: self.last_diagnosis.clone(),
        }
    }
}

impl Default for TransferStrategy {
    fn default() -> Self {
        Self {
            primary_method: TransferMethod::DirectP2P,
            fallback_methods: vec![TransferMethod::Relay, TransferMethod::Mailbox],
            chunk_size_bytes: 1024 * 1024, // 1MB
            enable_compression: true,
            enable_repair: false,
            parallel_streams: 1,
            estimated_mb_transfer_time_ms: 100,
        }
    }
}

impl TransferStrategy {
    fn for_diagnosis(
        connectivity: &ConnectivityResult,
        network_quality: &NetworkQuality,
        relay_info: &RelayInfo,
    ) -> Self {
        let relay_available = !relay_info.available_relays.is_empty();
        let primary_method = if matches!(connectivity, ConnectivityResult::DirectConnectable)
            && network_quality.overall_score >= 0.45
        {
            TransferMethod::DirectP2P
        } else if relay_available
            && matches!(
                connectivity,
                ConnectivityResult::RelayRequired | ConnectivityResult::DirectConnectable
            )
        {
            TransferMethod::Relay
        } else {
            TransferMethod::Mailbox
        };

        let fallback_methods = match primary_method {
            TransferMethod::DirectP2P => {
                vec![
                    TransferMethod::Relay,
                    TransferMethod::Mailbox,
                    TransferMethod::Swarm,
                ]
            }
            TransferMethod::Relay => {
                vec![
                    TransferMethod::DirectP2P,
                    TransferMethod::Mailbox,
                    TransferMethod::Swarm,
                ]
            }
            TransferMethod::Mailbox => vec![TransferMethod::Relay, TransferMethod::Swarm],
            TransferMethod::Swarm => vec![TransferMethod::DirectP2P, TransferMethod::Relay],
        };

        let chunk_size_bytes = if network_quality.latency_score < 0.4 {
            256 * 1024
        } else if network_quality.throughput_score > 0.75 {
            2 * 1024 * 1024
        } else {
            1024 * 1024
        };
        let parallel_streams = if network_quality.overall_score > 0.8 {
            4
        } else if network_quality.overall_score > 0.55 {
            2
        } else {
            1
        };

        Self {
            primary_method,
            fallback_methods,
            chunk_size_bytes,
            enable_compression: network_quality.throughput_score < 0.7,
            enable_repair: network_quality.stability_score < 0.75,
            parallel_streams,
            estimated_mb_transfer_time_ms: estimate_mb_transfer_time_ms(network_quality),
        }
    }
}

fn estimate_mb_transfer_time_ms(network_quality: &NetworkQuality) -> u64 {
    let throughput_factor = network_quality.throughput_score.clamp(0.05, 1.0);
    let latency_penalty = 1.0 + (1.0 - network_quality.latency_score.clamp(0.0, 1.0));
    ((100.0 / throughput_factor) * latency_penalty)
        .ceil()
        .clamp(1.0, u64::MAX as f64) as u64
}

impl PathQuality {
    /// Calculate overall quality score (0.0-1.0).
    #[must_use]
    pub fn overall_score(&self) -> f64 {
        let latency_score = (200.0 - self.rtt_ms.min(200.0)) / 200.0;
        let loss_score = (1.0 - (self.packet_loss_percent / 100.0)).max(0.0);
        let jitter_score = (10.0 - self.jitter_ms.min(10.0)) / 10.0;

        // Weighted average
        (latency_score * 0.3 + loss_score * 0.4 + jitter_score * 0.2 + self.reliability_score * 0.1)
            .clamp(0.0, 1.0)
    }

    /// Check if this path quality is acceptable for transfers.
    #[must_use]
    pub fn is_acceptable(&self) -> bool {
        self.overall_score() >= 0.6 && self.packet_loss_percent < 5.0 && self.rtt_ms < 500.0
    }
}

/// Size of one QUIC probe. A server answers an unknown version only from this size on
/// (RFC 9000 sections 6.1 and 14.1).
const QUIC_PROBE_LEN: usize = 1200;

/// Length of both connection IDs of a QUIC probe.
const QUIC_PROBE_CID_LEN: usize = 8;

/// Time until an unanswered STUN request is sent again. It doubles each time (RFC 8489
/// section 6.2.1).
const STUN_RETRY: Duration = Duration::from_millis(500);

/// How a value of a [`PathMeasurement`] was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PathProbeMethod {
    /// QUIC packets of a version that nobody speaks. A QUIC server answers each of them with a
    /// Version Negotiation packet and keeps no state (RFC 9000 section 6).
    QuicVersionNegotiation,
    /// One TCP connection, closed as soon as it is open.
    TcpConnect,
    /// A STUN binding request (RFC 8489).
    StunBinding,
}

/// Probes behind a [`PathObservation`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProbeSamples {
    /// Probes that were sent.
    pub sent: u32,
    /// Probes that were answered.
    pub answered: u32,
}

/// One value of a [`PathMeasurement`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PathObservation<T> {
    /// What was measured. `None` means "not measured"; [`Self::detail`] says why.
    pub value: Option<T>,
    /// How it was measured.
    pub method: PathProbeMethod,
    /// How many probes it rests on.
    pub samples: ProbeSamples,
    /// When the measurement ended, in nanoseconds on the clock of the [`Cx`].
    pub observed_at_nanos: u64,
    /// Why there is no value, or the last error of the operating system.
    pub detail: Option<String>,
}

/// What the probes found out about an address.
///
/// No variant says "unreachable", because silence does not prove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PathReachability {
    /// The address answered.
    Answered,
    /// Probes were sent and nothing came back. A firewall, a busy peer and a peer that does not
    /// know the probe look the same.
    NoAnswer,
    /// The host reported that nothing listens on this port.
    NothingListens,
}

/// Round-trip times of the answered probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PathRtt {
    /// Shortest round trip.
    pub min: Duration,
    /// Median round trip.
    pub median: Duration,
    /// Longest round trip.
    pub max: Duration,
}

impl PathRtt {
    fn of(round_trips: &[Duration]) -> Option<Self> {
        let mut sorted = round_trips.to_vec();
        sorted.sort_unstable();
        Some(Self {
            min: *sorted.first()?,
            median: *sorted.get(sorted.len() / 2)?,
            max: *sorted.last()?,
        })
    }
}

/// Result of [`AtpSdk::path_diagnose_addr`]: every value was measured, or is absent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PathMeasurement {
    /// Peer that the caller expects at the address. The probes do not authenticate it.
    pub peer_id: PeerId,
    /// Address that was probed.
    pub target: SocketAddr,
    /// Local address of the probing socket.
    pub local_addr: Option<SocketAddr>,
    /// Whether the address answered.
    pub reachability: PathObservation<PathReachability>,
    /// Round-trip times.
    pub rtt: PathObservation<PathRtt>,
    /// Lost probes or answers in percent. Absent if nothing was answered, because a peer that
    /// ignores the probe looks like a path that loses everything. Five probes show a loss in
    /// steps of 20 %.
    pub loss_percent: PathObservation<f64>,
    /// Address under which the STUN server saw this host.
    pub public_addr: PathObservation<SocketAddr>,
    /// Whether the relay accepts a TCP connection. Its load and quota are not asked.
    pub relay: PathObservation<PathReachability>,
    /// Time until the relay accepted the connection.
    pub relay_rtt: PathObservation<PathRtt>,
}

/// What [`AtpSdk::path_diagnose_addr_with`] sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathProbeConfig {
    tcp: bool,
    packets: NonZeroU16,
    interval: Duration,
    answer_timeout: Duration,
    stun_server: Option<SocketAddr>,
    relay: Option<SocketAddr>,
}

impl Default for PathProbeConfig {
    /// The same as [`Self::quic`].
    fn default() -> Self {
        Self::quic()
    }
}

impl PathProbeConfig {
    /// Probe a UDP address with five QUIC packets of 1,200 bytes, 20 ms apart, and wait one
    /// second for the last answer.
    ///
    /// QUIC servers answer, and an ATP receiver does while it waits for a sender. An ATP receiver
    /// that is older than this function or in the middle of a transfer stays silent.
    #[must_use]
    pub fn quic() -> Self {
        Self {
            tcp: false,
            packets: const { NonZeroU16::new(5).unwrap() },
            interval: Duration::from_millis(20),
            answer_timeout: Duration::from_secs(1),
            stun_server: None,
            relay: None,
        }
    }

    /// Probe a TCP address with one connection, which is closed at once. This works with any
    /// TCP listener, but does not show lost packets.
    #[must_use]
    pub fn tcp() -> Self {
        Self {
            tcp: true,
            ..Self::quic()
        }
    }

    /// Number of QUIC packets.
    #[must_use]
    pub fn with_packets(mut self, packets: NonZeroU16) -> Self {
        self.packets = packets;
        self
    }

    /// Time between two QUIC packets, at least one millisecond. They do not wait for answers.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval.max(Duration::from_millis(1));
        self
    }

    /// Time to wait for the last answer, for a connection and for the STUN server.
    #[must_use]
    pub fn with_answer_timeout(mut self, answer_timeout: Duration) -> Self {
        self.answer_timeout = answer_timeout;
        self
    }

    /// Ask this STUN server for the public address of this host.
    #[must_use]
    pub fn with_stun_server(mut self, server: SocketAddr) -> Self {
        self.stun_server = Some(server);
        self
    }

    /// Also connect to this relay.
    #[must_use]
    pub fn with_relay(mut self, relay: SocketAddr) -> Self {
        self.relay = Some(relay);
        self
    }
}

impl AtpSdk {
    /// Measure the path to `target` with the probes of [`PathProbeConfig::quic`].
    ///
    /// Every value of the result was measured, or is absent. `target_peer` is only copied into the
    /// result: the probes do not show who answers.
    ///
    /// This sends packets, only to the address that is named here. A cancelled call ends with
    /// [`AtpOutcome::Cancelled`] and leaves no socket open.
    pub async fn path_diagnose_addr(
        &self,
        cx: &Cx,
        target_peer: PeerId,
        target: SocketAddr,
    ) -> AtpOutcome<PathMeasurement> {
        self.path_diagnose_addr_with(cx, target_peer, target, &PathProbeConfig::default())
            .await
    }

    /// Like [`Self::path_diagnose_addr`], with other probes, a STUN server or a relay.
    pub async fn path_diagnose_addr_with(
        &self,
        cx: &Cx,
        target_peer: PeerId,
        target: SocketAddr,
        config: &PathProbeConfig,
    ) -> AtpOutcome<PathMeasurement> {
        measured_outcome(cx, measure_path(cx, target_peer, target, config).await)
    }
}

/// The task was cancelled, or its deadline passed, while a probe was running.
struct ProbeCancelled;

fn probe_checkpoint(cx: &Cx) -> Result<(), ProbeCancelled> {
    cx.checkpoint().map_err(|_| ProbeCancelled)
}

fn measured_outcome<T>(cx: &Cx, result: Result<T, ProbeCancelled>) -> AtpOutcome<T> {
    match result {
        Ok(value) => AtpOutcome::ok(value),
        Err(ProbeCancelled) => AtpOutcome::cancelled(
            cx.cancel_reason()
                .unwrap_or_else(CancelReason::parent_cancelled),
        ),
    }
}

/// `at`, or the deadline of the budget if that comes first.
fn probe_wait_end(cx: &Cx, at: Time) -> Time {
    let now = cx.now();
    match cx.budget().deadline {
        Some(deadline) if now < deadline => at.min(deadline),
        _ => at,
    }
}

/// What the probes of one address saw.
struct ProbeRun {
    method: PathProbeMethod,
    samples: ProbeSamples,
    local_addr: Option<SocketAddr>,
    round_trips: Vec<Duration>,
    /// The host reported that nothing listens on the port.
    refused: bool,
    error: Option<String>,
}

impl ProbeRun {
    fn new(method: PathProbeMethod) -> Self {
        Self {
            method,
            samples: ProbeSamples::default(),
            local_addr: None,
            round_trips: Vec::new(),
            refused: false,
            error: None,
        }
    }

    fn note_error(&mut self, error: &io::Error) {
        if error.kind() == io::ErrorKind::ConnectionRefused {
            self.refused = true;
        } else {
            self.error = Some(error.to_string());
        }
    }

    fn note_answer(&mut self, round_trip_nanos: u64) {
        self.samples.answered += 1;
        self.round_trips
            .push(Duration::from_nanos(round_trip_nanos));
    }

    fn observation<T>(&self, cx: &Cx, value: Option<T>) -> PathObservation<T> {
        let detail = self.error.clone().or_else(|| {
            let reason = if self.refused {
                "nothing listens on the port"
            } else if self.samples.sent > 0 {
                "no answer"
            } else {
                "no probe was sent"
            };
            value.is_none().then(|| reason.to_string())
        });
        PathObservation {
            value,
            method: self.method,
            samples: self.samples,
            observed_at_nanos: cx.now().as_nanos(),
            detail,
        }
    }

    fn reachability(&self, cx: &Cx) -> PathObservation<PathReachability> {
        let value = if self.samples.answered > 0 {
            Some(PathReachability::Answered)
        } else if self.refused {
            Some(PathReachability::NothingListens)
        } else if self.samples.sent > 0 {
            Some(PathReachability::NoAnswer)
        } else {
            None
        };
        self.observation(cx, value)
    }

    fn rtt(&self, cx: &Cx) -> PathObservation<PathRtt> {
        self.observation(cx, PathRtt::of(&self.round_trips))
    }

    fn loss_percent(&self, cx: &Cx) -> PathObservation<f64> {
        let ProbeSamples { sent, answered } = self.samples;
        if self.method == PathProbeMethod::TcpConnect && answered > 0 {
            let mut observation = self.observation(cx, None);
            observation.detail = Some("a TCP connection does not show lost packets".to_string());
            return observation;
        }
        let lost = sent.saturating_sub(answered);
        let value = (answered > 0).then(|| 100.0 * f64::from(lost) / f64::from(sent));
        self.observation(cx, value)
    }
}

fn not_measured<T>(cx: &Cx, method: PathProbeMethod, reason: &str) -> PathObservation<T> {
    PathObservation {
        value: None,
        method,
        samples: ProbeSamples::default(),
        observed_at_nanos: cx.now().as_nanos(),
        detail: Some(reason.to_string()),
    }
}

async fn measure_path(
    cx: &Cx,
    peer_id: PeerId,
    target: SocketAddr,
    config: &PathProbeConfig,
) -> Result<PathMeasurement, ProbeCancelled> {
    probe_checkpoint(cx)?;
    let probes = if config.tcp {
        tcp_probe(cx, target, config.answer_timeout).await?
    } else {
        quic_probe(cx, target, config).await?
    };
    let reachability = probes.reachability(cx);
    let rtt = probes.rtt(cx);
    let loss_percent = probes.loss_percent(cx);

    let public_addr = match config.stun_server {
        Some(server) => stun_probe(cx, server, config.answer_timeout).await?,
        None => not_measured(
            cx,
            PathProbeMethod::StunBinding,
            "no STUN server was configured",
        ),
    };
    let (relay, relay_rtt) = match config.relay {
        Some(relay) => {
            let probe = tcp_probe(cx, relay, config.answer_timeout).await?;
            (probe.reachability(cx), probe.rtt(cx))
        }
        None => {
            let reason = "no relay was configured";
            (
                not_measured(cx, PathProbeMethod::TcpConnect, reason),
                not_measured(cx, PathProbeMethod::TcpConnect, reason),
            )
        }
    };

    cx.trace(&format!(
        "ATP path probe target={target} method={:?} sent={} answered={} reachability={:?} \
         median_rtt={:?} loss_percent={:?}",
        probes.method,
        probes.samples.sent,
        probes.samples.answered,
        reachability.value,
        rtt.value.map(|rtt| rtt.median),
        loss_percent.value,
    ));
    Ok(PathMeasurement {
        peer_id,
        target,
        local_addr: probes.local_addr,
        reachability,
        rtt,
        loss_percent,
        public_addr,
        relay,
        relay_rtt,
    })
}

/// A UDP socket that receives only from `target`, including the ICMP errors for it.
async fn connected_udp(target: SocketAddr) -> io::Result<crate::net::UdpSocket> {
    let any = match target {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = crate::net::UdpSocket::bind(SocketAddr::new(any, 0)).await?;
    socket.connect(target).await?;
    Ok(socket)
}

/// QUIC packets of a reserved version, in the form of a version 1 Initial, because some servers
/// answer only that form.
struct QuicProbe {
    version: u32,
    dst_cid: [u8; QUIC_PROBE_CID_LEN],
    /// Second half of each source connection ID. The first half is the number of the packet.
    src_cid_tail: [u8; 4],
}

impl QuicProbe {
    fn new(cx: &Cx) -> Self {
        let mut version = [0u8; 4];
        let mut dst_cid = [0u8; QUIC_PROBE_CID_LEN];
        let mut src_cid_tail = [0u8; 4];
        cx.random_bytes(&mut version);
        cx.random_bytes(&mut dst_cid);
        cx.random_bytes(&mut src_cid_tail);
        Self {
            // RFC 9000 section 15 reserves 0x?a?a?a?a to provoke a Version Negotiation packet.
            version: (u32::from_be_bytes(version) & 0xf0f0_f0f0) | 0x0a0a_0a0a,
            dst_cid,
            src_cid_tail,
        }
    }

    fn packet(&self, number: u32) -> Vec<u8> {
        let mut packet = Vec::with_capacity(QUIC_PROBE_LEN);
        packet.push(0xc3);
        packet.extend_from_slice(&self.version.to_be_bytes());
        packet.push(QUIC_PROBE_CID_LEN as u8);
        packet.extend_from_slice(&self.dst_cid);
        packet.push(QUIC_PROBE_CID_LEN as u8);
        packet.extend_from_slice(&number.to_be_bytes());
        packet.extend_from_slice(&self.src_cid_tail);
        packet.push(0); // no token
        let rest = (QUIC_PROBE_LEN - packet.len() - 2) as u16;
        packet.extend_from_slice(&(0x4000 | rest).to_be_bytes()); // Length, a two byte varint
        packet.resize(QUIC_PROBE_LEN, 0);
        packet
    }

    /// Number of the packet that this datagram answers.
    fn answered_by(&self, datagram: &[u8]) -> Option<u32> {
        let Ok(ProtectedHeaderPrefix::VersionNegotiation(answer)) =
            ProtectedHeaderPrefix::decode(datagram, 0)
        else {
            return None;
        };
        let (number, tail) = answer.dst_cid.as_bytes().split_first_chunk::<4>()?;
        (answer.src_cid.as_bytes() == self.dst_cid && tail == self.src_cid_tail)
            .then(|| u32::from_be_bytes(*number))
    }
}

async fn quic_probe(
    cx: &Cx,
    target: SocketAddr,
    config: &PathProbeConfig,
) -> Result<ProbeRun, ProbeCancelled> {
    let mut run = ProbeRun::new(PathProbeMethod::QuicVersionNegotiation);
    let mut socket = match connected_udp(target).await {
        Ok(socket) => socket,
        Err(error) => {
            probe_checkpoint(cx)?;
            run.note_error(&error);
            return Ok(run);
        }
    };
    run.local_addr = socket.local_addr().ok();

    let probe = QuicProbe::new(cx);
    let packets = usize::from(config.packets.get());
    // When each packet left; `None` if it could not be sent or its answer has come.
    let mut sent_at: Vec<Option<Time>> = Vec::with_capacity(packets);
    let mut next_step = cx.now();
    let mut receive_errors = 0;
    let mut buffer = [0u8; 2048];
    loop {
        probe_checkpoint(cx)?;
        let now = cx.now();
        if now >= next_step {
            if sent_at.len() == packets {
                break;
            }
            match socket.send(&probe.packet(sent_at.len() as u32)).await {
                Ok(_) => {
                    run.samples.sent += 1;
                    sent_at.push(Some(now));
                }
                Err(error) => {
                    probe_checkpoint(cx)?;
                    run.note_error(&error);
                    sent_at.push(None);
                }
            }
            next_step = now
                + if sent_at.len() == packets {
                    config.answer_timeout
                } else {
                    config.interval
                };
        }
        let all_answered = run.samples.answered == run.samples.sent;
        let only_refused = run.refused && run.samples.answered == 0;
        if sent_at.len() == packets && (all_answered || only_refused) {
            break;
        }
        match crate::time::timeout_at(probe_wait_end(cx, next_step), socket.recv(&mut buffer)).await
        {
            Ok(Ok(len)) => {
                let answered = probe
                    .answered_by(&buffer[..len])
                    .and_then(|number| sent_at.get_mut(number as usize)?.take());
                if let Some(sent) = answered {
                    run.note_answer(cx.now().duration_since(sent));
                }
            }
            Ok(Err(error)) => {
                probe_checkpoint(cx)?;
                run.note_error(&error);
                receive_errors += 1;
                // Each packet can cause one ICMP error. More than that is a broken socket.
                if receive_errors > packets {
                    break;
                }
            }
            Err(_elapsed) => {}
        }
    }
    Ok(run)
}

async fn tcp_probe(
    cx: &Cx,
    target: SocketAddr,
    answer_timeout: Duration,
) -> Result<ProbeRun, ProbeCancelled> {
    probe_checkpoint(cx)?;
    let mut run = ProbeRun::new(PathProbeMethod::TcpConnect);
    let started = cx.now();
    let end = probe_wait_end(cx, started + answer_timeout);
    let timeout = Duration::from_nanos(end.duration_since(started));
    match crate::net::TcpStreamBuilder::new(target)
        .connect_timeout(timeout)
        .connect()
        .await
    {
        Ok(stream) => {
            run.samples.sent = 1;
            run.note_answer(cx.now().duration_since(started));
            run.local_addr = stream.local_addr().ok();
        }
        Err(error) => {
            probe_checkpoint(cx)?;
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::HostUnreachable
            ) {
                run.samples.sent = 1;
            }
            run.note_error(&error);
        }
    }
    Ok(run)
}

async fn stun_probe(
    cx: &Cx,
    server: SocketAddr,
    answer_timeout: Duration,
) -> Result<PathObservation<SocketAddr>, ProbeCancelled> {
    let mut run = ProbeRun::new(PathProbeMethod::StunBinding);
    let mut socket = match connected_udp(server).await {
        Ok(socket) => socket,
        Err(error) => {
            probe_checkpoint(cx)?;
            run.note_error(&error);
            return Ok(run.observation(cx, None));
        }
    };
    let mut transaction_id = [0u8; STUN_TRANSACTION_ID_LEN];
    cx.random_bytes(&mut transaction_id);
    let request = encode_binding_request(transaction_id);
    let mut next_send = cx.now();
    let mut retry = STUN_RETRY;
    let end = next_send + answer_timeout;
    let mut buffer = [0u8; STUN_MAX_MESSAGE_LEN];
    loop {
        probe_checkpoint(cx)?;
        let now = cx.now();
        if now >= end {
            return Ok(run.observation(cx, None));
        }
        let mut failure = None;
        if now >= next_send {
            match socket.send(&request).await {
                Ok(_) => run.samples.sent += 1,
                Err(error) => failure = Some(error),
            }
            next_send = now + retry;
            retry *= 2;
        }
        if failure.is_none() {
            let wait_end = probe_wait_end(cx, next_send.min(end));
            match crate::time::timeout_at(wait_end, socket.recv(&mut buffer)).await {
                Ok(Ok(len)) => match parse_binding_response(&buffer[..len], transaction_id) {
                    Ok(address) => {
                        run.samples.answered = 1;
                        return Ok(run.observation(cx, Some(address)));
                    }
                    Err(StunError::Protocol(refusal)) => {
                        run.samples.answered = 1;
                        run.error = Some(refusal);
                        return Ok(run.observation(cx, None));
                    }
                    Err(_not_our_answer) => {}
                },
                Ok(Err(error)) => failure = Some(error),
                Err(_elapsed) => {}
            }
        }
        if let Some(error) = failure {
            probe_checkpoint(cx)?;
            run.note_error(&error);
            return Ok(run.observation(cx, None));
        }
    }
}

impl AtpSession {
    /// Measure the path to `target` again and again, `interval` after the end of the measurement
    /// before. Nothing is sent before [`PathAddrMonitor::tick`] or [`PathAddrMonitor::run`].
    #[must_use]
    pub fn start_path_monitoring_addr(
        &self,
        target: SocketAddr,
        config: PathProbeConfig,
        interval: Duration,
    ) -> PathAddrMonitor {
        PathAddrMonitor {
            peer_id: self.remote_peer(),
            target,
            config,
            interval,
            last: None,
        }
    }
}

/// Repeated measurement of one path, from [`AtpSession::start_path_monitoring_addr`].
#[derive(Debug, Clone)]
pub struct PathAddrMonitor {
    peer_id: PeerId,
    target: SocketAddr,
    config: PathProbeConfig,
    interval: Duration,
    last: Option<PathMeasurement>,
}

impl PathAddrMonitor {
    /// Measure once.
    pub async fn tick(&mut self, cx: &Cx) -> AtpOutcome<PathMeasurement> {
        let measured = measure_path(cx, self.peer_id, self.target, &self.config).await;
        if let Ok(measurement) = &measured {
            self.last = Some(measurement.clone());
        }
        measured_outcome(cx, measured)
    }

    /// Measure in the calling task and hand each result to `on_measurement`, until that returns
    /// [`ControlFlow::Break`] or the task is cancelled. The task belongs to a region, so the
    /// probes end with the region.
    pub async fn run<F>(&mut self, cx: &Cx, mut on_measurement: F) -> AtpOutcome<()>
    where
        F: FnMut(&PathMeasurement) -> ControlFlow<()>,
    {
        loop {
            match measure_path(cx, self.peer_id, self.target, &self.config).await {
                Ok(measurement) => {
                    if on_measurement(self.last.insert(measurement)).is_break() {
                        return AtpOutcome::ok(());
                    }
                }
                Err(cancelled) => return measured_outcome(cx, Err(cancelled)),
            }
            let end = probe_wait_end(cx, cx.now() + self.interval);
            crate::time::sleep_until(end).await;
        }
    }

    /// The latest measurement.
    #[must_use]
    pub const fn last(&self) -> Option<&PathMeasurement> {
        self.last.as_ref()
    }
}

#[cfg(test)]
#[path = "diagnostics_inline_tests.rs"]
mod tests;
