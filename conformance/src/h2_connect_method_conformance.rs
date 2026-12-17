//! HTTP/2 CONNECT method handling conformance testing.
//!
//! Drives the production `asupersync` HTTP/2 client (`Http2Client::request(Method::Connect, ...)`
//! -> `connect_proxy_tunnel` / `Http2Tunnel`) and the independent `h2` reference client through
//! equivalent loopback HTTP/2 proxy sessions per RFC 9113 §8.5 (RFC 7540 §8.3).
//!
//! The `tokio` / `h2` reference runtime stays strictly inside the `conformance` crate and never
//! leaks into the production `asupersync` library.

use asupersync::cx::Cx;
use asupersync::http::Method as AsupersyncMethod;
use asupersync::http::h2::{Http2Client, Http2ClientError, Http2TunnelConfig, Http2TunnelError};
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
use asupersync::types::{Budget, CancelReason};
use bytes::Bytes;
use hyper::http::{
    HeaderName, HeaderValue, Method as HttpMethod, Request, Response, StatusCode, Uri, Version,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, oneshot, watch};

const BUILD_REVISION: &str = match option_env!("CONFORMANCE_BUILD_GIT_COMMIT") {
    Some(rev) if !rev.is_empty() => rev,
    _ => "unverified-working-tree",
};
const BUILD_TARGET: &str = match option_env!("CONFORMANCE_BUILD_TARGET") {
    Some(target) if !target.is_empty() => target,
    _ => "unknown",
};
const BUILD_FEATURES: &str = match option_env!("CONFORMANCE_BUILD_FEATURES") {
    Some(features) if !features.is_empty() => features,
    _ => "default",
};

const DEFAULT_REPLAY_COMMAND: &str = "cargo run --locked --manifest-path conformance/Cargo.toml --bin h2_connect_method_conformance -- --format summary";
const DATA_CHUNK_BOUND: usize = 16 * 1024;
const CREDIT_HOLD_INITIAL_WINDOW: u32 = 1024;
const CREDIT_HOLD_TOTAL_BYTES: usize = 48 * 1024;
const PROXY_ECHO_TAIL: &[u8] = b"::PROXY_TAIL";
const SERVER_HALF_CLOSE_BANNER: &[u8] = b"SERVER_HALF_CLOSE_BANNER";
const SIBLING_PAYLOAD: &[u8] = b"SIBLING_TUNNEL_OK";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Identifier for one of the two compared HTTP/2 client backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectBackendId {
    Asupersync,
    H2,
}

impl fmt::Display for ConnectBackendId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asupersync => write!(f, "asupersync"),
            Self::H2 => write!(f, "h2"),
        }
    }
}

/// Which backends are enabled for a conformance run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectBackendConfig {
    pub enable_asupersync: bool,
    pub enable_h2: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_response_override: Option<PeerResponseOverride>,
}

impl Default for ConnectBackendConfig {
    fn default() -> Self {
        Self {
            enable_asupersync: true,
            enable_h2: true,
            peer_response_override: None,
        }
    }
}

/// Negative-control mutation applied to the loopback proxy for one backend on one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerResponseOverride {
    pub case_id: String,
    pub backend: ConnectBackendId,
    pub kind: PeerResponseOverrideKind,
}

/// Kind of single-backend peer mutation used to verify mismatch detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerResponseOverrideKind {
    /// Override the proxy response status code (e.g., 403 instead of 200).
    OverrideStatus(u16),
    /// Replace the proxy post-half-close tail bytes with different bytes.
    CorruptEchoTail(Vec<u8>),
    /// Respond 200 with END_STREAM=true, violating RFC 9113 §8.5 open-stream rule.
    PrematureEndStreamOnAccept,
}

/// Test verdict for CONNECT method conformance cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectMethodTestVerdict {
    Pass,
    Fail,
    ExpectedFailure, // Known divergence
    Skipped,
}

impl fmt::Display for ConnectMethodTestVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => write!(f, "PASS"),
            Self::Fail => write!(f, "FAIL"),
            Self::ExpectedFailure => write!(f, "XFAIL"),
            Self::Skipped => write!(f, "SKIP"),
        }
    }
}

/// Session-level scenario exercised on the loopback proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectScenarioKind {
    /// Standard 200 tunnel: client sends payload + half-close, proxy echoes + sends tail + half-close.
    BidirectionalEchoWithHalfClose,
    /// Server half-closes immediately with a banner; client write half stays open and sends payload.
    ServerHalfCloseFirst,
    /// Proxy refuses with non-2xx status and END_STREAM; zero application bytes may be forwarded.
    ProxyRefusal { status: u16 },
    /// Malformed CONNECT request rejected locally before establishing a tunnel; zero bytes forwarded.
    MalformedRequest,
    /// Portless authority (`invalid-authority-no-port`): `asupersync` enforces RFC 9110 §9.3.6
    /// explicit-port authority-form locally before dialing, whereas lower-level `h2` passes
    /// portless `http::uri::Authority` to the proxy which rejects with 400. Neither backend may
    /// establish a tunnel or forward application bytes.
    MalformedAuthorityNoPort,
    /// Proxy withholds stream window credit (`initial_window_size = 1024`); writer bounds queued bytes,
    /// sibling CONNECT completes while blocked, then credit release completes the transfer.
    WithheldStreamCreditAndSibling,
    /// Proxy resets the open tunnel (`RST_STREAM`); client detects reset, reclaims single concurrency slot,
    /// and a sibling CONNECT completes.
    StreamResetAndSibling,
    /// Proxy holds CONNECT headers without responding; client cancels the pending request, reclaims the
    /// single concurrency slot without forwarding bytes, and a sibling CONNECT completes.
    CancelPendingAndSibling,
}

/// Terminal state observed from an executed client/proxy CONNECT session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectTermination {
    CleanHalfClose,
    Refused(u16),
    RejectedMalformedRequest,
    StreamReset,
    CancelledPending,
    ProtocolError(String),
    TransportError(String),
    Timeout,
}

/// Concrete observations captured from an executed loopback HTTP/2 CONNECT session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectSessionObservation {
    pub backend: ConnectBackendId,
    pub negotiated_protocol: String,
    pub request_method: String,
    pub request_authority: String,
    pub request_headers_forwarded: Vec<(String, String)>,
    pub response_status: Option<u16>,
    pub tunnel_established: bool,
    pub bytes_sent_by_client: usize,
    pub bytes_received_by_proxy: usize,
    pub bytes_received_by_client: usize,
    pub payload_roundtrip_matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_queued_bytes_while_blocked: Option<usize>,
    pub capacity_reclaimed: bool,
    pub sibling_completed: bool,
    pub termination: ConnectTermination,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Single HTTP/2 CONNECT method conformance test case.
#[derive(Debug, Clone)]
pub struct ConnectMethodConformanceCase {
    pub id: String,
    pub description: String,
    pub connect_request: ConnectRequest,
    pub expected_response_status: Option<u16>,
    pub should_establish_tunnel: bool,
    pub scenario: ConnectScenarioKind,
}

/// HTTP/2 CONNECT request details.
#[derive(Debug, Clone)]
pub struct ConnectRequest {
    /// Target authority (host:port)
    pub authority: String,
    /// Additional headers
    pub headers: Vec<(String, String)>,
    /// Test data to send through tunnel (if established; must NOT be forwarded on failure)
    pub tunnel_test_data: Vec<u8>,
}

/// Result of running a single CONNECT method test case.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectMethodTestResult {
    pub case_id: String,
    pub verdict: ConnectMethodTestVerdict,
    pub pair_executed: bool,
    pub error: Option<String>,
    pub asupersync_response_status: Option<u16>,
    pub h2_response_status: Option<u16>,
    pub asupersync_tunnel_established: bool,
    pub h2_tunnel_established: bool,
    pub response_status_match: bool,
    pub tunnel_behavior_match: bool,
    pub asupersync_observation: Option<ConnectSessionObservation>,
    pub h2_observation: Option<ConnectSessionObservation>,
    pub mismatches: Vec<String>,
    pub test_duration_ms: u64,
}

/// Summary statistics for CONNECT method conformance run.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectMethodComplianceSummary {
    pub passed: usize,
    pub failed: usize,
    pub expected_failures: usize,
    pub skipped: usize,
    pub unrun: usize,
    pub executed_pairs: usize,
    pub total_pairs: usize,
    pub total: usize,
    pub compliance_score: f64,
}

/// Complete report for HTTP/2 CONNECT method conformance.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectMethodComplianceReport {
    pub test_run_id: String,
    pub timestamp: String,
    pub revision: String,
    pub target: String,
    pub features: String,
    pub replay_command: String,
    pub backends: ConnectBackendConfig,
    pub total_cases: usize,
    pub results: Vec<ConnectMethodTestResult>,
    pub summary: ConnectMethodComplianceSummary,
}

/// HTTP/2 CONNECT method conformance tester.
pub struct ConnectMethodConformanceTester {
    pub test_cases: Vec<ConnectMethodConformanceCase>,
    pub backend_config: ConnectBackendConfig,
    pub replay_command: String,
}

impl Default for ConnectMethodConformanceTester {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectMethodConformanceTester {
    /// Create a new CONNECT method conformance tester with both live backends enabled.
    pub fn new() -> Self {
        Self {
            test_cases: Self::create_test_cases(),
            backend_config: ConnectBackendConfig::default(),
            replay_command: DEFAULT_REPLAY_COMMAND.to_string(),
        }
    }

    /// Create a tester with an explicit backend configuration (e.g., for negative controls).
    pub fn with_backend_config(backend_config: ConnectBackendConfig) -> Self {
        Self {
            test_cases: Self::create_test_cases(),
            backend_config,
            replay_command: DEFAULT_REPLAY_COMMAND.to_string(),
        }
    }

    /// Create the standard set of HTTP/2 CONNECT conformance test cases.
    fn create_test_cases() -> Vec<ConnectMethodConformanceCase> {
        let max_valid_dns = format!(
            "{}.{}.{}.{}:443",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        vec![
            ConnectMethodConformanceCase {
                id: "CONNECT-001".to_string(),
                description: "Basic CONNECT to HTTPS endpoint with bidirectional half-close"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "example.com:443".to_string(),
                    headers: vec![("user-agent".to_string(), "test-client/1.0".to_string())],
                    tunnel_test_data: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::BidirectionalEchoWithHalfClose,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-002".to_string(),
                description: "CONNECT to non-standard port with Proxy-Authorization".to_string(),
                connect_request: ConnectRequest {
                    authority: "test.example.org:8080".to_string(),
                    headers: vec![(
                        "proxy-authorization".to_string(),
                        "Basic dGVzdDp0ZXN0".to_string(),
                    )],
                    tunnel_test_data: b"PING".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::BidirectionalEchoWithHalfClose,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-003".to_string(),
                description: "CONNECT with IPv4 address".to_string(),
                connect_request: ConnectRequest {
                    authority: "192.168.1.100:80".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"Hello, tunnel!".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::BidirectionalEchoWithHalfClose,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-004".to_string(),
                description: "CONNECT with IPv6 address".to_string(),
                connect_request: ConnectRequest {
                    authority: "[2001:db8::1]:443".to_string(),
                    headers: vec![("x-forwarded-for".to_string(), "203.0.113.1".to_string())],
                    tunnel_test_data: b"IPv6 tunnel test".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::BidirectionalEchoWithHalfClose,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-005".to_string(),
                description: "CONNECT refused with 403 Forbidden (zero bytes forwarded)"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "blocked.example.com:443".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"MUST_NOT_BE_FORWARDED_403".to_vec(),
                },
                expected_response_status: Some(403),
                should_establish_tunnel: false,
                scenario: ConnectScenarioKind::ProxyRefusal { status: 403 },
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-006".to_string(),
                description: "Malformed CONNECT with invalid authority (no port; zero bytes forwarded)"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "invalid-authority-no-port".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"MUST_NOT_BE_FORWARDED_BAD_AUTHORITY".to_vec(),
                },
                expected_response_status: None,
                should_establish_tunnel: false,
                scenario: ConnectScenarioKind::MalformedAuthorityNoPort,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-007".to_string(),
                description: "CONNECT tunnel bidirectional data flow with half-close".to_string(),
                connect_request: ConnectRequest {
                    authority: "echo.example.com:9090".to_string(),
                    headers: vec![("x-protocol".to_string(), "tunnel-echo".to_string())],
                    tunnel_test_data: b"ECHO_REQUEST\nHello, bidirectional tunnel!\n".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::BidirectionalEchoWithHalfClose,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-008".to_string(),
                description: "CONNECT with max-length RFC 1035 multi-label DNS authority"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: max_valid_dns,
                    headers: vec![],
                    tunnel_test_data: b"Large authority test".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::BidirectionalEchoWithHalfClose,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-009".to_string(),
                description: "CONNECT refused with 405 Method Not Allowed (zero bytes forwarded)"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "disallowed.example.com:443".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"MUST_NOT_BE_FORWARDED_405".to_vec(),
                },
                expected_response_status: Some(405),
                should_establish_tunnel: false,
                scenario: ConnectScenarioKind::ProxyRefusal { status: 405 },
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-010".to_string(),
                description: "CONNECT server-initiated half-close preserves client write half"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "term.example.com:443".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"CLOSE_TUNNEL\n".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::ServerHalfCloseFirst,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-011".to_string(),
                description: "Withheld stream credit bounds queued bytes and sibling completes"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "credit-hold.example.com:443".to_string(),
                    headers: vec![],
                    tunnel_test_data: (0..CREDIT_HOLD_TOTAL_BYTES)
                        .map(|i| (i % 251) as u8)
                        .collect(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::WithheldStreamCreditAndSibling,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-012".to_string(),
                description: "Peer RST_STREAM reclaims capacity and sibling request completes"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "reset.example.com:443".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"BEFORE_RESET_CHUNK".to_vec(),
                },
                expected_response_status: Some(200),
                should_establish_tunnel: true,
                scenario: ConnectScenarioKind::StreamResetAndSibling,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-013".to_string(),
                description: "Cancel pending CONNECT reclaims capacity and sibling completes"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "stall-headers.example.com:443".to_string(),
                    headers: vec![],
                    tunnel_test_data: b"MUST_NOT_BE_FORWARDED_CANCELLED".to_vec(),
                },
                expected_response_status: None,
                should_establish_tunnel: false,
                scenario: ConnectScenarioKind::CancelPendingAndSibling,
            },
            ConnectMethodConformanceCase {
                id: "CONNECT-014".to_string(),
                description: "Malformed CONNECT with forbidden Transfer-Encoding header (zero bytes forwarded)"
                    .to_string(),
                connect_request: ConnectRequest {
                    authority: "example.com:443".to_string(),
                    headers: vec![("transfer-encoding".to_string(), "chunked".to_string())],
                    tunnel_test_data: b"MUST_NOT_BE_FORWARDED_BAD_HEADER".to_vec(),
                },
                expected_response_status: None,
                should_establish_tunnel: false,
                scenario: ConnectScenarioKind::MalformedRequest,
            },
        ]
    }

    /// Run all conformance test cases.
    pub async fn run_all_tests(&mut self) -> ConnectMethodComplianceReport {
        let test_run_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::Utc::now().to_rfc3339();
        let total_cases = self.test_cases.len();
        let mut results = Vec::with_capacity(total_cases);

        for test_case in &self.test_cases {
            let result = self.run_single_test(test_case).await;
            results.push(result);
        }

        let summary = self.compute_summary(&results);

        ConnectMethodComplianceReport {
            test_run_id,
            timestamp,
            revision: BUILD_REVISION.to_string(),
            target: BUILD_TARGET.to_string(),
            features: BUILD_FEATURES.to_string(),
            replay_command: self.replay_command.clone(),
            backends: self.backend_config.clone(),
            total_cases,
            results,
            summary,
        }
    }

    /// Run a single conformance test case on both enabled backends.
    async fn run_single_test(
        &self,
        test_case: &ConnectMethodConformanceCase,
    ) -> ConnectMethodTestResult {
        let start_time = std::time::Instant::now();

        let asupersync_result = if self.backend_config.enable_asupersync {
            self.test_connect_with_asupersync(test_case).await
        } else {
            Err(backend_disabled_error(
                ConnectBackendId::Asupersync,
                &test_case.id,
            ))
        };

        let h2_result = if self.backend_config.enable_h2 {
            self.test_connect_with_h2(test_case).await
        } else {
            Err(backend_disabled_error(ConnectBackendId::H2, &test_case.id))
        };

        let test_duration_ms = start_time.elapsed().as_millis() as u64;

        if let Some(error) = backend_unavailable_error(&asupersync_result, &h2_result) {
            return Self::unrun_backend_result(
                test_case,
                error,
                asupersync_result.ok(),
                h2_result.ok(),
                test_duration_ms,
            );
        }

        match (asupersync_result, h2_result) {
            (Ok(asupersync_obs), Ok(h2_obs)) => {
                let response_status_match =
                    asupersync_obs.response_status == h2_obs.response_status;
                let tunnel_behavior_match =
                    asupersync_obs.tunnel_established == h2_obs.tunnel_established;
                let mismatches = compare_observations(test_case, &asupersync_obs, &h2_obs);

                let verdict = if mismatches.is_empty() {
                    ConnectMethodTestVerdict::Pass
                } else {
                    ConnectMethodTestVerdict::Fail
                };
                let error = (!mismatches.is_empty()).then(|| mismatches.join("; "));

                ConnectMethodTestResult {
                    case_id: test_case.id.clone(),
                    verdict,
                    pair_executed: true,
                    error,
                    asupersync_response_status: asupersync_obs.response_status,
                    h2_response_status: h2_obs.response_status,
                    asupersync_tunnel_established: asupersync_obs.tunnel_established,
                    h2_tunnel_established: h2_obs.tunnel_established,
                    response_status_match,
                    tunnel_behavior_match,
                    asupersync_observation: Some(asupersync_obs),
                    h2_observation: Some(h2_obs),
                    mismatches,
                    test_duration_ms,
                }
            }
            (asup_res, h2_res) => {
                let mut errors = Vec::new();
                let asup_obs = match asup_res {
                    Ok(obs) => Some(obs),
                    Err(e) => {
                        errors.push(format!("asupersync error: {e}"));
                        None
                    }
                };
                let h2_obs = match h2_res {
                    Ok(obs) => Some(obs),
                    Err(e) => {
                        errors.push(format!("h2 error: {e}"));
                        None
                    }
                };
                let error_text = errors.join("; ");
                ConnectMethodTestResult {
                    case_id: test_case.id.clone(),
                    verdict: ConnectMethodTestVerdict::Fail,
                    pair_executed: true,
                    error: Some(error_text),
                    asupersync_response_status: asup_obs.as_ref().and_then(|o| o.response_status),
                    h2_response_status: h2_obs.as_ref().and_then(|o| o.response_status),
                    asupersync_tunnel_established: asup_obs
                        .as_ref()
                        .is_some_and(|o| o.tunnel_established),
                    h2_tunnel_established: h2_obs.as_ref().is_some_and(|o| o.tunnel_established),
                    response_status_match: false,
                    tunnel_behavior_match: false,
                    asupersync_observation: asup_obs,
                    h2_observation: h2_obs,
                    mismatches: errors,
                    test_duration_ms,
                }
            }
        }
    }

    fn unrun_backend_result(
        test_case: &ConnectMethodConformanceCase,
        error: String,
        asupersync_obs: Option<ConnectSessionObservation>,
        h2_obs: Option<ConnectSessionObservation>,
        test_duration_ms: u64,
    ) -> ConnectMethodTestResult {
        ConnectMethodTestResult {
            case_id: test_case.id.clone(),
            verdict: ConnectMethodTestVerdict::Skipped,
            pair_executed: false,
            error: Some(error),
            asupersync_response_status: asupersync_obs.as_ref().and_then(|o| o.response_status),
            h2_response_status: h2_obs.as_ref().and_then(|o| o.response_status),
            asupersync_tunnel_established: asupersync_obs
                .as_ref()
                .is_some_and(|o| o.tunnel_established),
            h2_tunnel_established: h2_obs.as_ref().is_some_and(|o| o.tunnel_established),
            response_status_match: false,
            tunnel_behavior_match: false,
            asupersync_observation: asupersync_obs,
            h2_observation: h2_obs,
            mismatches: Vec::new(),
            test_duration_ms,
        }
    }

    fn override_for(
        &self,
        case_id: &str,
        backend: ConnectBackendId,
    ) -> Option<PeerResponseOverrideKind> {
        self.backend_config
            .peer_response_override
            .as_ref()
            .filter(|ovr| ovr.case_id == case_id && ovr.backend == backend)
            .map(|ovr| ovr.kind.clone())
    }

    /// Run the CONNECT scenario against a live loopback HTTP/2 proxy using production `asupersync`.
    async fn test_connect_with_asupersync(
        &self,
        test_case: &ConnectMethodConformanceCase,
    ) -> Result<ConnectSessionObservation, String> {
        let override_kind = self.override_for(&test_case.id, ConnectBackendId::Asupersync);
        let proxy = LoopbackConnectProxy::start(test_case.scenario.clone(), override_kind).await?;
        let addr = proxy.addr();
        let coord = proxy.coord();
        let case_clone = test_case.clone();

        let client_obs = tokio::task::spawn_blocking(move || {
            run_asupersync_client_session(addr, &case_clone, &coord)
        })
        .await
        .map_err(|e| format!("asupersync worker task panicked or cancelled: {e}"))??;

        let captured = proxy.finish().await;
        Ok(merge_proxy_observations(client_obs, &captured, test_case))
    }

    /// Run the CONNECT scenario against a live loopback HTTP/2 proxy using the independent `h2` client.
    async fn test_connect_with_h2(
        &self,
        test_case: &ConnectMethodConformanceCase,
    ) -> Result<ConnectSessionObservation, String> {
        let override_kind = self.override_for(&test_case.id, ConnectBackendId::H2);
        let proxy = LoopbackConnectProxy::start(test_case.scenario.clone(), override_kind).await?;
        let addr = proxy.addr();
        let coord = proxy.coord();

        let client_obs = run_h2_client_session(addr, test_case, &coord).await?;

        let captured = proxy.finish().await;
        Ok(merge_proxy_observations(client_obs, &captured, test_case))
    }

    /// Compute summary statistics from test results.
    fn compute_summary(
        &self,
        results: &[ConnectMethodTestResult],
    ) -> ConnectMethodComplianceSummary {
        let passed = results
            .iter()
            .filter(|r| r.verdict == ConnectMethodTestVerdict::Pass)
            .count();
        let failed = results
            .iter()
            .filter(|r| r.verdict == ConnectMethodTestVerdict::Fail)
            .count();
        let expected_failures = results
            .iter()
            .filter(|r| r.verdict == ConnectMethodTestVerdict::ExpectedFailure)
            .count();
        let skipped = results
            .iter()
            .filter(|r| r.verdict == ConnectMethodTestVerdict::Skipped)
            .count();
        let executed_pairs = results.iter().filter(|r| r.pair_executed).count();
        let total = results.len();
        let unrun = total.saturating_sub(executed_pairs);

        let compliance_score = if total > 0 && executed_pairs > 0 {
            passed as f64 / total as f64
        } else {
            0.0
        };

        ConnectMethodComplianceSummary {
            passed,
            failed,
            expected_failures,
            skipped,
            unrun,
            executed_pairs,
            total_pairs: total,
            total,
            compliance_score,
        }
    }

    /// Generate a markdown report.
    pub fn generate_markdown_report(&self, report: &ConnectMethodComplianceReport) -> String {
        let mut md = String::new();

        md.push_str("# HTTP/2 CONNECT Method Handling Conformance Report\n\n");

        md.push_str(&format!("**Test Run ID:** {}\n", report.test_run_id));
        md.push_str(&format!("**Timestamp:** {}\n", report.timestamp));
        md.push_str(&format!("**Revision:** {}\n", report.revision));
        md.push_str(&format!("**Target:** {}\n", report.target));
        md.push_str(&format!("**Features:** {}\n", report.features));
        md.push_str(&format!(
            "**Replay Command:** `{}`\n",
            report.replay_command
        ));
        md.push_str(&format!(
            "**Executed Pairs:** {} / {}\n",
            report.summary.executed_pairs, report.summary.total_pairs
        ));
        md.push_str(&format!("**Total Test Cases:** {}\n\n", report.total_cases));

        md.push_str("## Summary\n\n");
        md.push_str(&format!("- ✅ **Passed:** {}\n", report.summary.passed));
        md.push_str(&format!("- ❌ **Failed:** {}\n", report.summary.failed));
        md.push_str(&format!("- ⏭️ **Unrun:** {}\n", report.summary.unrun));
        md.push_str(&format!(
            "- ⚠️ **Expected Failures:** {}\n",
            report.summary.expected_failures
        ));
        md.push_str(&format!(
            "- 🔁 **Executed Pairs:** {} / {}\n",
            report.summary.executed_pairs, report.summary.total_pairs
        ));
        md.push_str(&format!(
            "- 🎯 **Compliance Score:** {:.1}%\n\n",
            report.summary.compliance_score * 100.0
        ));

        md.push_str("## Test Results\n\n");
        md.push_str(
            "| Test ID | Description | Verdict | Pair | Asupersync Status | H2 Status | Tunnel Match |\n",
        );
        md.push_str(
            "|---------|-------------|---------|------|-------------------|-----------|-------------|\n",
        );

        for result in &report.results {
            let tunnel_icon = if result.pair_executed && result.tunnel_behavior_match {
                "✅"
            } else if !result.pair_executed {
                "⏭️"
            } else {
                "❌"
            };
            let pair_label = if result.pair_executed { "2/2" } else { "unrun" };
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                result.case_id,
                self.test_cases
                    .iter()
                    .find(|case| case.id == result.case_id)
                    .map(|case| case.description.as_str())
                    .unwrap_or("Unknown"),
                result.verdict,
                pair_label,
                result
                    .asupersync_response_status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "None".to_string()),
                result
                    .h2_response_status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "None".to_string()),
                tunnel_icon
            ));
        }

        md.push_str("\n## Failed Tests\n\n");
        let failed_tests: Vec<_> = report
            .results
            .iter()
            .filter(|r| r.verdict == ConnectMethodTestVerdict::Fail)
            .collect();

        if failed_tests.is_empty() {
            md.push_str("No tests failed.\n\n");
        } else {
            for result in failed_tests {
                md.push_str(&format!("### {}\n\n", result.case_id));
                if let Some(error) = &result.error {
                    md.push_str(&format!("**Error:** {}\n\n", error));
                }
                md.push_str(&format!(
                    "**Response Status:** asupersync={:?}, h2={:?}\n",
                    result.asupersync_response_status, result.h2_response_status
                ));
                md.push_str(&format!(
                    "**Tunnel Established:** asupersync={}, h2={}\n\n",
                    result.asupersync_tunnel_established, result.h2_tunnel_established
                ));
            }
        }

        md.push_str("\n## Unrun / Skipped Tests\n\n");
        let unrun_tests: Vec<_> = report
            .results
            .iter()
            .filter(|r| !r.pair_executed || r.verdict == ConnectMethodTestVerdict::Skipped)
            .collect();

        if unrun_tests.is_empty() {
            md.push_str("No tests were unrun or skipped.\n\n");
        } else {
            for result in unrun_tests {
                md.push_str(&format!("### {}\n\n", result.case_id));
                if let Some(error) = &result.error {
                    md.push_str(&format!("**Reason:** {}\n\n", error));
                }
            }
        }

        md.push_str("---\n");
        md.push_str(&format!(
            "*Generated by asupersync conformance tester at {}*\n",
            chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
        ));

        md
    }
}

fn backend_disabled_error(backend: ConnectBackendId, case_id: &str) -> String {
    format!(
        "{backend} HTTP/2 CONNECT backend unavailable (disabled); refusing to synthesize comparison result for {case_id}"
    )
}

fn backend_unavailable_error(
    asupersync_result: &Result<ConnectSessionObservation, String>,
    h2_result: &Result<ConnectSessionObservation, String>,
) -> Option<String> {
    let mut errors = Vec::new();
    if let Err(error) = asupersync_result
        && is_backend_unavailable(error)
    {
        errors.push(error.as_str());
    }
    if let Err(error) = h2_result
        && is_backend_unavailable(error)
    {
        errors.push(error.as_str());
    }
    if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    }
}

fn is_backend_unavailable(error: &str) -> bool {
    error.contains("backend unavailable") && error.contains("refusing to synthesize")
}

// ============================================================================
// Differential Observation Comparison
// ============================================================================

fn compare_observations(
    case: &ConnectMethodConformanceCase,
    asup: &ConnectSessionObservation,
    h2: &ConnectSessionObservation,
) -> Vec<String> {
    let mut mismatches = Vec::new();
    let portless_authority_mode =
        matches!(case.scenario, ConnectScenarioKind::MalformedAuthorityNoPort);

    if !portless_authority_mode && asup.negotiated_protocol != h2.negotiated_protocol {
        mismatches.push(format!(
            "negotiated_protocol mismatch: asupersync={} h2={}",
            asup.negotiated_protocol, h2.negotiated_protocol
        ));
    }
    if asup.request_method != h2.request_method {
        mismatches.push(format!(
            "request_method mismatch: asupersync={} h2={}",
            asup.request_method, h2.request_method
        ));
    }
    if asup.request_authority != h2.request_authority {
        mismatches.push(format!(
            "request_authority mismatch: asupersync={} h2={}",
            asup.request_authority, h2.request_authority
        ));
    }
    if !portless_authority_mode && asup.response_status != h2.response_status {
        mismatches.push(format!(
            "response_status mismatch: asupersync={:?} h2={:?}",
            asup.response_status, h2.response_status
        ));
    }
    if asup.response_status != case.expected_response_status {
        mismatches.push(format!(
            "asupersync response_status {:?} != expected {:?}",
            asup.response_status, case.expected_response_status
        ));
    }
    if !portless_authority_mode && h2.response_status != case.expected_response_status {
        mismatches.push(format!(
            "h2 response_status {:?} != expected {:?}",
            h2.response_status, case.expected_response_status
        ));
    }
    if asup.tunnel_established != h2.tunnel_established {
        mismatches.push(format!(
            "tunnel_established mismatch: asupersync={} h2={}",
            asup.tunnel_established, h2.tunnel_established
        ));
    }
    if asup.tunnel_established != case.should_establish_tunnel {
        mismatches.push(format!(
            "asupersync tunnel_established={} != expected {}",
            asup.tunnel_established, case.should_establish_tunnel
        ));
    }
    if h2.tunnel_established != case.should_establish_tunnel {
        mismatches.push(format!(
            "h2 tunnel_established={} != expected {}",
            h2.tunnel_established, case.should_establish_tunnel
        ));
    }
    if !portless_authority_mode && asup.termination != h2.termination {
        mismatches.push(format!(
            "termination mismatch: asupersync={:?} h2={:?}",
            asup.termination, h2.termination
        ));
    }
    if asup.bytes_sent_by_client != h2.bytes_sent_by_client {
        mismatches.push(format!(
            "bytes_sent_by_client mismatch: asupersync={} h2={}",
            asup.bytes_sent_by_client, h2.bytes_sent_by_client
        ));
    }
    if asup.bytes_received_by_proxy != h2.bytes_received_by_proxy {
        mismatches.push(format!(
            "bytes_received_by_proxy mismatch: asupersync={} h2={}",
            asup.bytes_received_by_proxy, h2.bytes_received_by_proxy
        ));
    }
    if asup.bytes_received_by_client != h2.bytes_received_by_client {
        mismatches.push(format!(
            "bytes_received_by_client mismatch: asupersync={} h2={}",
            asup.bytes_received_by_client, h2.bytes_received_by_client
        ));
    }

    match &case.scenario {
        ConnectScenarioKind::BidirectionalEchoWithHalfClose
        | ConnectScenarioKind::ServerHalfCloseFirst => {
            if !asup.payload_roundtrip_matched {
                mismatches.push("asupersync tunnel payload roundtrip did not match".to_string());
            }
            if !h2.payload_roundtrip_matched {
                mismatches.push("h2 tunnel payload roundtrip did not match".to_string());
            }
            if asup.termination != ConnectTermination::CleanHalfClose {
                mismatches.push(format!(
                    "asupersync expected CleanHalfClose, got {:?}",
                    asup.termination
                ));
            }
            for (name, value) in &case.connect_request.headers {
                let lower = name.to_ascii_lowercase();
                if !asup
                    .request_headers_forwarded
                    .iter()
                    .any(|(k, v)| k == &lower && v == value)
                {
                    mismatches.push(format!(
                        "asupersync missing forwarded header {lower}={value}"
                    ));
                }
                if !h2
                    .request_headers_forwarded
                    .iter()
                    .any(|(k, v)| k == &lower && v == value)
                {
                    mismatches.push(format!("h2 missing forwarded header {lower}={value}"));
                }
            }
        }
        ConnectScenarioKind::ProxyRefusal { status } => {
            for (label, obs) in [("asupersync", asup), ("h2", h2)] {
                if obs.bytes_sent_by_client != 0 || obs.bytes_received_by_proxy != 0 {
                    mismatches.push(format!(
                        "{label} forwarded application bytes after {status} refusal (sent={}, proxy_recv={})",
                        obs.bytes_sent_by_client, obs.bytes_received_by_proxy
                    ));
                }
                if obs.termination != ConnectTermination::Refused(*status) {
                    mismatches.push(format!(
                        "{label} expected Refused({status}), got {:?}",
                        obs.termination
                    ));
                }
            }
        }
        ConnectScenarioKind::MalformedAuthorityNoPort => {
            for (label, obs) in [("asupersync", asup), ("h2", h2)] {
                if obs.bytes_sent_by_client != 0 || obs.bytes_received_by_proxy != 0 {
                    mismatches.push(format!(
                        "{label} forwarded application bytes for portless CONNECT authority (sent={}, proxy_recv={})",
                        obs.bytes_sent_by_client, obs.bytes_received_by_proxy
                    ));
                }
            }
            if asup.termination != ConnectTermination::RejectedMalformedRequest {
                mismatches.push(format!(
                    "asupersync must reject portless CONNECT authority locally, got {:?}",
                    asup.termination
                ));
            }
            if !matches!(
                h2.termination,
                ConnectTermination::RejectedMalformedRequest | ConnectTermination::Refused(400)
            ) {
                mismatches.push(format!(
                    "h2 must reject portless CONNECT authority locally or via proxy 400, got {:?}",
                    h2.termination
                ));
            }
        }
        ConnectScenarioKind::MalformedRequest => {
            for (label, obs) in [("asupersync", asup), ("h2", h2)] {
                if obs.bytes_sent_by_client != 0 || obs.bytes_received_by_proxy != 0 {
                    mismatches.push(format!(
                        "{label} forwarded application bytes for malformed CONNECT (sent={}, proxy_recv={})",
                        obs.bytes_sent_by_client, obs.bytes_received_by_proxy
                    ));
                }
                if obs.termination != ConnectTermination::RejectedMalformedRequest {
                    mismatches.push(format!(
                        "{label} expected RejectedMalformedRequest, got {:?}",
                        obs.termination
                    ));
                }
            }
        }
        ConnectScenarioKind::WithheldStreamCreditAndSibling => {
            for (label, obs) in [("asupersync", asup), ("h2", h2)] {
                match obs.max_queued_bytes_while_blocked {
                    Some(queued) if queued <= DATA_CHUNK_BOUND => {}
                    other => mismatches.push(format!(
                        "{label} queued bytes while stream credit withheld not bounded <= {DATA_CHUNK_BOUND}: {other:?}"
                    )),
                }
                if !obs.payload_roundtrip_matched {
                    mismatches.push(format!(
                        "{label} withheld-credit payload completion did not match"
                    ));
                }
                if !obs.capacity_reclaimed {
                    mismatches.push(format!(
                        "{label} did not reclaim capacity after credit test"
                    ));
                }
                if !obs.sibling_completed {
                    mismatches.push(format!(
                        "{label} sibling request did not complete while stream credit was withheld"
                    ));
                }
                if obs.termination != ConnectTermination::CleanHalfClose {
                    mismatches.push(format!(
                        "{label} expected CleanHalfClose after credit release, got {:?}",
                        obs.termination
                    ));
                }
            }
        }
        ConnectScenarioKind::StreamResetAndSibling => {
            for (label, obs) in [("asupersync", asup), ("h2", h2)] {
                if obs.termination != ConnectTermination::StreamReset {
                    mismatches.push(format!(
                        "{label} expected StreamReset, got {:?}",
                        obs.termination
                    ));
                }
                if !obs.capacity_reclaimed {
                    mismatches.push(format!("{label} did not reclaim capacity after RST_STREAM"));
                }
                if !obs.sibling_completed {
                    mismatches.push(format!(
                        "{label} sibling request did not complete after RST_STREAM"
                    ));
                }
            }
        }
        ConnectScenarioKind::CancelPendingAndSibling => {
            for (label, obs) in [("asupersync", asup), ("h2", h2)] {
                if obs.termination != ConnectTermination::CancelledPending {
                    mismatches.push(format!(
                        "{label} expected CancelledPending, got {:?}",
                        obs.termination
                    ));
                }
                if obs.bytes_sent_by_client != 0 || obs.bytes_received_by_proxy != 0 {
                    mismatches.push(format!(
                        "{label} forwarded bytes for cancelled pending CONNECT (sent={}, proxy_recv={})",
                        obs.bytes_sent_by_client, obs.bytes_received_by_proxy
                    ));
                }
                if !obs.capacity_reclaimed {
                    mismatches.push(format!(
                        "{label} did not reclaim capacity after cancelling pending request"
                    ));
                }
                if !obs.sibling_completed {
                    mismatches.push(format!(
                        "{label} sibling request did not complete after pending cancellation"
                    ));
                }
            }
        }
    }

    mismatches
}

fn merge_proxy_observations(
    mut obs: ConnectSessionObservation,
    captured: &[ProxyCapturedStream],
    test_case: &ConnectMethodConformanceCase,
) -> ConnectSessionObservation {
    if let Some(primary) = captured
        .iter()
        .find(|s| s.authority == test_case.connect_request.authority)
        .or_else(|| captured.first())
    {
        obs.negotiated_protocol = primary.negotiated_protocol.clone();
        obs.request_method = primary.method.clone();
        obs.request_authority = primary.authority.clone();
        obs.request_headers_forwarded = primary.headers.clone();
        obs.bytes_received_by_proxy = primary.bytes_received_from_client;
    } else if matches!(
        test_case.scenario,
        ConnectScenarioKind::MalformedRequest | ConnectScenarioKind::MalformedAuthorityNoPort
    ) {
        obs.bytes_received_by_proxy = 0;
    }
    obs
}

// ============================================================================
// Independent Loopback HTTP/2 Proxy Server (Test Harness Only)
// ============================================================================

#[derive(Debug, Clone)]
struct ProxyCapturedStream {
    negotiated_protocol: String,
    method: String,
    authority: String,
    headers: Vec<(String, String)>,
    bytes_received_from_client: usize,
}

#[derive(Default)]
struct ProxyCoord {
    window_exhausted: Notify,
    window_exhausted_flag: AtomicBool,
    primary_received_before_release: AtomicUsize,
    allow_release: Notify,
    allow_release_flag: AtomicBool,
    pending_headers_received: Notify,
    pending_headers_flag: AtomicBool,
}

impl ProxyCoord {
    fn mark_window_exhausted(&self, received: usize) {
        self.primary_received_before_release
            .store(received, Ordering::SeqCst);
        self.window_exhausted_flag.store(true, Ordering::SeqCst);
        self.window_exhausted.notify_waiters();
    }

    fn is_window_exhausted(&self) -> bool {
        self.window_exhausted_flag.load(Ordering::SeqCst)
    }

    fn release_credit(&self) {
        self.allow_release_flag.store(true, Ordering::SeqCst);
        self.allow_release.notify_waiters();
    }

    async fn wait_allow_release(&self) {
        while !self.allow_release_flag.load(Ordering::SeqCst) {
            self.allow_release.notified().await;
        }
    }

    fn mark_pending_headers_received(&self) {
        self.pending_headers_flag.store(true, Ordering::SeqCst);
        self.pending_headers_received.notify_waiters();
    }

    fn is_pending_headers_received(&self) -> bool {
        self.pending_headers_flag.load(Ordering::SeqCst)
    }

    async fn wait_pending_headers(&self) {
        while !self.pending_headers_flag.load(Ordering::SeqCst) {
            self.pending_headers_received.notified().await;
        }
    }

    async fn wait_window_exhausted(&self) {
        while !self.window_exhausted_flag.load(Ordering::SeqCst) {
            self.window_exhausted.notified().await;
        }
    }
}

struct LoopbackConnectProxy {
    addr: SocketAddr,
    coord: Arc<ProxyCoord>,
    captured: Arc<Mutex<Vec<ProxyCapturedStream>>>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl LoopbackConnectProxy {
    async fn start(
        scenario: ConnectScenarioKind,
        override_kind: Option<PeerResponseOverrideKind>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind loopback CONNECT proxy: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("proxy local_addr: {e}"))?;
        let coord = Arc::new(ProxyCoord::default());
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let coord_bg = Arc::clone(&coord);
        let captured_bg = Arc::clone(&captured);
        let accept_task = tokio::spawn(async move {
            let mut conn_tasks = Vec::new();
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else { break; };
                        let _ = socket.set_nodelay(true);
                        let scenario_c = scenario.clone();
                        let override_c = override_kind.clone();
                        let coord_c = Arc::clone(&coord_bg);
                        let captured_c = Arc::clone(&captured_bg);
                        let conn_shutdown = shutdown_rx.clone();
                        conn_tasks.push(tokio::spawn(async move {
                            serve_proxy_connection(
                                socket,
                                scenario_c,
                                override_c,
                                coord_c,
                                captured_c,
                                conn_shutdown,
                            )
                            .await;
                        }));
                    }
                }
            }
            for task in conn_tasks {
                let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
            }
        });

        Ok(Self {
            addr,
            coord,
            captured,
            shutdown_tx,
            accept_task,
        })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn coord(&self) -> Arc<ProxyCoord> {
        Arc::clone(&self.coord)
    }

    async fn finish(self) -> Vec<ProxyCapturedStream> {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), self.accept_task).await;
        self.captured.lock().await.clone()
    }
}

async fn serve_proxy_connection(
    socket: TcpStream,
    scenario: ConnectScenarioKind,
    override_kind: Option<PeerResponseOverrideKind>,
    coord: Arc<ProxyCoord>,
    captured: Arc<Mutex<Vec<ProxyCapturedStream>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut builder = h2::server::Builder::new();
    match scenario {
        ConnectScenarioKind::WithheldStreamCreditAndSibling => {
            builder.initial_window_size(CREDIT_HOLD_INITIAL_WINDOW);
            builder.initial_connection_window_size(256 * 1024);
            builder.max_concurrent_streams(8);
        }
        ConnectScenarioKind::StreamResetAndSibling
        | ConnectScenarioKind::CancelPendingAndSibling => {
            builder.max_concurrent_streams(1);
        }
        _ => {
            builder.max_concurrent_streams(16);
        }
    }

    let Ok(mut connection) = builder.handshake(socket).await else {
        return;
    };

    let mut stream_tasks = Vec::new();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            next = connection.accept() => {
                let Some(Ok((req, respond))) = next else {
                    break;
                };
                let scenario_s = scenario.clone();
                let override_s = override_kind.clone();
                let coord_s = Arc::clone(&coord);
                let captured_s = Arc::clone(&captured);
                let stream_shutdown = shutdown_rx.clone();
                stream_tasks.push(tokio::spawn(async move {
                    handle_proxy_stream(
                        req,
                        respond,
                        scenario_s,
                        override_s,
                        coord_s,
                        captured_s,
                        stream_shutdown,
                    )
                    .await;
                }));
            }
        }
    }

    for task in stream_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}

async fn handle_proxy_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    scenario: ConnectScenarioKind,
    override_kind: Option<PeerResponseOverrideKind>,
    coord: Arc<ProxyCoord>,
    captured: Arc<Mutex<Vec<ProxyCapturedStream>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let method = req.method().as_str().to_string();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| req.uri().to_string());
    let mut headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    headers.sort();

    let is_sibling = authority.starts_with("sibling-");
    let mut recv = req.into_body();
    let mut bytes_received = 0usize;

    let effective_override = if is_sibling { None } else { override_kind };

    if let Some(PeerResponseOverrideKind::OverrideStatus(forced_status)) = effective_override {
        let status = StatusCode::from_u16(forced_status).unwrap_or(StatusCode::BAD_GATEWAY);
        let response = Response::builder().status(status).body(()).unwrap();
        let end_stream = !status.is_success();
        if let Ok(mut send) = respond.send_response(response, end_stream) {
            if status.is_success() {
                while let Some(Ok(chunk)) = recv.data().await {
                    bytes_received += chunk.len();
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    let _ = h2_send_all(&mut send, chunk, false).await;
                }
                let _ = h2_send_all(&mut send, Bytes::from_static(PROXY_ECHO_TAIL), true).await;
            } else {
                while let Some(Ok(chunk)) = recv.data().await {
                    bytes_received += chunk.len();
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
            }
        }
        record_captured(&captured, method, authority, headers, bytes_received).await;
        return;
    }

    if let Some(PeerResponseOverrideKind::PrematureEndStreamOnAccept) = effective_override {
        let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
        let _ = respond.send_response(response, true);
        record_captured(&captured, method, authority, headers, bytes_received).await;
        return;
    }

    let echo_tail = match effective_override {
        Some(PeerResponseOverrideKind::CorruptEchoTail(custom)) => custom,
        _ => PROXY_ECHO_TAIL.to_vec(),
    };

    if is_sibling {
        let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
        if let Ok(mut send) = respond.send_response(response, false) {
            while let Some(Ok(chunk)) = recv.data().await {
                bytes_received += chunk.len();
                let _ = recv.flow_control().release_capacity(chunk.len());
                if h2_send_all(&mut send, chunk, false).await.is_err() {
                    break;
                }
            }
            let _ = h2_send_all(&mut send, Bytes::from_static(PROXY_ECHO_TAIL), true).await;
        }
        record_captured(&captured, method, authority, headers, bytes_received).await;
        return;
    }

    match scenario {
        ConnectScenarioKind::BidirectionalEchoWithHalfClose => {
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                while let Some(Ok(chunk)) = recv.data().await {
                    bytes_received += chunk.len();
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    if h2_send_all(&mut send, chunk, false).await.is_err() {
                        break;
                    }
                }
                let _ = h2_send_all(&mut send, Bytes::from(echo_tail), true).await;
            }
        }
        ConnectScenarioKind::ServerHalfCloseFirst => {
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                let _ = h2_send_all(
                    &mut send,
                    Bytes::from_static(SERVER_HALF_CLOSE_BANNER),
                    true,
                )
                .await;
                while let Some(Ok(chunk)) = recv.data().await {
                    bytes_received += chunk.len();
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
            }
        }
        ConnectScenarioKind::ProxyRefusal { status } => {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            let response = Response::builder().status(code).body(()).unwrap();
            let _ = respond.send_response(response, true);
            // Drain any rogue DATA frames to catch a buggy client forwarding after refusal.
            while let Some(Ok(chunk)) = recv.data().await {
                bytes_received += chunk.len();
                let _ = recv.flow_control().release_capacity(chunk.len());
            }
        }
        ConnectScenarioKind::MalformedRequest | ConnectScenarioKind::MalformedAuthorityNoPort => {
            let response = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            while let Some(Ok(chunk)) = recv.data().await {
                bytes_received += chunk.len();
                let _ = recv.flow_control().release_capacity(chunk.len());
            }
        }
        ConnectScenarioKind::WithheldStreamCreditAndSibling => {
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                let mut held_capacity = 0usize;
                // Read until initial stream window is consumed WITHOUT releasing capacity.
                while held_capacity < CREDIT_HOLD_INITIAL_WINDOW as usize {
                    match recv.data().await {
                        Some(Ok(chunk)) => {
                            bytes_received += chunk.len();
                            held_capacity += chunk.len();
                        }
                        _ => break,
                    }
                }
                coord.mark_window_exhausted(bytes_received);

                // Wait until client confirms bounded backpressure AND sibling completed.
                tokio::select! {
                    _ = coord.wait_allow_release() => {}
                    _ = shutdown_rx.changed() => {
                        record_captured(&captured, method, authority, headers, bytes_received).await;
                        return;
                    }
                }

                // Now release withheld credit and drain the remaining payload.
                if held_capacity > 0 {
                    let _ = recv.flow_control().release_capacity(held_capacity);
                }
                while let Some(Ok(chunk)) = recv.data().await {
                    bytes_received += chunk.len();
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
                let receipt = format!("RECV:{bytes_received}");
                let _ = h2_send_all(&mut send, Bytes::from(receipt), true).await;
            }
        }
        ConnectScenarioKind::StreamResetAndSibling => {
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                while bytes_received == 0 {
                    match recv.data().await {
                        Some(Ok(chunk)) => {
                            bytes_received += chunk.len();
                            let _ = recv.flow_control().release_capacity(chunk.len());
                        }
                        _ => break,
                    }
                }
                send.send_reset(h2::Reason::CANCEL);
            }
        }
        ConnectScenarioKind::CancelPendingAndSibling => {
            // Notify client that CONNECT headers arrived on the wire, then hold the response
            // until the client cancels/resets or closes the connection.
            coord.mark_pending_headers_received();
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    reset = poll_fn(|cx| respond.poll_reset(cx)) => {
                        let _ = reset;
                        break;
                    }
                    chunk = recv.data() => {
                        match chunk {
                            Some(Ok(data)) => {
                                bytes_received += data.len();
                                let _ = recv.flow_control().release_capacity(data.len());
                            }
                            _ => break,
                        }
                    }
                }
            }
        }
    }

    record_captured(&captured, method, authority, headers, bytes_received).await;
}

async fn record_captured(
    captured: &Arc<Mutex<Vec<ProxyCapturedStream>>>,
    method: String,
    authority: String,
    headers: Vec<(String, String)>,
    bytes_received_from_client: usize,
) {
    captured.lock().await.push(ProxyCapturedStream {
        negotiated_protocol: "h2c".to_string(),
        method,
        authority,
        headers,
        bytes_received_from_client,
    });
}

async fn h2_send_all(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<(), h2::Error> {
    if data.is_empty() {
        return send.send_data(Bytes::new(), end_stream);
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx)).await;
        let Some(cap) = cap else {
            return Err(h2::Reason::CANCEL.into());
        };
        let granted = cap?;
        let chunk_len = granted.min(data.len());
        let chunk = data.split_to(chunk_len);
        let is_last = end_stream && data.is_empty();
        send.send_data(chunk, is_last)?;
    }
    Ok(())
}

// ============================================================================
// Production Asupersync HTTP/2 Client Backend
// ============================================================================

fn run_asupersync_client_session(
    addr: SocketAddr,
    test_case: &ConnectMethodConformanceCase,
    coord: &Arc<ProxyCoord>,
) -> Result<ConnectSessionObservation, String> {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .map_err(|e| format!("build asupersync runtime: {e}"))?;
    let proxy_url = format!("http://{addr}/");
    let authority = test_case.connect_request.authority.clone();
    let headers = test_case.connect_request.headers.clone();
    let payload = test_case.connect_request.tunnel_test_data.clone();
    let scenario = test_case.scenario.clone();
    let coord_ref = Arc::clone(coord);

    let obs = match scenario {
        ConnectScenarioKind::WithheldStreamCreditAndSibling => runtime.block_on(
            run_asupersync_withheld_credit(&proxy_url, &authority, &payload, &coord_ref),
        ),
        ConnectScenarioKind::StreamResetAndSibling => runtime.block_on(
            run_asupersync_stream_reset(&proxy_url, &authority, &payload),
        ),
        ConnectScenarioKind::CancelPendingAndSibling => {
            let req1_cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let handle = runtime.handle();
            runtime.block_on(run_asupersync_cancel_pending(
                &proxy_url, &authority, &headers, &coord_ref, req1_cx, handle,
            ))
        }
        _ => runtime.block_on(run_asupersync_basic(
            &proxy_url, &authority, &headers, &payload, &scenario,
        )),
    }?;

    let drain = runtime.shutdown_drained(Duration::from_secs(5));
    if drain.outcome != RootDrainOutcome::Quiescent
        || drain.live_tasks != 0
        || drain.pending_obligations != 0
    {
        return Err(format!(
            "asupersync runtime failed to drain cleanly after {}: {drain:?}",
            test_case.id
        ));
    }

    Ok(obs)
}

fn asupersync_tunnel_limits(bytes: usize) -> Http2TunnelConfig {
    let bound = (bytes.max(1024) * 4) as u64;
    Http2TunnelConfig::new(
        NonZeroU64::new(bound).expect("nonzero"),
        NonZeroU64::new(bound).expect("nonzero"),
    )
}

async fn run_asupersync_sibling(
    client: &Http2Client,
    cx: &Cx,
    proxy_url: &str,
    authority: &str,
) -> Result<bool, String> {
    let mut tunnel = client
        .request(AsupersyncMethod::Connect, proxy_url)
        .connect_proxy_tunnel(
            cx,
            authority,
            asupersync_tunnel_limits(SIBLING_PAYLOAD.len()),
        )
        .await
        .map_err(|e| format!("asupersync sibling CONNECT failed: {e}"))?;
    if tunnel.status() != 200 {
        return Ok(false);
    }
    tunnel
        .write_all(SIBLING_PAYLOAD)
        .await
        .map_err(|e| format!("asupersync sibling write: {e}"))?;
    tunnel
        .shutdown()
        .await
        .map_err(|e| format!("asupersync sibling shutdown: {e}"))?;
    let mut received = Vec::new();
    tunnel
        .read_to_end(&mut received)
        .await
        .map_err(|e| format!("asupersync sibling read: {e}"))?;
    let mut expected = SIBLING_PAYLOAD.to_vec();
    expected.extend_from_slice(PROXY_ECHO_TAIL);
    Ok(received == expected && tunnel.is_closed())
}

async fn run_asupersync_basic(
    proxy_url: &str,
    authority: &str,
    headers: &[(String, String)],
    payload: &[u8],
    scenario: &ConnectScenarioKind,
) -> Result<ConnectSessionObservation, String> {
    let cx = Cx::current().ok_or_else(|| "missing asupersync Cx".to_string())?;
    let client = Http2Client::new().timeout(IO_TIMEOUT);
    let mut builder = client.request(AsupersyncMethod::Connect, proxy_url);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }

    let open_result = builder
        .connect_proxy_tunnel(&cx, authority, asupersync_tunnel_limits(payload.len()))
        .await;

    match open_result {
        Ok(mut tunnel) => {
            let status = tunnel.status();
            match scenario {
                ConnectScenarioKind::ServerHalfCloseFirst => {
                    let mut banner = Vec::new();
                    tunnel
                        .read_to_end(&mut banner)
                        .await
                        .map_err(|e| format!("asupersync read banner: {e}"))?;
                    if tunnel.is_closed() {
                        return Err(
                            "asupersync closed tunnel prematurely after server half-close"
                                .to_string(),
                        );
                    }
                    tunnel
                        .write_all(payload)
                        .await
                        .map_err(|e| format!("asupersync write after server fin: {e}"))?;
                    tunnel
                        .shutdown()
                        .await
                        .map_err(|e| format!("asupersync shutdown after server fin: {e}"))?;
                    let matched = banner == SERVER_HALF_CLOSE_BANNER && tunnel.is_closed();
                    Ok(ConnectSessionObservation {
                        backend: ConnectBackendId::Asupersync,
                        negotiated_protocol: "h2c".to_string(),
                        request_method: "CONNECT".to_string(),
                        request_authority: authority.to_string(),
                        request_headers_forwarded: Vec::new(),
                        response_status: Some(status),
                        tunnel_established: true,
                        bytes_sent_by_client: tunnel.sent_bytes() as usize,
                        bytes_received_by_proxy: 0,
                        bytes_received_by_client: banner.len(),
                        payload_roundtrip_matched: matched,
                        max_queued_bytes_while_blocked: None,
                        capacity_reclaimed: tunnel.is_closed(),
                        sibling_completed: false,
                        termination: ConnectTermination::CleanHalfClose,
                        detail: None,
                    })
                }
                _ => {
                    if !payload.is_empty() {
                        tunnel
                            .write_all(payload)
                            .await
                            .map_err(|e| format!("asupersync write payload: {e}"))?;
                    }
                    tunnel
                        .shutdown()
                        .await
                        .map_err(|e| format!("asupersync shutdown: {e}"))?;
                    let mut received = Vec::new();
                    tunnel
                        .read_to_end(&mut received)
                        .await
                        .map_err(|e| format!("asupersync read echo: {e}"))?;
                    let mut expected = payload.to_vec();
                    expected.extend_from_slice(PROXY_ECHO_TAIL);
                    let matched = received == expected && tunnel.is_closed();
                    Ok(ConnectSessionObservation {
                        backend: ConnectBackendId::Asupersync,
                        negotiated_protocol: "h2c".to_string(),
                        request_method: "CONNECT".to_string(),
                        request_authority: authority.to_string(),
                        request_headers_forwarded: Vec::new(),
                        response_status: Some(status),
                        tunnel_established: true,
                        bytes_sent_by_client: tunnel.sent_bytes() as usize,
                        bytes_received_by_proxy: 0,
                        bytes_received_by_client: received.len(),
                        payload_roundtrip_matched: matched,
                        max_queued_bytes_while_blocked: None,
                        capacity_reclaimed: tunnel.is_closed(),
                        sibling_completed: false,
                        termination: ConnectTermination::CleanHalfClose,
                        detail: (!matched).then(|| {
                            format!(
                                "echo mismatch: expected {} bytes, got {} bytes",
                                expected.len(),
                                received.len()
                            )
                        }),
                    })
                }
            }
        }
        Err(Http2TunnelError::Rejected(status)) => Ok(ConnectSessionObservation {
            backend: ConnectBackendId::Asupersync,
            negotiated_protocol: "h2c".to_string(),
            request_method: "CONNECT".to_string(),
            request_authority: authority.to_string(),
            request_headers_forwarded: Vec::new(),
            response_status: Some(status),
            tunnel_established: false,
            bytes_sent_by_client: 0,
            bytes_received_by_proxy: 0,
            bytes_received_by_client: 0,
            payload_roundtrip_matched: false,
            max_queued_bytes_while_blocked: None,
            capacity_reclaimed: true,
            sibling_completed: false,
            termination: ConnectTermination::Refused(status),
            detail: None,
        }),
        Err(Http2TunnelError::Client(Http2ClientError::InvalidRequest(reason))) => {
            Ok(ConnectSessionObservation {
                backend: ConnectBackendId::Asupersync,
                negotiated_protocol: "none".to_string(),
                request_method: "CONNECT".to_string(),
                request_authority: authority.to_string(),
                request_headers_forwarded: Vec::new(),
                response_status: None,
                tunnel_established: false,
                bytes_sent_by_client: 0,
                bytes_received_by_proxy: 0,
                bytes_received_by_client: 0,
                payload_roundtrip_matched: false,
                max_queued_bytes_while_blocked: None,
                capacity_reclaimed: true,
                sibling_completed: false,
                termination: ConnectTermination::RejectedMalformedRequest,
                detail: Some(reason),
            })
        }
        Err(Http2TunnelError::Client(Http2ClientError::Protocol(err))) => {
            Ok(ConnectSessionObservation {
                backend: ConnectBackendId::Asupersync,
                negotiated_protocol: "h2c".to_string(),
                request_method: "CONNECT".to_string(),
                request_authority: authority.to_string(),
                request_headers_forwarded: Vec::new(),
                response_status: None,
                tunnel_established: false,
                bytes_sent_by_client: 0,
                bytes_received_by_proxy: 0,
                bytes_received_by_client: 0,
                payload_roundtrip_matched: false,
                max_queued_bytes_while_blocked: None,
                capacity_reclaimed: true,
                sibling_completed: false,
                termination: ConnectTermination::ProtocolError(err.to_string()),
                detail: Some(err.to_string()),
            })
        }
        Err(other) => Err(format!("unexpected asupersync CONNECT error: {other}")),
    }
}

async fn run_asupersync_withheld_credit(
    proxy_url: &str,
    authority: &str,
    payload: &[u8],
    coord: &Arc<ProxyCoord>,
) -> Result<ConnectSessionObservation, String> {
    let cx = Cx::current().ok_or_else(|| "missing asupersync Cx".to_string())?;
    let client = Http2Client::new()
        .timeout(IO_TIMEOUT)
        .max_concurrent_requests(NonZeroUsize::new(2).expect("nonzero"));

    let mut tunnel = client
        .request(AsupersyncMethod::Connect, proxy_url)
        .connect_proxy_tunnel(&cx, authority, asupersync_tunnel_limits(payload.len()))
        .await
        .map_err(|e| format!("asupersync credit-hold open failed: {e}"))?;

    let status = tunnel.status();
    let first_chunk = &payload[..DATA_CHUNK_BOUND];
    let second_chunk = &payload[DATA_CHUNK_BOUND..2 * DATA_CHUNK_BOUND];
    let rest = &payload[2 * DATA_CHUNK_BOUND..];

    // Write first bounded chunk into Http2Tunnel's staging slot.
    let wrote = tunnel
        .write(first_chunk)
        .await
        .map_err(|e| format!("asupersync credit-hold first write: {e}"))?;
    if wrote != first_chunk.len() {
        return Err(format!(
            "asupersync expected full 16 KiB staging write, got {wrote}"
        ));
    }

    // Drive the tunnel until the proxy confirms the 1024-byte initial window is exhausted
    // and the second write genuinely blocks (Poll::Pending).
    let mut blocked_observed = false;
    {
        let mut second_write = std::pin::pin!(tunnel.write(second_chunk));
        let deadline = std::time::Instant::now() + IO_TIMEOUT;
        while !blocked_observed {
            if std::time::Instant::now() > deadline {
                return Err(
                    "asupersync credit-hold timed out waiting for proxy window exhaustion"
                        .to_string(),
                );
            }
            let poll_res = poll_fn(|task| {
                let p = second_write.as_mut().poll(task);
                Poll::Ready(p)
            })
            .await;
            match poll_res {
                Poll::Ready(Ok(n)) => {
                    return Err(format!(
                        "asupersync accepted second write ({n} bytes) despite withheld stream credit"
                    ));
                }
                Poll::Ready(Err(e)) => {
                    return Err(format!(
                        "asupersync write failed while credit withheld: {e}"
                    ));
                }
                Poll::Pending => {
                    if coord.is_window_exhausted() {
                        blocked_observed = true;
                    } else {
                        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
                    }
                }
            }
        }
    }

    let received_before_release = coord.primary_received_before_release.load(Ordering::SeqCst);
    let queued_while_blocked =
        (tunnel.sent_bytes() as usize).saturating_sub(received_before_release);

    // Run a sibling CONNECT request on the SAME Http2Client while stream 1 is parked on credit.
    let sibling_ok =
        run_asupersync_sibling(&client, &cx, proxy_url, "sibling-credit.example.com:443").await?;

    // Release peer stream credit and finish writing the full 48 KiB payload.
    coord.release_credit();
    tunnel
        .write_all(second_chunk)
        .await
        .map_err(|e| format!("asupersync write second chunk after release: {e}"))?;
    tunnel
        .write_all(rest)
        .await
        .map_err(|e| format!("asupersync write rest after release: {e}"))?;
    tunnel
        .shutdown()
        .await
        .map_err(|e| format!("asupersync shutdown after release: {e}"))?;

    let mut receipt = Vec::new();
    tunnel
        .read_to_end(&mut receipt)
        .await
        .map_err(|e| format!("asupersync read receipt after release: {e}"))?;
    let expected_receipt = format!("RECV:{}", payload.len()).into_bytes();
    let matched = receipt == expected_receipt && tunnel.is_closed();

    Ok(ConnectSessionObservation {
        backend: ConnectBackendId::Asupersync,
        negotiated_protocol: "h2c".to_string(),
        request_method: "CONNECT".to_string(),
        request_authority: authority.to_string(),
        request_headers_forwarded: Vec::new(),
        response_status: Some(status),
        tunnel_established: true,
        bytes_sent_by_client: tunnel.sent_bytes() as usize,
        bytes_received_by_proxy: 0,
        bytes_received_by_client: receipt.len(),
        payload_roundtrip_matched: matched,
        max_queued_bytes_while_blocked: Some(queued_while_blocked),
        capacity_reclaimed: tunnel.is_closed(),
        sibling_completed: sibling_ok,
        termination: ConnectTermination::CleanHalfClose,
        detail: None,
    })
}

async fn run_asupersync_stream_reset(
    proxy_url: &str,
    authority: &str,
    payload: &[u8],
) -> Result<ConnectSessionObservation, String> {
    let cx = Cx::current().ok_or_else(|| "missing asupersync Cx".to_string())?;
    let client = Http2Client::new()
        .timeout(IO_TIMEOUT)
        .max_concurrent_requests(NonZeroUsize::new(1).expect("nonzero"));

    let mut tunnel = client
        .request(AsupersyncMethod::Connect, proxy_url)
        .connect_proxy_tunnel(&cx, authority, asupersync_tunnel_limits(payload.len()))
        .await
        .map_err(|e| format!("asupersync reset case open failed: {e}"))?;
    let status = tunnel.status();

    tunnel
        .write_all(payload)
        .await
        .map_err(|e| format!("asupersync reset case write failed: {e}"))?;
    tunnel
        .flush()
        .await
        .map_err(|e| format!("asupersync reset case flush failed: {e}"))?;

    let mut buf = [0u8; 64];
    let termination = match tunnel.read(&mut buf).await {
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => ConnectTermination::StreamReset,
        Err(e) => ConnectTermination::TransportError(e.to_string()),
        Ok(0) => ConnectTermination::CleanHalfClose,
        Ok(n) => ConnectTermination::ProtocolError(format!("unexpected {n} bytes before reset")),
    };
    let sent = tunnel.sent_bytes() as usize;
    drop(tunnel);

    // Single concurrency slot MUST be reclaimed so sibling CONNECT completes cleanly.
    let sibling_ok =
        run_asupersync_sibling(&client, &cx, proxy_url, "sibling-reset.example.com:443").await?;

    Ok(ConnectSessionObservation {
        backend: ConnectBackendId::Asupersync,
        negotiated_protocol: "h2c".to_string(),
        request_method: "CONNECT".to_string(),
        request_authority: authority.to_string(),
        request_headers_forwarded: Vec::new(),
        response_status: Some(status),
        tunnel_established: true,
        bytes_sent_by_client: sent,
        bytes_received_by_proxy: 0,
        bytes_received_by_client: 0,
        payload_roundtrip_matched: false,
        max_queued_bytes_while_blocked: None,
        capacity_reclaimed: sibling_ok,
        sibling_completed: sibling_ok,
        termination,
        detail: None,
    })
}

async fn run_asupersync_cancel_pending(
    proxy_url: &str,
    authority: &str,
    headers: &[(String, String)],
    coord: &Arc<ProxyCoord>,
    req1_cx: Cx,
    handle: asupersync::runtime::RuntimeHandle,
) -> Result<ConnectSessionObservation, String> {
    let cx = Cx::current().ok_or_else(|| "missing asupersync Cx".to_string())?;
    let client = Http2Client::new()
        .timeout(IO_TIMEOUT)
        .max_concurrent_requests(NonZeroUsize::new(1).expect("nonzero"));

    let cancel_trigger_cx = req1_cx.clone();
    let client1 = client.clone();
    let proxy_url_1 = proxy_url.to_string();
    let authority_1 = authority.to_string();
    let headers_1 = headers.to_vec();

    let req1_task = handle
        .try_spawn(async move {
            let mut builder = client1.request(AsupersyncMethod::Connect, proxy_url_1);
            for (k, v) in headers_1 {
                builder = builder.header(k, v);
            }
            builder
                .connect_proxy_tunnel(&req1_cx, &authority_1, asupersync_tunnel_limits(1024))
                .await
        })
        .map_err(|e| format!("spawn asupersync pending CONNECT task: {e}"))?;

    // Wait until proxy confirms Request 1's CONNECT headers arrived on the wire.
    let deadline = std::time::Instant::now() + IO_TIMEOUT;
    while !coord.is_pending_headers_received() {
        if std::time::Instant::now() > deadline {
            return Err("timed out waiting for proxy to receive pending CONNECT".to_string());
        }
        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
    }

    // Queue sibling CONNECT behind Request 1's single concurrency slot.
    let client2 = client.clone();
    let proxy_url_2 = proxy_url.to_string();
    let sibling_cx = cx.clone();
    let sibling_task = handle
        .try_spawn(async move {
            run_asupersync_sibling(
                &client2,
                &sibling_cx,
                &proxy_url_2,
                "sibling-cancel.example.com:443",
            )
            .await
        })
        .map_err(|e| format!("spawn asupersync sibling task: {e}"))?;

    // Cancel pending Request 1; its single slot must be reclaimed immediately.
    cancel_trigger_cx.cancel_with_reason(CancelReason::user("conformance cancel pending CONNECT"));

    let req1_result = req1_task.await;
    let (termination, tunnel_established) = match req1_result {
        Err(Http2TunnelError::Client(Http2ClientError::Cancelled(_))) => {
            (ConnectTermination::CancelledPending, false)
        }
        Err(other) => (ConnectTermination::TransportError(other.to_string()), false),
        Ok(_) => (
            ConnectTermination::ProtocolError(
                "cancelled pending CONNECT unexpectedly succeeded".to_string(),
            ),
            true,
        ),
    };

    let sibling_ok = sibling_task.await?;

    Ok(ConnectSessionObservation {
        backend: ConnectBackendId::Asupersync,
        negotiated_protocol: "h2c".to_string(),
        request_method: "CONNECT".to_string(),
        request_authority: authority.to_string(),
        request_headers_forwarded: Vec::new(),
        response_status: None,
        tunnel_established,
        bytes_sent_by_client: 0,
        bytes_received_by_proxy: 0,
        bytes_received_by_client: 0,
        payload_roundtrip_matched: false,
        max_queued_bytes_while_blocked: None,
        capacity_reclaimed: sibling_ok,
        sibling_completed: sibling_ok,
        termination,
        detail: None,
    })
}

// ============================================================================
// Independent `h2` Reference Client Backend (Conformance Crate Only)
// ============================================================================

fn build_h2_connect_request(
    authority: &str,
    headers: &[(String, String)],
) -> Result<Request<()>, String> {
    let uri: Uri = authority
        .parse()
        .map_err(|e| format!("invalid CONNECT URI {authority:?}: {e}"))?;
    let mut builder = Request::builder()
        .method(HttpMethod::CONNECT)
        .version(Version::HTTP_2)
        .uri(uri);
    for (name, value) in headers {
        let hname = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| format!("invalid header name {name:?}: {e}"))?;
        let hval = HeaderValue::from_str(value)
            .map_err(|e| format!("invalid header value {value:?}: {e}"))?;
        builder = builder.header(hname, hval);
    }
    builder
        .body(())
        .map_err(|e| format!("build CONNECT request: {e}"))
}

async fn run_h2_sibling(
    send_request: &mut h2::client::SendRequest<Bytes>,
    authority: &str,
) -> Result<bool, String> {
    let req = build_h2_connect_request(authority, &[])?;
    let mut ready = send_request
        .clone()
        .ready()
        .await
        .map_err(|e| format!("h2 sibling ready failed: {e}"))?;
    let (resp_fut, mut send_stream) = ready
        .send_request(req, false)
        .map_err(|e| format!("h2 sibling send_request failed: {e}"))?;
    let resp = resp_fut
        .await
        .map_err(|e| format!("h2 sibling response failed: {e}"))?;
    if resp.status() != StatusCode::OK {
        return Ok(false);
    }
    h2_send_all(&mut send_stream, Bytes::from_static(SIBLING_PAYLOAD), true)
        .await
        .map_err(|e| format!("h2 sibling write failed: {e}"))?;
    let mut recv = resp.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = recv.data().await {
        let data = chunk.map_err(|e| format!("h2 sibling read failed: {e}"))?;
        let _ = recv.flow_control().release_capacity(data.len());
        received.extend_from_slice(&data);
    }
    let mut expected = SIBLING_PAYLOAD.to_vec();
    expected.extend_from_slice(PROXY_ECHO_TAIL);
    Ok(received == expected)
}

async fn run_h2_client_session(
    addr: SocketAddr,
    test_case: &ConnectMethodConformanceCase,
    coord: &Arc<ProxyCoord>,
) -> Result<ConnectSessionObservation, String> {
    let authority = &test_case.connect_request.authority;
    let headers = &test_case.connect_request.headers;
    let payload = &test_case.connect_request.tunnel_test_data;

    let req = match build_h2_connect_request(authority, headers) {
        Ok(req) => req,
        Err(reason) => {
            return Ok(ConnectSessionObservation {
                backend: ConnectBackendId::H2,
                negotiated_protocol: "none".to_string(),
                request_method: "CONNECT".to_string(),
                request_authority: authority.clone(),
                request_headers_forwarded: Vec::new(),
                response_status: None,
                tunnel_established: false,
                bytes_sent_by_client: 0,
                bytes_received_by_proxy: 0,
                bytes_received_by_client: 0,
                payload_roundtrip_matched: false,
                max_queued_bytes_while_blocked: None,
                capacity_reclaimed: true,
                sibling_completed: false,
                termination: ConnectTermination::RejectedMalformedRequest,
                detail: Some(reason),
            });
        }
    };

    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("h2 connect loopback proxy: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let (mut client, conn) = h2::client::handshake(tcp)
        .await
        .map_err(|e| format!("h2 client handshake: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let obs = match &test_case.scenario {
        ConnectScenarioKind::WithheldStreamCreditAndSibling => {
            run_h2_withheld_credit(&mut client, req, authority, payload, coord).await
        }
        ConnectScenarioKind::StreamResetAndSibling => {
            run_h2_stream_reset(&mut client, req, authority, payload).await
        }
        ConnectScenarioKind::CancelPendingAndSibling => {
            run_h2_cancel_pending(&mut client, req, authority, coord).await
        }
        _ => run_h2_basic(&mut client, req, authority, payload, &test_case.scenario).await,
    };

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), conn_task).await;
    obs
}

async fn run_h2_basic(
    client: &mut h2::client::SendRequest<Bytes>,
    req: Request<()>,
    authority: &str,
    payload: &[u8],
    scenario: &ConnectScenarioKind,
) -> Result<ConnectSessionObservation, String> {
    let mut ready = client
        .clone()
        .ready()
        .await
        .map_err(|e| format!("h2 ready: {e}"))?;
    let (resp_fut, mut send_stream) = match ready.send_request(req, false) {
        Ok(pair) => pair,
        Err(err) => {
            return Ok(ConnectSessionObservation {
                backend: ConnectBackendId::H2,
                negotiated_protocol: "none".to_string(),
                request_method: "CONNECT".to_string(),
                request_authority: authority.to_string(),
                request_headers_forwarded: Vec::new(),
                response_status: None,
                tunnel_established: false,
                bytes_sent_by_client: 0,
                bytes_received_by_proxy: 0,
                bytes_received_by_client: 0,
                payload_roundtrip_matched: false,
                max_queued_bytes_while_blocked: None,
                capacity_reclaimed: true,
                sibling_completed: false,
                termination: ConnectTermination::RejectedMalformedRequest,
                detail: Some(err.to_string()),
            });
        }
    };

    let response = tokio::time::timeout(IO_TIMEOUT, resp_fut)
        .await
        .map_err(|_| "h2 timed out waiting for CONNECT response".to_string())?
        .map_err(|e| format!("h2 CONNECT response error: {e}"))?;
    let status = response.status().as_u16();

    if !response.status().is_success() {
        drop(send_stream);
        drop(response);
        return Ok(ConnectSessionObservation {
            backend: ConnectBackendId::H2,
            negotiated_protocol: "h2c".to_string(),
            request_method: "CONNECT".to_string(),
            request_authority: authority.to_string(),
            request_headers_forwarded: Vec::new(),
            response_status: Some(status),
            tunnel_established: false,
            bytes_sent_by_client: 0,
            bytes_received_by_proxy: 0,
            bytes_received_by_client: 0,
            payload_roundtrip_matched: false,
            max_queued_bytes_while_blocked: None,
            capacity_reclaimed: true,
            sibling_completed: false,
            termination: ConnectTermination::Refused(status),
            detail: None,
        });
    }

    if response.body().is_end_stream() {
        drop(send_stream);
        return Ok(ConnectSessionObservation {
            backend: ConnectBackendId::H2,
            negotiated_protocol: "h2c".to_string(),
            request_method: "CONNECT".to_string(),
            request_authority: authority.to_string(),
            request_headers_forwarded: Vec::new(),
            response_status: None,
            tunnel_established: false,
            bytes_sent_by_client: 0,
            bytes_received_by_proxy: 0,
            bytes_received_by_client: 0,
            payload_roundtrip_matched: false,
            max_queued_bytes_while_blocked: None,
            capacity_reclaimed: true,
            sibling_completed: false,
            termination: ConnectTermination::ProtocolError(
                "successful CONNECT must leave the stream open".to_string(),
            ),
            detail: Some("200 response had END_STREAM set".to_string()),
        });
    }

    let mut recv = response.into_body();
    match scenario {
        ConnectScenarioKind::ServerHalfCloseFirst => {
            let mut banner = Vec::new();
            while let Some(chunk) = recv.data().await {
                let data = chunk.map_err(|e| format!("h2 read banner: {e}"))?;
                let _ = recv.flow_control().release_capacity(data.len());
                banner.extend_from_slice(&data);
            }
            h2_send_all(&mut send_stream, Bytes::copy_from_slice(payload), true)
                .await
                .map_err(|e| format!("h2 write after server fin: {e}"))?;
            let matched = banner == SERVER_HALF_CLOSE_BANNER;
            Ok(ConnectSessionObservation {
                backend: ConnectBackendId::H2,
                negotiated_protocol: "h2c".to_string(),
                request_method: "CONNECT".to_string(),
                request_authority: authority.to_string(),
                request_headers_forwarded: Vec::new(),
                response_status: Some(status),
                tunnel_established: true,
                bytes_sent_by_client: payload.len(),
                bytes_received_by_proxy: 0,
                bytes_received_by_client: banner.len(),
                payload_roundtrip_matched: matched,
                max_queued_bytes_while_blocked: None,
                capacity_reclaimed: true,
                sibling_completed: false,
                termination: ConnectTermination::CleanHalfClose,
                detail: None,
            })
        }
        _ => {
            h2_send_all(&mut send_stream, Bytes::copy_from_slice(payload), true)
                .await
                .map_err(|e| format!("h2 write payload: {e}"))?;
            let mut received = Vec::new();
            while let Some(chunk) = recv.data().await {
                let data = chunk.map_err(|e| format!("h2 read echo: {e}"))?;
                let _ = recv.flow_control().release_capacity(data.len());
                received.extend_from_slice(&data);
            }
            let mut expected = payload.to_vec();
            expected.extend_from_slice(PROXY_ECHO_TAIL);
            let matched = received == expected;
            Ok(ConnectSessionObservation {
                backend: ConnectBackendId::H2,
                negotiated_protocol: "h2c".to_string(),
                request_method: "CONNECT".to_string(),
                request_authority: authority.to_string(),
                request_headers_forwarded: Vec::new(),
                response_status: Some(status),
                tunnel_established: true,
                bytes_sent_by_client: payload.len(),
                bytes_received_by_proxy: 0,
                bytes_received_by_client: received.len(),
                payload_roundtrip_matched: matched,
                max_queued_bytes_while_blocked: None,
                capacity_reclaimed: true,
                sibling_completed: false,
                termination: ConnectTermination::CleanHalfClose,
                detail: (!matched).then(|| {
                    format!(
                        "echo mismatch: expected {} bytes, got {} bytes",
                        expected.len(),
                        received.len()
                    )
                }),
            })
        }
    }
}

async fn run_h2_withheld_credit(
    client: &mut h2::client::SendRequest<Bytes>,
    req: Request<()>,
    authority: &str,
    payload: &[u8],
    coord: &Arc<ProxyCoord>,
) -> Result<ConnectSessionObservation, String> {
    let mut ready = client
        .clone()
        .ready()
        .await
        .map_err(|e| format!("h2 credit-hold ready: {e}"))?;
    let (resp_fut, mut send_stream) = ready
        .send_request(req, false)
        .map_err(|e| format!("h2 credit-hold send_request: {e}"))?;
    let response = resp_fut
        .await
        .map_err(|e| format!("h2 credit-hold response: {e}"))?;
    let status = response.status().as_u16();
    let mut recv = response.into_body();

    // Send only as much as peer's 1024-byte initial window grants.
    let mut offset = 0usize;
    while offset < CREDIT_HOLD_INITIAL_WINDOW as usize {
        send_stream.reserve_capacity(DATA_CHUNK_BOUND);
        let cap = poll_fn(|cx| send_stream.poll_capacity(cx))
            .await
            .ok_or_else(|| "h2 stream closed before initial window send".to_string())?
            .map_err(|e| format!("h2 poll_capacity: {e}"))?;
        let chunk_len = cap.min(CREDIT_HOLD_INITIAL_WINDOW as usize - offset);
        send_stream
            .send_data(
                Bytes::copy_from_slice(&payload[offset..offset + chunk_len]),
                false,
            )
            .map_err(|e| format!("h2 initial window send_data: {e}"))?;
        offset += chunk_len;
    }

    tokio::time::timeout(IO_TIMEOUT, coord.wait_window_exhausted())
        .await
        .map_err(|_| "h2 timed out waiting for proxy window exhaustion".to_string())?;

    // Confirm further send capacity is genuinely withheld (Poll::Pending) with 0 queued over-window bytes.
    send_stream.reserve_capacity(DATA_CHUNK_BOUND);
    let capacity_blocked =
        poll_fn(|cx| Poll::Ready(send_stream.poll_capacity(cx).is_pending())).await;
    if !capacity_blocked {
        return Err(
            "h2 stream unexpectedly had send capacity while credit was withheld".to_string(),
        );
    }
    let queued_while_blocked = 0usize;

    // Run a sibling CONNECT stream on the SAME h2 connection while stream 1 is parked on credit.
    let sibling_ok = run_h2_sibling(client, "sibling-credit.example.com:443").await?;

    // Release peer stream credit and send the remaining bytes cleanly.
    coord.release_credit();
    h2_send_all(
        &mut send_stream,
        Bytes::copy_from_slice(&payload[offset..]),
        true,
    )
    .await
    .map_err(|e| format!("h2 write remaining after credit release: {e}"))?;

    let mut receipt = Vec::new();
    while let Some(chunk) = recv.data().await {
        let data = chunk.map_err(|e| format!("h2 read receipt: {e}"))?;
        let _ = recv.flow_control().release_capacity(data.len());
        receipt.extend_from_slice(&data);
    }
    let expected_receipt = format!("RECV:{}", payload.len()).into_bytes();
    let matched = receipt == expected_receipt;

    Ok(ConnectSessionObservation {
        backend: ConnectBackendId::H2,
        negotiated_protocol: "h2c".to_string(),
        request_method: "CONNECT".to_string(),
        request_authority: authority.to_string(),
        request_headers_forwarded: Vec::new(),
        response_status: Some(status),
        tunnel_established: true,
        bytes_sent_by_client: payload.len(),
        bytes_received_by_proxy: 0,
        bytes_received_by_client: receipt.len(),
        payload_roundtrip_matched: matched,
        max_queued_bytes_while_blocked: Some(queued_while_blocked),
        capacity_reclaimed: true,
        sibling_completed: sibling_ok,
        termination: ConnectTermination::CleanHalfClose,
        detail: None,
    })
}

async fn run_h2_stream_reset(
    client: &mut h2::client::SendRequest<Bytes>,
    req: Request<()>,
    authority: &str,
    payload: &[u8],
) -> Result<ConnectSessionObservation, String> {
    let mut ready = client
        .clone()
        .ready()
        .await
        .map_err(|e| format!("h2 reset ready: {e}"))?;
    let (resp_fut, mut send_stream) = ready
        .send_request(req, false)
        .map_err(|e| format!("h2 reset send_request: {e}"))?;
    let response = resp_fut
        .await
        .map_err(|e| format!("h2 reset response: {e}"))?;
    let status = response.status().as_u16();
    let mut recv = response.into_body();

    h2_send_all(&mut send_stream, Bytes::copy_from_slice(payload), false)
        .await
        .map_err(|e| format!("h2 reset initial write: {e}"))?;

    let termination = match recv.data().await {
        Some(Err(err)) if err.reason().is_some() => ConnectTermination::StreamReset,
        Some(Err(err)) => ConnectTermination::TransportError(err.to_string()),
        None => match poll_fn(|cx| send_stream.poll_reset(cx)).await {
            Ok(_) => ConnectTermination::StreamReset,
            Err(err) => ConnectTermination::TransportError(err.to_string()),
        },
        Some(Ok(bytes)) => ConnectTermination::ProtocolError(format!(
            "unexpected {} bytes before reset",
            bytes.len()
        )),
    };
    drop(send_stream);
    drop(recv);

    // Server advertised max_concurrent_streams=1; sibling succeeds ONLY if capacity is reclaimed.
    let sibling_ok = run_h2_sibling(client, "sibling-reset.example.com:443").await?;

    Ok(ConnectSessionObservation {
        backend: ConnectBackendId::H2,
        negotiated_protocol: "h2c".to_string(),
        request_method: "CONNECT".to_string(),
        request_authority: authority.to_string(),
        request_headers_forwarded: Vec::new(),
        response_status: Some(status),
        tunnel_established: true,
        bytes_sent_by_client: payload.len(),
        bytes_received_by_proxy: 0,
        bytes_received_by_client: 0,
        payload_roundtrip_matched: false,
        max_queued_bytes_while_blocked: None,
        capacity_reclaimed: sibling_ok,
        sibling_completed: sibling_ok,
        termination,
        detail: None,
    })
}

async fn run_h2_cancel_pending(
    client: &mut h2::client::SendRequest<Bytes>,
    req: Request<()>,
    authority: &str,
    coord: &Arc<ProxyCoord>,
) -> Result<ConnectSessionObservation, String> {
    let mut ready = client
        .clone()
        .ready()
        .await
        .map_err(|e| format!("h2 cancel-pending ready: {e}"))?;
    let (resp_fut, mut send_stream) = ready
        .send_request(req, false)
        .map_err(|e| format!("h2 cancel-pending send_request: {e}"))?;

    tokio::time::timeout(IO_TIMEOUT, coord.wait_pending_headers())
        .await
        .map_err(|_| "h2 timed out waiting for proxy to receive pending CONNECT".to_string())?;

    // Start sibling CONNECT on the SAME max_concurrent_streams=1 connection while stream 1 is pending.
    let mut sibling_client = client.clone();
    let (sib_started_tx, sib_started_rx) = oneshot::channel();
    let sibling_task = tokio::spawn(async move {
        let _ = sib_started_tx.send(());
        run_h2_sibling(&mut sibling_client, "sibling-cancel.example.com:443").await
    });
    let _ = sib_started_rx.await;

    // Cancel the pending CONNECT request (send RST_STREAM(CANCEL) and drop response future).
    send_stream.send_reset(h2::Reason::CANCEL);
    drop(send_stream);
    drop(resp_fut);

    let sibling_ok = tokio::time::timeout(IO_TIMEOUT, sibling_task)
        .await
        .map_err(|_| "h2 sibling timed out after cancelling pending request".to_string())?
        .map_err(|e| format!("h2 sibling join: {e}"))??;

    Ok(ConnectSessionObservation {
        backend: ConnectBackendId::H2,
        negotiated_protocol: "h2c".to_string(),
        request_method: "CONNECT".to_string(),
        request_authority: authority.to_string(),
        request_headers_forwarded: Vec::new(),
        response_status: None,
        tunnel_established: false,
        bytes_sent_by_client: 0,
        bytes_received_by_proxy: 0,
        bytes_received_by_client: 0,
        payload_roundtrip_matched: false,
        max_queued_bytes_while_blocked: None,
        capacity_reclaimed: sibling_ok,
        sibling_completed: sibling_ok,
        termination: ConnectTermination::CancelledPending,
        detail: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn all_connect_cases_pass_on_live_asupersync_and_h2_backends() {
        let mut tester = ConnectMethodConformanceTester::new();
        let total_cases = tester.test_cases.len();
        assert!(total_cases >= 14, "expected full 14-case CONNECT suite");

        let report = tester.run_all_tests().await;

        assert_eq!(report.summary.total, total_cases);
        assert_eq!(report.summary.total_pairs, total_cases);
        assert_eq!(report.summary.executed_pairs, total_cases);
        assert_eq!(
            report.summary.failed,
            0,
            "unexpected failures: {:?}",
            report
                .results
                .iter()
                .filter(|r| r.verdict != ConnectMethodTestVerdict::Pass)
                .collect::<Vec<_>>()
        );
        assert_eq!(report.summary.unrun, 0);
        assert_eq!(report.summary.skipped, 0);
        assert_eq!(report.summary.passed, total_cases);
        assert!(!report.revision.is_empty());
        assert!(!report.target.is_empty());
        assert!(!report.replay_command.is_empty());

        // Verify refusal & malformed cases forwarded zero application bytes on both backends.
        for id in [
            "CONNECT-005",
            "CONNECT-006",
            "CONNECT-009",
            "CONNECT-013",
            "CONNECT-014",
        ] {
            let res = report
                .results
                .iter()
                .find(|r| r.case_id == id)
                .unwrap_or_else(|| panic!("missing case {id}"));
            assert!(res.pair_executed);
            assert!(!res.asupersync_tunnel_established);
            assert!(!res.h2_tunnel_established);
            let asup = res.asupersync_observation.as_ref().unwrap();
            let h2 = res.h2_observation.as_ref().unwrap();
            assert_eq!(asup.bytes_sent_by_client, 0, "{id} asup sent bytes");
            assert_eq!(asup.bytes_received_by_proxy, 0, "{id} asup proxy recv");
            assert_eq!(h2.bytes_sent_by_client, 0, "{id} h2 sent bytes");
            assert_eq!(h2.bytes_received_by_proxy, 0, "{id} h2 proxy recv");
        }

        // Verify withheld stream credit bounded queued bytes and completed sibling on both backends.
        let credit = report
            .results
            .iter()
            .find(|r| r.case_id == "CONNECT-011")
            .unwrap();
        let asup_c = credit.asupersync_observation.as_ref().unwrap();
        let h2_c = credit.h2_observation.as_ref().unwrap();
        assert!(asup_c.max_queued_bytes_while_blocked.unwrap() <= DATA_CHUNK_BOUND);
        assert!(h2_c.max_queued_bytes_while_blocked.unwrap() <= DATA_CHUNK_BOUND);
        assert!(asup_c.sibling_completed && h2_c.sibling_completed);
        assert!(asup_c.capacity_reclaimed && h2_c.capacity_reclaimed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn negative_control_peer_response_mutation_detects_mismatch() {
        let config = ConnectBackendConfig {
            enable_asupersync: true,
            enable_h2: true,
            peer_response_override: Some(PeerResponseOverride {
                case_id: "CONNECT-001".to_string(),
                backend: ConnectBackendId::H2,
                kind: PeerResponseOverrideKind::OverrideStatus(403),
            }),
        };
        let mut tester = ConnectMethodConformanceTester::with_backend_config(config);
        tester.test_cases.retain(|c| c.id == "CONNECT-001");

        let report = tester.run_all_tests().await;

        assert_eq!(report.summary.executed_pairs, 1);
        assert_eq!(report.summary.total_pairs, 1);
        assert_eq!(report.summary.failed, 1);
        assert_eq!(report.summary.passed, 0);
        assert_eq!(report.summary.unrun, 0);
        let res = &report.results[0];
        assert_eq!(res.verdict, ConnectMethodTestVerdict::Fail);
        assert_eq!(res.asupersync_response_status, Some(200));
        assert_eq!(res.h2_response_status, Some(403));
        assert!(
            res.mismatches
                .iter()
                .any(|m| m.contains("response_status mismatch"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn negative_control_corrupted_echo_tail_detects_payload_mismatch() {
        let config = ConnectBackendConfig {
            enable_asupersync: true,
            enable_h2: true,
            peer_response_override: Some(PeerResponseOverride {
                case_id: "CONNECT-007".to_string(),
                backend: ConnectBackendId::Asupersync,
                kind: PeerResponseOverrideKind::CorruptEchoTail(b"::TAMPERED".to_vec()),
            }),
        };
        let mut tester = ConnectMethodConformanceTester::with_backend_config(config);
        tester.test_cases.retain(|c| c.id == "CONNECT-007");

        let report = tester.run_all_tests().await;

        assert_eq!(report.summary.executed_pairs, 1);
        assert_eq!(report.summary.failed, 1);
        assert_eq!(report.results[0].verdict, ConnectMethodTestVerdict::Fail);
        assert!(
            report.results[0]
                .mismatches
                .iter()
                .any(|m| m.contains("bytes_received_by_client mismatch")
                    || m.contains("payload roundtrip"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn negative_control_removing_backend_reports_unrun_never_passing() {
        for config in [
            ConnectBackendConfig {
                enable_asupersync: true,
                enable_h2: false,
                peer_response_override: None,
            },
            ConnectBackendConfig {
                enable_asupersync: false,
                enable_h2: true,
                peer_response_override: None,
            },
        ] {
            let mut tester = ConnectMethodConformanceTester::with_backend_config(config);
            tester.test_cases.retain(|c| c.id == "CONNECT-001");

            let report = tester.run_all_tests().await;

            assert_eq!(report.summary.total_pairs, 1);
            assert_eq!(report.summary.executed_pairs, 0);
            assert_eq!(report.summary.unrun, 1);
            assert_eq!(report.summary.skipped, 1);
            assert_eq!(report.summary.passed, 0);
            assert_eq!(report.summary.failed, 0);
            assert_eq!(report.summary.compliance_score, 0.0);
            assert_eq!(report.results[0].verdict, ConnectMethodTestVerdict::Skipped);
            assert!(!report.results[0].pair_executed);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn markdown_report_includes_provenance_and_executed_pairs() {
        let mut tester = ConnectMethodConformanceTester::new();
        tester.test_cases.retain(|c| c.id == "CONNECT-001");
        let report = tester.run_all_tests().await;

        let markdown = tester.generate_markdown_report(&report);

        assert!(markdown.contains("**Revision:**"));
        assert!(markdown.contains("**Target:**"));
        assert!(markdown.contains("**Features:**"));
        assert!(markdown.contains("**Replay Command:**"));
        assert!(markdown.contains("**Executed Pairs:** 1 / 1"));
        assert!(markdown.contains("**Unrun:** 0"));
    }
}
